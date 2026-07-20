pub mod feature_extraction;

use std::path::Path;
use tracing::{info, error};

/// Default remote base URL for model downloads (Phase 3: self-hosted or S3).
const MODEL_BASE_URL: &str = "https://models.krypton-security.ai/v1/";

const MODEL_FILES: &[&str] = &[
    "file_classifier.onnx",
    "process_anomaly.onnx",
    "network_intrusion.onnx",
];

/// Attempt to download models from the remote server.
/// Returns how many models were successfully downloaded.
pub async fn fetch_models(models_dir: &Path) -> usize {
    let mut count = 0usize;

    for name in MODEL_FILES {
        let dest = models_dir.join(name);
        if dest.exists() {
            info!("Model {name} already exists, skipping download");
            count += 1;
            continue;
        }
        match download_model(name, &dest).await {
            Ok(()) => {
                info!("Downloaded model: {name}");
                count += 1;
            }
            Err(e) => error!("Failed to download model {name}: {e}"),
        }
    }

    count
}

async fn download_model(name: &str, dest: &Path) -> Result<(), String> {
    let url = format!("{MODEL_BASE_URL}{name}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| e.to_string())?;

    let response = client.get(&url).send().await.map_err(|e| e.to_string())?;

    if !response.status().is_success() {
        return Err(format!("HTTP {} from {url}", response.status()));
    }

    let bytes = response.bytes().await.map_err(|e| e.to_string())?;

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(dest, &bytes).map_err(|e| e.to_string())?;

    // Verify the file is non-empty
    if std::fs::metadata(dest).map(|m| m.len() == 0).unwrap_or(true) {
        let _ = std::fs::remove_file(dest);
        return Err("Downloaded file is empty".to_string());
    }

    Ok(())
}

/// Status of the ML engine — returned to the frontend.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MlStatus {
    pub enabled: bool,
    pub mode: String, // "onnx" | "stub"
    pub models_loaded: Vec<String>,
}

/// ML engine that wraps optional ONNX sessions.
/// When ONNX models are not present it falls back to a deterministic stub scorer
/// so the rest of the pipeline still works end-to-end.
pub struct MlEngine {
    mode: MlMode,
}

enum MlMode {
    Stub,
    #[cfg(feature = "ml")]
    Onnx {
        file_session: ort::Session,
        process_session: ort::Session,
        network_session: ort::Session,
    },
}

impl MlEngine {
    /// Initialise the engine. Tries to load ONNX sessions when the `ml`
    /// feature is compiled in; otherwise runs in stub mode.
    pub fn new(_models_dir: &std::path::Path) -> Self {
        #[cfg(feature = "ml")]
        {
            match Self::try_load_onnx(models_dir) {
                Ok(engine) => {
                    info!("ML engine: ONNX sessions loaded from {:?}", models_dir);
                    return engine;
                }
                Err(e) => {
                    warn!("ML engine: could not load ONNX models ({}), falling back to stub", e);
                }
            }
        }

        info!("ML engine: running in stub mode");
        MlEngine { mode: MlMode::Stub }
    }

    #[cfg(feature = "ml")]
    fn try_load_onnx(models_dir: &std::path::Path) -> anyhow::Result<Self> {
        use ort::{Environment, ExecutionProvider, SessionBuilder};
        use std::sync::Arc;

        let env = Arc::new(
            Environment::builder()
                .with_name("krypton")
                .with_execution_providers([ExecutionProvider::CPU(Default::default())])
                .build()?,
        );

        let file_session = SessionBuilder::new(&env)?
            .with_model_from_file(models_dir.join("file_classifier.onnx"))?;
        let process_session = SessionBuilder::new(&env)?
            .with_model_from_file(models_dir.join("process_anomaly.onnx"))?;
        let network_session = SessionBuilder::new(&env)?
            .with_model_from_file(models_dir.join("network_intrusion.onnx"))?;

        Ok(MlEngine {
            mode: MlMode::Onnx { file_session, process_session, network_session },
        })
    }

    /// Run inference on file feature vector. Returns threat probability 0.0–1.0.
    pub fn predict_file_score(&self, features: &[f32]) -> f32 {
        match &self.mode {
            MlMode::Stub => stub_score(features),
            #[cfg(feature = "ml")]
            MlMode::Onnx { file_session, .. } => {
                run_onnx_session(file_session, features).unwrap_or(0.0)
            }
        }
    }

    /// Run inference on process feature vector. Returns anomaly probability 0.0–1.0.
    pub fn predict_process_score(&self, features: &[f32]) -> f32 {
        match &self.mode {
            MlMode::Stub => stub_score(features),
            #[cfg(feature = "ml")]
            MlMode::Onnx { process_session, .. } => {
                run_onnx_session(process_session, features).unwrap_or(0.0)
            }
        }
    }

    /// Run inference on network feature vector. Returns intrusion probability 0.0–1.0.
    pub fn predict_network_score(&self, features: &[f32]) -> f32 {
        match &self.mode {
            MlMode::Stub => stub_score(features),
            #[cfg(feature = "ml")]
            MlMode::Onnx { network_session, .. } => {
                run_onnx_session(network_session, features).unwrap_or(0.0)
            }
        }
    }

    /// Return status information for the API.
    pub fn status(&self) -> MlStatus {
        match &self.mode {
            MlMode::Stub => MlStatus {
                enabled: true,
                mode: "stub".to_string(),
                models_loaded: vec![],
            },
            #[cfg(feature = "ml")]
            MlMode::Onnx { .. } => MlStatus {
                enabled: true,
                mode: "onnx".to_string(),
                models_loaded: vec![
                    "file_classifier.onnx".to_string(),
                    "process_anomaly.onnx".to_string(),
                    "network_intrusion.onnx".to_string(),
                ],
            },
        }
    }
}

/// Deterministic stub scorer: takes the mean of the feature vector and maps it
/// into [0, 0.6] so it contributes a realistic but non-alarming ML component.
fn stub_score(features: &[f32]) -> f32 {
    if features.is_empty() {
        return 0.0;
    }
    let mean = features.iter().sum::<f32>() / features.len() as f32;
    (mean.abs() * 0.6).min(1.0)
}

#[cfg(feature = "ml")]
fn run_onnx_session(session: &ort::Session, features: &[f32]) -> anyhow::Result<f32> {
    use ndarray::Array2;

    let input = Array2::from_shape_vec((1, features.len()), features.to_vec())?.into_dyn();
    let outputs = session.run(ort::inputs!["input" => &input]?)?;
    let arr = outputs[0].try_extract_tensor::<f32>()?;
    Ok(arr[[0, 0]].clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_score_range() {
        let engine = MlEngine { mode: MlMode::Stub };
        let score = engine.predict_file_score(&[0.5, 0.3, 0.8]);
        assert!((0.0..=1.0).contains(&score));
    }

    #[test]
    fn stub_score_empty() {
        let engine = MlEngine { mode: MlMode::Stub };
        assert_eq!(engine.predict_file_score(&[]), 0.0);
    }

    #[test]
    fn ml_status_stub() {
        let engine = MlEngine { mode: MlMode::Stub };
        let s = engine.status();
        assert_eq!(s.mode, "stub");
        assert!(s.enabled);
    }
}
