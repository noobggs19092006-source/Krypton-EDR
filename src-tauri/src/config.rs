use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AppConfig {
    pub cloud_enabled: bool,
    pub enterprise_mode: bool,
    pub detection_sensitivity: f32, // 0.0 to 1.0
    pub scan_frequency: i32,        // minutes between scheduled scans
    #[serde(default)]
    pub enterprise_api_key: Option<String>, // master API key for enterprise cloud
    #[serde(default)]
    pub siem_url: Option<String>,
    #[serde(default)]
    pub siem_token: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            cloud_enabled: false,
            enterprise_mode: false,
            detection_sensitivity: 0.75,
            scan_frequency: 60,
            enterprise_api_key: None,
            siem_url: None,
            siem_token: None,
        }
    }
}
