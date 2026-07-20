use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use boreal::{Compiler, Scanner};
use tracing::{info, error, warn};

/// Path to bundled YARA rules shipped with the application.
const BUNDLED_RULES_DIR: &str = "rules";

pub struct YaraEngine {
    scanner: Arc<RwLock<Option<Scanner>>>,
    rules_loaded: Arc<RwLock<bool>>,
    rule_count: Arc<RwLock<usize>>,
}

impl YaraEngine {
    pub async fn new(app_data_dir: &Path) -> Self {
        let scanner = Arc::new(RwLock::new(None));
        let rules_loaded = Arc::new(RwLock::new(false));
        let rule_count = Arc::new(RwLock::new(0));

        // Load bundled rules (shipped with the app)
        let bundled = Path::new(BUNDLED_RULES_DIR);
        if bundled.exists() {
            let _ = Self::load_rules_from(
                bundled.to_path_buf(),
                scanner.clone(),
                rules_loaded.clone(),
                rule_count.clone(),
            ).await;
        }

        // Load user custom rules (overrides and additions)
        let user_rules = app_data_dir.join("rules");
        if user_rules.exists() && user_rules != bundled {
            let _ = Self::load_rules_from(
                user_rules,
                scanner.clone(),
                rules_loaded.clone(),
                rule_count.clone(),
            ).await;
        }

        Self { scanner, rules_loaded, rule_count }
    }

    async fn load_rules_from(
        dir: PathBuf,
        scanner_lock: Arc<RwLock<Option<Scanner>>>,
        loaded_flag: Arc<RwLock<bool>>,
        count: Arc<RwLock<usize>>,
    ) {
        let dir_str = dir.display().to_string();
        // YARA compilation is CPU-bound; run off the async runtime.
        let (loaded, errors, compiler) = tokio::task::spawn_blocking(move || {
            let mut compiler = Compiler::new();
            let mut loaded = 0usize;
            let mut errors = 0usize;

            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() && path.extension().map_or(false, |ext| ext == "yar" || ext == "yara") {
                        match std::fs::read_to_string(&path) {
                            Ok(rule_str) => match compiler.add_rules_str(&rule_str) {
                                Ok(_) => loaded += 1,
                                Err(e) => {
                                    error!("Failed to compile YARA rule {:?}: {e:?}", path.file_name());
                                    errors += 1;
                                }
                            },
                            Err(e) => warn!("Cannot read YARA rule {:?}: {e}", path.file_name()),
                        }
                    }
                }
            }

            (loaded, errors, compiler)
        })
        .await
        .unwrap_or((0, 0, Compiler::new()));

        if loaded > 0 {
            let compiled_scanner = compiler.into_scanner();
            let mut guard = scanner_lock.write().await;
            *guard = Some(compiled_scanner);
            *count.write().await += loaded;
            *loaded_flag.write().await = true;

            if errors > 0 {
                info!("Loaded {loaded} YARA rule files ({errors} errors) from {dir_str}");
            } else {
                info!("Loaded {loaded} YARA rule files from {dir_str}");
            }
        } else {
            info!("No valid YARA rules found in {dir_str}");
        }
    }

    pub async fn rules_loaded(&self) -> bool {
        *self.rules_loaded.read().await
    }

    pub async fn rule_count(&self) -> usize {
        *self.rule_count.read().await
    }

    pub async fn scan_file(&self, path: &Path) -> Vec<String> {
        let guard = self.scanner.read().await;
        match guard.as_ref() {
            Some(scanner) => match scanner.scan_file(path) {
                Ok(result) => result.matched_rules.into_iter().map(|r| r.name.to_string()).collect(),
                Err(e) => {
                    warn!("YARA scan failed for {:?}: {e:?}", path);
                    Vec::new()
                }
            },
            None => Vec::new(),
        }
    }

    pub async fn scan_bytes(&self, data: &[u8]) -> Vec<String> {
        let guard = self.scanner.read().await;
        match guard.as_ref() {
            Some(scanner) => match scanner.scan_mem(data) {
                Ok(result) => result.matched_rules.into_iter().map(|r| r.name.to_string()).collect(),
                Err(e) => {
                    error!("YARA byte scan failed: {e:?}");
                    Vec::new()
                }
            },
            None => Vec::new(),
        }
    }

    /// Scan a process name string against compiled YARA rules.
    /// Enables detection of credential theft, persistence, and trojan
    /// tools by matching the process name (e.g. "mimikatz.exe") against rules.
    pub async fn scan_process(&self, name: &str) -> Vec<String> {
        self.scan_bytes(name.as_bytes()).await
    }
}
