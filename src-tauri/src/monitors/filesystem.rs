use std::sync::Arc;
use std::time::Duration;
use notify_debouncer_full::new_debouncer;
use notify::{EventKind, RecursiveMode, Watcher};
use tracing::{error, info, warn};

use crate::monitors::FileEvent;
use crate::engine::DetectionEngine;

const NOISE_DIRS: &[&str] = &[
    "node_modules", "\\.git", "\\vendor\\", "\\bower_components\\",
    "\\cache\\", "\\Cache\\", "\\.cache\\",
    "\\AppData\\Local\\com.krypton.dev\\",
    "\\AppData\\Local\\BraveSoftware\\",
    "\\AppData\\Local\\Google\\",
    "\\AppData\\Local\\Microsoft\\Edge\\",
    "\\AppData\\Local\\NVIDIA Corporation\\",
    "\\AppData\\Local\\Temp\\",
    "\\AppData\\Roaming\\com.krypton.dev\\",
    "\\ntuser.dat", "\\NTUSER.DAT",
    "\\D3DSCache\\",
];

fn is_noise_path(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    NOISE_DIRS.iter().any(|&d| s.contains(d))
}

fn file_extension(path: &std::path::Path) -> Option<String> {
    path.extension().map(|e| e.to_string_lossy().to_lowercase())
}

fn file_entropy(path: &std::path::Path) -> Option<f32> {
    use std::fs::File;
    use std::io::Read;
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0u8; 8192];
    let n = file.read(&mut buf).ok()?;
    if n == 0 { return None; }
    buf.truncate(n);
    let mut freq = [0u64; 256];
    for &b in &buf { freq[b as usize] += 1; }
    let len = n as f64;
    let entropy: f64 = freq.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / len;
        -p * p.log2()
    }).sum();
    Some(entropy as f32)
}

pub async fn start_filesystem_monitor(engine: Arc<DetectionEngine>) {
    let watch_path = if cfg!(windows) {
        std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string())
    } else {
        std::env::var("HOME").unwrap_or_else(|_| "/home".to_string())
    };

    // Use a tokio unbounded channel so we can .await on receive in the async loop
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

    let mut debouncer = match new_debouncer(Duration::from_secs(2), None, move |result| {
        let _ = tx.send(result);
    }) {
        Ok(d) => d,
        Err(e) => {
            error!("Failed to create file watcher: {}", e);
            return;
        }
    };

    if let Err(e) = debouncer
        .watcher()
        .watch(std::path::Path::new(&watch_path), RecursiveMode::Recursive)
    {
        error!("Failed to watch directory '{}': {}", watch_path, e);
        return;
    }

    info!("Filesystem monitor started, watching: {}", watch_path);

    // Process debounced events from the channel
    loop {
        match rx.recv().await {
            Some(Ok(events)) => {
                for debounced in events {
                    match debounced.event.kind {
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                            for path in &debounced.event.paths {
                                if !path.is_file() && !path.exists() {
                                    continue;
                                }
                                // Skip known-noise directories (browser caches, temp, etc.)
                                if is_noise_path(path) {
                                    continue;
                                }
                                // Skip editor temp files
                                if let Some(name) = path.file_name() {
                                    let n = name.to_string_lossy();
                                    if n.starts_with('.') || n.ends_with('~')
                                        || n.ends_with(".tmp") || n.ends_with(".swp")
                                    {
                                        continue;
                                    }
                                }
                                
                                let event_type = match debounced.event.kind {
                                    EventKind::Create(_) => "create",
                                    EventKind::Modify(_) => "modify",
                                    EventKind::Remove(_) => "delete",
                                    _ => "unknown",
                                };
                                
                                // Log file event to database
                                let file_event = FileEvent {
                                    id: None,
                                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                    device_id: if cfg!(windows) {
                                        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
                                    } else {
                                        std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
                                    },
                                    path: path.to_string_lossy().to_string(),
                                    event_type: event_type.to_string(),
                                    entropy: if event_type == "create" || event_type == "modify" { file_entropy(path) } else { None },
                                    size: std::fs::metadata(path).ok().map(|m| m.len() as i64),
                                    extension: file_extension(path),
                                };
                                
                                if let Err(e) = engine.db().log_file_event(&file_event).await {
                                    tracing::error!("Failed to log file event: {}", e);
                                }
                                
                                info!("File event: {:?}", path);
                                
                                // Analyze for threats (only log if severity >= 20)
                                if event_type == "create" || event_type == "modify" {
                                    match engine.analyze_file(path).await {
                                        Ok(threat) => {
                                            if threat.severity >= 20 {
                                                if let Err(e) = engine.log_threat(&threat).await {
                                                    error!("Failed to log threat: {}", e);
                                                }
                                            }
                                        }
                                        Err(e) => error!("File analysis error for {:?}: {}", path, e),
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(Err(errors)) => {
                for e in errors {
                    error!("Filesystem watcher error: {}", e);
                }
            }
            None => {
                warn!("Filesystem monitor channel closed");
                break;
            }
        }
    }

    warn!("Filesystem monitor stopped");
}
