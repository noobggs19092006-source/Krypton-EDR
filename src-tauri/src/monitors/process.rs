use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use sysinfo::{System, Pid};
use tracing::{info, warn, error};

use crate::engine::{DetectionEngine, analyze_process};
use crate::monitors::ProcessEvent;

const POLL_SECS: u64 = 5;
/// If more than this many NEW pids appear in a single poll, flag rapid-spawn.
const RAPID_SPAWN_THRESHOLD: usize = 10;

fn get_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
}

pub async fn start_process_monitor(engine: Arc<DetectionEngine>) {
    info!("Process monitor started (poll every {POLL_SECS}s)");

    let db = engine.db();
    let device_id = get_hostname().unwrap_or_else(|| "unknown".to_string());

    let mut sys = System::new_all();
    let mut known_pids = HashSet::new();

    loop {
        sys.refresh_all();

        let current_pids: HashSet<Pid> = sys.processes().keys().copied().collect();
        let new_pids: Vec<Pid> = current_pids.difference(&known_pids).copied().collect();

        // --- Rapid spawn detection ---
        if !known_pids.is_empty() && new_pids.len() >= RAPID_SPAWN_THRESHOLD {
            warn!(
                new_processes = new_pids.len(),
                "Rapid process spawning detected — possible process injection or malware dropper"
            );
            let threat = crate::database::Threat {
                id: None,
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                threat_type: "process".to_string(),
                severity: 65,
                file_path: None,
                process_name: Some("(multiple)".to_string()),
                description: format!(
                    "Rapid process spawning: {} new processes in {}s window",
                    new_pids.len(), POLL_SECS
                ),
                action_taken: None,
                resolved: false,
                synced: false,
                explanation: Some(format!(
                    "Rapid process spawning: {} new processes in {}s window",
                    new_pids.len(), POLL_SECS
                )),
            };
            if let Err(e) = engine.log_threat(&threat).await {
                error!("Failed to log rapid-spawn threat: {e}");
            }
        }

        known_pids = current_pids;

        // --- Per-process analysis ---
        for (pid, process) in sys.processes() {
            let name = process.name().to_string();
            let mem_kb = process.memory() / 1024;
            let cpu = process.cpu_usage();

            if mem_kb < 512 && cpu < 0.5 {
                continue;
            }

            let cmdline = process.cmd();
            
            if crate::engine::ransomware::RansomwareDetector::is_vss_deletion(&name, cmdline) {
                warn!("CRITICAL: VSS deletion detected from process {name}");
                let threat = crate::database::Threat {
                    id: None,
                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    threat_type: "process".to_string(),
                    severity: 100,
                    file_path: None,
                    process_name: Some(name.clone()),
                    description: "High Severity Process Anomaly".to_string(),
                    action_taken: Some("alert".to_string()),
                    resolved: false,
                    synced: false,
                    explanation: Some(format!("Ransomware indicator: VSS Shadow Copy deletion detected (cmd: {:?})", cmdline)),
                };
                if let Err(e) = engine.log_threat(&threat).await {
                    error!("Failed to log VSS deletion threat: {e}");
                }
            }

            let from_temp = process.exe().map_or(false, |exe| {
                let s = exe.to_string_lossy().to_lowercase();
                s.contains("\\temp\\")
                    || s.contains("\\appdata\\local\\temp\\")
                    || s.contains("\\appdata\\roaming\\")
                    || s.contains("/tmp/")
            });

            // Log process event to database for threat hunting
            let proc_event = ProcessEvent {
                id: None,
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                device_id: device_id.clone(),
                process_name: name.clone(),
                parent_process: None,
                command_line: Some(cmdline.join(" ")),
                pid: Some(pid.as_u32() as i32),
                memory_kb: Some(mem_kb as i64),
                cpu_pct: Some(cpu),
                user_name: None,
                from_temp,
            };
            if let Err(e) = db.log_process_event(&proc_event).await {
                error!("Failed to log process event: {e}");
            }

            match analyze_process(&engine, &name, mem_kb, cpu, from_temp).await {
                Ok(threat) if threat.severity >= 20 => {
                    if let Err(e) = engine.log_threat(&threat).await {
                        error!("Failed to log process threat for PID {pid}: {e}");
                    }
                }
                Err(e) => error!("Process analysis error PID {pid}: {e}"),
                _ => {}
            }
        }

        tokio::time::sleep(Duration::from_secs(POLL_SECS)).await;
    }
}
