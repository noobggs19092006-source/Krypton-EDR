use std::path::Path;
use tracing::{info, warn};

pub async fn quarantine_file(source: &Path, quarantine_dir: &Path) -> Result<(), String> {
    let file_name = source.file_name()
        .ok_or_else(|| "Invalid file path".to_string())?;
    let dest = quarantine_dir.join(file_name);

    info!("Quarantining file: {:?} -> {:?}", source, dest);

    if let Err(e) = std::fs::create_dir_all(quarantine_dir) {
        return Err(format!("Cannot create quarantine directory: {}", e));
    }

    if let Err(e) = std::fs::rename(source, &dest) {
        // Fall back to copy + delete
        if let Err(e2) = std::fs::copy(source, &dest) {
            return Err(format!("Cannot quarantine file: {} (copy failed: {})", e, e2));
        }
        let _ = std::fs::remove_file(source);
    }

    warn!("File quarantined successfully: {:?}", dest);
    Ok(())
}

pub fn terminate_process(pid: u32) -> Result<(), String> {
    warn!("Terminating process: PID {}", pid);

    #[cfg(target_os = "windows")]
    {
        let status = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status()
            .map_err(|e| format!("Failed to execute taskkill: {}", e))?;

        if !status.success() {
            return Err(format!("taskkill failed with status: {}", status));
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let status = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .map_err(|e| format!("Failed to execute kill: {}", e))?;

        if !status.success() {
            return Err(format!("kill failed with status: {}", status));
        }
    }

    warn!("Process {} terminated", pid);
    Ok(())
}
