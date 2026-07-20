use std::path::Path;
use std::time::{Instant, Duration};

/// Per-device (or per-call) file modification tracker.
/// No global mutex — instantiate one per monitor task.
pub struct FileModTracker {
    count: usize,
    start_time: Instant,
    window_secs: u64,
}

impl FileModTracker {
    pub fn new(window_secs: u64) -> Self {
        Self {
            count: 0,
            start_time: Instant::now(),
            window_secs,
        }
    }

    /// Record a file modification event. Returns the count in the current window.
    pub fn record(&mut self) -> usize {
        let now = Instant::now();
        if now.duration_since(self.start_time) > Duration::from_secs(self.window_secs) {
            self.count = 1;
            self.start_time = now;
        } else {
            self.count += 1;
        }
        self.count
    }

    /// Heuristic score from rapid modifications (0.0–1.0).
    pub fn heuristic_score(&self) -> f64 {
        let thresholds = match self.window_secs {
            10 => [20usize, 50, 100],
            30 => [50, 150, 300],
            _ => [20, 50, 100],
        };
        if self.count > thresholds[2] {
            1.0
        } else if self.count > thresholds[1] {
            0.8
        } else if self.count > thresholds[0] {
            0.4
        } else {
            0.0
        }
    }

    /// Reset the tracker.
    pub fn reset(&mut self) {
        self.count = 0;
        self.start_time = Instant::now();
    }
}

/// Stateless ransomware detection helpers.
pub struct RansomwareDetector;

impl RansomwareDetector {
    /// Check file extension against known ransomware patterns.
    pub fn is_suspicious_extension(path: &Path) -> bool {
        path.extension()
            .map(|e| {
                matches!(
                    e.to_string_lossy().to_lowercase().as_str(),
                    "encrypted" | "locked" | "crypto" | "wncry"
                        | "crypt" | "locky" | "zepto" | "ryuk" | "phobos"
                        | "wana" | "petya" | "notpetya" | "badger" | "mole"
                        | "cryp" | "cryptolocker" | "cerber" | "teslacrypt"
                )
            })
            .unwrap_or(false)
    }

    /// Check if process + arguments indicate VSS (Volume Shadow Copy) deletion.
    pub fn is_vss_deletion(process_name: &str, cmdline: &[String]) -> bool {
        let name_lower = process_name.to_lowercase();
        let cmd = cmdline.join(" ").to_lowercase();

        if name_lower == "vssadmin.exe" || name_lower == "vssadmin" {
            return cmd.contains("delete") && cmd.contains("shadows");
        }
        if name_lower == "wmic.exe" || name_lower == "wmic" {
            return cmd.contains("shadowcopy") && cmd.contains("delete");
        }
        if name_lower == "powershell.exe" || name_lower == "pwsh.exe" {
            return cmd.contains("get-wmiobject") && cmd.contains("shadowcopy") && cmd.contains("delete");
        }
        false
    }

    /// Detect potential credential theft (LSASS access).
    pub fn is_lsass_access(process_name: &str, target: &str) -> bool {
        let target_lower = target.to_lowercase();
        (target_lower.contains("lsass.exe") || target_lower.contains("lsaiso.exe"))
            && !matches!(process_name.to_lowercase().as_str(), "lsass.exe" | "svchost.exe")
    }

    /// Detect suspicious process creation (lateral movement indicator).
    pub fn is_lateral_movement(parent: &str, child: &str, args: &[String]) -> bool {
        let cmd = args.join(" ").to_lowercase();
        let child_lower = child.to_lowercase();
        let parent_lower = parent.to_lowercase();

        // Remote execution indicators
        if matches!(child_lower.as_str(), "powershell.exe" | "pwsh.exe") {
            if cmd.contains("-enc") || cmd.contains("iex(") || cmd.contains("invoke-command") {
                return true;
            }
        }
        if child_lower == "wmic.exe" && cmd.contains("process") && cmd.contains("call") && cmd.contains("create") {
            return true;
        }
        if child_lower == "winrm.exe" || child_lower == "winrs.exe" {
            return true;
        }

        // Suspicious parent-child chains
        if matches!(parent_lower.as_str(), "winword.exe" | "excel.exe" | "outlook.exe" | "powerpnt.exe") {
            if matches!(child_lower.as_str(), "cmd.exe" | "powershell.exe" | "wscript.exe" | "cscript.exe") {
                return true;
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_extensions() {
        assert!(RansomwareDetector::is_suspicious_extension(Path::new("file.docx.encrypted")));
        assert!(RansomwareDetector::is_suspicious_extension(Path::new("file.pdf.ryuk")));
        assert!(!RansomwareDetector::is_suspicious_extension(Path::new("file.txt")));
        assert!(!RansomwareDetector::is_suspicious_extension(Path::new("file.docx")));
    }

    #[test]
    fn test_vss_deletion() {
        assert!(RansomwareDetector::is_vss_deletion(
            "vssadmin.exe",
            &["vssadmin".into(), "delete".into(), "shadows".into(), "/all".into()]
        ));
        assert!(!RansomwareDetector::is_vss_deletion(
            "notepad.exe",
            &["notepad".into(), "file.txt".into()]
        ));
    }

    #[test]
    fn test_lsass_access() {
        assert!(RansomwareDetector::is_lsass_access("mimikatz.exe", "lsass.exe"));
        assert!(!RansomwareDetector::is_lsass_access("lsass.exe", "lsass.exe"));
    }

    #[test]
    fn test_lateral_movement() {
        assert!(RansomwareDetector::is_lateral_movement(
            "winword.exe", "powershell.exe", &["powershell".into(), "-enc".into(), "JABXAGkAbgBkAG8AdwBzAA==".into()]
        ));
        assert!(!RansomwareDetector::is_lateral_movement(
            "explorer.exe", "notepad.exe", &["notepad".into(), "file.txt".into()]
        ));
    }

    #[test]
    fn file_mod_tracker() {
        let mut tracker = FileModTracker::new(10);
        for _ in 0..5 {
            tracker.record();
        }
        assert_eq!(tracker.heuristic_score(), 0.0); // Below first threshold
        for _ in 0..20 {
            tracker.record();
        }
        assert!(tracker.heuristic_score() > 0.3);
    }
}
