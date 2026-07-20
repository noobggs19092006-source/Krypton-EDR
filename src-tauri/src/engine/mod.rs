use std::path::Path;
use std::sync::Arc;
use std::io::Read;
use tracing::{info, warn};

use crate::config::AppConfig;
use crate::database::{Database, Threat};
use crate::ml::{MlEngine, feature_extraction};
use tokio::sync::RwLock;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

// SHA-256 header for threat intel lookups
use sha2::{Sha256, Digest};

pub mod ransomware;
pub mod yara;

use ransomware::FileModTracker;

// ---------------------------------------------------------------------------
// Severity helpers
// ---------------------------------------------------------------------------

/// Maps a 0-100 composite score to a human-readable label.
pub fn severity_label(score: i32) -> &'static str {
    match score {
        75..=100 => "HIGH",
        50..=74  => "MEDIUM",
        1..=49   => "LOW",
        _        => "NONE",
    }
}

/// Weighted composite formula with sensitivity multiplier:
///   Final = sensitivity × (0.30 × heuristic + 0.40 × ml + 0.30 × behavioral)
/// All inputs are expected in 0.0–1.0 range; output is rounded to 0–100.
pub fn composite_score(heuristic: f64, ml: f64, behavioral: f64, sensitivity: f64) -> i32 {
    let raw = sensitivity * (0.30 * heuristic + 0.40 * ml + 0.30 * behavioral);
    ((raw * 100.0).round() as i32).clamp(0, 100)
}

// ---------------------------------------------------------------------------
// Detection Engine
// ---------------------------------------------------------------------------

pub struct DetectionEngine {
    db: Arc<Database>,
    ml: Arc<MlEngine>,
    pub yara: Arc<yara::YaraEngine>,
    pub config: Arc<RwLock<AppConfig>>,
    app_handle: AppHandle,
    file_tracker: RwLock<FileModTracker>,
    siem: Arc<crate::siem::SiemManager>,
    playbook: Arc<crate::playbook::PlaybookEngine>,
}

impl DetectionEngine {
    pub async fn new(db: Arc<Database>, ml: Arc<MlEngine>, config: AppConfig, app_handle: AppHandle) -> Self {
        info!("Detection Engine initialised (composite scoring active)");

        // Initialize YARA engine — loads bundled rules and user rules
        let rules_dir = std::path::PathBuf::from(
            std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into())
        ).join(".krypton").join("rules");
        let yara = Arc::new(yara::YaraEngine::new(&rules_dir).await);
        
        let siem = Arc::new(crate::siem::SiemManager::new(&config));
        let playbook = Arc::new(crate::playbook::PlaybookEngine::new());

        Self {
            db,
            ml,
            yara,
            config: Arc::new(RwLock::new(config)),
            app_handle,
            file_tracker: RwLock::new(FileModTracker::new(30)),
            siem,
            playbook,
        }
    }

    pub fn db(&self) -> &Arc<Database> { &self.db }
    pub fn ml(&self) -> &Arc<MlEngine> { &self.ml }

    pub async fn update_config(&self, new_config: AppConfig) {
        let mut cfg = self.config.write().await;
        *cfg = new_config;
        info!("Detection engine config updated");
    }

    // ------------------------------------------------------------------
    // File analysis
    // ------------------------------------------------------------------
    pub async fn analyze_file(&self, path: &Path) -> Result<Threat, String> {
        let sensitivity = self.config.read().await.detection_sensitivity as f64;
        let path_str = path.to_string_lossy().to_string();
        let path_lower = path_str.to_lowercase();

        // ---- Threat Intelligence lookup (fast path — skip heuristic if known) ----
        if let Ok(Some(intel)) = self.db.lookup_threat_intel(&sha256_file(path)).await {
            info!("Known threat (intel): {} — {}", intel.threat_name, intel.threat_value);
            return Ok(Threat {
                id: None,
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                threat_type: "file".to_string(),
                severity: intel.severity.max(75),
                file_path: Some(path_str),
                process_name: None,
                description: format!("Known malware: {} ({})", intel.threat_name, intel.source),
                action_taken: Some("alert".to_string()),
                resolved: false,
                synced: false,
                explanation: Some(format!("Known malware: {} ({})", intel.threat_name, intel.source)),
            });
        }

        // ---- Heuristic score (0.0–1.0) ----
        let mut heuristic: f64 = 0.0;
        let mut reasons: Vec<String> = Vec::new();

        // Rule 1: Suspicious extensions
        if let Some(ext) = path.extension() {
            let el = ext.to_string_lossy().to_lowercase();
            match el.as_str() {
                "exe" | "dll" | "scr" | "sys" | "com" => { heuristic += 0.30; reasons.push(format!("Executable extension: .{el}")); }
                "bat" | "ps1" | "vbs" | "js" | "cmd" | "hta" | "mshta" | "jar" => { heuristic += 0.25; reasons.push(format!("Script extension: .{el}")); }
                _ => {}
            }
            if ransomware::RansomwareDetector::is_suspicious_extension(path) {
                heuristic += 0.80; // High penalty for known ransomware extensions
                reasons.push(format!("Suspicious ransomware extension: .{el}"));
            }
        }

        // Rule 2: High-risk directory
        if path_lower.contains("\\temp\\") || path_lower.contains("/tmp/")
            || path_lower.contains("\\appdata\\local\\temp\\")
            || path_lower.contains("\\downloads\\") || path_lower.contains("/downloads/")
        {
            heuristic += 0.20;
            reasons.push("File in high-risk directory".to_string());
        }

        // Rule 3: File metadata
        if let Ok(meta) = std::fs::metadata(path) {
            let size = meta.len();
            if size == 0 { heuristic += 0.10; reasons.push("Empty file (drop location risk)".to_string()); }
            if let Some(ext) = path.extension() {
                let e = ext.to_string_lossy().to_lowercase();
                if matches!(e.as_str(), "txt" | "csv" | "log" | "json") && size > 100_000_000 {
                    heuristic += 0.15;
                    reasons.push("Oversized data file (possible exfiltration)".to_string());
                }
            }
        }

        // Rule 4: Entropy
        if let Ok(entropy) = file_entropy(path) {
            if entropy > 7.5 { heuristic += 0.25; reasons.push(format!("High entropy {entropy:.2} (packed/encrypted)")); }
            else if entropy > 6.0 { heuristic += 0.10; reasons.push(format!("Moderate entropy {entropy:.2}")); }
        }

        // Rule 5: System file modification
        if is_system_path(&path_str) {
            heuristic += 0.40;
            reasons.push("System path modification".to_string());
        }

        // Rule 6: Double extension
        if let Some(name) = path.file_name() {
            let n = name.to_string_lossy();
            if n.split('.').count() >= 3 {
                heuristic += 0.20;
                reasons.push("Double extension detected".to_string());
            }
        }

        // Rule 7: Ransomware mass modification tracking
        {
            let mut tracker = self.file_tracker.write().await;
            tracker.record();
            let rw_penalty = tracker.heuristic_score();
            if rw_penalty > 0.0 {
                heuristic += rw_penalty;
                reasons.push("Rapid mass file modifications detected".to_string());
            }
        }

        // Rule 8: YARA Scan
        let yara_matches = self.yara.scan_file(path).await;
        if !yara_matches.is_empty() {
            heuristic += 1.0; // YARA match is guaranteed malicious
            reasons.push(format!("YARA Rule Match: {}", yara_matches.join(", ")));
        }

        // Rule 9: Credential theft detection on file path/name
        let (cred_heuristic, cred_reasons) = self.analyze_file_with_credential_detection(path).await;
        if cred_heuristic > 0.0 {
            heuristic += cred_heuristic;
            reasons.extend(cred_reasons);
        }

        heuristic = heuristic.min(1.0);

        // ---- ML score (0.0–1.0) ----
        let features = feature_extraction::extract_file_features(path);
        let ml_score = self.ml.predict_file_score(&features) as f64;

        // ---- Behavioral score ----
        // Currently: proximity heuristic from context (extension + location alone).
        // Will be expanded in Phase 3 with temporal patterns.
        let behavioral: f64 = (heuristic * 0.5 + ml_score * 0.5).min(1.0);

        // ---- Composite ----
        let severity = composite_score(heuristic, ml_score, behavioral, sensitivity);
        let label = severity_label(severity);

        if severity > 0 {
            reasons.push(format!(
                "[scores: heuristic={:.0}% ml={:.0}% behavioral={:.0}% → {label}]",
                heuristic * 100.0, ml_score * 100.0, behavioral * 100.0
            ));
        }

        Ok(Threat {
            id: None,
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            threat_type: "file".to_string(),
            severity,
            file_path: Some(path_str),
            process_name: None,
            description: if severity >= 75 { "High Severity File Threat".to_string() } else { "File Threat".to_string() },
            action_taken: if severity >= 75 { Some("alert".to_string()) } else { None },
            resolved: false,
            synced: false,
            explanation: Some(reasons.join("\n")),
        })
    }

    // ------------------------------------------------------------------
    // YARA-based process analysis (runtime detection integration)
    // ------------------------------------------------------------------
    /// Scan a running process name against compiled YARA rules.
    /// Detects credential theft, persistence, and trojan tools by name.
    pub async fn analyze_process_with_yara(&self, name: &str) -> Vec<String> {
        self.yara.scan_process(name).await
    }

    // ------------------------------------------------------------------
    // Credential theft detection for files (path/name based)
    // ------------------------------------------------------------------
    /// Heuristically check file path for credential theft indicators
    /// (Mimikatz strings, LSASS access patterns, keylogger APIs).
    /// Returns a (heuristic, reasons) tuple; caller adds to composite score.
    pub async fn analyze_file_with_credential_detection(&self, path: &Path) -> (f64, Vec<String>) {
        let path_lower = path.to_string_lossy().to_lowercase();
        let mut heuristic = 0.0f64;
        let mut reasons = Vec::new();

        // Mimikatz / credential dumping tool names
        for kw in &["mimikatz", "sekurlsa", "logonpasswords", "wdigest"] {
            if path_lower.contains(kw) {
                heuristic += 0.60;
                reasons.push(format!("Credential theft tool indicator in path: {kw}"));
                break;
            }
        }

        // LSASS-related file (credential dumping target)
        if path_lower.contains("lsass") {
            heuristic += 0.50;
            reasons.push("LSASS-related file detected (possible credential theft)".to_string());
        }

        // Keylogger / hook API patterns
        if path_lower.contains("setwindowshookex")
            || path_lower.contains("wh_keyboard")
            || path_lower.contains("getasynckeystate")
        {
            heuristic += 0.40;
            reasons.push("Keylogger API pattern detected in file".to_string());
        }

        // Process dumping API combination
        if path_lower.contains("openprocess") && path_lower.contains("readprocessmemory") {
            heuristic += 0.50;
            reasons.push("Process dumping API pattern detected (OpenProcess + ReadProcessMemory)".to_string());
        }

        (heuristic.min(1.0), reasons)
    }

    // ------------------------------------------------------------------
    // Threat logging (with whitelist check)
    // ------------------------------------------------------------------
    pub async fn log_threat(&self, threat: &Threat) -> Result<(), String> {
        if threat.severity == 0 { return Ok(()); }

        warn!(
            severity = threat.severity,
            label = severity_label(threat.severity),
            r#type = %threat.threat_type,
            description = %threat.description,
            "Threat detected"
        );

        // Whitelist check
        if let Some(ref fp) = threat.file_path {
            if self.db.is_whitelisted(fp).await.unwrap_or(false) {
                info!("Skipping whitelisted entity: {}", fp);
                return Ok(());
            }
        }
        if let Some(ref pn) = threat.process_name {
            if self.db.is_whitelisted(pn).await.unwrap_or(false) {
                info!("Skipping whitelisted process: {}", pn);
                return Ok(());
            }
        }

        // Trigger Notification for HIGH severity threats
        if threat.severity >= 75 {
            let msg = format!("{}: {}", threat.threat_type.to_uppercase(), threat.description);
            let _ = self.app_handle.notification()
                .builder()
                .title("Krypton: High Severity Threat")
                .body(&msg)
                .show();
        }

        // Forward to SIEM
        self.siem.forward_threat(threat).await;

        // Execute automated playbook responses
        self.playbook.evaluate_and_execute(threat).await;

        self.db.log_threat(threat).await.map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Process analysis (standalone fn for use by process monitor)
// ---------------------------------------------------------------------------
pub async fn analyze_process(
    engine: &DetectionEngine,
    name: &str,
    memory_kb: u64,
    cpu_pct: f32,
    from_temp: bool,
) -> Result<Threat, String> {
    let sensitivity = engine.config.read().await.detection_sensitivity as f64;
    let nl = name.to_lowercase();
    let mut heuristic: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();

    // Suspicious process names
    if matches!(nl.as_str(),
        "cmd.exe" | "powershell.exe" | "rundll32.exe" | "regsvr32.exe"
        | "wscript.exe" | "cscript.exe" | "mshta.exe" | "certutil.exe"
    ) {
        heuristic += 0.30;
        reasons.push(format!("Suspicious process: {name}"));
    }

    // High memory (>500 MB)
    if memory_kb > 500_000 { heuristic += 0.20; reasons.push(format!("High memory: {} MB", memory_kb / 1024)); }

    // High CPU
    if cpu_pct > 80.0 { heuristic += 0.15; reasons.push(format!("High CPU: {cpu_pct:.1}%")); }

    // Running from temp dir
    if from_temp { heuristic += 0.40; reasons.push("Process running from temp/appdata directory".to_string()); }

    // YARA process scan — match process name against credential_theft, persistence, trojan rules
    let yara_matches = engine.yara.scan_process(name).await;
    if !yara_matches.is_empty() {
        heuristic += 0.60;
        reasons.push(format!("YARA process rule match: {}", yara_matches.join(", ")));
    }

    // Credential theft detection via process name heuristics
    if nl.contains("mimikatz") || nl.contains("sekurlsa") || nl.contains("logonpasswords") || nl.contains("wdigest") {
        heuristic += 0.70;
        reasons.push("Credential theft tool (Mimikatz) detected".to_string());
    }
    if nl.contains("lsass") && nl != "lsass.exe" {
        heuristic += 0.50;
        reasons.push("Unauthorized LSASS access attempt".to_string());
    }
    if nl.contains("setwindowshookex") || nl.contains("wh_keyboard") || nl.contains("getasynckeystate") {
        heuristic += 0.40;
        reasons.push("Keylogging API pattern detected".to_string());
    }

    // Persistence detection via process name heuristics
    if nl == "schtasks.exe" || nl == "schtasks" {
        heuristic += 0.35;
        reasons.push("Scheduled task management tool (persistence indicator)".to_string());
    }
    if nl == "sc.exe" || nl == "sc" {
        heuristic += 0.30;
        reasons.push("Service control tool (possible persistence via service install)".to_string());
    }
    if nl.contains("reg") && (nl.contains("add") || nl.contains("delete")) {
        heuristic += 0.25;
        reasons.push("Registry modification tool (possible Run key persistence)".to_string());
    }

    heuristic = heuristic.min(1.0);

    // ML score
    let features = feature_extraction::extract_process_features(name, memory_kb, cpu_pct);
    let ml_score = engine.ml.predict_process_score(&features) as f64;

    let behavioral = (heuristic * 0.5 + ml_score * 0.5).min(1.0);
    let severity = composite_score(heuristic, ml_score, behavioral, sensitivity);
    let label = severity_label(severity);

    if severity > 0 {
        reasons.push(format!(
            "[scores: heuristic={:.0}% ml={:.0}% → {label}]",
            heuristic * 100.0, ml_score * 100.0
        ));
    }

    Ok(Threat {
        id: None,
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        threat_type: "process".to_string(),
        severity,
        file_path: None,
        process_name: Some(name.to_string()),
        description: if severity >= 75 { "Suspicious Process Behavior".to_string() } else { "Process Anomaly".to_string() },
        action_taken: None,
        resolved: false,
        synced: false,
        explanation: Some(reasons.join("\n")),
    })
}

// ---------------------------------------------------------------------------
// Network anomaly analysis
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct NetworkConn {
    pub interface: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    /// Rolling 30-sample baseline for bytes_in rate
    pub baseline_bytes_in: f64,
    /// Rolling 30-sample baseline for bytes_out rate
    pub baseline_bytes_out: f64,
}

pub async fn analyze_network_connection(
    engine: &DetectionEngine,
    conn: &NetworkConn,
) -> Result<Threat, String> {
    let sensitivity = engine.config.read().await.detection_sensitivity as f64;
    let mut heuristic: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();

    // Spike detection: current > 3× baseline
    if conn.baseline_bytes_in > 0.0 && conn.bytes_in as f64 > conn.baseline_bytes_in * 3.0 {
        heuristic += 0.50;
        reasons.push(format!(
            "Inbound spike on {}: {:.1}× baseline",
            conn.interface,
            conn.bytes_in as f64 / conn.baseline_bytes_in
        ));
    }
    if conn.baseline_bytes_out > 0.0 && conn.bytes_out as f64 > conn.baseline_bytes_out * 3.0 {
        heuristic += 0.40;
        reasons.push(format!(
            "Outbound spike on {}: {:.1}× baseline",
            conn.interface,
            conn.bytes_out as f64 / conn.baseline_bytes_out
        ));
    }

    // C2 beacon detection via traffic pattern analysis
    if conn.packets_out > 0 {
        let avg_bytes_per_packet = conn.bytes_out as f64 / conn.packets_out as f64;

        // Beaconing: many small outbound packets (avg < 100 B each, count > 50)
        if avg_bytes_per_packet < 100.0 && conn.packets_out > 50 {
            heuristic += 0.45;
            reasons.push(format!(
                "Possible C2 beaconing on {}: {} small outbound packets (avg {} B)",
                conn.interface, conn.packets_out, avg_bytes_per_packet as u64
            ));
        }

        // DNS tunneling indicator: very high volume of tiny packets
        if avg_bytes_per_packet < 60.0 && conn.packets_out > 200 {
            heuristic += 0.55;
            reasons.push(format!(
                "Possible DNS tunneling on {}: {} tiny outbound packets",
                conn.interface, conn.packets_out
            ));
        }
    }

    // Data exfiltration indicator: outbound >> inbound with high volume
    if conn.bytes_out > 10_000_000
        && conn.bytes_in > 0
        && conn.bytes_out > conn.bytes_in * 3
    {
        heuristic += 0.50;
        reasons.push(format!(
            "Possible data exfiltration on {}: outbound {:.1}× inbound",
            conn.interface,
            conn.bytes_out as f64 / conn.bytes_in as f64
        ));
    }

    // Suspicious interface name patterns (VPN/tunnel adapters can indicate C2)
    let iface_lower = conn.interface.to_lowercase();
    if iface_lower.contains("vpn") || iface_lower.contains("tunnel") || iface_lower.contains("tap") {
        heuristic += 0.10;
        reasons.push(format!("Traffic on VPN/tunnel interface: {}", conn.interface));
    }

    heuristic = heuristic.min(1.0);

    let features = feature_extraction::extract_network_features(
        conn.bytes_in, conn.bytes_out,
        conn.packets_in, conn.packets_out,
    );
    let ml_score = engine.ml.predict_network_score(&features) as f64;
    let behavioral = (heuristic * 0.5 + ml_score * 0.5).min(1.0);
    let severity = composite_score(heuristic, ml_score, behavioral, sensitivity);

    if severity > 0 {
        reasons.push(format!(
            "[network scores: heuristic={:.0}% ml={:.0}% → {}]",
            heuristic * 100.0, ml_score * 100.0,
            severity_label(severity)
        ));
    }

    Ok(Threat {
        id: None,
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        threat_type: "network".to_string(),
        severity,
        file_path: None,
        process_name: None,
        description: "Network Anomaly Detected".to_string(),
        action_taken: None,
        resolved: false,
        synced: false,
        explanation: Some(reasons.join("\n")),
    })
}

// ---------------------------------------------------------------------------
// Per-flow network analysis  (NEW in Phase 2 — pcap-based)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NetworkFlow {
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,      // "TCP" | "UDP" | "ICMP"
    pub dst_port: u16,
    pub packet_count: u64,
    pub byte_count: u64,
    pub rapid_connections: bool, // true if same dst port seen many times
}

pub async fn analyze_network_flow(
    engine: &DetectionEngine,
    flow: &NetworkFlow,
) -> Result<Threat, String> {
    let sensitivity = engine.config.read().await.detection_sensitivity as f64;
    let mut heuristic: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();

    // DDoS / port-scan heuristic: rapid connections to same port
    if flow.rapid_connections {
        heuristic += 0.60;
        reasons.push(format!(
            "Rapid connections on port {} — possible scan/DDoS",
            flow.dst_port
        ));
    }

    // Well-known suspicious ports
    if matches!(flow.dst_port, 445 | 135 | 139 | 1433 | 3389 | 22 | 23 | 25) {
        heuristic += 0.25;
        reasons.push(format!(
            "Connection to sensitive port {} ({})",
            flow.dst_port, flow.protocol
        ));
    }

    // High byte count
    if flow.byte_count > 10_000_000 {
        heuristic += 0.20;
        reasons.push(format!("Large flow: {} bytes", flow.byte_count));
    }

    heuristic = heuristic.min(1.0);

    let features = feature_extraction::extract_network_features(
        flow.byte_count, flow.byte_count / 2,
        flow.packet_count, flow.packet_count / 2,
    );
    let ml_score = engine.ml.predict_network_score(&features) as f64;
    let behavioral = (heuristic * 0.5 + ml_score * 0.5).min(1.0);
    let severity = composite_score(heuristic, ml_score, behavioral, sensitivity);

    if severity > 0 {
        reasons.push(format!(
            "[flow scores: heuristic={:.0}% ml={:.0}% → {}]",
            heuristic * 100.0, ml_score * 100.0,
            severity_label(severity)
        ));
    }

    Ok(Threat {
        id: None,
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        threat_type: "network".to_string(),
        severity,
        file_path: None,
        process_name: None,
        description: "Suspicious Network Flow".to_string(),
        action_taken: None,
        resolved: false,
        synced: false,
        explanation: Some(reasons.join("\n")),
    })
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------
fn file_entropy(path: &Path) -> Result<f64, String> {
    let mut fh = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 8192];
    let n = fh.read(&mut buf).map_err(|e| e.to_string())?;
    if n == 0 { return Ok(0.0); }
    let mut freq = [0u64; 256];
    for &b in &buf[..n] { freq[b as usize] += 1; }
    let len = n as f64;
    Ok(freq.iter().fold(0.0, |acc, &c| {
        if c > 0 { let p = c as f64 / len; acc - p * p.log2() } else { acc }
    }))
}

fn is_system_path(s: &str) -> bool {
    let l = s.to_lowercase();
    l.contains("\\windows\\system32\\") || l.contains("\\windows\\syswow64\\")
        || l.contains("/etc/") || l.contains("/usr/bin/") || l.contains("/usr/lib/")
        || l.contains("/System/") || l.contains("/Library/")
}

/// Compute SHA-256 hex digest of a file (first 1MB for performance).
fn sha256_file(path: &Path) -> String {
    let mut hasher = Sha256::new();
    if let Ok(mut fh) = std::fs::File::open(path) {
        let mut buf = [0u8; 65536];
        let mut total = 0usize;
        while total < 1_048_576 {
            match fh.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    total += n;
                }
                Err(_) => break,
            }
        }
    }
    format!("{:x}", hasher.finalize())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_label_boundaries() {
        assert_eq!(severity_label(100), "HIGH");
        assert_eq!(severity_label(75),  "HIGH");
        assert_eq!(severity_label(74),  "MEDIUM");
        assert_eq!(severity_label(50),  "MEDIUM");
        assert_eq!(severity_label(49),  "LOW");
        assert_eq!(severity_label(1),   "LOW");
        assert_eq!(severity_label(0),   "NONE");
    }

    #[test]
    fn composite_score_formula() {
        // sensitivity = 1.0 (default): pure heuristic = 1.0, ml = 0.0, behavioral = 0.0 → 30
        assert_eq!(composite_score(1.0, 0.0, 0.0, 1.0), 30);
        // all maximum → 100
        assert_eq!(composite_score(1.0, 1.0, 1.0, 1.0), 100);
        // sensitivity = 0.5 halves everything
        assert_eq!(composite_score(1.0, 0.0, 0.0, 0.5), 15);
        // balanced example
        let s = composite_score(0.6, 0.8, 0.5, 1.0);
        assert!((60..=80).contains(&s), "Expected 60-80, got {s}");
    }

    #[test]
    fn is_system_path_detection() {
        assert!(is_system_path("C:\\Windows\\System32\\cmd.exe"));
        assert!(is_system_path("/etc/passwd"));
        assert!(!is_system_path("C:\\Users\\aryan\\Downloads\\file.txt"));
    }

    #[test]
    fn file_entropy_high() {
        let tmp = std::env::temp_dir().join("_krypton_engine_entropy.bin");
        let data: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        std::fs::write(&tmp, &data).unwrap();
        let e = file_entropy(&tmp).unwrap();
        std::fs::remove_file(&tmp).unwrap();
        assert!(e > 7.0, "Expected high entropy, got {e}");
    }
}
