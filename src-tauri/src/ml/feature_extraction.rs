use std::path::Path;

// ---------------------------------------------------------------------------
// File Features
// ---------------------------------------------------------------------------
// Produces a 10-dimensional feature vector for file classification.
//
//  [0] entropy             (0-8)  — scaled to 0-1
//  [1] file_size_log       log10(size+1) / 10
//  [2] extension_class     0=benign, 0.5=ambiguous, 1=executable
//  [3] has_mz_header       1 if starts with MZ (PE binary)
//  [4] in_temp_dir         1 if inside TEMP / AppData / Downloads
//  [5] in_system_dir       1 if inside Windows\System32 etc.
//  [6] is_hidden           1 if filename starts with '.'
//  [7] has_double_ext      1 if filename like "invoice.pdf.exe"
//  [8] size_zero           1 if empty
//  [9] (reserved)          0.0

pub fn extract_file_features(path: &Path) -> Vec<f32> {
    let mut f = vec![0.0f32; 10];

    // [0] entropy
    f[0] = (file_entropy(path) as f32 / 8.0).clamp(0.0, 1.0);

    // [1] size
    if let Ok(meta) = std::fs::metadata(path) {
        let size = meta.len();
        f[1] = ((size as f64 + 1.0).log10() / 10.0) as f32;
        f[8] = if size == 0 { 1.0 } else { 0.0 };
    }

    // [2] extension class
    if let Some(ext) = path.extension() {
        let e = ext.to_string_lossy().to_lowercase();
        f[2] = match e.as_str() {
            "exe" | "dll" | "scr" | "sys" | "msi" | "com" => 1.0,
            "bat" | "ps1" | "vbs" | "js" | "jar" | "cmd" | "hta" | "mshta" => 0.9,
            "zip" | "rar" | "7z" | "gz" | "tar" => 0.3,
            "doc" | "docx" | "xls" | "xlsx" | "pdf" => 0.2,
            _ => 0.0,
        };
    }

    // [3] MZ header
    if let Ok(mut fh) = std::fs::File::open(path) {
        use std::io::Read;
        let mut buf = [0u8; 2];
        if fh.read_exact(&mut buf).is_ok() && &buf == b"MZ" {
            f[3] = 1.0;
        }
    }

    // [4] high-risk directory
    let p = path.to_string_lossy().to_lowercase();
    if p.contains("\\temp\\")
        || p.contains("/tmp/")
        || p.contains("\\appdata\\local\\temp\\")
        || p.contains("\\downloads\\")
        || p.contains("/downloads/")
    {
        f[4] = 1.0;
    }

    // [5] system dir
    if p.contains("\\windows\\system32\\")
        || p.contains("\\windows\\syswow64\\")
        || p.contains("/etc/")
        || p.contains("/usr/bin/")
    {
        f[5] = 1.0;
    }

    // [6] hidden (dot-file on Unix)
    if let Some(name) = path.file_name() {
        let n = name.to_string_lossy();
        f[6] = if n.starts_with('.') { 1.0 } else { 0.0 };

        // [7] double extension (e.g., "doc.exe")
        let parts: Vec<&str> = n.split('.').collect();
        f[7] = if parts.len() >= 3 { 1.0 } else { 0.0 };
    }

    f
}

fn file_entropy(path: &Path) -> f64 {
    use std::io::Read;
    let Ok(mut fh) = std::fs::File::open(path) else { return 0.0 };
    let mut buf = vec![0u8; 8192];
    let Ok(n) = fh.read(&mut buf) else { return 0.0 };
    if n == 0 { return 0.0; }
    let mut freq = [0u64; 256];
    for &b in &buf[..n] { freq[b as usize] += 1; }
    let len = n as f64;
    freq.iter().fold(0.0, |acc, &c| {
        if c > 0 {
            let p = c as f64 / len;
            acc - p * p.log2()
        } else { acc }
    })
}

// ---------------------------------------------------------------------------
// Process Features
// ---------------------------------------------------------------------------
// Produces an 8-dimensional feature vector for process anomaly detection.
//
//  [0] cpu_norm            cpu_pct / 100
//  [1] mem_norm            log10(mem_kb+1) / 9
//  [2] is_suspicious_name  1 if in known-bad list
//  [3] name_len_norm       name.len() / 30
//  [4] (reserved)
//  [5] (reserved)
//  [6] (reserved)
//  [7] (reserved)

pub fn extract_process_features(name: &str, memory_kb: u64, cpu_pct: f32) -> Vec<f32> {
    let mut f = vec![0.0f32; 8];

    f[0] = (cpu_pct / 100.0).clamp(0.0, 1.0);
    f[1] = ((memory_kb as f64 + 1.0).log10() / 9.0) as f32;

    let nl = name.to_lowercase();
    f[2] = if matches!(
        nl.as_str(),
        "powershell.exe" | "cmd.exe" | "wscript.exe" | "cscript.exe"
            | "mshta.exe" | "rundll32.exe" | "regsvr32.exe" | "certutil.exe"
    ) { 1.0 } else { 0.0 };

    f[3] = (name.len() as f32 / 30.0).min(1.0);

    f
}

// ---------------------------------------------------------------------------
// Network Features
// ---------------------------------------------------------------------------
// Produces a 6-dimensional feature vector for network intrusion detection.
//
//  [0] bytes_in_norm       log10(bytes_in+1) / 12
//  [1] bytes_out_norm      log10(bytes_out+1) / 12
//  [2] packets_in_norm     log10(pkts_in+1) / 9
//  [3] packets_out_norm    log10(pkts_out+1) / 9
//  [4] ratio_asymmetry     |in-out| / (in+out+1) — high = suspicious
//  [5] (reserved)

pub fn extract_network_features(
    bytes_in: u64,
    bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
) -> Vec<f32> {
    let mut f = vec![0.0f32; 6];

    f[0] = ((bytes_in as f64 + 1.0).log10() / 12.0) as f32;
    f[1] = ((bytes_out as f64 + 1.0).log10() / 12.0) as f32;
    f[2] = ((packets_in as f64 + 1.0).log10() / 9.0) as f32;
    f[3] = ((packets_out as f64 + 1.0).log10() / 9.0) as f32;

    let total = bytes_in + bytes_out;
    f[4] = if total > 0 {
        ((bytes_in as i64 - bytes_out as i64).unsigned_abs() as f64 / total as f64) as f32
    } else {
        0.0
    };

    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_features_len() {
        let tmp = std::env::temp_dir().join("krypton_feat_test.exe");
        std::fs::write(&tmp, b"MZ\x00\x00").unwrap();
        let feats = extract_file_features(&tmp);
        std::fs::remove_file(&tmp).unwrap();
        assert_eq!(feats.len(), 10);
        assert_eq!(feats[3], 1.0, "MZ header should be detected");
        assert_eq!(feats[2], 1.0, ".exe extension should score 1.0");
    }

    #[test]
    fn process_features_len() {
        let feats = extract_process_features("powershell.exe", 50_000, 35.0);
        assert_eq!(feats.len(), 8);
        assert_eq!(feats[2], 1.0, "powershell.exe should be flagged");
    }

    #[test]
    fn network_features_len() {
        let feats = extract_network_features(1_000_000, 500, 1000, 10);
        assert_eq!(feats.len(), 6);
        assert!(feats[4] > 0.5, "Highly asymmetric traffic should score >0.5");
    }
}
