use std::path::Path;

use chrono::NaiveDateTime;
use serde_json::json;
use tracing::info;

use crate::database::{Database, Threat};

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ReportFormat {
    Csv,
    Pdf,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ReportType {
    Soc2,
    Custom,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ComplianceReport {
    pub report_type: ReportType,
    pub format: ReportFormat,
    pub generated_at: String,
    pub threat_summary: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn reports_dir() -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join("krypton_reports");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create reports dir: {e}"))?;
    Ok(dir)
}

fn infer_detection_method(threat: &Threat) -> &'static str {
    let desc = threat.description.to_lowercase();
    if desc.contains("yara") || desc.contains("rule match") {
        "yara"
    } else if desc.contains("ml") || desc.contains("anomaly") || desc.contains("model") {
        "ml"
    } else {
        "heuristic"
    }
}

/// Parse a threat timestamp string into a `NaiveDateTime`.
fn parse_threat_timestamp(ts: &str) -> Option<NaiveDateTime> {
    // Try common formats
    NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S"))
        .ok()
}

// ---------------------------------------------------------------------------
// CSV Report
// ---------------------------------------------------------------------------

pub fn generate_csv_report(threats: &[Threat], output_path: &Path) -> Result<String, String> {
    let mut wtr = csv::Writer::from_path(output_path)
        .map_err(|e| format!("Failed to create CSV writer: {e}"))?;

    wtr.write_record(["ID", "Timestamp", "Type", "Severity", "File Path", "Process Name", "Description", "Action Taken", "Resolved", "Explanation"])
        .map_err(|e| format!("Failed to write CSV header: {e}"))?;

    for threat in threats {
        wtr.write_record([
            threat.id.map(|id| id.to_string()).unwrap_or_default().as_str(),
            &threat.timestamp,
            &threat.threat_type,
            &threat.severity.to_string(),
            threat.file_path.as_deref().unwrap_or(""),
            threat.process_name.as_deref().unwrap_or(""),
            &threat.description,
            threat.action_taken.as_deref().unwrap_or(""),
            &threat.resolved.to_string(),
            threat.explanation.as_deref().unwrap_or(""),
        ])
        .map_err(|e| format!("Failed to write CSV row: {e}"))?;
    }

    wtr.flush().map_err(|e| format!("Failed to flush CSV writer: {e}"))?;

    let path_str = output_path.to_string_lossy().to_string();
    info!("CSV report generated at {path_str}");
    Ok(path_str)
}

// ---------------------------------------------------------------------------
// SOC2 Report
// ---------------------------------------------------------------------------

pub fn generate_soc2_report(
    _db: &Database,
    threats: &[Threat],
    output_path: &Path,
) -> Result<ComplianceReport, String> {
    let total = threats.len();
    let high = threats.iter().filter(|t| t.severity >= 75).count();
    let medium = threats.iter().filter(|t| (50..75).contains(&t.severity)).count();
    let low = threats.iter().filter(|t| (1..50).contains(&t.severity)).count();

    // Threat type breakdown
    let mut type_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for t in threats {
        *type_counts.entry(t.threat_type.clone()).or_insert(0) += 1;
    }

    // Detection method summary
    let mut method_counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for t in threats {
        *method_counts.entry(infer_detection_method(t)).or_insert(0) += 1;
    }

    // Response time metrics: compute gaps between consecutive threat timestamps
    let mut sorted: Vec<&Threat> = threats.iter().collect();
    sorted.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    let mut gaps_secs: Vec<i64> = Vec::new();
    for pair in sorted.windows(2) {
        if let (Some(t1), Some(t2)) = (
            parse_threat_timestamp(&pair[0].timestamp),
            parse_threat_timestamp(&pair[1].timestamp),
        ) {
            let gap = (t2 - t1).num_seconds().abs();
            gaps_secs.push(gap);
        }
    }

    let avg_response_secs = if gaps_secs.is_empty() {
        0.0
    } else {
        gaps_secs.iter().sum::<i64>() as f64 / gaps_secs.len() as f64
    };

    let summary = json!({
        "report_metadata": {
            "framework": "SOC 2",
            "generated_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "threats_analyzed": total,
        },
        "threat_summary": {
            "total": total,
            "severity_breakdown": {
                "high": high,
                "medium": medium,
                "low": low,
            },
            "type_breakdown": type_counts,
            "detection_methods": method_counts,
        },
        "response_metrics": {
            "mean_time_between_threats_secs": avg_response_secs,
            "total_gaps_analyzed": gaps_secs.len(),
        },
    });

    let json_str = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("Failed to serialize SOC2 report: {e}"))?;
    std::fs::write(output_path, &json_str)
        .map_err(|e| format!("Failed to write SOC2 report: {e}"))?;

    info!("SOC2 report written to {:?}", output_path);

    Ok(ComplianceReport {
        report_type: ReportType::Soc2,
        format: ReportFormat::Csv,
        generated_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        threat_summary: summary,
    })
}

// ---------------------------------------------------------------------------
// Scheduled / Automated Report
// ---------------------------------------------------------------------------

pub fn generate_scheduled_report(
    threats: &[Threat],
    output_path: &Path,
) -> Result<ComplianceReport, String> {
    let total = threats.len();
    let high = threats.iter().filter(|t| t.severity >= 75).count();
    let medium = threats.iter().filter(|t| (50..75).contains(&t.severity)).count();
    let low = threats.iter().filter(|t| (1..50).contains(&t.severity)).count();

    let mut type_counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for t in threats {
        *type_counts.entry(t.threat_type.clone()).or_insert(0) += 1;
    }

    let mut method_counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for t in threats {
        *method_counts.entry(infer_detection_method(t)).or_insert(0) += 1;
    }

    // Trend analysis: split threats into two halves (current vs previous period)
    let mut sorted: Vec<&Threat> = threats.iter().collect();
    sorted.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    let trends = if sorted.len() >= 4 {
        let mid = sorted.len() / 2;
        let previous = &sorted[..mid];
        let current = &sorted[mid..];

        let prev_total = previous.len();
        let curr_total = current.len();

        let trend_label = |prev: usize, curr: usize| -> &'static str {
            if curr > prev { "increased" } else if curr < prev { "decreased" } else { "stable" }
        };

        json!({
            "comparison_periods": {
                "previous": prev_total,
                "current": curr_total,
            },
            "threat_volume": trend_label(prev_total, curr_total),
        })
    } else {
        json!({
            "comparison_periods": null,
            "threat_volume": "insufficient_data",
        })
    };

    let summary = json!({
        "report_metadata": {
            "type": "scheduled",
            "generated_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        },
        "threat_summary": {
            "total": total,
            "severity_breakdown": {
                "high": high,
                "medium": medium,
                "low": low,
            },
            "type_breakdown": type_counts,
            "detection_methods": method_counts,
        },
        "trends": trends,
    });

    let json_str = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("Failed to serialize scheduled report: {e}"))?;
    std::fs::write(output_path, &json_str)
        .map_err(|e| format!("Failed to write scheduled report: {e}"))?;

    info!("Scheduled report written to {:?}", output_path);

    Ok(ComplianceReport {
        report_type: ReportType::Custom,
        format: ReportFormat::Csv,
        generated_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        threat_summary: summary,
    })
}

// ---------------------------------------------------------------------------
// Reporting directory helper (used by Tauri commands)
// ---------------------------------------------------------------------------

pub fn get_reports_dir() -> Result<std::path::PathBuf, String> {
    reports_dir()
}
