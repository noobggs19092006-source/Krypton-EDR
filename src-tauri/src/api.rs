use std::sync::Arc;
use tauri::State;
use serde_json::json;
use tracing::info;

use crate::config::AppConfig;
use crate::database::{Database, Threat};
use crate::engine::DetectionEngine;
use crate::hunting::{QueryExecutor, parse_query};
use crate::ml::{MlEngine, MlStatus};
use crate::reporting;

// ---------------------------------------------------------------------------
// Health & Readiness Checks  (Phase 4)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn health_check(
    db: State<'_, Arc<Database>>,
) -> Result<serde_json::Value, String> {
    let db_ok = db.ping().await.is_ok();
    Ok(json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "version": "0.4.0",
        "db_connected": db_ok,
    }))
}

#[tauri::command]
pub async fn readiness_check(
    db: State<'_, Arc<Database>>,
    engine: State<'_, Arc<DetectionEngine>>,
) -> Result<serde_json::Value, String> {
    let db_ok = db.ping().await.is_ok();
    let rules = engine.yara.rules_loaded().await;
    Ok(json!({
        "status": if db_ok && rules { "ready" } else { "not_ready" },
        "db_connected": db_ok,
        "yara_rules_loaded": rules,
    }))
}

// ---------------------------------------------------------------------------
// Prometheus Metrics  (Phase 4)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_metrics(
    db: State<'_, Arc<Database>>,
    engine: State<'_, Arc<DetectionEngine>>,
) -> Result<serde_json::Value, String> {
    let threat_count = db.get_threat_count().await.unwrap_or(0);
    let recent = db.get_recent_threats(100).await.unwrap_or_default();
    let high = recent.iter().filter(|t| t.severity >= 75).count();
    let medium = recent.iter().filter(|t| (50..75).contains(&t.severity)).count();
    let low = recent.iter().filter(|t| (1..50).contains(&t.severity)).count();
    let yara_rules = engine.yara.rule_count().await;

    Ok(json!({
        "threats": {
            "total": threat_count,
            "high": high,
            "medium": medium,
            "low": low,
        },
        "yara": {
            "rules_loaded": yara_rules,
        },
        "version": "0.4.0",
    }))
}

// ---------------------------------------------------------------------------
// Dashboard stats
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_dashboard_stats(
    db: State<'_, Arc<Database>>,
    ml: State<'_, Arc<MlEngine>>,
) -> Result<serde_json::Value, String> {
    let threat_count      = db.get_threat_count().await.map_err(|e| e.to_string())?;
    let quarantine_count  = db.get_quarantine_count().await.map_err(|e| e.to_string())?;
    let recent            = db.get_recent_threats(20).await.map_err(|e| e.to_string())?;

    // Severity breakdown
    let high   = recent.iter().filter(|t| t.severity >= 75).count();
    let medium = recent.iter().filter(|t| (50..75).contains(&t.severity)).count();
    let low    = recent.iter().filter(|t| (1..50).contains(&t.severity)).count();

    let ml_status = ml.status();

    Ok(json!({
        "threat_count":      threat_count,
        "quarantine_count":  quarantine_count,
        "recent_threats":    recent,
        "status":            "active",
        "ml_enabled":        ml_status.enabled,
        "ml_mode":           ml_status.mode,
        "severity_breakdown": {
            "high":   high,
            "medium": medium,
            "low":    low,
        }
    }))
}

// ---------------------------------------------------------------------------
// Threat list
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_threats(
    db: State<'_, Arc<Database>>,
) -> Result<Vec<Threat>, String> {
    db.get_threats().await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Whitelist management
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_whitelist(
    db: State<'_, Arc<Database>>,
) -> Result<Vec<(i64, String, String)>, String> {
    db.get_whitelist().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn add_whitelist(
    db: State<'_, Arc<Database>>,
    entity: String,
    entity_type: String,
) -> Result<(), String> {
    info!("Adding to whitelist: {entity} ({entity_type})");
    db.add_whitelist(&entity, &entity_type).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn remove_whitelist(
    db: State<'_, Arc<Database>>,
    id: i64,
) -> Result<(), String> {
    info!("Removing whitelist id={id}");
    db.remove_whitelist(id).await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Quick scan
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn quick_scan(
    engine: State<'_, Arc<DetectionEngine>>,
) -> Result<serde_json::Value, String> {
    info!("Quick scan started");

    let scan_root = if cfg!(windows) {
        std::path::PathBuf::from(
            std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into()),
        )
    } else {
        std::path::PathBuf::from(
            std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()),
        )
    };

    let mut threats_found = 0i64;
    let mut scan_results  = Vec::new();

    if let Ok(entries) = std::fs::read_dir(&scan_root) {
        for entry in entries.flatten().take(500) {
            let path = entry.path();
            if path.is_file() {
                if let Ok(threat) = engine.analyze_file(&path).await {
                    if threat.severity > 0 {
                        engine.log_threat(&threat).await?;
                        threats_found += 1;
                        scan_results.push(threat);
                    }
                }
            }
        }
    }

    info!("Quick scan complete: {threats_found} threats found");
    Ok(json!({
        "threats_found": threats_found,
        "threats":       scan_results,
        "files_scanned": scan_results.len(),
    }))
}

// ---------------------------------------------------------------------------
// ML status  (NEW in Phase 2)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_ml_status(
    ml: State<'_, Arc<MlEngine>>,
) -> Result<MlStatus, String> {
    Ok(ml.status())
}

// ---------------------------------------------------------------------------
// Network stats  (NEW in Phase 2)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_network_stats(
    db: State<'_, Arc<Database>>,
) -> Result<serde_json::Value, String> {
    // Return last 10 network-type threats as a proxy for network anomaly events
    let all = db.get_threats().await.map_err(|e| e.to_string())?;
    let network_events: Vec<&Threat> = all
        .iter()
        .filter(|t| t.threat_type == "network")
        .take(10)
        .collect();

    Ok(json!({
        "recent_network_events": network_events,
        "event_count": network_events.len(),
    }))
}

// ---------------------------------------------------------------------------
// Config persistence  (NEW in Phase 2)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn save_config(
    db: State<'_, Arc<Database>>,
    engine: State<'_, Arc<DetectionEngine>>,
    cloud_enabled: bool,
    enterprise_mode: bool,
    detection_sensitivity: f32,
    scan_frequency: i32,
) -> Result<(), String> {
    info!(
        "Saving config: cloud={cloud_enabled} enterprise={enterprise_mode} sensitivity={detection_sensitivity} freq={scan_frequency}"
    );

    db.update_config(cloud_enabled, enterprise_mode, detection_sensitivity, scan_frequency)
        .await
        .map_err(|e| e.to_string())?;

    let cfg = db.get_config().await.unwrap_or_default();
    engine.update_config(cfg).await;

    Ok(())
}

#[tauri::command]
pub async fn load_config(
    db: State<'_, Arc<Database>>,
) -> Result<AppConfig, String> {
    db.get_config().await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Audit Logs  (Phase 3)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_audit_logs(
    db: State<'_, Arc<Database>>,
    limit: i32,
) -> Result<Vec<crate::database::AuditLog>, String> {
    db.get_audit_logs(limit).await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// RBAC  (Phase 3)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_users(
    db: State<'_, Arc<Database>>,
) -> Result<Vec<crate::database::User>, String> {
    db.get_all_users().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn check_permission(
    db: State<'_, Arc<Database>>,
    role: String,
    action: String,
) -> Result<bool, String> {
    db.has_permission(&role, &action).await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Threat Intelligence  (Phase 3)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_threat_intel_stats(
    db: State<'_, Arc<Database>>,
) -> Result<serde_json::Value, String> {
    let count = db.count_threat_intel().await.map_err(|e| e.to_string())?;
    Ok(json!({ "total_signatures": count }))
}

// ---------------------------------------------------------------------------
// Device identity for enterprise dashboard
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_device_info() -> Result<serde_json::Value, String> {
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into());
    Ok(json!({
        "hostname": hostname,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    }))
}

// ---------------------------------------------------------------------------
// System Hardening Recommendations (Phase 4)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_hardening_recommendations() -> Result<serde_json::Value, String> {
    // In a real app, this would use WMI or system APIs to check actual status.
    // For Phase 4, we provide simulated checks based on OS.
    let os = std::env::consts::OS;
    let mut recommendations = Vec::new();

    if os == "windows" {
        recommendations.push(json!({
            "id": "win_defender",
            "name": "Windows Defender",
            "description": "Ensure Microsoft Defender is active as a baseline.",
            "status": "passed", // Simulated
        }));
        recommendations.push(json!({
            "id": "win_firewall",
            "name": "Windows Firewall",
            "description": "Ensure Windows Firewall is enabled for all profiles.",
            "status": "failed", // Simulated failure to show UI
        }));
        recommendations.push(json!({
            "id": "win_uac",
            "name": "User Account Control (UAC)",
            "description": "UAC should be set to 'Always notify'.",
            "status": "passed",
        }));
    } else {
        recommendations.push(json!({
            "id": "unix_ufw",
            "name": "UFW / Firewall",
            "description": "Ensure a system firewall is active.",
            "status": "passed",
        }));
        recommendations.push(json!({
            "id": "unix_root",
            "name": "Root Login",
            "description": "Disable direct root login over SSH.",
            "status": "failed",
        }));
    }

    Ok(json!({ "recommendations": recommendations }))
}

// ---------------------------------------------------------------------------
// Compliance Reporting (Phase 4)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn export_csv_report(
    db: State<'_, Arc<Database>>,
) -> Result<String, String> {
    let threats = db.get_threats().await.map_err(|e| e.to_string())?;
    let reports_dir = reporting::get_reports_dir()?;
    let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let output_path = reports_dir.join(format!("threats_{timestamp}.csv"));
    reporting::generate_csv_report(&threats, &output_path)
}

#[tauri::command]
pub async fn export_soc2_report(
    db: State<'_, Arc<Database>>,
) -> Result<serde_json::Value, String> {
    let threats = db.get_threats().await.map_err(|e| e.to_string())?;
    let reports_dir = reporting::get_reports_dir()?;
    let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let output_path = reports_dir.join(format!("soc2_{timestamp}.json"));
    let report = reporting::generate_soc2_report(&db, &threats, &output_path)?;
    Ok(report.threat_summary)
}

#[tauri::command]
pub async fn schedule_report(
    db: State<'_, Arc<Database>>,
) -> Result<serde_json::Value, String> {
    let db = db.inner().clone();
    let schedule_id = format!("sched_{}", chrono::Utc::now().format("%Y%m%d_%H%M%S"));
    let sched_id_clone = schedule_id.clone();

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(86400));
        // Skip the first immediate tick
        interval.tick().await;

        loop {
            interval.tick().await;
            info!("Scheduled report generation triggered ({sched_id_clone})");

            let reports_dir = match reporting::get_reports_dir() {
                Ok(d) => d,
                Err(e) => {
                    tracing::error!("Scheduled report: failed to get reports dir: {e}");
                    continue;
                }
            };

            let threats = match db.get_threats().await {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("Scheduled report: failed to get threats: {e}");
                    continue;
                }
            };

            let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
            let csv_path = reports_dir.join(format!("scheduled_threats_{ts}.csv"));
            let json_path = reports_dir.join(format!("scheduled_report_{ts}.json"));

            if let Err(e) = reporting::generate_csv_report(&threats, &csv_path) {
                tracing::error!("Scheduled report: CSV generation failed: {e}");
            }

            if let Err(e) = reporting::generate_scheduled_report(&threats, &json_path) {
                tracing::error!("Scheduled report: JSON generation failed: {e}");
            }

            info!("Scheduled report cycle complete ({sched_id_clone})");
        }
    });

    Ok(json!({
        "schedule_id": schedule_id,
        "interval_hours": 24,
        "status": "scheduled",
        "message": "Automated report generation started (every 24 hours)",
    }))
}

// ---------------------------------------------------------------------------
// Threat Hunting DSL (Phase 5)
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn execute_hunting_query(
    db: State<'_, Arc<Database>>,
    query: String,
) -> Result<serde_json::Value, String> {
    info!("Executing Threat Hunting DSL Query: {}", query);
    
    // Parse the query
    let select_query = parse_query(&query)
        .map_err(|e| format!("Parse error: {}", e))?;
    
    // Validate table
    let valid_tables = ["threats", "process_events", "network_flows", "file_events", "audit_logs"];
    if !valid_tables.contains(&select_query.table.as_str()) {
        return Err(format!("Invalid table '{}'. Valid tables: {}", select_query.table, valid_tables.join(", ")));
    }
    
    // Execute
    let executor = QueryExecutor::new(db.inner().clone());
    let result = executor.execute(select_query).await
        .map_err(|e| format!("Execution error: {}", e))?;
    
    Ok(serde_json::json!({
        "columns": result.columns,
        "rows": result.rows,
        "total_count": result.total_count,
        "execution_time_ms": result.execution_time_ms,
    }))
}

#[tauri::command]
pub async fn get_hunting_tables() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "tables": [
            {
                "name": "threats",
                "description": "All detected threats",
                "columns": ["id", "timestamp", "threat_type", "severity", "file_path", "process_name", "description", "action_taken", "resolved", "synced", "explanation"]
            },
            {
                "name": "process_events",
                "description": "Process creation/termination events",
                "columns": ["id", "timestamp", "device_id", "process_name", "parent_process", "command_line", "pid", "memory_kb", "cpu_pct", "user", "from_temp"]
            },
            {
                "name": "network_flows",
                "description": "Network connection flows",
                "columns": ["id", "timestamp", "device_id", "src_ip", "dst_ip", "protocol", "dst_port", "packet_count", "byte_count", "rapid_connections"]
            },
            {
                "name": "file_events",
                "description": "File system events (create/modify/delete)",
                "columns": ["id", "timestamp", "device_id", "path", "event_type", "entropy", "size", "extension"]
            },
            {
                "name": "audit_logs",
                "description": "Security audit log entries",
                "columns": ["id", "timestamp", "user_id", "device_id", "action", "resource", "before_state", "after_state", "ip_address", "status"]
            }
        ]
    }))
}

// ---------------------------------------------------------------------------
// SIEM Integration (Phase 5)
// ---------------------------------------------------------------------------
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct SiemConfig {
    pub splunk_hec_url: Option<String>,
    pub splunk_token: Option<String>,
    pub elastic_url: Option<String>,
    pub elastic_username: Option<String>,
    pub elastic_password: Option<String>,
    pub elastic_index: Option<String>,
    pub enabled: bool,
}

#[tauri::command]
pub async fn save_siem_config(
    db: State<'_, Arc<Database>>,
    config: SiemConfig,
) -> Result<(), String> {
    db.save_siem_config(&config).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_siem_config(
    db: State<'_, Arc<Database>>,
) -> Result<SiemConfig, String> {
    db.get_siem_config().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn test_siem_connection(
    db: State<'_, Arc<Database>>,
    siem_type: String,
) -> Result<serde_json::Value, String> {
    let config = db.get_siem_config().await.map_err(|e| e.to_string())?;
    
    match siem_type.as_str() {
        "splunk" => {
            if let (Some(url), Some(token)) = (config.splunk_hec_url, config.splunk_token) {
                let client = reqwest::Client::new();
                let test_event = serde_json::json!({
                    "event": { "test": true, "message": "Krypton SIEM connection test" },
                    "sourcetype": "krypton_test"
                });
                
                let res = client
                    .post(&format!("{}/services/collector", url.trim_end_matches('/')))
                    .header("Authorization", format!("Splunk {}", token))
                    .json(&test_event)
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| format!("Connection failed: {}", e))?;
                
                Ok(serde_json::json!({
                    "success": res.status().is_success(),
                    "status": res.status().as_u16(),
                    "message": if res.status().is_success() { "Connected to Splunk" } else { "Connection failed" }
                }))
            } else {
                Err("Splunk HEC URL and token required".to_string())
            }
        }
        "elastic" => {
            if let (Some(url), Some(user), Some(pass)) = (config.elastic_url, config.elastic_username, config.elastic_password) {
                let client = reqwest::Client::new();
                let res = client
                    .get(&format!("{}/_cluster/health", url.trim_end_matches('/')))
                    .basic_auth(user, Some(pass))
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| format!("Connection failed: {}", e))?;
                
                Ok(serde_json::json!({
                    "success": res.status().is_success(),
                    "status": res.status().as_u16(),
                    "message": if res.status().is_success() { "Connected to Elasticsearch" } else { "Connection failed" }
                }))
            } else {
                Err("Elasticsearch URL, username, and password required".to_string())
            }
        }
        _ => Err("Unknown SIEM type. Use 'splunk' or 'elastic'".to_string()),
    }
}

#[tauri::command]
pub async fn forward_threats_to_siem(
    db: State<'_, Arc<Database>>,
    limit: Option<i32>,
) -> Result<serde_json::Value, String> {
    let threats = db.get_unsynced_threats_for_siem(limit.unwrap_or(100)).await
        .map_err(|e| e.to_string())?;
    
    let config = db.get_siem_config().await.map_err(|e| e.to_string())?;
    
    if !config.enabled {
        return Err("SIEM forwarding not enabled".to_string());
    }
    
    let mut forwarded = 0;
    let mut errors = 0;
    
    // Forward to Splunk
    if let (Some(url), Some(token)) = (config.splunk_hec_url, config.splunk_token) {
        let client = reqwest::Client::new();
        for threat in &threats {
            let event = serde_json::json!({
                "time": chrono::DateTime::parse_from_str(&threat.timestamp, "%Y-%m-%d %H:%M:%S")
                    .map(|dt| dt.timestamp())
                    .unwrap_or_else(|_| chrono::Utc::now().timestamp()),
                "event": {
                    "threat_id": threat.id,
                    "threat_type": threat.threat_type,
                    "severity": threat.severity,
                    "file_path": threat.file_path,
                    "process_name": threat.process_name,
                    "description": threat.description,
                    "action_taken": threat.action_taken,
                    "source": "krypton"
                },
                "sourcetype": "krypton_threat"
            });
            
            let res = client
                .post(&format!("{}/services/collector", url.trim_end_matches('/')))
                .header("Authorization", format!("Splunk {}", token))
                .json(&event)
                .send()
                .await;
            
            if res.is_ok_and(|r| r.status().is_success()) {
                forwarded += 1;
            } else {
                errors += 1;
            }
        }
    }
    
    // Forward to Elasticsearch
    if let (Some(url), Some(user), Some(pass)) = (config.elastic_url, config.elastic_username, config.elastic_password) {
        let index = config.elastic_index.unwrap_or_else(|| "krypton-threats".to_string());
        let client = reqwest::Client::new();
        
        for threat in &threats {
            let doc = serde_json::json!({
                "@timestamp": threat.timestamp,
                "threat_id": threat.id,
                "threat_type": threat.threat_type,
                "severity": threat.severity,
                "file_path": threat.file_path,
                "process_name": threat.process_name,
                "description": threat.description,
                "action_taken": threat.action_taken,
                "source": "krypton"
            });
            
            let res = client
                .post(&format!("{}/{}/_doc", url.trim_end_matches('/'), index))
                .basic_auth(&user, Some(&pass))
                .json(&doc)
                .send()
                .await;
            
            if res.is_ok_and(|r| r.status().is_success()) {
                forwarded += 1;
            } else {
                errors += 1;
            }
        }
    }
    
    let total = threats.len();
    
    // Mark as synced
    for threat in &threats {
        if let Some(id) = threat.id {
            let _ = db.mark_threat_synced(id).await;
        }
    }
    
    Ok(serde_json::json!({
        "forwarded": forwarded,
        "errors": errors,
        "total_processed": total
    }))
}

// ---------------------------------------------------------------------------
// Admin Authentication & Management (Phase 4+)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct AdminLoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(serde::Serialize)]
pub struct AdminLoginResponse {
    pub token: String,
    pub user: AdminUserInfo,
}

#[derive(serde::Serialize)]
pub struct AdminUserInfo {
    pub id: String,
    pub username: String,
    pub email: String,
    pub role: String,
    pub is_admin: bool,
}

#[tauri::command]
pub async fn admin_login(
    db: State<'_, Arc<Database>>,
    request: AdminLoginRequest,
) -> Result<AdminLoginResponse, String> {
    let user = db.verify_admin_password(&request.username, &request.password).await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Invalid credentials".to_string())?;

    let token = crate::auth::create_token(&user.id, &user.username, &user.role, user.is_admin)
        .map_err(|e| format!("Token creation failed: {e}"))?;

    // Log admin login
    let _ = db.log_admin_audit(
        &user.id,
        "admin_login",
        "auth",
        Some(&format!("Admin {} logged in", user.username)),
        None,
        "success",
    ).await;

    Ok(AdminLoginResponse {
        token,
        user: AdminUserInfo {
            id: user.id,
            username: user.username,
            email: user.email,
            role: user.role,
            is_admin: user.is_admin,
        },
    })
}

#[tauri::command]
pub async fn admin_verify_token(
    token: String,
) -> Result<AdminUserInfo, String> {
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?
        .claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    Ok(AdminUserInfo {
        id: claims.sub,
        username: claims.username,
        email: String::new(), // Not in token
        role: claims.role,
        is_admin: claims.is_admin,
    })
}

#[tauri::command]
pub async fn admin_get_users(
    db: State<'_, Arc<Database>>,
    token: String,
) -> Result<Vec<crate::database::User>, String> {
    // Verify admin token
    let _ = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    db.get_all_users().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn admin_delete_user(
    db: State<'_, Arc<Database>>,
    token: String,
    user_id: String,
) -> Result<(), String> {
    // Verify admin token
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    // Prevent self-deletion
    if claims.sub == user_id {
        return Err("Cannot delete your own account".to_string());
    }

    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&user_id)
        .execute(db.pool())
        .await
        .map_err(|e| e.to_string())?;

    // Log admin action
    let _ = db.log_admin_audit(
        &claims.sub,
        "user_deleted",
        "users",
        Some(&format!("Deleted user {}", user_id)),
        None,
        "success",
    ).await;

    Ok(())
}

#[tauri::command]
pub async fn admin_create_user(
    db: State<'_, Arc<Database>>,
    token: String,
    username: String,
    email: String,
    password: String,
    role: String,
    is_admin: bool,
) -> Result<crate::database::User, String> {
    // Verify admin token
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    // Hash password
    let password_hash = bcrypt::hash(&password, bcrypt::DEFAULT_COST)
        .map_err(|e| format!("Password hashing failed: {e}"))?;

    let user_id = format!("user-{}", chrono::Utc::now().timestamp());

    sqlx::query(
        "INSERT INTO users (id, username, email, role, password_hash, recovery_email, is_admin) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(&user_id)
    .bind(&username)
    .bind(&email)
    .bind(&role)
    .bind(&password_hash)
    .bind(&email)
    .bind(is_admin)
    .execute(db.pool())
    .await
    .map_err(|e| e.to_string())?;

    // Log admin action
    let _ = db.log_admin_audit(
        &claims.sub,
        "user_created",
        "users",
        Some(&format!("Created user {} with role {}", username, role)),
        None,
        "success",
    ).await;

    // Return the created user
    db.get_user(&user_id).await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Failed to retrieve created user".to_string())
}

#[tauri::command]
pub async fn admin_get_audit_logs(
    db: State<'_, Arc<Database>>,
    token: String,
    limit: i32,
) -> Result<Vec<crate::database::AdminAuditLog>, String> {
    // Verify admin token
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    db.get_admin_audit_logs(limit).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn admin_change_password(
    db: State<'_, Arc<Database>>,
    token: String,
    current_password: String,
    new_password: String,
) -> Result<(), String> {
    // Verify admin token
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    // Get current user
    let user = db.get_user(&claims.sub).await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "User not found".to_string())?;

    // Verify current password
    let stored_hash = user.password_hash.ok_or_else(|| "No password set".to_string())?;
    if !bcrypt::verify(&current_password, &stored_hash).unwrap_or(false) {
        return Err("Current password is incorrect".to_string());
    }

    // Hash new password
    let new_hash = bcrypt::hash(&new_password, bcrypt::DEFAULT_COST)
        .map_err(|e| format!("Password hashing failed: {e}"))?;

    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(new_hash)
        .bind(&claims.sub)
        .execute(db.pool())
        .await
        .map_err(|e| e.to_string())?;

    // Log admin action
    let _ = db.log_admin_audit(
        &claims.sub,
        "password_changed",
        "auth",
        Some("Admin changed own password"),
        None,
        "success",
    ).await;

    Ok(())
}

#[tauri::command]
pub async fn admin_reset_user_password(
    db: State<'_, Arc<Database>>,
    token: String,
    target_user_id: String,
    new_password: String,
) -> Result<(), String> {
    // Verify admin token
    let claims = crate::auth::validate_token(&token)
        .map_err(|e| format!("Invalid token: {e}"))?.claims;

    if !claims.is_admin {
        return Err("Insufficient privileges".to_string());
    }

    // Hash new password
    let password_hash = bcrypt::hash(&new_password, bcrypt::DEFAULT_COST)
        .map_err(|e| format!("Password hashing failed: {e}"))?;

    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(password_hash)
        .bind(&target_user_id)
        .execute(db.pool())
        .await
        .map_err(|e| e.to_string())?;

    // Log admin action
    let _ = db.log_admin_audit(
        &claims.sub,
        "user_password_reset",
        "users",
        Some(&format!("Reset password for user {}", target_user_id)),
        None,
        "success",
    ).await;

    Ok(())
}



