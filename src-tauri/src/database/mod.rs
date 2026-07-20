use sqlx::{sqlite::SqlitePoolOptions, Pool, Sqlite, Row};
use std::path::Path;
use tracing::info;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Threat {
    pub id: Option<i64>,
    pub timestamp: String,
    pub threat_type: String,
    pub severity: i32,
    pub file_path: Option<String>,
    pub process_name: Option<String>,
    pub description: String,
    pub action_taken: Option<String>,
    pub resolved: bool,
    #[serde(default)]
    pub synced: bool,
    pub explanation: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ThreatIntel {
    pub id: Option<i64>,
    pub threat_type: String,   // 'hash', 'ip', 'domain', 'cve'
    pub threat_value: String,
    pub threat_name: String,
    pub severity: i32,
    pub first_seen: String,
    pub last_seen: String,
    pub source: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditLog {
    pub id: Option<i64>,
    pub timestamp: String,
    pub user_id: String,
    pub device_id: String,
    pub action: String,
    pub resource: String,
    pub before_state: Option<String>,
    pub after_state: Option<String>,
    pub ip_address: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminAuditLog {
    pub id: Option<i64>,
    pub timestamp: String,
    pub admin_id: String,
    pub action: String,
    pub resource: String,
    pub details: Option<String>,
    pub ip_address: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: String,
    pub role: String,
    pub password_hash: Option<String>,
    pub recovery_email: Option<String>,
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub struct Database {
    pool: Pool<Sqlite>,
}

impl Database {
    pub fn new(pool: Pool<Sqlite>) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &Pool<Sqlite> {
        &self.pool
    }

    /// Lightweight connectivity check.
    pub async fn ping(&self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Threats
    // -----------------------------------------------------------------------
    pub async fn get_threat_count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM threats")
            .fetch_one(&self.pool).await
    }

    pub async fn get_quarantine_count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM quarantine")
            .fetch_one(&self.pool).await
    }

    pub async fn get_recent_threats(&self, limit: i32) -> Result<Vec<Threat>, sqlx::Error> {
        self.get_threats_inner(limit).await
    }

    pub async fn get_threats(&self) -> Result<Vec<Threat>, sqlx::Error> {
        self.get_threats_inner(100).await
    }

    pub async fn get_unsynced_threats(&self) -> Result<Vec<Threat>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, timestamp, threat_type, severity, file_path, process_name, description, action_taken, resolved, synced, explanation FROM threats WHERE synced = 0 ORDER BY timestamp DESC LIMIT 500"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_threat).collect())
    }

    pub async fn mark_threat_synced(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE threats SET synced = 1 WHERE id = ?")
            .bind(id).execute(&self.pool).await?;
        Ok(())
    }

    async fn get_threats_inner(&self, limit: i32) -> Result<Vec<Threat>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, timestamp, threat_type, severity, file_path, process_name, description, action_taken, resolved, synced, explanation FROM threats ORDER BY timestamp DESC LIMIT ?"
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_threat).collect())
    }

    pub async fn log_threat(&self, threat: &Threat) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO threats (threat_type, severity, file_path, process_name, description, action_taken, resolved, synced, explanation) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)"
        )
        .bind(&threat.threat_type)
        .bind(threat.severity)
        .bind(&threat.file_path)
        .bind(&threat.process_name)
        .bind(&threat.description)
        .bind(&threat.action_taken)
        .bind(threat.resolved)
        .bind(&threat.explanation)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn execute_dsl_query(&self, ast: &crate::dsl::QueryAst) -> Result<Vec<Threat>, sqlx::Error> {
        let allowed_tables = ["threats"];
        if !allowed_tables.contains(&ast.table.as_str()) {
            return Ok(Vec::new()); // Or error
        }

        let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(format!("SELECT * FROM {}", ast.table));
        
        if !ast.conditions.is_empty() {
            qb.push(" WHERE ");
            let mut first = true;
            for cond in &ast.conditions {
                if !first {
                    qb.push(" AND ");
                }
                first = false;
                
                let op = match cond.operator {
                    crate::dsl::Operator::Eq => "=",
                    crate::dsl::Operator::Neq => "!=",
                    crate::dsl::Operator::Gt => ">",
                    crate::dsl::Operator::Lt => "<",
                    crate::dsl::Operator::Gte => ">=",
                    crate::dsl::Operator::Lte => "<=",
                    crate::dsl::Operator::Like => "LIKE",
                };

                // Safe fields
                let allowed_fields = ["id", "threat_type", "severity", "file_path", "process_name", "description"];
                let field = if allowed_fields.contains(&cond.field.as_str()) {
                    &cond.field
                } else {
                    "id" // Safe fallback
                };

                qb.push(format!("{} {} ", field, op));
                
                match &cond.value {
                    crate::dsl::Value::String(s) => {
                        qb.push_bind(s.clone());
                    },
                    crate::dsl::Value::Number(n) => {
                        qb.push_bind(*n);
                    }
                }
            }
        }
        
        qb.push(" ORDER BY timestamp DESC LIMIT 100");
        
        let query = qb.build();
        let rows = query.fetch_all(&self.pool).await?;
        Ok(rows.iter().map(row_to_threat).collect())
    }

    // -----------------------------------------------------------------------
    // Whitelist
    // -----------------------------------------------------------------------
    pub async fn add_whitelist(&self, entity: &str, entity_type: &str) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO whitelist (entity, entity_type) VALUES (?, ?)")
            .bind(entity).bind(entity_type)
            .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn is_whitelisted(&self, entity: &str) -> Result<bool, sqlx::Error> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM whitelist WHERE entity = ?")
            .bind(entity).fetch_one(&self.pool).await?;
        Ok(count > 0)
    }

    pub async fn get_whitelist(&self) -> Result<Vec<(i64, String, String)>, sqlx::Error> {
        let rows = sqlx::query("SELECT id, entity, entity_type FROM whitelist ORDER BY added_date DESC")
            .fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect())
    }

    pub async fn remove_whitelist(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM whitelist WHERE id = ?")
            .bind(id).execute(&self.pool).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Config
    // -----------------------------------------------------------------------
    pub async fn update_config(
        &self,
        cloud_enabled: bool,
        enterprise_mode: bool,
        detection_sensitivity: f32,
        scan_frequency: i32,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE config SET cloud_enabled = ?, enterprise_mode = ?, detection_sensitivity = ?, scan_frequency = ? WHERE id = 1"
        )
        .bind(cloud_enabled)
        .bind(enterprise_mode)
        .bind(detection_sensitivity)
        .bind(scan_frequency)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn update_siem_config(&self, config: &crate::api::SiemConfig) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"UPDATE config SET 
                splunk_hec_url = ?, splunk_token = ?, 
                elastic_url = ?, elastic_username = ?, elastic_password = ?, elastic_index = ?,
                siem_enabled = ?
            WHERE id = 1"#
        )
            .bind(&config.splunk_hec_url)
            .bind(&config.splunk_token)
            .bind(&config.elastic_url)
            .bind(&config.elastic_username)
            .bind(&config.elastic_password)
            .bind(&config.elastic_index)
            .bind(config.enabled)
            .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn get_siem_config(&self) -> Result<crate::api::SiemConfig, sqlx::Error> {
        let row = sqlx::query(
            r#"SELECT 
                splunk_hec_url, splunk_token,
                elastic_url, elastic_username, elastic_password, elastic_index,
                siem_enabled
            FROM config WHERE id = 1"#
        )
        .fetch_one(&self.pool).await?;

        Ok(crate::api::SiemConfig {
            splunk_hec_url: row.try_get("splunk_hec_url").unwrap_or(None),
            splunk_token: row.try_get("splunk_token").unwrap_or(None),
            elastic_url: row.try_get("elastic_url").unwrap_or(None),
            elastic_username: row.try_get("elastic_username").unwrap_or(None),
            elastic_password: row.try_get("elastic_password").unwrap_or(None),
            elastic_index: row.try_get("elastic_index").unwrap_or(None),
            enabled: row.try_get("siem_enabled").unwrap_or(false),
        })
    }

    pub async fn get_config(&self) -> Result<crate::config::AppConfig, sqlx::Error> {
        let row = sqlx::query(
            "SELECT cloud_enabled, enterprise_mode, detection_sensitivity, scan_frequency, siem_url, siem_token FROM config WHERE id = 1"
        )
        .fetch_one(&self.pool).await?;

        Ok(crate::config::AppConfig {
            cloud_enabled: row.get::<bool, _>("cloud_enabled"),
            enterprise_mode: row.get::<bool, _>("enterprise_mode"),
            detection_sensitivity: row.get::<f32, _>("detection_sensitivity"),
            scan_frequency: row.get::<i32, _>("scan_frequency"),
            enterprise_api_key: None,
            siem_url: row.try_get::<Option<String>, _>("siem_url").unwrap_or(None),
            siem_token: row.try_get::<Option<String>, _>("siem_token").unwrap_or(None),
        })
    }

    // -----------------------------------------------------------------------
    // Threat Intelligence
    // -----------------------------------------------------------------------
    pub async fn insert_threat_intel(&self, intel: &ThreatIntel) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT OR IGNORE INTO threat_intel (threat_type, threat_value, threat_name, severity, first_seen, last_seen, source) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&intel.threat_type)
        .bind(&intel.threat_value)
        .bind(&intel.threat_name)
        .bind(intel.severity)
        .bind(&intel.first_seen)
        .bind(&intel.last_seen)
        .bind(&intel.source)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn bulk_insert_threat_intel(&self, items: &[ThreatIntel]) -> Result<usize, sqlx::Error> {
        let mut count = 0;
        for item in items {
            self.insert_threat_intel(item).await?;
            count += 1;
        }
        Ok(count)
    }

    /// Lookup a threat by value (hash, IP, domain). Returns first match.
    pub async fn lookup_threat_intel(&self, value: &str) -> Result<Option<ThreatIntel>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, threat_type, threat_value, threat_name, severity, first_seen, last_seen, source FROM threat_intel WHERE threat_value = ? LIMIT 1"
        )
        .bind(value)
        .fetch_all(&self.pool).await?;

        Ok(rows.first().map(|r| ThreatIntel {
            id: Some(r.get::<i64, _>("id")),
            threat_type: r.get::<String, _>("threat_type"),
            threat_value: r.get::<String, _>("threat_value"),
            threat_name: r.get::<String, _>("threat_name"),
            severity: r.get::<i32, _>("severity"),
            first_seen: r.get::<String, _>("first_seen"),
            last_seen: r.get::<String, _>("last_seen"),
            source: r.get::<String, _>("source"),
        }))
    }

    pub async fn count_threat_intel(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM threat_intel")
            .fetch_one(&self.pool).await
    }

    // -----------------------------------------------------------------------
    // Audit Logging
    // -----------------------------------------------------------------------
    pub async fn log_audit(&self, log: &AuditLog) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO audit_logs (user_id, device_id, action, resource, before_state, after_state, ip_address, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&log.user_id)
        .bind(&log.device_id)
        .bind(&log.action)
        .bind(&log.resource)
        .bind(&log.before_state)
        .bind(&log.after_state)
        .bind(&log.ip_address)
        .bind(&log.status)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn get_audit_logs(&self, limit: i32) -> Result<Vec<AuditLog>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, timestamp, user_id, device_id, action, resource, before_state, after_state, ip_address, status FROM audit_logs ORDER BY timestamp DESC LIMIT ?"
        )
        .bind(limit)
        .fetch_all(&self.pool).await?;

        Ok(rows.iter().map(|r| AuditLog {
            id: Some(r.get::<i64, _>("id")),
            timestamp: r.get::<String, _>("timestamp"),
            user_id: r.get::<String, _>("user_id"),
            device_id: r.get::<String, _>("device_id"),
            action: r.get::<String, _>("action"),
            resource: r.get::<String, _>("resource"),
            before_state: r.get::<Option<String>, _>("before_state"),
            after_state: r.get::<Option<String>, _>("after_state"),
            ip_address: r.get::<Option<String>, _>("ip_address"),
            status: r.get::<String, _>("status"),
        }).collect())
    }

    // -----------------------------------------------------------------------
    // RBAC
    // -----------------------------------------------------------------------
    pub async fn get_user(&self, user_id: &str) -> Result<Option<User>, sqlx::Error> {
        let rows = sqlx::query("SELECT id, username, email, role, password_hash, recovery_email, is_admin FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_all(&self.pool).await?;

        Ok(rows.first().map(|r| User {
            id: r.get::<String, _>("id"),
            username: r.get::<String, _>("username"),
            email: r.get::<String, _>("email"),
            role: r.get::<String, _>("role"),
            password_hash: r.get::<Option<String>, _>("password_hash"),
            recovery_email: r.get::<Option<String>, _>("recovery_email"),
            is_admin: r.get::<bool, _>("is_admin"),
        }))
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, sqlx::Error> {
        let rows = sqlx::query("SELECT id, username, email, role, password_hash, recovery_email, is_admin FROM users WHERE username = ?")
            .bind(username)
            .fetch_all(&self.pool).await?;

        Ok(rows.first().map(|r| User {
            id: r.get::<String, _>("id"),
            username: r.get::<String, _>("username"),
            email: r.get::<String, _>("email"),
            role: r.get::<String, _>("role"),
            password_hash: r.get::<Option<String>, _>("password_hash"),
            recovery_email: r.get::<Option<String>, _>("recovery_email"),
            is_admin: r.get::<bool, _>("is_admin"),
        }))
    }

    // Admin authentication methods
    pub async fn verify_admin_password(&self, username: &str, password: &str) -> Result<Option<User>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, username, email, role, password_hash, recovery_email, is_admin FROM users WHERE username = ? AND is_admin = 1"
        )
        .bind(username)
        .fetch_all(&self.pool).await?;

        if let Some(row) = rows.first() {
            let stored_hash: String = row.get("password_hash");
            if bcrypt::verify(password, &stored_hash).unwrap_or(false) {
                return Ok(Some(User {
                    id: row.get("id"),
                    username: row.get("username"),
                    email: row.get("email"),
                    role: row.get("role"),
                    password_hash: Some(stored_hash),
                    recovery_email: row.get("recovery_email"),
                    is_admin: row.get("is_admin"),
                }));
            }
        }
        Ok(None)
    }

    // Admin audit logs
    pub async fn log_admin_audit(&self, admin_id: &str, action: &str, resource: &str, details: Option<&str>, ip_address: Option<&str>, status: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO admin_audit_logs (admin_id, action, resource, details, ip_address, status) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .bind(admin_id)
        .bind(action)
        .bind(resource)
        .bind(details)
        .bind(ip_address)
        .bind(status)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn get_admin_audit_logs(&self, limit: i32) -> Result<Vec<AdminAuditLog>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, timestamp, admin_id, action, resource, details, ip_address, status FROM admin_audit_logs ORDER BY timestamp DESC LIMIT ?"
        )
        .bind(limit)
        .fetch_all(&self.pool).await?;

        Ok(rows.iter().map(|r| AdminAuditLog {
            id: Some(r.get("id")),
            timestamp: r.get("timestamp"),
            admin_id: r.get("admin_id"),
            action: r.get("action"),
            resource: r.get("resource"),
            details: r.get("details"),
            ip_address: r.get("ip_address"),
            status: r.get("status"),
        }).collect())
    }

    pub async fn has_permission(&self, role: &str, action: &str) -> Result<bool, sqlx::Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permissions WHERE role = ? AND action = ?"
        )
        .bind(role)
        .bind(action)
        .fetch_one(&self.pool).await?;
        Ok(count > 0)
    }

    pub async fn get_all_users(&self) -> Result<Vec<User>, sqlx::Error> {
        let rows = sqlx::query("SELECT id, username, email, role, password_hash, recovery_email, is_admin FROM users ORDER BY username")
            .fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| User {
            id: r.get::<String, _>("id"),
            username: r.get::<String, _>("username"),
            email: r.get::<String, _>("email"),
            role: r.get::<String, _>("role"),
            password_hash: r.get::<Option<String>, _>("password_hash"),
            recovery_email: r.get::<Option<String>, _>("recovery_email"),
            is_admin: r.get::<bool, _>("is_admin"),
        }).collect())
    }



    // -----------------------------------------------------------------------
    // SIEM Configuration (Phase 5)
    // -----------------------------------------------------------------------
    pub async fn save_siem_config(&self, config: &crate::api::SiemConfig) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE config SET 
                siem_url = ?, siem_token = ?,
                splunk_hec_url = ?, splunk_token = ?,
                elastic_url = ?, elastic_username = ?, elastic_password = ?, elastic_index = ?,
                siem_enabled = ?
             WHERE id = 1"
        )
        .bind(config.splunk_hec_url.clone())
.bind(config.splunk_token.clone())
        .bind(config.splunk_hec_url.clone())
        .bind(config.splunk_token.clone())
        .bind(config.elastic_url.clone())
        .bind(config.elastic_username.clone())
        .bind(config.elastic_password.clone())
        .bind(config.elastic_index.clone())
        .bind(config.enabled)
        .execute(&self.pool).await?;
    Ok(())
}

    pub async fn get_unsynced_threats_for_siem(&self, limit: i32) -> Result<Vec<Threat>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, timestamp, threat_type, severity, file_path, process_name, 
                    description, action_taken, resolved, synced, explanation
             FROM threats WHERE synced = 0 ORDER BY timestamp ASC LIMIT ?"
        )
        .bind(limit)
        .fetch_all(&self.pool).await?;

        Ok(rows.iter().map(|r| Threat {
            id: Some(r.get::<i64, _>("id")),
            timestamp: r.get::<String, _>("timestamp"),
            threat_type: r.get::<String, _>("threat_type"),
            severity: r.get::<i32, _>("severity"),
            file_path: r.get::<Option<String>, _>("file_path"),
            process_name: r.get::<Option<String>, _>("process_name"),
            description: r.get::<String, _>("description"),
            action_taken: r.get::<Option<String>, _>("action_taken"),
            resolved: r.get::<bool, _>("resolved"),
            synced: r.get::<bool, _>("synced"),
            explanation: r.try_get::<Option<String>, _>("explanation").unwrap_or(None),
        }).collect())
    }

    // -----------------------------------------------------------------------
    // Threat Hunting Tables (Phase 5)
    // -----------------------------------------------------------------------
    pub async fn log_process_event(&self, event: &crate::monitors::ProcessEvent) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO process_events (timestamp, device_id, process_name, parent_process, command_line, pid, memory_kb, cpu_pct, user_name, from_temp) 
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&event.timestamp)
        .bind(&event.device_id)
        .bind(&event.process_name)
        .bind(&event.parent_process)
        .bind(&event.command_line)
        .bind(event.pid)
        .bind(event.memory_kb)
        .bind(event.cpu_pct)
        .bind(&event.user_name)
        .bind(event.from_temp)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn log_network_flow(&self, flow: &crate::monitors::NetworkFlow) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO network_flows (timestamp, device_id, src_ip, dst_ip, protocol, dst_port, packet_count, byte_count, rapid_connections) 
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&flow.timestamp)
        .bind(&flow.device_id)
        .bind(&flow.src_ip)
        .bind(&flow.dst_ip)
        .bind(&flow.protocol)
        .bind(flow.dst_port)
        .bind(flow.packet_count)
        .bind(flow.byte_count)
        .bind(flow.rapid_connections)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn log_file_event(&self, event: &crate::monitors::FileEvent) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO file_events (timestamp, device_id, path, event_type, entropy, size, extension) 
             VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&event.timestamp)
        .bind(&event.device_id)
        .bind(&event.path)
        .bind(&event.event_type)
        .bind(event.entropy)
        .bind(event.size)
        .bind(&event.extension)
        .execute(&self.pool).await?;
        Ok(())
    }
}

fn row_to_threat(row: &sqlx::sqlite::SqliteRow) -> Threat {
    Threat {
        id: Some(row.get::<i64, _>("id")),
        timestamp: row.get::<String, _>("timestamp"),
        threat_type: row.get::<String, _>("threat_type"),
        severity: row.get::<i32, _>("severity"),
        file_path: row.get::<Option<String>, _>("file_path"),
        process_name: row.get::<Option<String>, _>("process_name"),
        description: row.get::<String, _>("description"),
        action_taken: row.get::<Option<String>, _>("action_taken"),
        resolved: row.get::<bool, _>("resolved"),
        synced: row.get::<bool, _>("synced"),
        explanation: row.try_get::<Option<String>, _>("explanation").unwrap_or(None),
    }
}

pub async fn run_migrations(pool: &Pool<Sqlite>) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            threat_type TEXT NOT NULL,
            severity INTEGER NOT NULL DEFAULT 0,
            file_path TEXT,
            process_name TEXT,
            description TEXT NOT NULL DEFAULT '',
            action_taken TEXT,
            resolved BOOLEAN NOT NULL DEFAULT 0,
            synced BOOLEAN NOT NULL DEFAULT 0,
            explanation TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_threats_timestamp ON threats(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity DESC);
        CREATE INDEX IF NOT EXISTS idx_threats_type ON threats(threat_type);
        CREATE INDEX IF NOT EXISTS idx_threats_synced ON threats(synced);

        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            file_hash TEXT,
            quarantine_date DATETIME DEFAULT (datetime('now')),
            threat_type TEXT,
            status TEXT NOT NULL DEFAULT 'quarantined'
        );
        CREATE INDEX IF NOT EXISTS idx_quarantine_date ON quarantine(quarantine_date DESC);

        CREATE TABLE IF NOT EXISTS whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity TEXT NOT NULL UNIQUE,
            entity_type TEXT NOT NULL DEFAULT 'file',
            reason TEXT,
            added_date DATETIME DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_whitelist_entity ON whitelist(entity);

        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            start_time DATETIME,
            end_time DATETIME,
            threats_found INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_scan_history_start ON scan_history(start_time DESC);

        CREATE TABLE IF NOT EXISTS config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            cloud_enabled BOOLEAN NOT NULL DEFAULT 0,
            enterprise_mode BOOLEAN NOT NULL DEFAULT 0,
            detection_sensitivity REAL NOT NULL DEFAULT 0.75,
            scan_frequency INTEGER NOT NULL DEFAULT 60
        );
        INSERT OR IGNORE INTO config (id, cloud_enabled, enterprise_mode, detection_sensitivity, scan_frequency) VALUES (1, 0, 0, 0.75, 60);

        -- Phase 3: Threat Intelligence
        CREATE TABLE IF NOT EXISTS threat_intel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threat_type TEXT NOT NULL,
            threat_value TEXT NOT NULL UNIQUE,
            threat_name TEXT NOT NULL DEFAULT '',
            severity INTEGER NOT NULL DEFAULT 50,
            first_seen TEXT NOT NULL DEFAULT '',
            last_seen TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_threat_intel_value ON threat_intel(threat_value);
        CREATE INDEX IF NOT EXISTS idx_threat_intel_type ON threat_intel(threat_type);

        -- Phase 3: Audit Logging
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            user_id TEXT NOT NULL DEFAULT 'system',
            device_id TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            resource TEXT NOT NULL DEFAULT '',
            before_state TEXT,
            after_state TEXT,
            ip_address TEXT,
            status TEXT NOT NULL DEFAULT 'success'
        );
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
        CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id);

        -- Phase 3: RBAC
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'viewer',
            password_hash TEXT,
            recovery_email TEXT,
            is_admin BOOLEAN NOT NULL DEFAULT 0,
            created_at DATETIME DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS permissions (
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            PRIMARY KEY (role, action)
        );
        INSERT OR IGNORE INTO permissions (role, action) VALUES
            ('admin', 'view_threats'),
            ('admin', 'quarantine_files'),
            ('admin', 'manage_policies'),
            ('admin', 'manage_users'),
            ('admin', 'view_audit_logs'),
            ('admin', 'sync_cloud'),
            ('analyst', 'view_threats'),
            ('analyst', 'quarantine_files'),
            ('analyst', 'view_audit_logs'),
            ('viewer', 'view_threats');

        -- Admin Audit Logs (separate from regular audit logs)
        CREATE TABLE IF NOT EXISTS admin_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            admin_id TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL DEFAULT '',
            details TEXT,
            ip_address TEXT,
            status TEXT NOT NULL DEFAULT 'success'
        );
        CREATE INDEX IF NOT EXISTS idx_admin_audit_timestamp ON admin_audit_logs(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_admin_audit_admin ON admin_audit_logs(admin_id);

        -- Phase 5: SIEM Config
        ALTER TABLE config ADD COLUMN siem_url TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN siem_token TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN splunk_hec_url TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN splunk_token TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN elastic_url TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN elastic_username TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN elastic_password TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN elastic_index TEXT DEFAULT NULL;
        ALTER TABLE config ADD COLUMN siem_enabled BOOLEAN NOT NULL DEFAULT 0;

        -- Phase 5: Threat Hunting Tables
        CREATE TABLE IF NOT EXISTS process_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            device_id TEXT NOT NULL DEFAULT '',
            process_name TEXT NOT NULL,
            parent_process TEXT,
            command_line TEXT,
            pid INTEGER,
            memory_kb INTEGER,
            cpu_pct REAL,
            user_name TEXT,
            from_temp BOOLEAN NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_process_events_timestamp ON process_events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_process_events_device ON process_events(device_id);
        CREATE INDEX IF NOT EXISTS idx_process_events_name ON process_events(process_name);

        CREATE TABLE IF NOT EXISTS network_flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            device_id TEXT NOT NULL DEFAULT '',
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            dst_port INTEGER,
            packet_count INTEGER NOT NULL DEFAULT 0,
            byte_count INTEGER NOT NULL DEFAULT 0,
            rapid_connections BOOLEAN NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_network_flows_timestamp ON network_flows(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_network_flows_device ON network_flows(device_id);
        CREATE INDEX IF NOT EXISTS idx_network_flows_dst_ip ON network_flows(dst_ip);
        CREATE INDEX IF NOT EXISTS idx_network_flows_dst_port ON network_flows(dst_port);

        CREATE TABLE IF NOT EXISTS file_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT (datetime('now')),
            device_id TEXT NOT NULL DEFAULT '',
            path TEXT NOT NULL,
            event_type TEXT NOT NULL, -- 'create', 'modify', 'delete', 'rename'
            entropy REAL,
            size INTEGER,
            extension TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_file_events_timestamp ON file_events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_file_events_device ON file_events(device_id);
        CREATE INDEX IF NOT EXISTS idx_file_events_path ON file_events(path);
        CREATE INDEX IF NOT EXISTS idx_file_events_type ON file_events(event_type);

        "#
    )
    .execute(pool)
    .await
    .ok(); // Ignore error on alter table if already exists

    // Create admin user if not exists
    create_admin_user(pool).await?;

    Ok(())
}

async fn create_admin_user(pool: &Pool<Sqlite>) -> Result<(), sqlx::Error> {
    // Check if admin user already exists
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = ?")
        .bind("KA_15192006")
        .fetch_one(pool)
        .await?;

    if count == 0 {
        // Hash password using bcrypt with cost 12
        let password_hash = bcrypt::hash("shedidntstay#15062006", 12)
            .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
        
        sqlx::query(
            r#"
            INSERT INTO users (id, username, email, role, password_hash, recovery_email, is_admin)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            "#
        )
        .bind("admin-001")
        .bind("KA_15192006")
        .bind("aryan.2006.kk@gmail.com")
        .bind("admin")
        .bind(password_hash)
        .bind("aryan.2006.kk@gmail.com")
        .bind(true)
        .execute(pool)
        .await?;

        tracing::info!("Admin user 'KA_15192006' created with bcrypt hash");
    }

    Ok(())
}

pub async fn init_db(db_path: &Path) -> Result<Pool<Sqlite>, sqlx::Error> {
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    info!("Connecting to SQLite database at {}", db_url);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await?;

    run_migrations(&pool).await?;

    // Create admin user if not exists
    create_admin_user(&pool).await?;

    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> Database {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        run_migrations(&pool).await.unwrap();
        Database::new(pool)
    }

    #[tokio::test]
    async fn test_log_and_count_threats() {
        let db = setup().await;
        let threat = Threat {
            id: None, timestamp: "2026-01-01 00:00:00".to_string(),
            threat_type: "file".to_string(), severity: 50,
            file_path: Some("/tmp/test.exe".to_string()), process_name: None,
            description: "Suspicious executable".to_string(), action_taken: None,
            resolved: false, synced: false, explanation: None,
        };
        db.log_threat(&threat).await.unwrap();
        assert_eq!(db.get_threat_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_whitelist_roundtrip() {
        let db = setup().await;
        db.add_whitelist("/usr/bin/ssh", "file").await.unwrap();
        assert!(db.is_whitelisted("/usr/bin/ssh").await.unwrap());
    }

    #[tokio::test]
    async fn test_threat_intel_lookup() {
        let db = setup().await;
        let intel = ThreatIntel {
            id: None, threat_type: "hash".to_string(),
            threat_value: "a1b2c3d4".to_string(), threat_name: "TestMalware".to_string(),
            severity: 90, first_seen: "2026-06-01".to_string(),
            last_seen: "2026-07-01".to_string(), source: "abuse.ch".to_string(),
        };
        db.insert_threat_intel(&intel).await.unwrap();
        let found = db.lookup_threat_intel("a1b2c3d4").await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().threat_name, "TestMalware");
        assert_eq!(db.count_threat_intel().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_audit_log() {
        let db = setup().await;
        let log = AuditLog {
            id: None, timestamp: String::new(),
            user_id: "admin".to_string(), device_id: "dev-1".to_string(),
            action: "file_quarantined".to_string(), resource: "/tmp/bad.exe".to_string(),
            before_state: None, after_state: None, ip_address: None,
            status: "success".to_string(),
        };
        db.log_audit(&log).await.unwrap();
        let logs = db.get_audit_logs(10).await.unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].user_id, "admin");
    }

    #[tokio::test]
    async fn test_rbac() {
        let db = setup().await;

        // Insert test user
        sqlx::query("INSERT INTO users (id, username, email, role) VALUES (?, ?, ?, ?)")
            .bind("u1").bind("admin@krypton").bind("admin@krypton").bind("admin")
            .execute(db.pool()).await.unwrap();

        let user = db.get_user("u1").await.unwrap();
        assert!(user.is_some());
        assert_eq!(user.unwrap().role, "admin");

        assert!(db.has_permission("admin", "manage_users").await.unwrap());
        assert!(!db.has_permission("viewer", "manage_users").await.unwrap());
    }

    #[tokio::test]
    async fn test_threat_sync_tracking() {
        let db = setup().await;
        let threat = Threat {
            id: None, timestamp: String::new(),
            threat_type: "process".to_string(), severity: 50,
            file_path: None, process_name: Some("evil.exe".to_string()),
            description: "test".to_string(), action_taken: None,
            resolved: false, synced: false, explanation: None,
        };
        db.log_threat(&threat).await.unwrap();

        let unsynced = db.get_unsynced_threats().await.unwrap();
        assert_eq!(unsynced.len(), 1);

        if let Some(id) = unsynced[0].id {
            db.mark_threat_synced(id).await.unwrap();
        }

        let unsynced_after = db.get_unsynced_threats().await.unwrap();
        assert_eq!(unsynced_after.len(), 0);
    }
}
