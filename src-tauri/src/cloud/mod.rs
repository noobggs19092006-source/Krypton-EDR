use reqwest::Client;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

use crate::config::AppConfig;
use crate::database::Database;

const DEFAULT_CLOUD_API_URL: &str = "https://example-api-gateway.execute-api.us-east-1.amazonaws.com/prod/v1";
const MAX_RETRIES: u32 = 3;
const BASE_BACKOFF_MS: u64 = 1000;

pub struct CloudSync {
    client: Client,
    db: Arc<Database>,
}

impl CloudSync {
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            client: Client::builder()
                .timeout(Duration::from_secs(10))
                .pool_max_idle_per_host(10)
                .build()
                .unwrap_or_default(),
            db,
        }
    }

    /// Register this device with the cloud, returning the per-device API key.
    pub async fn register_device(
        &self,
        api_url: &str,
        master_api_key: &str,
        device_id: &str,
        hostname: &str,
        os: &str,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let endpoint = format!("{}/devices", api_url);
        let payload = serde_json::json!({
            "deviceId": device_id,
            "hostname": hostname,
            "os": os,
            "action": "register"
        });

        let res = self.client
            .post(&endpoint)
            .header("x-api-key", master_api_key)
            .json(&payload)
            .send()
            .await?;

        if res.status().is_success() {
            let body: serde_json::Value = res.json().await?;
            // Cloud returns per-device key
            let device_key = body["deviceApiKey"]
                .as_str()
                .unwrap_or(master_api_key)
                .to_string();
            info!("Device {device_id} registered with cloud");
            Ok(device_key)
        } else {
            let status = res.status();
            warn!("Device registration failed: HTTP {status}");
            Err(format!("Device registration failed: HTTP {status}").into())
        }
    }

    /// Send heartbeat to maintain device online status.
    pub async fn send_heartbeat(
        &self,
        api_url: &str,
        api_key: &str,
        device_id: &str,
        hostname: &str,
        os: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let endpoint = format!("{}/devices", api_url);
        let payload = serde_json::json!({
            "deviceId": device_id,
            "hostname": hostname,
            "os": os,
            "action": "heartbeat"
        });

        let res = self.client
            .post(&endpoint)
            .header("x-api-key", api_key)
            .json(&payload)
            .send()
            .await?;

        if !res.status().is_success() {
            warn!("Heartbeat failed: HTTP {}", res.status());
        }

        Ok(())
    }

    /// Sync unsent threats to the cloud with exponential backoff.
    pub async fn sync_threats(
        &self,
        api_url: &str,
        api_key: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let unsent = self.db.get_unsynced_threats().await?;

        if unsent.is_empty() {
            return Ok(());
        }

        let endpoint = format!("{}/threats", api_url);
        let mut last_error = None;

        for attempt in 0..MAX_RETRIES {
            if attempt > 0 {
                let backoff = BASE_BACKOFF_MS * 2u64.pow(attempt - 1);
                tokio::time::sleep(Duration::from_millis(backoff)).await;
            }

            match self.client
                .post(&endpoint)
                .header("x-api-key", api_key)
                .json(&unsent)
                .send()
                .await
            {
                Ok(res) if res.status().is_success() => {
                    // Mark threats as synced
                    for t in &unsent {
                        if let Some(id) = t.id {
                            let _ = self.db.mark_threat_synced(id).await;
                        }
                    }
                    info!("Synced {} threats to cloud", unsent.len());
                    return Ok(());
                }
                Ok(res) => {
                    last_error = Some(format!("HTTP {}", res.status()));
                    if res.status().as_u16() == 429 {
                        warn!("Rate limited, backing off (attempt {})", attempt + 1);
                    } else {
                        error!("Sync failed: HTTP {} (attempt {})", res.status(), attempt + 1);
                    }
                }
                Err(e) => {
                    last_error = Some(e.to_string());
                    warn!("Sync network error (attempt {}): {e}", attempt + 1);
                }
            }
        }

        error!(
            "Threat sync failed after {MAX_RETRIES} attempts: {:?}",
            last_error
        );
        Err(format!("Sync failed: {:?}", last_error).into())
    }

    /// Fetch latest cloud configuration (policies) for this device.
    pub async fn fetch_policies(
        &self,
        api_url: &str,
        api_key: &str,
        device_id: &str,
    ) -> Result<Option<AppConfig>, Box<dyn std::error::Error + Send + Sync>> {
        let endpoint = format!("{}/devices/{}/policies", api_url, device_id);

        let res = self.client
            .get(&endpoint)
            .header("x-api-key", api_key)
            .send()
            .await?;

        if !res.status().is_success() {
            return Ok(None);
        }

        let config: AppConfig = res.json().await?;
        Ok(Some(config))
    }
}

/// Spawns background cloud sync loop.
/// Reads per-device key from a local file or falls back to empty.
pub fn start_cloud_sync(db: Arc<Database>, device_id: String) {
    tauri::async_runtime::spawn(async move {
        let sync = CloudSync::new(db.clone());
        let mut device_api_key: Option<String> = None;

        loop {
            let config = match db.get_config().await {
                Ok(c) => c,
                Err(_) => AppConfig::default(),
            };

            if config.cloud_enabled {
                let hostname = hostname().unwrap_or_else(|| "unknown".into());
                let os = std::env::consts::OS.to_string();

                // Register device on first sync
                if device_api_key.is_none() {
                    let master_key = config.enterprise_api_key.clone()
                        .unwrap_or_else(|| String::new());
                    if !master_key.is_empty() {
                        match sync.register_device(
                            DEFAULT_CLOUD_API_URL,
                            &master_key,
                            &device_id,
                            &hostname,
                            &os,
                        ).await {
                            Ok(key) => device_api_key = Some(key),
                            Err(e) => error!("Device registration failed: {e}"),
                        }
                    }
                }

                // Send heartbeat
                if let Some(ref key) = device_api_key {
                    let _ = sync.send_heartbeat(
                        DEFAULT_CLOUD_API_URL, key, &device_id, &hostname, &os,
                    ).await;

                    // Sync threats
                    if let Err(e) = sync.sync_threats(DEFAULT_CLOUD_API_URL, key).await {
                        error!("Threat sync error: {e}");
                    }

                    // Fetch policies
                    if let Ok(Some(policies)) = sync.fetch_policies(
                        DEFAULT_CLOUD_API_URL, key, &device_id,
                    ).await {
                        if let Err(e) = db.update_config(
                            policies.cloud_enabled,
                            policies.enterprise_mode,
                            policies.detection_sensitivity,
                            policies.scan_frequency,
                        ).await {
                            error!("Failed to apply cloud policies: {e}");
                        }
                        info!("Applied cloud policies to local config");
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
}
