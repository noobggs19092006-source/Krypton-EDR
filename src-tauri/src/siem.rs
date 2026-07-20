use crate::database::Threat;
use reqwest::Client;
use tracing::{error, info};
use serde_json::json;

pub struct SplunkConnector {
    client: Client,
    hec_url: String,
    auth_token: String,
}

impl SplunkConnector {
    pub fn new(url: String, token: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_default();
            
        Self {
            client,
            hec_url: url,
            auth_token: token,
        }
    }

    pub async fn send_alert(&self, threat: &Threat) -> Result<(), reqwest::Error> {
        let splunk_event = json!({
            "event": {
                "id": threat.id,
                "timestamp": threat.timestamp,
                "threat_type": threat.threat_type,
                "severity": threat.severity,
                "file_path": threat.file_path,
                "process_name": threat.process_name,
                "description": threat.description,
                "action_taken": threat.action_taken,
                "resolved": threat.resolved,
                "explanation": threat.explanation,
            },
            "sourcetype": "krypton:threat"
        });

        let response = self.client
            .post(&self.hec_url)
            .header("Authorization", format!("Splunk {}", self.auth_token))
            .json(&splunk_event)
            .send()
            .await?;

        if response.status().is_success() {
            info!("Successfully forwarded threat to Splunk SIEM");
        } else {
            error!("Failed to forward threat to Splunk SIEM. Status: {}", response.status());
        }

        Ok(())
    }
}

pub struct SiemManager {
    splunk: Option<SplunkConnector>,
}

impl SiemManager {
    pub fn new(config: &crate::config::AppConfig) -> Self {
        let splunk = if let (Some(url), Some(token)) = (&config.siem_url, &config.siem_token) {
            if !url.is_empty() && !token.is_empty() {
                Some(SplunkConnector::new(url.clone(), token.clone()))
            } else {
                None
            }
        } else {
            None
        };

        Self { splunk }
    }

    pub async fn forward_threat(&self, threat: &Threat) {
        // Forward high severity threats
        if threat.severity >= 50 {
            if let Some(splunk) = &self.splunk {
                if let Err(e) = splunk.send_alert(threat).await {
                    error!("SIEM forwarding error: {}", e);
                }
            }
        }
    }
}
