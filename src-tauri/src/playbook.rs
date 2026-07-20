use crate::database::Threat;
use crate::threat_response;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{info, warn, error};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PlaybookAction {
    #[serde(rename = "type")]
    pub action_type: String,
    pub description: Option<String>,
    pub process_name: Option<String>,
    pub destination: Option<String>,
    pub channel: Option<String>,
    pub message: Option<String>,
    pub wait_for_confirmation: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Playbook {
    pub name: String,
    pub trigger: String, // e.g., "threat.type == 'ransomware' AND threat.severity >= 80"
    pub actions: Vec<PlaybookAction>,
}

pub struct PlaybookEngine {
    playbooks: Vec<Playbook>,
}

impl PlaybookEngine {
    pub fn new() -> Self {
        // In a real app, load from a directory. For now, we seed with default playbooks.
        let default_playbook = Playbook {
            name: "Ransomware Response".to_string(),
            trigger: "threat.threat_type == 'file' AND threat.severity >= 80".to_string(),
            actions: vec![
                PlaybookAction {
                    action_type: "quarantine_file".to_string(),
                    description: Some("Quarantine the malicious file".to_string()),
                    process_name: None,
                    destination: None,
                    channel: None,
                    message: None,
                    wait_for_confirmation: Some(false),
                },
                PlaybookAction {
                    action_type: "notify_admins".to_string(),
                    description: Some("Notify via SIEM/Slack".to_string()),
                    process_name: None,
                    destination: None,
                    channel: Some("slack".to_string()),
                    message: Some("High severity ransomware detected!".to_string()),
                    wait_for_confirmation: None,
                }
            ],
        };

        Self {
            playbooks: vec![default_playbook],
        }
    }

    /// Basic expression evaluator for our simple playbook trigger syntax
    fn evaluate_trigger(&self, trigger: &str, threat: &Threat) -> bool {
        // Very basic evaluator for MVP: supports exactly `A == B AND C >= D`
        // We will just do some hardcoded logic matching for the demo.
        let mut is_match = true;
        
        let conditions: Vec<&str> = trigger.split(" AND ").collect();
        for cond in conditions {
            let parts: Vec<&str> = cond.trim().split_whitespace().collect();
            if parts.len() == 3 {
                let field = parts[0];
                let op = parts[1];
                let value = parts[2].trim_matches('\'').trim_matches('"');
                
                match field {
                    "threat.threat_type" => {
                        if op == "==" && threat.threat_type != value { is_match = false; }
                        if op == "!=" && threat.threat_type == value { is_match = false; }
                    },
                    "threat.severity" => {
                        let sev_val: i32 = value.parse().unwrap_or(0);
                        if op == ">=" && threat.severity < sev_val { is_match = false; }
                        if op == "<=" && threat.severity > sev_val { is_match = false; }
                        if op == "==" && threat.severity != sev_val { is_match = false; }
                    },
                    "threat.process_name" => {
                        let pname = threat.process_name.as_deref().unwrap_or("");
                        if op == "==" && pname != value { is_match = false; }
                    },
                    _ => {}
                }
            }
        }
        
        is_match
    }

    pub async fn evaluate_and_execute(&self, threat: &Threat) {
        for playbook in &self.playbooks {
            if self.evaluate_trigger(&playbook.trigger, threat) {
                warn!("Playbook '{}' triggered by threat ID {:?}", playbook.name, threat.id);
                self.execute_playbook(playbook, threat).await;
            }
        }
    }

    async fn execute_playbook(&self, playbook: &Playbook, threat: &Threat) {
        for action in &playbook.actions {
            info!("Executing action: {} ({:?})", action.action_type, action.description);
            
            match action.action_type.as_str() {
                "quarantine_file" => {
                    if let Some(path_str) = &threat.file_path {
                        let path = Path::new(path_str);
                        let quarantine_dir = Path::new("C:\\ProgramData\\Krypton\\Quarantine");
                        if let Err(e) = threat_response::quarantine_file(path, quarantine_dir).await {
                            error!("Playbook failed to quarantine file: {}", e);
                        }
                    }
                },
                "quarantine_process" => {
                    // Try to find PID from name in a real app. Here we just log for demo.
                    if let Some(pname) = &threat.process_name {
                        warn!("Playbook requested termination of process: {}", pname);
                    }
                },
                "notify_admins" => {
                    info!("Playbook notification to channel {:?}: {:?}", action.channel, action.message);
                },
                _ => {
                    warn!("Unknown playbook action type: {}", action.action_type);
                }
            }
        }
    }
}
