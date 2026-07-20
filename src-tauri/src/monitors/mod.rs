pub mod filesystem;
pub mod network;
pub mod process;

use std::sync::Arc;
use tracing::info;

use crate::engine::DetectionEngine;

// Phase 5: Threat Hunting Data Structures
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProcessEvent {
    pub id: Option<i64>,
    pub timestamp: String,
    pub device_id: String,
    pub process_name: String,
    pub parent_process: Option<String>,
    pub command_line: Option<String>,
    pub pid: Option<i32>,
    pub memory_kb: Option<i64>,
    pub cpu_pct: Option<f32>,
    pub user_name: Option<String>,
    pub from_temp: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetworkFlow {
    pub id: Option<i64>,
    pub timestamp: String,
    pub device_id: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub dst_port: Option<i32>,
    pub packet_count: i64,
    pub byte_count: i64,
    pub rapid_connections: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileEvent {
    pub id: Option<i64>,
    pub timestamp: String,
    pub device_id: String,
    pub path: String,
    pub event_type: String, // create, modify, delete, rename
    pub entropy: Option<f32>,
    pub size: Option<i64>,
    pub extension: Option<String>,
}

// Shared rolling-window baseline used by the sysinfo fallback in the network monitor
pub struct SysBaseline {
    bytes_in_samples:  Vec<f64>,
    bytes_out_samples: Vec<f64>,
    pkts_in_samples:   Vec<u64>,
    pkts_out_samples:  Vec<u64>,
    max: usize,
}

impl SysBaseline {
    pub fn new(max: usize) -> Self {
        Self {
            bytes_in_samples: Vec::with_capacity(max),
            bytes_out_samples: Vec::with_capacity(max),
            pkts_in_samples: Vec::with_capacity(max),
            pkts_out_samples: Vec::with_capacity(max),
            max,
        }
    }

    pub fn len(&self) -> usize { self.bytes_in_samples.len() }

    pub fn push(&mut self, bytes_in: u64, bytes_out: u64, pkts_in: u64, pkts_out: u64) {
        push_rolling(&mut self.bytes_in_samples, bytes_in as f64, self.max);
        push_rolling(&mut self.bytes_out_samples, bytes_out as f64, self.max);
        push_rolling(&mut self.pkts_in_samples, pkts_in, self.max);
        push_rolling(&mut self.pkts_out_samples, pkts_out, self.max);
    }

    pub fn mean_bytes_in(&self) -> f64  { mean_f64(&self.bytes_in_samples) }
    pub fn mean_bytes_out(&self) -> f64 { mean_f64(&self.bytes_out_samples) }
}

fn push_rolling<T: Clone>(v: &mut Vec<T>, val: T, max: usize) {
    if v.len() >= max { v.remove(0); }
    v.push(val);
}

fn mean_f64(v: &[f64]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 }
}

pub fn start_all_monitors(engine: Arc<DetectionEngine>) {
    info!("Starting all monitors...");

    let fs_engine = engine.clone();
    let proc_engine = engine.clone();

    tokio::spawn(async move {
        filesystem::start_filesystem_monitor(fs_engine).await;
    });

    tokio::spawn(async move {
        process::start_process_monitor(proc_engine).await;
    });

    tokio::spawn(async move {
        network::start_network_monitor(engine).await;
    });
}
