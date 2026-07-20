use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

#[cfg(feature = "pcap")]
use crate::monitors::NetworkFlow as DbNetworkFlow;
use crate::engine::{DetectionEngine, NetworkConn, analyze_network_connection};
#[cfg(feature = "pcap")]
use crate::engine::{analyze_network_flow};

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------
pub async fn start_network_monitor(engine: Arc<DetectionEngine>) {
    #[cfg(feature = "pcap")]
    {
        if try_pcap_monitor(engine.clone()).await {
            return;
        }
        info!("pcap monitor unavailable, falling back to sysinfo");
    }

    start_sysinfo_monitor(engine).await;
}

// ---------------------------------------------------------------------------
// pcap-based monitor (requires `pcap` feature + Npcap SDK on Windows)
// ---------------------------------------------------------------------------
#[cfg(feature = "pcap")]
async fn try_pcap_monitor(engine: Arc<DetectionEngine>) -> bool {
    use pcap::{Capture, Device};
    use pnet_packet::{
        ethernet::{EtherTypes, EthernetPacket},
        ip::IpNextHeaderProtocols,
        ipv4::Ipv4Packet,
        tcp::TcpPacket,
        udp::UdpPacket,
        Packet,
    };

    let device = match Device::list() {
        Ok(mut list) if !list.is_empty() => list.remove(0),
        _ => return false,
    };

    info!("Network monitor (pcap) starting on device: {}", device.name);

    let mut cap = match Capture::from_device(device.clone())
        .and_then(|c| c.timeout(1000).promisc(true).snaplen(65535).open())
    {
        Ok(c) => c,
        Err(e) => {
            error!("Cannot open pcap device {} ({e})", device.name);
            return false;
        }
    };

    use std::time::Instant;
    let mut flow_table: HashMap<FlowKey, FlowState> = HashMap::new();
    let mut port_hit_count: HashMap<(String, u16), u64> = HashMap::new();
    const RAPID_THRESHOLD: u64 = 50;

    loop {
        match cap.next_packet() {
            Ok(pkt) => {
                if let Some(key) = parse_flow_key(pkt.data) {
                    let now = Instant::now();
                    let state = flow_table.entry(key.clone()).or_insert(FlowState {
                        packet_count: 0,
                        byte_count: 0,
                        first_seen: now,
                        last_seen: now,
                    });
                    state.packet_count += 1;
                    state.byte_count += pkt.header.len as u64;
                    state.last_seen = now;

                    let port_key = (key.dst_ip.clone(), key.dst_port);
                    *port_hit_count.entry(port_key).or_insert(0) += 1;
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                flush_flows(&engine, &mut flow_table, &mut port_hit_count, RAPID_THRESHOLD).await;
            }
            Err(e) => {
                error!("pcap error: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(feature = "pcap")]
#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct FlowKey {
    src_ip: String,
    dst_ip: String,
    protocol: String,
    dst_port: u16,
}

#[cfg(feature = "pcap")]
struct FlowState {
    packet_count: u64,
    byte_count: u64,
    #[allow(dead_code)]
    first_seen: std::time::Instant,
    last_seen: std::time::Instant,
}

#[cfg(feature = "pcap")]
fn parse_flow_key(data: &[u8]) -> Option<FlowKey> {
    use pnet_packet::{
        ethernet::{EtherTypes, EthernetPacket},
        ip::IpNextHeaderProtocols,
        ipv4::Ipv4Packet,
        tcp::TcpPacket,
        udp::UdpPacket,
        Packet,
    };

    let eth = EthernetPacket::new(data)?;
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return None;
    }
    let ipv4 = Ipv4Packet::new(eth.payload())?;
    let src_ip = ipv4.get_source().to_string();
    let dst_ip = ipv4.get_destination().to_string();

    match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => {
            let tcp = TcpPacket::new(ipv4.payload())?;
            Some(FlowKey { src_ip, dst_ip, protocol: "TCP".to_string(), dst_port: tcp.get_destination() })
        }
        IpNextHeaderProtocols::Udp => {
            let udp = UdpPacket::new(ipv4.payload())?;
            Some(FlowKey { src_ip, dst_ip, protocol: "UDP".to_string(), dst_port: udp.get_destination() })
        }
        IpNextHeaderProtocols::Icmp => {
            Some(FlowKey { src_ip, dst_ip, protocol: "ICMP".to_string(), dst_port: 0 })
        }
        _ => None,
    }
}

#[cfg(feature = "pcap")]
async fn flush_flows(
    engine: &Arc<DetectionEngine>,
    flow_table: &mut HashMap<FlowKey, FlowState>,
    port_hit_count: &mut HashMap<(String, u16), u64>,
    rapid_threshold: u64,
) {
    if flow_table.is_empty() {
        return;
    }

    let db = engine.db();
    let device_id = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());

    for (key, state) in flow_table.drain() {
        let rapid = port_hit_count
            .get(&(key.dst_ip.clone(), key.dst_port))
            .copied()
            .unwrap_or(0) > rapid_threshold;

        let flow = NetworkFlow {
            src_ip: key.src_ip.clone(),
            dst_ip: key.dst_ip.clone(),
            protocol: key.protocol.clone(),
            dst_port: key.dst_port,
            packet_count: state.packet_count,
            byte_count: state.byte_count,
            rapid_connections: rapid,
        };

        // Log to hunting table
        let net_flow = DbNetworkFlow {
            id: None,
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            device_id: device_id.clone(),
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            protocol: key.protocol,
            dst_port: key.dst_port as i32,
            packet_count: state.packet_count as i64,
            byte_count: state.byte_count as i64,
            rapid_connections: rapid,
        };
        if let Err(e) = db.log_network_flow(&net_flow).await {
            error!("Failed to log network flow: {e}");
        }

        match analyze_network_flow(&engine, &flow).await {
            Ok(threat) if threat.severity > 0 => {
                warn!(
                    dst_ip = %flow.dst_ip, port = flow.dst_port,
                    proto = %flow.protocol, pkts = flow.packet_count,
                    severity = threat.severity, "Network flow anomaly: {}", threat.description
                );
                if let Err(e) = engine.log_threat(&threat).await {
                    error!("Failed to log network flow threat: {e}");
                }
            }
            Err(e) => error!("Flow analysis error: {e}"),
            _ => {}
        }
    }

    port_hit_count.clear();
}

// ---------------------------------------------------------------------------
// sysinfo-based fallback monitor (always available)
// ---------------------------------------------------------------------------
async fn start_sysinfo_monitor(engine: Arc<DetectionEngine>) {
    info!("Network monitor (sysinfo) started");

    use sysinfo::Networks;

    let mut networks = Networks::new_with_refreshed_list();
    let mut baselines: HashMap<String, super::SysBaseline> = HashMap::new();
    let mut tick = 0u32;

    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        networks.refresh();

        for (iface_name, data) in networks.iter() {
            let bytes_in = data.received();
            let bytes_out = data.transmitted();
            let pkts_in = data.packets_received();
            let pkts_out = data.packets_transmitted();

            let baseline = baselines
                .entry(iface_name.to_string())
                .or_insert_with(|| super::SysBaseline::new(30));

            if baseline.len() >= 5 {
                let conn = NetworkConn {
                    interface: iface_name.to_string(),
                    bytes_in,
                    bytes_out,
                    packets_in: pkts_in,
                    packets_out: pkts_out,
                    baseline_bytes_in: baseline.mean_bytes_in(),
                    baseline_bytes_out: baseline.mean_bytes_out(),
                };

                match analyze_network_connection(&engine, &conn).await {
                    Ok(threat) if threat.severity > 0 => {
                        warn!(
                            interface = %iface_name, severity = threat.severity,
                            "Network anomaly (sysinfo): {}", threat.description
                        );
                        if let Err(e) = engine.log_threat(&threat).await {
                            error!("Failed to log sysinfo threat: {e}");
                        }
                    }
                    Err(e) => error!("Sysinfo analysis error for {iface_name}: {e}"),
                    _ => {}
                }
            }

            baseline.push(bytes_in, bytes_out, pkts_in, pkts_out);

            if tick % 6 == 0 {
                info!(
                    iface = %iface_name, bytes_in, bytes_out,
                    baseline_in = baseline.mean_bytes_in() as u64,
                    baseline_out = baseline.mean_bytes_out() as u64,
                    "Network stats (sysinfo)"
                );
            }
        }
        tick = tick.wrapping_add(1);
    }
}
