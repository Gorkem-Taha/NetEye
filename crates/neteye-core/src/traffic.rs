use serde::{Deserialize, Serialize};

use crate::models::RiskLevel;

/// Transport layer protocol for an observed socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl TransportProtocol {
    /// Returns the lowercase protocol label used in connection identifiers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
        }
    }
}

/// Flow direction of an observed socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficDirection {
    Outbound,
    Inbound,
    Listening,
}

/// Active network connection enriched with process metadata and risk assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConnection {
    pub id: String,
    pub protocol: TransportProtocol,
    pub direction: TrafficDirection,
    pub state: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub remote_host: Option<String>,
    #[serde(default)]
    pub remote_org: Option<String>,
    #[serde(default)]
    pub remote_category: Option<String>,
    #[serde(default)]
    pub domain_source: Option<String>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub process_sha256: Option<String>,
    pub is_encrypted_port: bool,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub threat_category: Option<String>,
    pub prompt_recommended: bool,
}

/// Listening local socket exposed on loopback or network interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub protocol: TransportProtocol,
    pub address: String,
    pub port: u16,
    pub is_exposed: bool,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub service_hint: Option<String>,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
}

/// Aggregate risk and direction counts for a live traffic snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficRiskSummary {
    pub total_connections: usize,
    pub outbound_count: usize,
    pub inbound_count: usize,
    pub listening_count: usize,
    pub safe_count: usize,
    pub suspicious_count: usize,
    pub danger_count: usize,
}

/// Complete snapshot of live host connections and listening ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTrafficSnapshot {
    pub connections: Vec<LiveConnection>,
    pub listening_ports: Vec<ListeningPort>,
    pub summary: TrafficRiskSummary,
    pub threat_db_entries: usize,
    pub collected_at_unix_ms: u64,
}

/// Result of a TCP reachability and latency probe to a well-known endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyProbe {
    pub target: String,
    pub label: String,
    pub reachable: bool,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub samples: u32,
    pub packet_loss_percent: f64,
}

/// Public IP information returned by an explicit opt-in diagnostic check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalIpInfo {
    pub public_ip: String,
    pub provider: String,
}

/// On-demand network diagnostics report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnostics {
    pub probes: Vec<LatencyProbe>,
    pub external_ip: Option<ExternalIpInfo>,
    pub external_ip_error: Option<String>,
    pub dns_servers_observed: Vec<String>,
    pub ran_at_unix_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn serializes_traffic_and_diagnostics_with_camel_case_and_lowercase_enums() {
        let snapshot = LiveTrafficSnapshot {
            connections: vec![LiveConnection {
                id: "tcp-192.168.1.42:51234-1.1.1.1:443-99".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.42".to_string(),
                local_port: 51234,
                remote_address: "1.1.1.1".to_string(),
                remote_port: 443,
                remote_host: Some("one.one.one.one".to_string()),
                remote_org: Some("Cloudflare DNS".to_string()),
                remote_category: Some("DNS / Privacy".to_string()),
                domain_source: Some("dns_cache".to_string()),
                pid: Some(1234),
                process_name: Some("firefox".to_string()),
                process_path: Some("/usr/bin/firefox".to_string()),
                process_sha256: Some("abc123".to_string()),
                is_encrypted_port: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec!["encrypted_known_service".to_string()],
                threat_category: None,
                prompt_recommended: false,
            }],
            listening_ports: vec![ListeningPort {
                protocol: TransportProtocol::Tcp6,
                address: "::1".to_string(),
                port: 5432,
                is_exposed: false,
                pid: Some(500),
                process_name: Some("postgres".to_string()),
                process_path: Some("/usr/bin/postgres".to_string()),
                service_hint: Some("PostgreSQL".to_string()),
                risk_level: RiskLevel::Safe,
                risk_reasons: vec!["local_only_port".to_string(), "clean".to_string()],
            }],
            summary: TrafficRiskSummary {
                total_connections: 1,
                outbound_count: 1,
                inbound_count: 0,
                listening_count: 1,
                safe_count: 1,
                suspicious_count: 0,
                danger_count: 0,
            },
            threat_db_entries: 23,
            collected_at_unix_ms: 1_700_000_000_000,
        };

        let val = serde_json::to_value(&snapshot).expect("serialize LiveTrafficSnapshot");
        assert_eq!(val["connections"][0]["protocol"], "tcp");
        assert_eq!(val["connections"][0]["direction"], "outbound");
        assert_eq!(val["connections"][0]["localAddress"], "192.168.1.42");
        assert_eq!(val["connections"][0]["processSha256"], "abc123");
        assert_eq!(val["connections"][0]["isEncryptedPort"], true);
        assert_eq!(val["connections"][0]["riskLevel"], "safe");
        assert_eq!(val["connections"][0]["promptRecommended"], false);
        assert_eq!(val["listeningPorts"][0]["protocol"], "tcp6");
        assert_eq!(val["listeningPorts"][0]["isExposed"], false);
        assert_eq!(val["listeningPorts"][0]["serviceHint"], "PostgreSQL");
        assert_eq!(val["summary"]["totalConnections"], 1);
        assert_eq!(val["threatDbEntries"], 23);

        let round_trip: LiveTrafficSnapshot =
            serde_json::from_value(val).expect("deserialize LiveTrafficSnapshot");
        assert_eq!(round_trip, snapshot);

        let diagnostics = NetworkDiagnostics {
            probes: vec![LatencyProbe {
                target: "1.1.1.1:443".to_string(),
                label: "Cloudflare".to_string(),
                reachable: true,
                latency_ms: Some(12.5),
                jitter_ms: Some(1.2),
                samples: 3,
                packet_loss_percent: 0.0,
            }],
            external_ip: Some(ExternalIpInfo {
                public_ip: "203.0.113.10".to_string(),
                provider: "api.ipify.org".to_string(),
            }),
            external_ip_error: None,
            dns_servers_observed: vec!["1.1.1.1".to_string()],
            ran_at_unix_ms: 1_700_000_000_000,
        };

        let diag_val = serde_json::to_value(&diagnostics).expect("serialize NetworkDiagnostics");
        assert_eq!(diag_val["probes"][0]["latencyMs"], 12.5);
        assert_eq!(diag_val["probes"][0]["packetLossPercent"], 0.0);
        assert_eq!(diag_val["externalIp"]["publicIp"], "203.0.113.10");
        assert_eq!(diag_val["dnsServersObserved"][0], "1.1.1.1");
        assert_eq!(diag_val["ranAtUnixMs"], 1_700_000_000_000_u64);

        assert_eq!(
            serde_json::to_value(TransportProtocol::Udp).unwrap(),
            Value::String("udp".to_string())
        );
        assert_eq!(
            serde_json::to_value(TransportProtocol::Udp6).unwrap(),
            Value::String("udp6".to_string())
        );
        assert_eq!(
            serde_json::to_value(TrafficDirection::Inbound).unwrap(),
            Value::String("inbound".to_string())
        );
        assert_eq!(
            serde_json::to_value(TrafficDirection::Listening).unwrap(),
            Value::String("listening".to_string())
        );
    }
}
