use neteye_core::{
    LiveTelemetrySnapshot, LiveTrafficSnapshot, NetworkOverview, TelemetryAccumulator,
    TrafficHistorySnapshot,
};

use crate::{NetworkInspector, TrafficHistoryStore, current_unix_ms};

/// Stateful host telemetry controller wrapping [`TelemetryAccumulator`] with snapshot caching
/// and an offline 30-day / per-application [`TrafficHistoryStore`].
pub struct TelemetryController {
    accumulator: TelemetryAccumulator,
    latest: Option<LiveTelemetrySnapshot>,
    last_session_rx: u64,
    last_session_tx: u64,
    history: TrafficHistoryStore,
}

impl Default for TelemetryController {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryController {
    /// Creates a new in-memory telemetry controller (does not touch disk; ideal for tests).
    pub fn new() -> Self {
        Self {
            accumulator: TelemetryAccumulator::new(),
            latest: None,
            last_session_rx: 0,
            last_session_tx: 0,
            history: TrafficHistoryStore::new_in_memory(),
        }
    }

    /// Creates a telemetry controller backed by the default offline traffic history store.
    pub fn with_default_history_storage() -> Self {
        Self {
            accumulator: TelemetryAccumulator::new(),
            latest: None,
            last_session_rx: 0,
            last_session_tx: 0,
            history: TrafficHistoryStore::with_default_storage(),
        }
    }

    /// Collects live overview and traffic snapshots from `inspector` and computes a fresh
    /// [`LiveTelemetrySnapshot`].
    pub fn sample(&mut self, inspector: &dyn NetworkInspector) -> LiveTelemetrySnapshot {
        let overview = inspector.collect_overview();
        let traffic = inspector.collect_live_traffic();
        self.sample_with_snapshots(&overview, &traffic)
    }

    /// Ingests pre-collected [`NetworkOverview`] and [`LiveTrafficSnapshot`] values into the
    /// accumulator and records interval deltas into the local traffic history store.
    pub fn sample_with_snapshots(
        &mut self,
        overview: &NetworkOverview,
        traffic: &LiveTrafficSnapshot,
    ) -> LiveTelemetrySnapshot {
        let now_ms = if overview.collected_at_unix_ms > 0 {
            overview.collected_at_unix_ms
        } else {
            current_unix_ms()
        };
        let snapshot = self.accumulator.ingest(overview, traffic, now_ms);
        let delta_rx = snapshot.session_rx_bytes.saturating_sub(self.last_session_rx);
        let delta_tx = snapshot.session_tx_bytes.saturating_sub(self.last_session_tx);
        self.last_session_rx = snapshot.session_rx_bytes;
        self.last_session_tx = snapshot.session_tx_bytes;

        if delta_rx > 0 || delta_tx > 0 || !traffic.connections.is_empty() {
            self.history.record_sample(now_ms, delta_rx, delta_tx, traffic);
        }

        self.latest = Some(snapshot.clone());
        snapshot
    }

    /// Resets HWiNFO Min/Avg/Peak counters, session totals, and history while keeping baselines.
    pub fn reset_stats(&mut self) -> LiveTelemetrySnapshot {
        let snapshot = self.accumulator.reset_stats(current_unix_ms());
        self.last_session_rx = 0;
        self.last_session_tx = 0;
        self.latest = Some(snapshot.clone());
        snapshot
    }

    /// Returns the most recently sampled or reset [`LiveTelemetrySnapshot`], if any.
    pub fn latest(&self) -> Option<LiveTelemetrySnapshot> {
        self.latest.clone()
    }

    /// Returns the 24h / 7d / 30d and per-application offline traffic history snapshot.
    pub fn traffic_history_snapshot(&self) -> TrafficHistorySnapshot {
        self.history.snapshot()
    }

    /// Clears all persisted local traffic history records.
    pub fn clear_traffic_history(&mut self) -> TrafficHistorySnapshot {
        self.history.clear()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use neteye_core::{
        ConnectionChangeKind, DaemonStatus, DeepNetworkInventory, InterfaceKind, LiveConnection,
        NetworkDiagnostics, NetworkInterfaceSummary, RiskLevel, TrafficDirection,
        TrafficRiskSummary, TransportProtocol,
    };

    use super::*;
    use crate::default_inspector;

    struct MockInspector {
        tick: AtomicUsize,
    }

    impl MockInspector {
        fn new() -> Self {
            Self {
                tick: AtomicUsize::new(0),
            }
        }
    }

    impl NetworkInspector for MockInspector {
        fn collect_overview(&self) -> NetworkOverview {
            let step = self.tick.fetch_add(1, Ordering::SeqCst) as u64;
            let ts = 1_700_000_000_000 + step * 1_000;
            NetworkOverview {
                hostname: "mock-host".to_string(),
                os_name: "Linux".to_string(),
                os_arch: "x86_64".to_string(),
                online: true,
                default_gateway: Some("192.168.1.1".to_string()),
                primary_interface: Some("eth0".to_string()),
                dns_servers: vec!["1.1.1.1".to_string()],
                interfaces: vec![NetworkInterfaceSummary {
                    name: "eth0".to_string(),
                    kind: InterfaceKind::Ethernet,
                    is_up: true,
                    is_loopback: false,
                    mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                    ipv4_addresses: vec!["192.168.1.10".to_string()],
                    ipv6_addresses: vec![],
                    mtu: Some(1500),
                    rx_bytes: 10_000 + step * 4_000,
                    tx_bytes: 5_000 + step * 1_000,
                }],
                overall_risk: RiskLevel::Safe,
                risk_reasons: vec!["clean".to_string()],
                daemon_status: DaemonStatus::Standalone,
                collected_at_unix_ms: ts,
            }
        }

        fn collect_deep_inventory(&self) -> DeepNetworkInventory {
            DeepNetworkInventory {
                interfaces: vec![],
                routes: vec![],
                arp_neighbors: vec![],
                wifi: None,
                arp_spoof_suspected: false,
                collected_at_unix_ms: 1_700_000_000_000,
            }
        }

        fn collect_live_traffic(&self) -> LiveTrafficSnapshot {
            let step = self.tick.load(Ordering::SeqCst);
            let mut connections = vec![LiveConnection {
                id: "tcp-1".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.10".to_string(),
                local_port: 50001,
                remote_address: "1.1.1.1".to_string(),
                remote_port: 443,
                remote_host: None,
                remote_org: None,
                remote_category: None,
                domain_source: None,
                pid: Some(100),
                process_name: Some("firefox".to_string()),
                process_path: Some("/usr/bin/firefox".to_string()),
                process_sha256: None,
                is_encrypted_port: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec!["clean".to_string()],
                threat_category: None,
                prompt_recommended: false,
            }];

            if step >= 2 {
                connections.push(LiveConnection {
                    id: "tcp-2".to_string(),
                    protocol: TransportProtocol::Tcp,
                    direction: TrafficDirection::Outbound,
                    state: "ESTABLISHED".to_string(),
                    local_address: "192.168.1.10".to_string(),
                    local_port: 50002,
                    remote_address: "198.51.100.42".to_string(),
                    remote_port: 8443,
                    remote_host: None,
                    remote_org: None,
                    remote_category: None,
                    domain_source: None,
                    pid: Some(200),
                    process_name: Some("curl".to_string()),
                    process_path: Some("/usr/bin/curl".to_string()),
                    process_sha256: None,
                    is_encrypted_port: true,
                    risk_level: RiskLevel::Suspicious,
                    risk_reasons: vec!["uncommon_endpoint".to_string()],
                    threat_category: None,
                    prompt_recommended: false,
                });
            }

            let safe_count = connections
                .iter()
                .filter(|c| c.risk_level == RiskLevel::Safe)
                .count();
            let suspicious_count = connections
                .iter()
                .filter(|c| c.risk_level == RiskLevel::Suspicious)
                .count();

            LiveTrafficSnapshot {
                summary: TrafficRiskSummary {
                    total_connections: connections.len(),
                    outbound_count: connections.len(),
                    inbound_count: 0,
                    listening_count: 0,
                    safe_count,
                    suspicious_count,
                    danger_count: 0,
                },
                connections,
                listening_ports: vec![],
                threat_db_entries: 25,
                collected_at_unix_ms: 1_700_000_000_000 + (step as u64) * 1_000,
            }
        }

        fn run_diagnostics(&self, _include_external_ip: bool) -> NetworkDiagnostics {
            NetworkDiagnostics {
                probes: vec![],
                external_ip: None,
                external_ip_error: None,
                dns_servers_observed: vec![],
                ran_at_unix_ms: 1_700_000_000_000,
            }
        }
    }

    #[test]
    fn telemetry_controller_samples_caches_latest_and_resets_cleanly() {
        let inspector = MockInspector::new();
        let mut controller = TelemetryController::new();
        assert!(controller.latest().is_none());

        // Baseline sample.
        let s0 = controller.sample(&inspector);
        assert_eq!(s0.current_rx_bps, 0);
        assert_eq!(s0.history.len(), 1);
        assert_eq!(controller.latest(), Some(s0));

        // Second sample produces rate delta + connection diff events.
        let s1 = controller.sample(&inspector);
        assert_eq!(s1.current_rx_bps, 4_000);
        assert_eq!(s1.current_tx_bps, 1_000);
        assert_eq!(s1.peak_rx_bps, 4_000);
        assert_eq!(s1.session_rx_bytes, 4_000);
        assert_eq!(s1.new_connection_ids, vec!["tcp-2"]);
        assert!(
            s1.recent_changes
                .iter()
                .any(|e| e.kind == ConnectionChangeKind::NewProcess)
        );
        assert_eq!(controller.latest(), Some(s1));

        // Reset clears counters & history while preserving baseline.
        let reset = controller.reset_stats();
        assert_eq!(reset.current_rx_bps, 0);
        assert_eq!(reset.peak_rx_bps, 0);
        assert_eq!(reset.session_rx_bytes, 0);
        assert!(reset.history.is_empty());
        assert_eq!(controller.latest(), Some(reset));

        // Next sample immediately produces a real rate without needing a new warmup tick.
        let s2 = controller.sample(&inspector);
        assert_eq!(s2.current_rx_bps, 4_000);
        assert_eq!(s2.current_tx_bps, 1_000);
        assert_eq!(s2.session_rx_bytes, 4_000);
        assert_eq!(s2.interfaces[0].sample_count, 1);
    }

    #[test]
    fn telemetry_controller_samples_live_host_inspector() {
        let inspector = default_inspector();
        let mut controller = TelemetryController::new();

        let snap = controller.sample(inspector.as_ref());
        assert!(snap.sampled_at_unix_ms > 0);
        assert_eq!(snap.history.len(), 1);
        assert!(!snap.interfaces.is_empty());
        assert!(controller.latest().is_some());

        let reset = controller.reset_stats();
        assert_eq!(reset.session_rx_bytes, 0);
        assert!(reset.history.is_empty());
    }
}
