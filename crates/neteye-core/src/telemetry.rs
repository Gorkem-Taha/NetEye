use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::firewall::{FirewallEnforcementMode, FirewallStateSnapshot, ManagedFirewallRule};
use crate::inventory::{DeepNetworkInventory, WifiDetails};
use crate::models::{InterfaceKind, NetworkOverview, RiskLevel};
use crate::privacy::{
    ActiveTunnelKind, DnsProtocol, DnsProviderPreset, LeakAuditReport, LeakProtectionConfig,
    PrivacyStateSnapshot, SplitTunnelMode, TorRoutingMode, evaluate_leak_audit,
};
use crate::traffic::{
    ListeningPort, LiveConnection, LiveTrafficSnapshot, TrafficRiskSummary,
};

/// Maximum number of throughput samples retained in the rolling history ring buffer.
pub const MAX_TELEMETRY_HISTORY_POINTS: usize = 60;

/// Maximum number of recent connection lifecycle events retained in the diff timeline.
pub const MAX_RECENT_CONNECTION_CHANGES: usize = 40;

/// Schema version tag embedded in exported JSON security audit reports.
pub const SECURITY_AUDIT_SCHEMA_VERSION: &str = "1.0";

/// Maximum number of flagged connections included in a security audit report.
const MAX_REPORT_FLAGGED_CONNECTIONS: usize = 25;

/// Single point in the rolling live throughput and risk history ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroughputPoint {
    pub timestamp_unix_ms: u64,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub active_connections: usize,
    pub danger_connections: usize,
}

/// HWiNFO-style per-interface throughput statistics (Current / Min / Avg / Peak + totals).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceTelemetryStats {
    pub name: String,
    pub kind: InterfaceKind,
    pub is_up: bool,
    pub current_rx_bps: u64,
    pub min_rx_bps: u64,
    pub avg_rx_bps: u64,
    pub peak_rx_bps: u64,
    pub current_tx_bps: u64,
    pub min_tx_bps: u64,
    pub avg_tx_bps: u64,
    pub peak_tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub sample_count: u64,
}

/// Lifecycle transition kind emitted by the connection diff timeline engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionChangeKind {
    Opened,
    Closed,
    NewProcess,
}

/// Single connection or process lifecycle change observed between telemetry polls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionChangeEvent {
    pub kind: ConnectionChangeKind,
    pub connection_id: String,
    pub process_name: Option<String>,
    pub remote_address: String,
    pub remote_port: u16,
    pub risk_level: RiskLevel,
    pub timestamp_unix_ms: u64,
}

/// Aggregated live bandwidth telemetry, per-interface HWiNFO stats, and connection diff timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTelemetrySnapshot {
    pub current_rx_bps: u64,
    pub current_tx_bps: u64,
    pub peak_rx_bps: u64,
    pub peak_tx_bps: u64,
    pub avg_rx_bps: u64,
    pub avg_tx_bps: u64,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub history: Vec<ThroughputPoint>,
    pub interfaces: Vec<InterfaceTelemetryStats>,
    pub recent_changes: Vec<ConnectionChangeEvent>,
    pub new_connection_ids: Vec<String>,
    pub sampled_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
struct InterfaceAccumulator {
    name: String,
    kind: InterfaceKind,
    is_up: bool,
    prev_rx_bytes: u64,
    prev_tx_bytes: u64,
    prev_timestamp_ms: u64,
    current_rx_bps: u64,
    min_rx_bps: Option<u64>,
    sum_rx_bps: u128,
    peak_rx_bps: u64,
    current_tx_bps: u64,
    min_tx_bps: Option<u64>,
    sum_tx_bps: u128,
    peak_tx_bps: u64,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
    sample_count: u64,
}

impl InterfaceAccumulator {
    fn from_baseline(
        name: String,
        kind: InterfaceKind,
        is_up: bool,
        rx_bytes: u64,
        tx_bytes: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            name,
            kind,
            is_up,
            prev_rx_bytes: rx_bytes,
            prev_tx_bytes: tx_bytes,
            prev_timestamp_ms: now_ms,
            current_rx_bps: 0,
            min_rx_bps: None,
            sum_rx_bps: 0,
            peak_rx_bps: 0,
            current_tx_bps: 0,
            min_tx_bps: None,
            sum_tx_bps: 0,
            peak_tx_bps: 0,
            total_rx_bytes: rx_bytes,
            total_tx_bytes: tx_bytes,
            sample_count: 0,
        }
    }

    /// Updates this interface with a new counter observation and returns `(delta_rx, delta_tx)`
    /// if a valid positive-elapsed rate sample was produced.
    fn update(
        &mut self,
        kind: InterfaceKind,
        is_up: bool,
        rx_bytes: u64,
        tx_bytes: u64,
        now_ms: u64,
    ) -> Option<(u64, u64)> {
        self.kind = kind;
        self.is_up = is_up;
        self.total_rx_bytes = rx_bytes;
        self.total_tx_bytes = tx_bytes;

        if now_ms < self.prev_timestamp_ms {
            // Clock moved backwards: re-anchor baseline cleanly without corrupting stats.
            self.prev_rx_bytes = rx_bytes;
            self.prev_tx_bytes = tx_bytes;
            self.prev_timestamp_ms = now_ms;
            return None;
        }

        let elapsed_ms = now_ms - self.prev_timestamp_ms;
        if elapsed_ms == 0 {
            return None;
        }

        let delta_rx = rx_bytes.saturating_sub(self.prev_rx_bytes);
        let delta_tx = tx_bytes.saturating_sub(self.prev_tx_bytes);

        self.prev_rx_bytes = rx_bytes;
        self.prev_tx_bytes = tx_bytes;
        self.prev_timestamp_ms = now_ms;

        let rx_bps = compute_bytes_per_sec(delta_rx, elapsed_ms);
        let tx_bps = compute_bytes_per_sec(delta_tx, elapsed_ms);

        self.current_rx_bps = rx_bps;
        self.current_tx_bps = tx_bps;
        self.min_rx_bps = Some(self.min_rx_bps.map_or(rx_bps, |m| m.min(rx_bps)));
        self.min_tx_bps = Some(self.min_tx_bps.map_or(tx_bps, |m| m.min(tx_bps)));
        self.peak_rx_bps = self.peak_rx_bps.max(rx_bps);
        self.peak_tx_bps = self.peak_tx_bps.max(tx_bps);
        self.sum_rx_bps = self.sum_rx_bps.saturating_add(u128::from(rx_bps));
        self.sum_tx_bps = self.sum_tx_bps.saturating_add(u128::from(tx_bps));
        self.sample_count = self.sample_count.saturating_add(1);

        Some((delta_rx, delta_tx))
    }

    fn reset_stats(&mut self) {
        self.current_rx_bps = 0;
        self.min_rx_bps = None;
        self.sum_rx_bps = 0;
        self.peak_rx_bps = 0;
        self.current_tx_bps = 0;
        self.min_tx_bps = None;
        self.sum_tx_bps = 0;
        self.peak_tx_bps = 0;
        self.sample_count = 0;
        // Intentionally preserve prev_rx_bytes, prev_tx_bytes, and prev_timestamp_ms
        // so the very next poll produces a valid delta sample without warmup delay.
    }

    fn to_stats(&self) -> InterfaceTelemetryStats {
        let avg_rx_bps = compute_average(self.sum_rx_bps, self.sample_count);
        let avg_tx_bps = compute_average(self.sum_tx_bps, self.sample_count);

        InterfaceTelemetryStats {
            name: self.name.clone(),
            kind: self.kind,
            is_up: self.is_up,
            current_rx_bps: self.current_rx_bps,
            min_rx_bps: self.min_rx_bps.unwrap_or(0),
            avg_rx_bps,
            peak_rx_bps: self.peak_rx_bps,
            current_tx_bps: self.current_tx_bps,
            min_tx_bps: self.min_tx_bps.unwrap_or(0),
            avg_tx_bps,
            peak_tx_bps: self.peak_tx_bps,
            total_rx_bytes: self.total_rx_bytes,
            total_tx_bytes: self.total_tx_bytes,
            sample_count: self.sample_count,
        }
    }
}

type ConnectionRecord = (Option<String>, String, u16, RiskLevel);

/// Platform-independent stateful telemetry engine tracking HWiNFO Min/Avg/Peak throughput,
/// a 60-point rolling sparkline ring buffer, and a 40-event connection diff timeline.
#[derive(Debug, Default)]
pub struct TelemetryAccumulator {
    prev_agg_baseline: Option<(u64, u64, u64)>,
    current_rx_bps: u64,
    current_tx_bps: u64,
    min_rx_bps: Option<u64>,
    min_tx_bps: Option<u64>,
    peak_rx_bps: u64,
    peak_tx_bps: u64,
    sum_rx_bps: u128,
    sum_tx_bps: u128,
    agg_sample_count: u64,
    session_rx_bytes: u64,
    session_tx_bytes: u64,
    interfaces: HashMap<String, InterfaceAccumulator>,
    interface_order: Vec<String>,
    history: VecDeque<ThroughputPoint>,
    has_connection_baseline: bool,
    prev_connections: HashMap<String, ConnectionRecord>,
    seen_processes: HashSet<String>,
    recent_changes: VecDeque<ConnectionChangeEvent>,
}

impl TelemetryAccumulator {
    /// Creates a fresh empty telemetry accumulator ready to establish baselines on first ingest.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the observed aggregate minimum RX bytes/sec since start or last reset.
    pub fn aggregate_min_rx_bps(&self) -> u64 {
        self.min_rx_bps.unwrap_or(0)
    }

    /// Returns the observed aggregate minimum TX bytes/sec since start or last reset.
    pub fn aggregate_min_tx_bps(&self) -> u64 {
        self.min_tx_bps.unwrap_or(0)
    }

    /// Ingests a new host [`NetworkOverview`] and [`LiveTrafficSnapshot`] at timestamp `now_ms`,
    /// updating per-interface and aggregate HWiNFO statistics, rolling history, and connection diffs.
    pub fn ingest(
        &mut self,
        overview: &NetworkOverview,
        traffic: &LiveTrafficSnapshot,
        now_ms: u64,
    ) -> LiveTelemetrySnapshot {
        let mut current_order = Vec::with_capacity(overview.interfaces.len());
        let mut non_loopback_total_rx: u64 = 0;
        let mut non_loopback_total_tx: u64 = 0;
        let mut non_loopback_delta_rx: u64 = 0;
        let mut non_loopback_delta_tx: u64 = 0;
        let mut any_non_loopback_sampled = false;

        for iface in &overview.interfaces {
            let is_non_loopback = !iface.is_loopback && iface.kind != InterfaceKind::Loopback;
            if is_non_loopback {
                non_loopback_total_rx = non_loopback_total_rx.saturating_add(iface.rx_bytes);
                non_loopback_total_tx = non_loopback_total_tx.saturating_add(iface.tx_bytes);
            }

            current_order.push(iface.name.clone());

            if let Some(acc) = self.interfaces.get_mut(&iface.name) {
                if let Some((delta_rx, delta_tx)) = acc.update(
                    iface.kind,
                    iface.is_up,
                    iface.rx_bytes,
                    iface.tx_bytes,
                    now_ms,
                ) && is_non_loopback
                {
                    non_loopback_delta_rx = non_loopback_delta_rx.saturating_add(delta_rx);
                    non_loopback_delta_tx = non_loopback_delta_tx.saturating_add(delta_tx);
                    any_non_loopback_sampled = true;
                }
            } else {
                self.interfaces.insert(
                    iface.name.clone(),
                    InterfaceAccumulator::from_baseline(
                        iface.name.clone(),
                        iface.kind,
                        iface.is_up,
                        iface.rx_bytes,
                        iface.tx_bytes,
                        now_ms,
                    ),
                );
            }
        }
        self.interface_order = current_order;

        match self.prev_agg_baseline {
            None => {
                self.prev_agg_baseline =
                    Some((non_loopback_total_rx, non_loopback_total_tx, now_ms));
                self.current_rx_bps = 0;
                self.current_tx_bps = 0;
            }
            Some((_prev_rx, _prev_tx, prev_ts)) => {
                if now_ms < prev_ts {
                    self.prev_agg_baseline =
                        Some((non_loopback_total_rx, non_loopback_total_tx, now_ms));
                    self.current_rx_bps = 0;
                    self.current_tx_bps = 0;
                } else {
                    let elapsed_ms = now_ms - prev_ts;
                    if elapsed_ms > 0 {
                        self.prev_agg_baseline =
                            Some((non_loopback_total_rx, non_loopback_total_tx, now_ms));

                        let (delta_rx, delta_tx) = if any_non_loopback_sampled {
                            (non_loopback_delta_rx, non_loopback_delta_tx)
                        } else {
                            (0, 0)
                        };

                        let rx_bps = compute_bytes_per_sec(delta_rx, elapsed_ms);
                        let tx_bps = compute_bytes_per_sec(delta_tx, elapsed_ms);

                        self.current_rx_bps = rx_bps;
                        self.current_tx_bps = tx_bps;
                        self.min_rx_bps = Some(self.min_rx_bps.map_or(rx_bps, |m| m.min(rx_bps)));
                        self.min_tx_bps = Some(self.min_tx_bps.map_or(tx_bps, |m| m.min(tx_bps)));
                        self.peak_rx_bps = self.peak_rx_bps.max(rx_bps);
                        self.peak_tx_bps = self.peak_tx_bps.max(tx_bps);
                        self.sum_rx_bps = self.sum_rx_bps.saturating_add(u128::from(rx_bps));
                        self.sum_tx_bps = self.sum_tx_bps.saturating_add(u128::from(tx_bps));
                        self.agg_sample_count = self.agg_sample_count.saturating_add(1);
                        self.session_rx_bytes = self.session_rx_bytes.saturating_add(delta_rx);
                        self.session_tx_bytes = self.session_tx_bytes.saturating_add(delta_tx);
                    }
                }
            }
        }

        let point = ThroughputPoint {
            timestamp_unix_ms: now_ms,
            rx_bytes_per_sec: self.current_rx_bps,
            tx_bytes_per_sec: self.current_tx_bps,
            active_connections: traffic.summary.total_connections,
            danger_connections: traffic.summary.danger_count,
        };
        self.history.push_back(point);
        while self.history.len() > MAX_TELEMETRY_HISTORY_POINTS {
            self.history.pop_front();
        }

        let new_connection_ids = self.diff_connections(&traffic.connections, now_ms);

        self.build_snapshot(new_connection_ids, now_ms)
    }

    /// Resets Min/Avg/Peak, session byte totals, history, and timeline events without discarding
    /// byte counter or connection baselines.
    pub fn reset_stats(&mut self, now_ms: u64) -> LiveTelemetrySnapshot {
        self.current_rx_bps = 0;
        self.current_tx_bps = 0;
        self.min_rx_bps = None;
        self.min_tx_bps = None;
        self.peak_rx_bps = 0;
        self.peak_tx_bps = 0;
        self.sum_rx_bps = 0;
        self.sum_tx_bps = 0;
        self.agg_sample_count = 0;
        self.session_rx_bytes = 0;
        self.session_tx_bytes = 0;
        self.history.clear();
        self.recent_changes.clear();

        for acc in self.interfaces.values_mut() {
            acc.reset_stats();
        }

        self.build_snapshot(Vec::new(), now_ms)
    }

    fn diff_connections(&mut self, connections: &[LiveConnection], now_ms: u64) -> Vec<String> {
        let mut current_map: HashMap<String, ConnectionRecord> =
            HashMap::with_capacity(connections.len());

        if !self.has_connection_baseline {
            for conn in connections {
                if let Some(proc_key) = normalized_process_key(conn.process_name.as_deref()) {
                    self.seen_processes.insert(proc_key);
                }
                current_map.insert(
                    conn.id.clone(),
                    (
                        conn.process_name.clone(),
                        conn.remote_address.clone(),
                        conn.remote_port,
                        conn.risk_level,
                    ),
                );
            }
            self.prev_connections = current_map;
            self.has_connection_baseline = true;
            return Vec::new();
        }

        let mut new_connection_ids = Vec::new();
        let mut tick_events = Vec::new();

        for conn in connections {
            if let Some(proc_name) = conn
                .process_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                let proc_key = proc_name.to_ascii_lowercase();
                if self.seen_processes.insert(proc_key) {
                    tick_events.push(ConnectionChangeEvent {
                        kind: ConnectionChangeKind::NewProcess,
                        connection_id: conn.id.clone(),
                        process_name: Some(proc_name.to_string()),
                        remote_address: conn.remote_address.clone(),
                        remote_port: conn.remote_port,
                        risk_level: conn.risk_level,
                        timestamp_unix_ms: now_ms,
                    });
                }
            }

            if !self.prev_connections.contains_key(&conn.id) {
                new_connection_ids.push(conn.id.clone());
                tick_events.push(ConnectionChangeEvent {
                    kind: ConnectionChangeKind::Opened,
                    connection_id: conn.id.clone(),
                    process_name: conn.process_name.clone(),
                    remote_address: conn.remote_address.clone(),
                    remote_port: conn.remote_port,
                    risk_level: conn.risk_level,
                    timestamp_unix_ms: now_ms,
                });
            }

            current_map.insert(
                conn.id.clone(),
                (
                    conn.process_name.clone(),
                    conn.remote_address.clone(),
                    conn.remote_port,
                    conn.risk_level,
                ),
            );
        }

        let mut vanished: Vec<(String, ConnectionRecord)> = self
            .prev_connections
            .iter()
            .filter(|(id, _)| !current_map.contains_key(*id))
            .map(|(id, rec)| (id.clone(), rec.clone()))
            .collect();
        vanished.sort_by(|a, b| a.0.cmp(&b.0));

        for (connection_id, (process_name, remote_address, remote_port, risk_level)) in vanished {
            tick_events.push(ConnectionChangeEvent {
                kind: ConnectionChangeKind::Closed,
                connection_id,
                process_name,
                remote_address,
                remote_port,
                risk_level,
                timestamp_unix_ms: now_ms,
            });
        }

        self.prev_connections = current_map;

        for event in tick_events.into_iter().rev() {
            self.recent_changes.push_front(event);
        }
        while self.recent_changes.len() > MAX_RECENT_CONNECTION_CHANGES {
            self.recent_changes.pop_back();
        }

        new_connection_ids
    }

    fn build_snapshot(
        &self,
        new_connection_ids: Vec<String>,
        sampled_at_unix_ms: u64,
    ) -> LiveTelemetrySnapshot {
        let interfaces = self
            .interface_order
            .iter()
            .filter_map(|name| self.interfaces.get(name).map(InterfaceAccumulator::to_stats))
            .collect();

        LiveTelemetrySnapshot {
            current_rx_bps: self.current_rx_bps,
            current_tx_bps: self.current_tx_bps,
            peak_rx_bps: self.peak_rx_bps,
            peak_tx_bps: self.peak_tx_bps,
            avg_rx_bps: compute_average(self.sum_rx_bps, self.agg_sample_count),
            avg_tx_bps: compute_average(self.sum_tx_bps, self.agg_sample_count),
            session_rx_bytes: self.session_rx_bytes,
            session_tx_bytes: self.session_tx_bytes,
            history: self.history.iter().cloned().collect(),
            interfaces,
            recent_changes: self.recent_changes.iter().cloned().collect(),
            new_connection_ids,
            sampled_at_unix_ms,
        }
    }
}

fn compute_bytes_per_sec(delta_bytes: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    let bps = (u128::from(delta_bytes) * 1_000) / u128::from(elapsed_ms);
    u64::try_from(bps).unwrap_or(u64::MAX)
}

fn compute_average(sum: u128, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let avg = sum / u128::from(count);
    u64::try_from(avg).unwrap_or(u64::MAX)
}

fn normalized_process_key(process_name: Option<&str>) -> Option<String> {
    process_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_ascii_lowercase)
}

fn risk_sort_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Danger => 0,
        RiskLevel::Suspicious => 1,
        RiskLevel::Safe => 2,
    }
}

fn risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "SAFE (Green)",
        RiskLevel::Suspicious => "SUSPICIOUS (Yellow)",
        RiskLevel::Danger => "DANGER (Red)",
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.2} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_bps(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

fn resolve_audit_report(
    overview: &NetworkOverview,
    privacy: &PrivacyStateSnapshot,
    generated_at_unix_ms: u64,
) -> LeakAuditReport {
    privacy.last_leak_audit.clone().unwrap_or_else(|| {
        evaluate_leak_audit(
            &privacy.dns,
            &privacy.leak_protection,
            &privacy.tor,
            &privacy.wireguard_profiles,
            &privacy.runtime,
            overview,
            generated_at_unix_ms,
        )
    })
}

fn collect_flagged_connections(traffic: &LiveTrafficSnapshot) -> Vec<LiveConnection> {
    let mut flagged: Vec<LiveConnection> = traffic
        .connections
        .iter()
        .filter(|conn| conn.risk_level != RiskLevel::Safe)
        .cloned()
        .collect();
    flagged.sort_by(|a, b| {
        risk_sort_rank(a.risk_level)
            .cmp(&risk_sort_rank(b.risk_level))
            .then_with(|| a.process_name.cmp(&b.process_name))
            .then_with(|| a.remote_address.cmp(&b.remote_address))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
    });
    flagged.truncate(MAX_REPORT_FLAGGED_CONNECTIONS);
    flagged
}

fn collect_exposed_ports(traffic: &LiveTrafficSnapshot) -> Vec<ListeningPort> {
    let mut exposed: Vec<ListeningPort> = traffic
        .listening_ports
        .iter()
        .filter(|port| port.is_exposed || port.risk_level != RiskLevel::Safe)
        .cloned()
        .collect();
    exposed.sort_by(|a, b| {
        risk_sort_rank(a.risk_level)
            .cmp(&risk_sort_rank(b.risk_level))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.address.cmp(&b.address))
    });
    exposed
}

/// Redacted, non-secret WireGuard summary included in exported security audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditWireGuardTunnelSummary {
    pub name: String,
    pub endpoint: String,
    pub active: bool,
    pub split_tunnel_mode: SplitTunnelMode,
    pub allowed_ips: Vec<String>,
}

/// Structured host summary section for JSON security audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditHostSummary {
    pub hostname: String,
    pub os_name: String,
    pub os_arch: String,
    pub online: bool,
    pub primary_interface: Option<String>,
    pub default_gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub overall_risk: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub interface_count: usize,
    pub route_count: usize,
    pub arp_neighbor_count: usize,
    pub arp_spoof_suspected: bool,
    pub wifi: Option<WifiDetails>,
}

/// Structured traffic and threat summary section for JSON security audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditTrafficSummary {
    pub summary: TrafficRiskSummary,
    pub threat_db_entries: usize,
    pub flagged_connections: Vec<LiveConnection>,
    pub exposed_listening_ports: Vec<ListeningPort>,
}

/// Structured firewall posture section for JSON security audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFirewallSummary {
    pub kill_switch_active: bool,
    pub interactive_mode_enabled: bool,
    pub exfiltration_threshold_kbps: u64,
    pub enforcement_mode: FirewallEnforcementMode,
    pub backend_name: String,
    pub enabled_rules_count: usize,
    pub total_rules_count: usize,
    pub pending_prompts_count: usize,
    pub trusted_processes_count: usize,
    pub rules: Vec<ManagedFirewallRule>,
}

/// Structured privacy and leak audit section (strictly secret-free) for JSON audit reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPrivacySummary {
    pub dns_enabled: bool,
    pub dns_protocol: DnsProtocol,
    pub dns_provider: DnsProviderPreset,
    pub dns_proxy_running: bool,
    pub blocked_queries_count: u64,
    pub allowed_queries_count: u64,
    pub total_blocklist_entries: usize,
    pub wireguard_tunnels: Vec<AuditWireGuardTunnelSummary>,
    pub tor_enabled: bool,
    pub tor_routing_mode: TorRoutingMode,
    pub tor_socks_reachable: bool,
    pub leak_protection: LeakProtectionConfig,
    pub leak_audit: LeakAuditReport,
}

/// Complete structured JSON security audit report (contains zero secrets or private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditReport {
    pub schema_version: String,
    pub generated_at_unix_ms: u64,
    pub host: AuditHostSummary,
    pub telemetry: LiveTelemetrySnapshot,
    pub traffic: AuditTrafficSummary,
    pub firewall: AuditFirewallSummary,
    pub privacy: AuditPrivacySummary,
}

/// Builds a comprehensive, human-readable Markdown security audit report.
///
/// Guarantees that no private keys, preshared keys, or secret credentials are ever included.
pub fn build_security_audit_markdown(
    overview: &NetworkOverview,
    inventory: &DeepNetworkInventory,
    traffic: &LiveTrafficSnapshot,
    firewall: &FirewallStateSnapshot,
    privacy: &PrivacyStateSnapshot,
    telemetry: &LiveTelemetrySnapshot,
) -> String {
    let generated_at = telemetry
        .sampled_at_unix_ms
        .max(overview.collected_at_unix_ms)
        .max(traffic.collected_at_unix_ms);
    let leak_audit = resolve_audit_report(overview, privacy, generated_at);
    let flagged = collect_flagged_connections(traffic);
    let exposed_ports = collect_exposed_ports(traffic);

    let mut md = String::with_capacity(4096);

    let _ = writeln!(md, "# NetEye Security Audit Report");
    let _ = writeln!(md);
    let _ = writeln!(md, "- **Generated At (Unix ms):** `{generated_at}`");
    let _ = writeln!(
        md,
        "- **Overall Network Posture:** {}",
        risk_label(overview.overall_risk)
    );
    let _ = writeln!(
        md,
        "- **Privacy Score:** `{}/100` ({})",
        leak_audit.privacy_score,
        risk_label(leak_audit.overall_risk)
    );
    let _ = writeln!(md);

    // 1. Host, Interface, DNS & Wi-Fi Summary
    let _ = writeln!(md, "## 1. Host, Interface, DNS & Wi-Fi Summary");
    let _ = writeln!(md);
    let _ = writeln!(md, "- **Hostname:** `{}`", overview.hostname);
    let _ = writeln!(md, "- **OS / Architecture:** `{} ({})`", overview.os_name, overview.os_arch);
    let _ = writeln!(md, "- **Online:** `{}`", overview.online);
    let _ = writeln!(
        md,
        "- **Primary Interface:** `{}`",
        overview.primary_interface.as_deref().unwrap_or("none")
    );
    let _ = writeln!(
        md,
        "- **Default Gateway:** `{}`",
        overview.default_gateway.as_deref().unwrap_or("none")
    );
    let _ = writeln!(
        md,
        "- **DNS Servers:** {}",
        if overview.dns_servers.is_empty() {
            "`none`".to_string()
        } else {
            overview
                .dns_servers
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let _ = writeln!(
        md,
        "- **Overview Risk Reasons:** {}",
        if overview.risk_reasons.is_empty() {
            "none".to_string()
        } else {
            overview.risk_reasons.join(", ")
        }
    );
    let _ = writeln!(
        md,
        "- **Routing / ARP Posture:** `{}` routes, `{}` ARP neighbors, ARP spoof suspected: `{}`",
        inventory.routes.len(),
        inventory.arp_neighbors.len(),
        inventory.arp_spoof_suspected
    );

    if let Some(wifi) = &inventory.wifi {
        let _ = writeln!(
            md,
            "- **Wi-Fi Link:** interface `{}` | SSID `{}` | security `{}` ({}) | signal `{}` dBm | channel `{}`",
            wifi.interface,
            wifi.ssid.as_deref().unwrap_or("hidden"),
            wifi.security,
            risk_label(wifi.security_risk),
            wifi.signal_dbm
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            wifi.channel
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
        );
    } else {
        let _ = writeln!(md, "- **Wi-Fi Link:** Not active / wired connection");
    }
    let _ = writeln!(md);

    // 2. Live Throughput Min/Avg/Peak Stats
    let _ = writeln!(md, "## 2. Live Throughput Telemetry (Min / Avg / Peak)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Aggregate RX:** Current `{}` | Avg `{}` | Peak `{}` | Session Total `{}`",
        format_bps(telemetry.current_rx_bps),
        format_bps(telemetry.avg_rx_bps),
        format_bps(telemetry.peak_rx_bps),
        format_bytes(telemetry.session_rx_bytes),
    );
    let _ = writeln!(
        md,
        "- **Aggregate TX:** Current `{}` | Avg `{}` | Peak `{}` | Session Total `{}`",
        format_bps(telemetry.current_tx_bps),
        format_bps(telemetry.avg_tx_bps),
        format_bps(telemetry.peak_tx_bps),
        format_bytes(telemetry.session_tx_bytes),
    );
    let _ = writeln!(
        md,
        "- **History Samples:** `{}` | **Recent Connection Changes:** `{}`",
        telemetry.history.len(),
        telemetry.recent_changes.len(),
    );
    let _ = writeln!(md);

    if !telemetry.interfaces.is_empty() {
        let _ = writeln!(
            md,
            "| Interface | Kind | Up | RX Cur / Min / Avg / Peak | TX Cur / Min / Avg / Peak | Total RX / TX | Samples |"
        );
        let _ = writeln!(md, "| --- | --- | --- | --- | --- | --- | --- |");
        for iface in &telemetry.interfaces {
            let _ = writeln!(
                md,
                "| `{}` | `{:?}` | `{}` | {} / {} / {} / {} | {} / {} / {} / {} | {} / {} | {} |",
                iface.name,
                iface.kind,
                iface.is_up,
                format_bps(iface.current_rx_bps),
                format_bps(iface.min_rx_bps),
                format_bps(iface.avg_rx_bps),
                format_bps(iface.peak_rx_bps),
                format_bps(iface.current_tx_bps),
                format_bps(iface.min_tx_bps),
                format_bps(iface.avg_tx_bps),
                format_bps(iface.peak_tx_bps),
                format_bytes(iface.total_rx_bytes),
                format_bytes(iface.total_tx_bytes),
                iface.sample_count,
            );
        }
        let _ = writeln!(md);
    }

    // 3. Active Risk Summary (Green / Yellow / Red)
    let _ = writeln!(md, "## 3. Active Risk Summary (Green / Yellow / Red)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Total Connections:** `{}` (Outbound: `{}`, Inbound: `{}`)",
        traffic.summary.total_connections,
        traffic.summary.outbound_count,
        traffic.summary.inbound_count
    );
    let _ = writeln!(md, "- **Safe (Green):** `{}`", traffic.summary.safe_count);
    let _ = writeln!(
        md,
        "- **Suspicious (Yellow):** `{}`",
        traffic.summary.suspicious_count
    );
    let _ = writeln!(md, "- **Danger (Red):** `{}`", traffic.summary.danger_count);
    let _ = writeln!(
        md,
        "- **Listening Ports:** `{}` (Threat Intel DB Entries: `{}`)",
        traffic.summary.listening_count, traffic.threat_db_entries
    );
    let _ = writeln!(md);

    // 4. Top Flagged Connections
    let _ = writeln!(md, "## 4. Top Flagged Connections");
    let _ = writeln!(md);
    if flagged.is_empty() {
        let _ = writeln!(md, "_No suspicious or dangerous connections observed._");
    } else {
        let _ = writeln!(
            md,
            "| Risk | Process | Remote Endpoint | Protocol | Direction | Category | Reasons |"
        );
        let _ = writeln!(md, "| --- | --- | --- | --- | --- | --- | --- |");
        for conn in &flagged {
            let process = conn.process_name.as_deref().unwrap_or("unknown");
            let category = conn.threat_category.as_deref().unwrap_or("-");
            let reasons = if conn.risk_reasons.is_empty() {
                "-".to_string()
            } else {
                conn.risk_reasons.join(", ")
            };
            let _ = writeln!(
                md,
                "| {} | `{}` | `{}:{}` | `{}` | `{:?}` | `{}` | {} |",
                risk_label(conn.risk_level),
                process,
                conn.remote_address,
                conn.remote_port,
                conn.protocol.as_str(),
                conn.direction,
                category,
                reasons,
            );
        }
    }
    let _ = writeln!(md);

    // 5. Exposed Listening Ports
    let _ = writeln!(md, "## 5. Exposed Listening Ports");
    let _ = writeln!(md);
    if exposed_ports.is_empty() {
        let _ = writeln!(md, "_No exposed or elevated-risk listening ports detected._");
    } else {
        let _ = writeln!(
            md,
            "| Risk | Protocol | Bind Address | Service Hint | Process | Reasons |"
        );
        let _ = writeln!(md, "| --- | --- | --- | --- | --- | --- |");
        for port in &exposed_ports {
            let service = port.service_hint.as_deref().unwrap_or("-");
            let process = port.process_name.as_deref().unwrap_or("unknown");
            let reasons = if port.risk_reasons.is_empty() {
                "-".to_string()
            } else {
                port.risk_reasons.join(", ")
            };
            let _ = writeln!(
                md,
                "| {} | `{}` | `{}:{}` | `{}` | `{}` | {} |",
                risk_label(port.risk_level),
                port.protocol.as_str(),
                port.address,
                port.port,
                service,
                process,
                reasons,
            );
        }
    }
    let _ = writeln!(md);

    // 6. Firewall Rules & Kill-Switch State
    let enabled_rules = firewall.rules.iter().filter(|rule| rule.enabled).count();
    let _ = writeln!(md, "## 6. Firewall Rules & Kill-Switch State");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Kill-Switch:** `{}`",
        if firewall.kill_switch_active {
            "ACTIVE"
        } else {
            "INACTIVE"
        }
    );
    let _ = writeln!(
        md,
        "- **Interactive Mode:** `{}` | **Enforcement:** `{:?}` (`{}`)",
        firewall.interactive_mode_enabled,
        firewall.capabilities.enforcement_mode,
        firewall.capabilities.backend_name
    );
    let _ = writeln!(
        md,
        "- **Exfiltration Alert Threshold:** `{} KB/s`",
        firewall.exfiltration_threshold_kbps
    );
    let _ = writeln!(
        md,
        "- **Rules:** `{enabled_rules}` enabled / `{}` total | **Pending Prompts:** `{}` | **Trusted Processes:** `{}`",
        firewall.rules.len(),
        firewall.pending_prompts.len(),
        firewall.trusted_processes.len()
    );
    if !firewall.rules.is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "| Enabled | Action | Target Type | Target | Note |");
        let _ = writeln!(md, "| --- | --- | --- | --- | --- |");
        for rule in &firewall.rules {
            let note = rule.note.as_deref().unwrap_or("-");
            let _ = writeln!(
                md,
                "| `{}` | `{:?}` | `{}` | `{}` | {} |",
                rule.enabled,
                rule.action,
                rule.target_type.as_str(),
                rule.target_value,
                note
            );
        }
    }
    let _ = writeln!(md);

    // 7. Privacy Score & Leak Audit Summary
    let _ = writeln!(md, "## 7. Privacy Score & Leak Audit Summary");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Privacy Score:** `{}/100` | **Overall Risk:** {} | **DNS Leak Risk:** {} | **IPv6 Leak Risk:** {}",
        leak_audit.privacy_score,
        risk_label(leak_audit.overall_risk),
        risk_label(leak_audit.dns_leak_risk),
        risk_label(leak_audit.ipv6_leak_risk),
    );
    let tunnel_label = match leak_audit.active_tunnel_kind {
        ActiveTunnelKind::Wireguard => "WireGuard",
        ActiveTunnelKind::Tor => "Tor",
        ActiveTunnelKind::None => "None",
    };
    let _ = writeln!(md, "- **Active Tunnel:** `{tunnel_label}`");
    let _ = writeln!(
        md,
        "- **DNS Shield:** enabled=`{}` | protocol=`{:?}` | provider=`{:?}` | proxy_running=`{}` | blocked=`{}` | allowed=`{}` | blocklist=`{}`",
        privacy.dns.enabled,
        privacy.dns.protocol,
        privacy.dns.provider,
        privacy.runtime.dns_proxy_running,
        privacy.blocked_queries_count,
        privacy.allowed_queries_count,
        privacy.total_blocklist_entries,
    );
    let _ = writeln!(
        md,
        "- **Leak Protection:** strict_tunnel_kill_switch=`{}` | block_plain_dns=`{}` | block_ipv6_leaks=`{}`",
        privacy.leak_protection.strict_tunnel_kill_switch,
        privacy.leak_protection.block_plain_dns,
        privacy.leak_protection.block_ipv6_leaks,
    );
    let _ = writeln!(
        md,
        "- **Tor Routing:** enabled=`{}` | mode=`{:?}` | socks_reachable=`{}`",
        privacy.tor.enabled, privacy.tor.routing_mode, privacy.runtime.tor_socks_reachable,
    );
    let _ = writeln!(
        md,
        "- **WireGuard Profiles (Redacted, Zero Keys):** `{}` configured",
        privacy.wireguard_profiles.len()
    );
    for profile in &privacy.wireguard_profiles {
        let _ = writeln!(
            md,
            "  - `{}` (endpoint `{}`, active=`{}`, split_tunnel=`{:?}`)",
            profile.name, profile.endpoint, profile.active, profile.split_tunnel_mode
        );
    }

    if !leak_audit.checks.is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "| Check | Status | Severity | Summary |");
        let _ = writeln!(md, "| --- | --- | --- | --- |");
        for check in &leak_audit.checks {
            let status = if check.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {} |",
                check.id,
                status,
                risk_label(check.severity),
                check.summary
            );
        }
    }

    md
}

/// Builds a pretty-printed JSON security audit report covering host, telemetry, traffic,
/// firewall, and privacy posture with zero secrets or private keys.
pub fn build_security_audit_json(
    overview: &NetworkOverview,
    inventory: &DeepNetworkInventory,
    traffic: &LiveTrafficSnapshot,
    firewall: &FirewallStateSnapshot,
    privacy: &PrivacyStateSnapshot,
    telemetry: &LiveTelemetrySnapshot,
) -> Result<String, String> {
    let generated_at = telemetry
        .sampled_at_unix_ms
        .max(overview.collected_at_unix_ms)
        .max(traffic.collected_at_unix_ms);
    let leak_audit = resolve_audit_report(overview, privacy, generated_at);
    let flagged_connections = collect_flagged_connections(traffic);
    let exposed_listening_ports = collect_exposed_ports(traffic);
    let enabled_rules_count = firewall.rules.iter().filter(|rule| rule.enabled).count();

    let wireguard_tunnels = privacy
        .wireguard_profiles
        .iter()
        .map(|profile| AuditWireGuardTunnelSummary {
            name: profile.name.clone(),
            endpoint: profile.endpoint.clone(),
            active: profile.active,
            split_tunnel_mode: profile.split_tunnel_mode,
            allowed_ips: profile.allowed_ips.clone(),
        })
        .collect();

    let report = SecurityAuditReport {
        schema_version: SECURITY_AUDIT_SCHEMA_VERSION.to_string(),
        generated_at_unix_ms: generated_at,
        host: AuditHostSummary {
            hostname: overview.hostname.clone(),
            os_name: overview.os_name.clone(),
            os_arch: overview.os_arch.clone(),
            online: overview.online,
            primary_interface: overview.primary_interface.clone(),
            default_gateway: overview.default_gateway.clone(),
            dns_servers: overview.dns_servers.clone(),
            overall_risk: overview.overall_risk,
            risk_reasons: overview.risk_reasons.clone(),
            interface_count: overview.interfaces.len(),
            route_count: inventory.routes.len(),
            arp_neighbor_count: inventory.arp_neighbors.len(),
            arp_spoof_suspected: inventory.arp_spoof_suspected,
            wifi: inventory.wifi.clone(),
        },
        telemetry: telemetry.clone(),
        traffic: AuditTrafficSummary {
            summary: traffic.summary.clone(),
            threat_db_entries: traffic.threat_db_entries,
            flagged_connections,
            exposed_listening_ports,
        },
        firewall: AuditFirewallSummary {
            kill_switch_active: firewall.kill_switch_active,
            interactive_mode_enabled: firewall.interactive_mode_enabled,
            exfiltration_threshold_kbps: firewall.exfiltration_threshold_kbps,
            enforcement_mode: firewall.capabilities.enforcement_mode,
            backend_name: firewall.capabilities.backend_name.clone(),
            enabled_rules_count,
            total_rules_count: firewall.rules.len(),
            pending_prompts_count: firewall.pending_prompts.len(),
            trusted_processes_count: firewall.trusted_processes.len(),
            rules: firewall.rules.clone(),
        },
        privacy: AuditPrivacySummary {
            dns_enabled: privacy.dns.enabled,
            dns_protocol: privacy.dns.protocol,
            dns_provider: privacy.dns.provider,
            dns_proxy_running: privacy.runtime.dns_proxy_running,
            blocked_queries_count: privacy.blocked_queries_count,
            allowed_queries_count: privacy.allowed_queries_count,
            total_blocklist_entries: privacy.total_blocklist_entries,
            wireguard_tunnels,
            tor_enabled: privacy.tor.enabled,
            tor_routing_mode: privacy.tor.routing_mode,
            tor_socks_reachable: privacy.runtime.tor_socks_reachable,
            leak_protection: privacy.leak_protection.clone(),
            leak_audit,
        },
    };

    serde_json::to_string_pretty(&report)
        .map_err(|error| format!("Failed to serialize security audit report: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{FirewallCapabilities, RuleTargetType};
    use crate::models::{DaemonStatus, NetworkInterfaceSummary};
    use crate::privacy::{DnsFilterSettings, PrivacyRuntimeStatus, TorConfig, WireGuardProfileSummary};
    use crate::rules::RuleAction;
    use crate::traffic::{TrafficDirection, TransportProtocol};

    fn sample_overview(eth_rx: u64, eth_tx: u64, lo_rx: u64, lo_tx: u64, ts: u64) -> NetworkOverview {
        NetworkOverview {
            hostname: "neteye-host".to_string(),
            os_name: "Linux".to_string(),
            os_arch: "x86_64".to_string(),
            online: true,
            default_gateway: Some("192.168.1.1".to_string()),
            primary_interface: Some("eth0".to_string()),
            dns_servers: vec!["127.0.0.1".to_string()],
            interfaces: vec![
                NetworkInterfaceSummary {
                    name: "eth0".to_string(),
                    kind: InterfaceKind::Ethernet,
                    is_up: true,
                    is_loopback: false,
                    mac_address: Some("aa:bb:cc:dd:ee:01".to_string()),
                    ipv4_addresses: vec!["192.168.1.50".to_string()],
                    ipv6_addresses: vec![],
                    mtu: Some(1500),
                    rx_bytes: eth_rx,
                    tx_bytes: eth_tx,
                },
                NetworkInterfaceSummary {
                    name: "lo".to_string(),
                    kind: InterfaceKind::Loopback,
                    is_up: true,
                    is_loopback: true,
                    mac_address: None,
                    ipv4_addresses: vec!["127.0.0.1".to_string()],
                    ipv6_addresses: vec!["::1".to_string()],
                    mtu: Some(65536),
                    rx_bytes: lo_rx,
                    tx_bytes: lo_tx,
                },
            ],
            overall_risk: RiskLevel::Safe,
            risk_reasons: vec!["clean".to_string()],
            daemon_status: DaemonStatus::Standalone,
            collected_at_unix_ms: ts,
        }
    }

    fn make_conn(
        id: &str,
        process_name: Option<&str>,
        remote_address: &str,
        remote_port: u16,
        risk_level: RiskLevel,
    ) -> LiveConnection {
        LiveConnection {
            id: id.to_string(),
            protocol: TransportProtocol::Tcp,
            direction: TrafficDirection::Outbound,
            state: "ESTABLISHED".to_string(),
            local_address: "192.168.1.50".to_string(),
            local_port: 50000,
            remote_address: remote_address.to_string(),
            remote_port,
            remote_host: None,
            remote_org: None,
            remote_category: None,
            domain_source: None,
            pid: Some(1000),
            process_name: process_name.map(str::to_string),
            process_path: process_name.map(|p| format!("/usr/bin/{p}")),
            process_sha256: None,
            is_encrypted_port: remote_port == 443,
            risk_level,
            risk_reasons: if risk_level == RiskLevel::Safe {
                vec!["clean".to_string()]
            } else {
                vec!["flagged_endpoint".to_string()]
            },
            threat_category: if risk_level == RiskLevel::Danger {
                Some("c2".to_string())
            } else {
                None
            },
            prompt_recommended: risk_level == RiskLevel::Danger,
        }
    }

    fn sample_traffic(connections: Vec<LiveConnection>, ts: u64) -> LiveTrafficSnapshot {
        let safe_count = connections
            .iter()
            .filter(|c| c.risk_level == RiskLevel::Safe)
            .count();
        let suspicious_count = connections
            .iter()
            .filter(|c| c.risk_level == RiskLevel::Suspicious)
            .count();
        let danger_count = connections
            .iter()
            .filter(|c| c.risk_level == RiskLevel::Danger)
            .count();
        let outbound_count = connections
            .iter()
            .filter(|c| c.direction == TrafficDirection::Outbound)
            .count();
        let inbound_count = connections
            .iter()
            .filter(|c| c.direction == TrafficDirection::Inbound)
            .count();

        LiveTrafficSnapshot {
            summary: TrafficRiskSummary {
                total_connections: connections.len(),
                outbound_count,
                inbound_count,
                listening_count: 1,
                safe_count,
                suspicious_count,
                danger_count,
            },
            connections,
            listening_ports: vec![ListeningPort {
                protocol: TransportProtocol::Tcp,
                address: "0.0.0.0".to_string(),
                port: 22,
                is_exposed: true,
                pid: Some(500),
                process_name: Some("sshd".to_string()),
                process_path: Some("/usr/sbin/sshd".to_string()),
                service_hint: Some("SSH".to_string()),
                risk_level: RiskLevel::Suspicious,
                risk_reasons: vec!["exposed_network_port".to_string()],
            }],
            threat_db_entries: 42,
            collected_at_unix_ms: ts,
        }
    }

    #[test]
    fn accumulator_computes_rate_deltas_hwinfo_min_avg_peak_and_reset_preserves_baseline() {
        let mut acc = TelemetryAccumulator::new();

        // Tick 0 (baseline): rates stay 0, loopback excluded from aggregate.
        let s0 = acc.ingest(
            &sample_overview(10_000, 5_000, 99_000, 99_000, 1_000),
            &sample_traffic(vec![], 1_000),
            1_000,
        );
        assert_eq!(s0.current_rx_bps, 0);
        assert_eq!(s0.current_tx_bps, 0);
        assert_eq!(s0.session_rx_bytes, 0);
        assert_eq!(s0.history.len(), 1);
        assert_eq!(s0.interfaces[0].name, "eth0");
        assert_eq!(s0.interfaces[0].sample_count, 0);
        assert_eq!(s0.interfaces[0].total_rx_bytes, 10_000);

        // Tick 1 (+1s): eth0 +2000 RX, +1000 TX; lo +50_000 RX (must NOT affect aggregate).
        let s1 = acc.ingest(
            &sample_overview(12_000, 6_000, 149_000, 99_000, 2_000),
            &sample_traffic(vec![], 2_000),
            2_000,
        );
        assert_eq!(s1.current_rx_bps, 2_000);
        assert_eq!(s1.current_tx_bps, 1_000);
        assert_eq!(s1.avg_rx_bps, 2_000);
        assert_eq!(s1.peak_rx_bps, 2_000);
        assert_eq!(s1.session_rx_bytes, 2_000);
        assert_eq!(s1.session_tx_bytes, 1_000);
        assert_eq!(acc.aggregate_min_rx_bps(), 2_000);
        assert_eq!(s1.interfaces[0].min_rx_bps, 2_000);
        assert_eq!(s1.interfaces[0].avg_rx_bps, 2_000);
        assert_eq!(s1.interfaces[0].peak_rx_bps, 2_000);
        assert_eq!(s1.interfaces[0].sample_count, 1);
        // Loopback still tracks its own per-interface telemetry cleanly.
        assert_eq!(s1.interfaces[1].name, "lo");
        assert_eq!(s1.interfaces[1].current_rx_bps, 50_000);

        // Tick 2 (+2s): eth0 +12000 RX (6000 B/s), +4000 TX (2000 B/s).
        let s2 = acc.ingest(
            &sample_overview(24_000, 10_000, 149_000, 99_000, 4_000),
            &sample_traffic(vec![], 4_000),
            4_000,
        );
        assert_eq!(s2.current_rx_bps, 6_000);
        assert_eq!(s2.current_tx_bps, 2_000);
        assert_eq!(s2.avg_rx_bps, 4_000); // (2000 + 6000) / 2
        assert_eq!(s2.avg_tx_bps, 1_500); // (1000 + 2000) / 2
        assert_eq!(s2.peak_rx_bps, 6_000);
        assert_eq!(s2.peak_tx_bps, 2_000);
        assert_eq!(s2.session_rx_bytes, 14_000);
        assert_eq!(s2.session_tx_bytes, 5_000);
        assert_eq!(s2.interfaces[0].min_rx_bps, 2_000);
        assert_eq!(s2.interfaces[0].avg_rx_bps, 4_000);
        assert_eq!(s2.interfaces[0].peak_rx_bps, 6_000);
        assert_eq!(s2.interfaces[0].sample_count, 2);

        // Reset clears Min/Avg/Peak/Session/History cleanly without losing baseline.
        let reset = acc.reset_stats(4_500);
        assert_eq!(reset.current_rx_bps, 0);
        assert_eq!(reset.peak_rx_bps, 0);
        assert_eq!(reset.avg_rx_bps, 0);
        assert_eq!(reset.session_rx_bytes, 0);
        assert_eq!(reset.session_tx_bytes, 0);
        assert!(reset.history.is_empty());
        assert_eq!(reset.interfaces[0].min_rx_bps, 0);
        assert_eq!(reset.interfaces[0].avg_rx_bps, 0);
        assert_eq!(reset.interfaces[0].peak_rx_bps, 0);
        assert_eq!(reset.interfaces[0].sample_count, 0);
        assert_eq!(reset.sampled_at_unix_ms, 4_500);

        // Next sample (+1s from preserved t=4000 baseline): immediately yields real rate!
        let s3 = acc.ingest(
            &sample_overview(27_000, 10_500, 149_000, 99_000, 5_000),
            &sample_traffic(vec![], 5_000),
            5_000,
        );
        assert_eq!(s3.current_rx_bps, 3_000);
        assert_eq!(s3.current_tx_bps, 500);
        assert_eq!(s3.avg_rx_bps, 3_000);
        assert_eq!(s3.peak_rx_bps, 3_000);
        assert_eq!(s3.session_rx_bytes, 3_000);
        assert_eq!(s3.session_tx_bytes, 500);
        assert_eq!(s3.interfaces[0].min_rx_bps, 3_000);
        assert_eq!(s3.interfaces[0].sample_count, 1);
    }

    #[test]
    fn history_ring_buffer_caps_at_sixty_points() {
        let mut acc = TelemetryAccumulator::new();
        let mut last = None;

        for step in 0..75_u64 {
            let ts = 10_000 + step * 1_000;
            let snap = acc.ingest(
                &sample_overview(step * 1_000, step * 500, 0, 0, ts),
                &sample_traffic(vec![], ts),
                ts,
            );
            last = Some(snap);
        }

        let snap = last.expect("snapshot produced");
        assert_eq!(snap.history.len(), MAX_TELEMETRY_HISTORY_POINTS);
        assert_eq!(snap.history.first().unwrap().timestamp_unix_ms, 10_000 + 15 * 1_000);
        assert_eq!(snap.history.last().unwrap().timestamp_unix_ms, 10_000 + 74 * 1_000);
    }

    #[test]
    fn connection_diff_timeline_emits_opened_closed_new_process_and_caps_at_forty() {
        let mut acc = TelemetryAccumulator::new();

        // Baseline: firefox already running. No diff events emitted on initial baseline.
        let c1 = make_conn("c-1", Some("firefox"), "1.1.1.1", 443, RiskLevel::Safe);
        let b = acc.ingest(
            &sample_overview(0, 0, 0, 0, 1_000),
            &sample_traffic(vec![c1.clone()], 1_000),
            1_000,
        );
        assert!(b.new_connection_ids.is_empty());
        assert!(b.recent_changes.is_empty());

        // Tick 2: c-1 closed, curl opens c-2 (NewProcess + Opened), firefox opens c-3 (Opened only).
        let c2 = make_conn("c-2", Some("curl"), "198.51.100.9", 4444, RiskLevel::Danger);
        let c3 = make_conn("c-3", Some("firefox"), "8.8.8.8", 443, RiskLevel::Safe);
        let s2 = acc.ingest(
            &sample_overview(1_000, 500, 0, 0, 2_000),
            &sample_traffic(vec![c2.clone(), c3.clone()], 2_000),
            2_000,
        );
        assert_eq!(s2.new_connection_ids, vec!["c-2", "c-3"]);
        assert_eq!(s2.recent_changes.len(), 4);
        assert_eq!(s2.recent_changes[0].kind, ConnectionChangeKind::NewProcess);
        assert_eq!(s2.recent_changes[0].process_name.as_deref(), Some("curl"));
        assert_eq!(s2.recent_changes[1].kind, ConnectionChangeKind::Opened);
        assert_eq!(s2.recent_changes[1].connection_id, "c-2");
        assert_eq!(s2.recent_changes[2].kind, ConnectionChangeKind::Opened);
        assert_eq!(s2.recent_changes[2].connection_id, "c-3");
        assert_eq!(s2.recent_changes[3].kind, ConnectionChangeKind::Closed);
        assert_eq!(s2.recent_changes[3].connection_id, "c-1");

        // Burst 50 more unique connections to verify 40-event cap (newest retained).
        for idx in 0..50_u64 {
            let ts = 3_000 + idx * 1_000;
            let conn = make_conn(
                &format!("burst-{idx}"),
                Some("firefox"),
                "203.0.113.5",
                443,
                RiskLevel::Safe,
            );
            let snap = acc.ingest(
                &sample_overview(2_000 + idx * 100, 500, 0, 0, ts),
                &sample_traffic(vec![conn], ts),
                ts,
            );
            assert!(snap.recent_changes.len() <= MAX_RECENT_CONNECTION_CHANGES);
            if idx == 49 {
                assert_eq!(snap.recent_changes.len(), MAX_RECENT_CONNECTION_CHANGES);
                assert_eq!(snap.recent_changes[0].connection_id, "burst-49");
                assert_eq!(snap.recent_changes[0].kind, ConnectionChangeKind::Opened);
            }
        }
    }

    #[test]
    fn serializes_telemetry_types_with_exact_camel_case_and_snake_case_contract() {
        let snap = LiveTelemetrySnapshot {
            current_rx_bps: 1024,
            current_tx_bps: 512,
            peak_rx_bps: 4096,
            peak_tx_bps: 2048,
            avg_rx_bps: 2000,
            avg_tx_bps: 1000,
            session_rx_bytes: 10_000,
            session_tx_bytes: 5_000,
            history: vec![ThroughputPoint {
                timestamp_unix_ms: 1_700_000_000_000,
                rx_bytes_per_sec: 1024,
                tx_bytes_per_sec: 512,
                active_connections: 7,
                danger_connections: 1,
            }],
            interfaces: vec![InterfaceTelemetryStats {
                name: "eth0".to_string(),
                kind: InterfaceKind::Ethernet,
                is_up: true,
                current_rx_bps: 1024,
                min_rx_bps: 500,
                avg_rx_bps: 800,
                peak_rx_bps: 4096,
                current_tx_bps: 512,
                min_tx_bps: 256,
                avg_tx_bps: 400,
                peak_tx_bps: 2048,
                total_rx_bytes: 99_000,
                total_tx_bytes: 44_000,
                sample_count: 5,
            }],
            recent_changes: vec![
                ConnectionChangeEvent {
                    kind: ConnectionChangeKind::NewProcess,
                    connection_id: "c-9".to_string(),
                    process_name: Some("curl".to_string()),
                    remote_address: "198.51.100.1".to_string(),
                    remote_port: 443,
                    risk_level: RiskLevel::Suspicious,
                    timestamp_unix_ms: 1_700_000_000_000,
                },
                ConnectionChangeEvent {
                    kind: ConnectionChangeKind::Opened,
                    connection_id: "c-9".to_string(),
                    process_name: Some("curl".to_string()),
                    remote_address: "198.51.100.1".to_string(),
                    remote_port: 443,
                    risk_level: RiskLevel::Suspicious,
                    timestamp_unix_ms: 1_700_000_000_000,
                },
                ConnectionChangeEvent {
                    kind: ConnectionChangeKind::Closed,
                    connection_id: "c-1".to_string(),
                    process_name: None,
                    remote_address: "1.1.1.1".to_string(),
                    remote_port: 443,
                    risk_level: RiskLevel::Safe,
                    timestamp_unix_ms: 1_700_000_000_000,
                },
            ],
            new_connection_ids: vec!["c-9".to_string()],
            sampled_at_unix_ms: 1_700_000_000_000,
        };

        let val = serde_json::to_value(&snap).expect("serialize LiveTelemetrySnapshot");
        assert_eq!(val["currentRxBps"], 1024);
        assert_eq!(val["currentTxBps"], 512);
        assert_eq!(val["peakRxBps"], 4096);
        assert_eq!(val["peakTxBps"], 2048);
        assert_eq!(val["avgRxBps"], 2000);
        assert_eq!(val["avgTxBps"], 1000);
        assert_eq!(val["sessionRxBytes"], 10_000);
        assert_eq!(val["sessionTxBytes"], 5_000);
        assert_eq!(val["sampledAtUnixMs"], 1_700_000_000_000_u64);
        assert_eq!(val["newConnectionIds"][0], "c-9");

        let pt = &val["history"][0];
        assert_eq!(pt["timestampUnixMs"], 1_700_000_000_000_u64);
        assert_eq!(pt["rxBytesPerSec"], 1024);
        assert_eq!(pt["txBytesPerSec"], 512);
        assert_eq!(pt["activeConnections"], 7);
        assert_eq!(pt["dangerConnections"], 1);

        let iface = &val["interfaces"][0];
        assert_eq!(iface["isUp"], true);
        assert_eq!(iface["currentRxBps"], 1024);
        assert_eq!(iface["minRxBps"], 500);
        assert_eq!(iface["avgRxBps"], 800);
        assert_eq!(iface["peakRxBps"], 4096);
        assert_eq!(iface["totalRxBytes"], 99_000);
        assert_eq!(iface["sampleCount"], 5);

        assert_eq!(val["recentChanges"][0]["kind"], "new_process");
        assert_eq!(val["recentChanges"][1]["kind"], "opened");
        assert_eq!(val["recentChanges"][2]["kind"], "closed");
        assert_eq!(val["recentChanges"][0]["connectionId"], "c-9");
        assert_eq!(val["recentChanges"][0]["remoteAddress"], "198.51.100.1");
        assert_eq!(val["recentChanges"][0]["remotePort"], 443);
        assert_eq!(val["recentChanges"][0]["riskLevel"], "suspicious");

        let round_trip: LiveTelemetrySnapshot =
            serde_json::from_value(val).expect("deserialize LiveTelemetrySnapshot");
        assert_eq!(round_trip, snap);
    }

    #[test]
    fn builds_markdown_and_json_security_audit_reports_without_secrets() {
        let overview = sample_overview(50_000, 25_000, 1_000, 1_000, 1_700_000_002_000);
        let inventory = DeepNetworkInventory {
            interfaces: vec![],
            routes: vec![],
            arp_neighbors: vec![],
            wifi: Some(WifiDetails {
                interface: "wlan0".to_string(),
                ssid: Some("OfficeWiFi".to_string()),
                bssid: Some("11:22:33:44:55:66".to_string()),
                frequency_mhz: Some(5180),
                channel: Some(36),
                signal_dbm: Some(-48),
                link_quality_percent: Some(86),
                security: "WPA3".to_string(),
                security_risk: RiskLevel::Safe,
            }),
            arp_spoof_suspected: false,
            collected_at_unix_ms: 1_700_000_002_000,
        };
        let traffic = sample_traffic(
            vec![
                make_conn("c-danger", Some("miner"), "198.51.100.99", 4444, RiskLevel::Danger),
                make_conn("c-safe", Some("firefox"), "1.1.1.1", 443, RiskLevel::Safe),
            ],
            1_700_000_002_000,
        );
        let firewall = FirewallStateSnapshot {
            kill_switch_active: true,
            interactive_mode_enabled: true,
            exfiltration_threshold_kbps: 2048,
            rules: vec![ManagedFirewallRule {
                id: "rule-1".to_string(),
                target_type: RuleTargetType::Ip,
                target_value: "198.51.100.99".to_string(),
                action: RuleAction::Block,
                enabled: true,
                note: Some("Block C2".to_string()),
                created_at_unix_ms: 1_700_000_000_000,
            }],
            enforcement_details: vec![],
            trusted_processes: vec![],
            pending_prompts: vec![],
            recent_events: vec![],
            capabilities: FirewallCapabilities {
                backend_name: "nftables".to_string(),
                has_privilege: false,
                backend_tool_available: true,
                enforcement_mode: FirewallEnforcementMode::DryRun,
                elevation_hint: "Run as root".to_string(),
            },
            nftables_preview: "table inet neteye {}".to_string(),
            last_synced_at_unix_ms: Some(1_700_000_001_000),
        };
        let privacy = PrivacyStateSnapshot {
            dns: DnsFilterSettings::default(),
            blocked_queries_count: 18,
            allowed_queries_count: 240,
            total_blocklist_entries: 64,
            recent_dns_queries: vec![],
            wireguard_profiles: vec![WireGuardProfileSummary {
                id: "wg-1".to_string(),
                name: "Frankfurt WG".to_string(),
                interface_addresses: vec!["10.90.0.2/32".to_string()],
                dns_servers: vec!["1.1.1.1".to_string()],
                mtu: Some(1420),
                endpoint: "198.51.100.77:51820".to_string(),
                peer_public_key_preview: "abcd...1234".to_string(),
                allowed_ips: vec!["0.0.0.0/0".to_string()],
                persistent_keepalive: Some(25),
                has_preshared_key: true,
                active: true,
                split_tunnel_mode: SplitTunnelMode::AllTraffic,
                split_tunnel_apps: vec![],
                imported_at_unix_ms: 1_700_000_000_000,
            }],
            tor: TorConfig::default(),
            leak_protection: LeakProtectionConfig::default(),
            runtime: PrivacyRuntimeStatus {
                dns_proxy_running: true,
                dns_proxy_address: Some("127.0.0.1:5354".to_string()),
                upstream_transport: "DoH (TLS)".to_string(),
                dns_cache_entries: 0,
                active_wireguard_profile_id: Some("wg-1".to_string()),
                wireguard_backend: "wg-quick".to_string(),
                wireguard_tool_available: true,
                wireguard_quick_available: true,
                wireguard_command_preview: None,
                tor_socks_reachable: false,
                tor_backend: "tor".to_string(),
                enforcement_mode: FirewallEnforcementMode::DryRun,
                elevation_hint: "Run as root".to_string(),
            },
            privacy_nftables_preview: "table inet neteye_privacy {}".to_string(),
            last_leak_audit: None,
            system_dns: None,
            blocklist_feeds: vec![],
        };

        let mut acc = TelemetryAccumulator::new();
        acc.ingest(
            &sample_overview(40_000, 20_000, 1_000, 1_000, 1_700_000_001_000),
            &traffic,
            1_700_000_001_000,
        );
        let telemetry = acc.ingest(&overview, &traffic, 1_700_000_002_000);

        let md = build_security_audit_markdown(
            &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
        );
        assert!(md.contains("# NetEye Security Audit Report"));
        assert!(md.contains("neteye-host"));
        assert!(md.contains("OfficeWiFi"));
        assert!(md.contains("Live Throughput Telemetry"));
        assert!(md.contains("Active Risk Summary"));
        assert!(md.contains("198.51.100.99:4444"));
        assert!(md.contains("0.0.0.0:22"));
        assert!(md.contains("ACTIVE"));
        assert!(md.contains("Frankfurt WG"));
        assert!(md.contains("Privacy Score"));
        assert!(!md.contains("PrivateKey"));
        assert!(!md.contains("PresharedKey"));
        assert!(!md.contains("abcd...1234"));

        let json_str = build_security_audit_json(
            &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
        )
        .expect("build json report");
        assert!(!json_str.contains("PrivateKey"));
        assert!(!json_str.contains("PresharedKey"));
        assert!(!json_str.contains("abcd...1234"));

        let parsed: SecurityAuditReport =
            serde_json::from_str(&json_str).expect("parse SecurityAuditReport");
        assert_eq!(parsed.schema_version, SECURITY_AUDIT_SCHEMA_VERSION);
        assert_eq!(parsed.host.hostname, "neteye-host");
        assert_eq!(parsed.traffic.flagged_connections.len(), 1);
        assert_eq!(parsed.traffic.flagged_connections[0].id, "c-danger");
        assert_eq!(parsed.traffic.exposed_listening_ports.len(), 1);
        assert!(parsed.firewall.kill_switch_active);
        assert_eq!(parsed.privacy.wireguard_tunnels.len(), 1);
        assert_eq!(parsed.privacy.wireguard_tunnels[0].name, "Frankfurt WG");
        assert_eq!(parsed.privacy.leak_audit.checks.len(), 6);
    }
}
