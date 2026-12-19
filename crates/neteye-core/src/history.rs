use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::models::RiskLevel;
use crate::traffic::LiveTrafficSnapshot;

/// Milliseconds in one hour.
pub const MS_PER_HOUR: u64 = 3_600_000;
/// Retention window in hours (30 days = 720 hours).
pub const MAX_HISTORY_HOURS: usize = 720;
/// Maximum number of distinct application records retained in local history.
pub const MAX_TRACKED_APPS: usize = 128;
/// Maximum unique endpoints tracked per application for memory/storage safety.
const MAX_ENDPOINTS_PER_APP: usize = 64;

/// Aggregated bandwidth and connection counts for a single clock hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyTrafficBucket {
    pub hour_start_unix_ms: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub peak_connections: usize,
    pub danger_events: usize,
}

/// Summary of an application's observed network usage across local history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTrafficHistoryRecord {
    pub process_name: String,
    pub estimated_rx_bytes: u64,
    pub estimated_tx_bytes: u64,
    pub connection_samples: u64,
    pub unique_endpoints: usize,
    pub first_seen_unix_ms: u64,
    pub last_seen_unix_ms: u64,
    pub highest_risk: RiskLevel,
}

/// Complete local offline traffic history snapshot returned to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistorySnapshot {
    pub total_rx_bytes_24h: u64,
    pub total_tx_bytes_24h: u64,
    pub total_rx_bytes_7d: u64,
    pub total_tx_bytes_7d: u64,
    pub total_rx_bytes_30d: u64,
    pub total_tx_bytes_30d: u64,
    pub hourly_buckets: Vec<HourlyTrafficBucket>,
    pub top_apps: Vec<AppTrafficHistoryRecord>,
    pub recorded_buckets_count: usize,
    pub storage_enabled: bool,
    pub updated_at_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedAppRecord {
    process_name: String,
    estimated_rx_bytes: u64,
    estimated_tx_bytes: u64,
    connection_samples: u64,
    #[serde(default)]
    endpoints: Vec<String>,
    first_seen_unix_ms: u64,
    last_seen_unix_ms: u64,
    highest_risk: RiskLevel,
}

/// Pure, platform-agnostic offline 30-day & per-application traffic history accumulator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistoryEngine {
    buckets: BTreeMap<u64, HourlyTrafficBucket>,
    apps: HashMap<String, PersistedAppRecord>,
    updated_at_unix_ms: u64,
}

impl TrafficHistoryEngine {
    /// Creates an empty history engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a single telemetry delta (`delta_rx_bytes`, `delta_tx_bytes`) together with the
    /// live active connections observed during that interval.
    pub fn record_sample(
        &mut self,
        timestamp_unix_ms: u64,
        delta_rx_bytes: u64,
        delta_tx_bytes: u64,
        traffic: &LiveTrafficSnapshot,
    ) {
        let hour_start = timestamp_unix_ms - (timestamp_unix_ms % MS_PER_HOUR);
        let bucket = self
            .buckets
            .entry(hour_start)
            .or_insert_with(|| HourlyTrafficBucket {
                hour_start_unix_ms: hour_start,
                rx_bytes: 0,
                tx_bytes: 0,
                peak_connections: 0,
                danger_events: 0,
            });
        bucket.rx_bytes = bucket.rx_bytes.saturating_add(delta_rx_bytes);
        bucket.tx_bytes = bucket.tx_bytes.saturating_add(delta_tx_bytes);
        bucket.peak_connections = bucket.peak_connections.max(traffic.connections.len());
        if traffic.summary.danger_count > 0 {
            bucket.danger_events = bucket.danger_events.saturating_add(1);
        }

        // Prune buckets older than 30 days.
        let cutoff_30d = hour_start.saturating_sub((MAX_HISTORY_HOURS as u64) * MS_PER_HOUR);
        self.buckets.retain(|&ts, _| ts >= cutoff_30d);

        // Count active connections per named process to apportion interval bytes proportionally.
        let mut proc_counts: HashMap<String, (usize, RiskLevel, HashSet<String>)> = HashMap::new();
        let mut total_attributed_conns: usize = 0;

        for conn in &traffic.connections {
            let Some(raw_name) = conn.process_name.as_deref() else {
                continue;
            };
            let name = raw_name.trim();
            if name.is_empty() {
                continue;
            }
            let key = name.to_ascii_lowercase();
            let entry = proc_counts
                .entry(key)
                .or_insert_with(|| (0, RiskLevel::Safe, HashSet::new()));
            entry.0 += 1;
            entry.1 = worse_risk(entry.1, conn.risk_level);
            let endpoint = conn
                .remote_host
                .clone()
                .unwrap_or_else(|| conn.remote_address.clone());
            entry.2.insert(endpoint);
            total_attributed_conns += 1;
        }

        for (key, (conn_count, risk, endpoints)) in proc_counts {
            let share_rx = if total_attributed_conns > 0 {
                ((delta_rx_bytes as u128) * (conn_count as u128) / (total_attributed_conns as u128))
                    as u64
            } else {
                0
            };
            let share_tx = if total_attributed_conns > 0 {
                ((delta_tx_bytes as u128) * (conn_count as u128) / (total_attributed_conns as u128))
                    as u64
            } else {
                0
            };

            let display_name = traffic
                .connections
                .iter()
                .find_map(|c| {
                    c.process_name
                        .as_deref()
                        .filter(|n| n.trim().eq_ignore_ascii_case(&key))
                        .map(|n| n.trim().to_string())
                })
                .unwrap_or_else(|| key.clone());

            let record = self
                .apps
                .entry(key)
                .or_insert_with(|| PersistedAppRecord {
                    process_name: display_name,
                    estimated_rx_bytes: 0,
                    estimated_tx_bytes: 0,
                    connection_samples: 0,
                    endpoints: Vec::new(),
                    first_seen_unix_ms: timestamp_unix_ms,
                    last_seen_unix_ms: timestamp_unix_ms,
                    highest_risk: RiskLevel::Safe,
                });

            record.estimated_rx_bytes = record.estimated_rx_bytes.saturating_add(share_rx);
            record.estimated_tx_bytes = record.estimated_tx_bytes.saturating_add(share_tx);
            record.connection_samples = record
                .connection_samples
                .saturating_add(conn_count as u64);
            record.last_seen_unix_ms = record.last_seen_unix_ms.max(timestamp_unix_ms);
            record.highest_risk = worse_risk(record.highest_risk, risk);

            for ep in endpoints {
                if record.endpoints.len() >= MAX_ENDPOINTS_PER_APP {
                    break;
                }
                if !record.endpoints.contains(&ep) {
                    record.endpoints.push(ep);
                }
            }
        }

        // Cap total tracked apps by evicting the oldest least-active entries.
        if self.apps.len() > MAX_TRACKED_APPS {
            let mut keys_by_recency: Vec<(String, u64)> = self
                .apps
                .iter()
                .map(|(k, v)| (k.clone(), v.last_seen_unix_ms))
                .collect();
            keys_by_recency.sort_by_key(|(_, ts)| *ts);
            let remove_count = self.apps.len().saturating_sub(MAX_TRACKED_APPS);
            for (old_key, _) in keys_by_recency.into_iter().take(remove_count) {
                self.apps.remove(&old_key);
            }
        }

        self.updated_at_unix_ms = timestamp_unix_ms;
    }

    /// Clears all stored hourly buckets and per-application history records.
    pub fn clear(&mut self, now_unix_ms: u64) {
        self.buckets.clear();
        self.apps.clear();
        self.updated_at_unix_ms = now_unix_ms;
    }

    /// Builds a [`TrafficHistorySnapshot`] summarizing 24h / 7d / 30d totals, the last 24
    /// hourly buckets, and the top 30 bandwidth-consuming applications.
    pub fn snapshot(&self, now_unix_ms: u64, storage_enabled: bool) -> TrafficHistorySnapshot {
        let current_hour = now_unix_ms - (now_unix_ms % MS_PER_HOUR);
        let cutoff_24h = current_hour.saturating_sub(23 * MS_PER_HOUR);
        let cutoff_7d = current_hour.saturating_sub((7 * 24 - 1) * MS_PER_HOUR);
        let cutoff_30d = current_hour.saturating_sub((30 * 24 - 1) * MS_PER_HOUR);

        let mut total_rx_24h = 0u64;
        let mut total_tx_24h = 0u64;
        let mut total_rx_7d = 0u64;
        let mut total_tx_7d = 0u64;
        let mut total_rx_30d = 0u64;
        let mut total_tx_30d = 0u64;

        for (&ts, bucket) in &self.buckets {
            if ts >= cutoff_30d {
                total_rx_30d = total_rx_30d.saturating_add(bucket.rx_bytes);
                total_tx_30d = total_tx_30d.saturating_add(bucket.tx_bytes);
            }
            if ts >= cutoff_7d {
                total_rx_7d = total_rx_7d.saturating_add(bucket.rx_bytes);
                total_tx_7d = total_tx_7d.saturating_add(bucket.tx_bytes);
            }
            if ts >= cutoff_24h {
                total_rx_24h = total_rx_24h.saturating_add(bucket.rx_bytes);
                total_tx_24h = total_tx_24h.saturating_add(bucket.tx_bytes);
            }
        }

        // Produce a contiguous 24-hour window ending at `current_hour` for clean charting.
        let mut hourly_buckets = Vec::with_capacity(24);
        for offset in 0..24u64 {
            let hour_ts = cutoff_24h.saturating_add(offset * MS_PER_HOUR);
            if let Some(existing) = self.buckets.get(&hour_ts) {
                hourly_buckets.push(existing.clone());
            } else {
                hourly_buckets.push(HourlyTrafficBucket {
                    hour_start_unix_ms: hour_ts,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    peak_connections: 0,
                    danger_events: 0,
                });
            }
        }

        let mut top_apps: Vec<AppTrafficHistoryRecord> = self
            .apps
            .values()
            .map(|r| AppTrafficHistoryRecord {
                process_name: r.process_name.clone(),
                estimated_rx_bytes: r.estimated_rx_bytes,
                estimated_tx_bytes: r.estimated_tx_bytes,
                connection_samples: r.connection_samples,
                unique_endpoints: r.endpoints.len(),
                first_seen_unix_ms: r.first_seen_unix_ms,
                last_seen_unix_ms: r.last_seen_unix_ms,
                highest_risk: r.highest_risk,
            })
            .collect();

        top_apps.sort_by(|a, b| {
            let total_b = b.estimated_rx_bytes.saturating_add(b.estimated_tx_bytes);
            let total_a = a.estimated_rx_bytes.saturating_add(a.estimated_tx_bytes);
            total_b
                .cmp(&total_a)
                .then_with(|| b.connection_samples.cmp(&a.connection_samples))
                .then_with(|| a.process_name.cmp(&b.process_name))
        });
        top_apps.truncate(30);

        TrafficHistorySnapshot {
            total_rx_bytes_24h: total_rx_24h,
            total_tx_bytes_24h: total_tx_24h,
            total_rx_bytes_7d: total_rx_7d,
            total_tx_bytes_7d: total_tx_7d,
            total_rx_bytes_30d: total_rx_30d,
            total_tx_bytes_30d: total_tx_30d,
            hourly_buckets,
            top_apps,
            recorded_buckets_count: self.buckets.len(),
            storage_enabled,
            updated_at_unix_ms: self.updated_at_unix_ms.max(now_unix_ms),
        }
    }
}

fn worse_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel {
    match (a, b) {
        (RiskLevel::Danger, _) | (_, RiskLevel::Danger) => RiskLevel::Danger,
        (RiskLevel::Suspicious, _) | (_, RiskLevel::Suspicious) => RiskLevel::Suspicious,
        _ => RiskLevel::Safe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{LiveConnection, TrafficDirection, TrafficRiskSummary, TransportProtocol};

    fn make_traffic(proc_a: &str, proc_b: &str) -> LiveTrafficSnapshot {
        let connections = vec![
            LiveConnection {
                id: "c1".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.10".to_string(),
                local_port: 50000,
                remote_address: "140.82.121.6".to_string(),
                remote_port: 443,
                remote_host: Some("github.com".to_string()),
                remote_org: Some("GitHub".to_string()),
                remote_category: Some("Developer".to_string()),
                domain_source: Some("dns_cache".to_string()),
                pid: Some(100),
                process_name: Some(proc_a.to_string()),
                process_path: None,
                process_sha256: None,
                is_encrypted_port: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec![],
                threat_category: None,
                prompt_recommended: false,
            },
            LiveConnection {
                id: "c2".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.10".to_string(),
                local_port: 50001,
                remote_address: "1.1.1.1".to_string(),
                remote_port: 443,
                remote_host: Some("one.one.one.one".to_string()),
                remote_org: Some("Cloudflare DNS".to_string()),
                remote_category: Some("DNS / Privacy".to_string()),
                domain_source: Some("dns_cache".to_string()),
                pid: Some(100),
                process_name: Some(proc_a.to_string()),
                process_path: None,
                process_sha256: None,
                is_encrypted_port: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec![],
                threat_category: None,
                prompt_recommended: false,
            },
            LiveConnection {
                id: "c3".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.10".to_string(),
                local_port: 50002,
                remote_address: "198.51.100.66".to_string(),
                remote_port: 4444,
                remote_host: None,
                remote_org: None,
                remote_category: None,
                domain_source: None,
                pid: Some(200),
                process_name: Some(proc_b.to_string()),
                process_path: None,
                process_sha256: None,
                is_encrypted_port: false,
                risk_level: RiskLevel::Danger,
                risk_reasons: vec!["suspicious_port".to_string()],
                threat_category: Some("c2".to_string()),
                prompt_recommended: true,
            },
        ];

        LiveTrafficSnapshot {
            summary: TrafficRiskSummary {
                total_connections: 3,
                outbound_count: 3,
                inbound_count: 0,
                listening_count: 0,
                safe_count: 2,
                suspicious_count: 0,
                danger_count: 1,
            },
            connections,
            listening_ports: vec![],
            threat_db_entries: 23,
            collected_at_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn records_hourly_buckets_apportions_app_bytes_and_summarizes_windows() {
        let mut engine = TrafficHistoryEngine::new();
        let traffic = make_traffic("firefox", "curl");

        let now = 1_700_000_000_000_u64;
        // 3 days ago: 9000 RX, 3000 TX
        engine.record_sample(now - 3 * 24 * MS_PER_HOUR, 9_000, 3_000, &traffic);
        // Current hour: 3000 RX, 600 TX
        engine.record_sample(now, 3_000, 600, &traffic);

        let snap = engine.snapshot(now, true);
        assert_eq!(snap.hourly_buckets.len(), 24);
        assert_eq!(snap.total_rx_bytes_24h, 3_000);
        assert_eq!(snap.total_tx_bytes_24h, 600);
        assert_eq!(snap.total_rx_bytes_7d, 12_000);
        assert_eq!(snap.total_tx_bytes_7d, 3_600);
        assert_eq!(snap.total_rx_bytes_30d, 12_000);
        assert_eq!(snap.top_apps.len(), 2);
        // firefox had 2/3 of connections -> 8000 RX, 2400 TX
        assert_eq!(snap.top_apps[0].process_name, "firefox");
        assert_eq!(snap.top_apps[0].estimated_rx_bytes, 8_000);
        assert_eq!(snap.top_apps[0].unique_endpoints, 2);
        assert_eq!(snap.top_apps[1].process_name, "curl");
        assert_eq!(snap.top_apps[1].highest_risk, RiskLevel::Danger);

        engine.clear(now + 1_000);
        let cleared = engine.snapshot(now + 1_000, true);
        assert_eq!(cleared.total_rx_bytes_30d, 0);
        assert!(cleared.top_apps.is_empty());
    }
}
