use std::fs;
use std::path::PathBuf;

use neteye_core::{LiveTrafficSnapshot, TrafficHistoryEngine, TrafficHistorySnapshot};

use crate::current_unix_ms;

/// Minimum interval between disk flushes so continuous telemetry never causes write amplification.
const MIN_PERSIST_INTERVAL_MS: u64 = 15_000;

/// Offline disk-backed local traffic history store (`$XDG_DATA_HOME/neteye/traffic_history.json`).
pub struct TrafficHistoryStore {
    engine: TrafficHistoryEngine,
    storage_path: Option<PathBuf>,
    last_persisted_unix_ms: u64,
}

impl TrafficHistoryStore {
    /// Opens or creates the default offline traffic history store.
    pub fn with_default_storage() -> Self {
        Self::from_path(default_history_storage_path())
    }

    /// Opens or creates a store at an explicit path (useful for deterministic tests).
    pub fn with_storage_path(path: PathBuf) -> Self {
        Self::from_path(Some(path))
    }

    /// Creates an isolated in-memory store that never touches disk.
    pub fn new_in_memory() -> Self {
        Self::from_path(None)
    }

    fn from_path(storage_path: Option<PathBuf>) -> Self {
        let engine = storage_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<TrafficHistoryEngine>(&raw).ok())
            .unwrap_or_default();

        Self {
            engine,
            storage_path,
            last_persisted_unix_ms: 0,
        }
    }

    /// Records a telemetry interval delta and throttles disk persistence.
    pub fn record_sample(
        &mut self,
        timestamp_unix_ms: u64,
        delta_rx_bytes: u64,
        delta_tx_bytes: u64,
        traffic: &LiveTrafficSnapshot,
    ) {
        self.engine
            .record_sample(timestamp_unix_ms, delta_rx_bytes, delta_tx_bytes, traffic);
        if timestamp_unix_ms.saturating_sub(self.last_persisted_unix_ms) >= MIN_PERSIST_INTERVAL_MS
        {
            self.persist_atomic_best_effort();
            self.last_persisted_unix_ms = timestamp_unix_ms;
        }
    }

    /// Returns the current 24h / 7d / 30d and per-application history snapshot.
    pub fn snapshot(&self) -> TrafficHistorySnapshot {
        self.engine
            .snapshot(current_unix_ms(), self.storage_path.is_some())
    }

    /// Clears all recorded local history and immediately flushes the empty state to disk.
    pub fn clear(&mut self) -> TrafficHistorySnapshot {
        let now = current_unix_ms();
        self.engine.clear(now);
        self.persist_atomic_best_effort();
        self.last_persisted_unix_ms = now;
        self.engine.snapshot(now, self.storage_path.is_some())
    }

    fn persist_atomic_best_effort(&self) {
        let Some(path) = &self.storage_path else {
            return;
        };
        if let Some(parent) = path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }
        let Ok(json) = serde_json::to_string(&self.engine) else {
            return;
        };
        let tmp_path = path.with_extension("json.tmp");
        if fs::write(&tmp_path, json).is_ok() {
            let _ = fs::rename(&tmp_path, path);
        }
    }
}

fn default_history_storage_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("neteye").join("traffic_history.json"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("traffic_history.json"),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use neteye_core::{LiveConnection, RiskLevel, TrafficDirection, TrafficRiskSummary, TransportProtocol};

    #[test]
    fn persists_and_reloads_history_atomically() {
        let path = std::env::temp_dir().join(format!(
            "neteye-history-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        let traffic = LiveTrafficSnapshot {
            connections: vec![LiveConnection {
                id: "c1".to_string(),
                protocol: TransportProtocol::Tcp,
                direction: TrafficDirection::Outbound,
                state: "ESTABLISHED".to_string(),
                local_address: "192.168.1.5".to_string(),
                local_port: 41000,
                remote_address: "1.1.1.1".to_string(),
                remote_port: 443,
                remote_host: Some("one.one.one.one".to_string()),
                remote_org: Some("Cloudflare DNS".to_string()),
                remote_category: Some("DNS / Privacy".to_string()),
                domain_source: Some("dns_cache".to_string()),
                pid: Some(500),
                process_name: Some("firefox".to_string()),
                process_path: None,
                process_sha256: None,
                is_encrypted_port: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec![],
                threat_category: None,
                prompt_recommended: false,
            }],
            listening_ports: vec![],
            summary: TrafficRiskSummary {
                total_connections: 1,
                outbound_count: 1,
                inbound_count: 0,
                listening_count: 0,
                safe_count: 1,
                suspicious_count: 0,
                danger_count: 0,
            },
            threat_db_entries: 23,
            collected_at_unix_ms: current_unix_ms(),
        };

        {
            let mut store = TrafficHistoryStore::with_storage_path(path.clone());
            store.record_sample(current_unix_ms(), 50_000, 12_000, &traffic);
            let snap = store.snapshot();
            assert_eq!(snap.total_rx_bytes_24h, 50_000);
            assert_eq!(snap.top_apps[0].process_name, "firefox");
        }

        // Reload from disk and verify persistence.
        let mut reloaded = TrafficHistoryStore::with_storage_path(path.clone());
        let snap = reloaded.snapshot();
        assert_eq!(snap.total_rx_bytes_24h, 50_000);
        assert_eq!(snap.top_apps[0].estimated_tx_bytes, 12_000);

        let cleared = reloaded.clear();
        assert_eq!(cleared.total_rx_bytes_30d, 0);
        assert!(cleared.top_apps.is_empty());

        let _ = fs::remove_file(&path);
    }
}
