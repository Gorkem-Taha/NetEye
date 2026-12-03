use neteye_core::NetworkOverview;
use serde::{Deserialize, Serialize};

/// Runtime configuration for the NetEye background daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonConfig {
    pub socket_path: String,
    pub poll_interval_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        #[cfg(unix)]
        let socket_path = "/run/neteye/neteye.sock".to_string();
        #[cfg(not(unix))]
        let socket_path = r"\\.\pipe\neteye".to_string();

        Self {
            socket_path,
            poll_interval_ms: 2_000,
        }
    }
}

/// One-shot host network snapshot emitted by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonSnapshot {
    pub overview: NetworkOverview,
    pub version: String,
}

/// Collects a single host network snapshot using the default platform inspector.
pub fn collect_snapshot() -> DaemonSnapshot {
    let inspector = neteye_platform::default_inspector();
    DaemonSnapshot {
        overview: inspector.collect_overview(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_snapshot_populates_version_and_serializes() {
        let snapshot = collect_snapshot();
        assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
        assert!(!snapshot.overview.hostname.is_empty());
        assert!(snapshot.overview.collected_at_unix_ms > 0);

        let serialized = serde_json::to_string(&snapshot).expect("serialize DaemonSnapshot");
        let parsed: DaemonSnapshot =
            serde_json::from_str(&serialized).expect("deserialize DaemonSnapshot");
        assert_eq!(parsed.version, snapshot.version);
        assert_eq!(parsed.overview.hostname, snapshot.overview.hostname);
    }

    #[test]
    fn default_config_has_sane_values() {
        let config = DaemonConfig::default();
        assert!(!config.socket_path.is_empty());
        assert!(config.poll_interval_ms > 0);
    }
}
