use std::path::PathBuf;

use neteye_core::{
    AndroidStateSnapshot, BrowserCompanionStateSnapshot, DaemonIpcStatus, DeepNetworkInventory,
    FirewallStateSnapshot, LiveTelemetrySnapshot, LiveTrafficSnapshot, NetworkOverview,
    PrivacyStateSnapshot, ServiceAppAtlas, build_security_audit_json,
    build_security_audit_markdown, build_service_app_atlas,
};
use neteye_platform::{
    AndroidController, BrowserCompanionController, DaemonIpcServerHandle, FirewallController,
    PrivacyController, TelemetryController, probe_daemon_ipc_status,
    resolve_default_server_socket_path,
};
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

/// Collects a deep network inventory snapshot using the default platform inspector.
pub fn collect_deep_inventory() -> DeepNetworkInventory {
    neteye_platform::default_inspector().collect_deep_inventory()
}

/// Collects a live traffic and listening port snapshot using the default platform inspector.
pub fn collect_live_traffic() -> LiveTrafficSnapshot {
    neteye_platform::default_inspector().collect_live_traffic()
}

/// Collects live host traffic, merges persisted firewall rules, and builds a Service-App Atlas.
pub fn collect_service_app_atlas() -> ServiceAppAtlas {
    let traffic = collect_live_traffic();
    let rules = FirewallController::with_default_storage().snapshot().rules;
    build_service_app_atlas(&traffic, &rules)
}

/// Loads persisted firewall policy state and returns its snapshot with atomic nftables plan.
pub fn collect_firewall_plan() -> FirewallStateSnapshot {
    FirewallController::with_default_storage().snapshot()
}

/// Loads persisted Privacy Shield state and returns its snapshot with atomic privacy nftables plan.
pub fn collect_privacy_plan() -> PrivacyStateSnapshot {
    PrivacyController::with_default_storage().snapshot()
}

/// Loads persisted Android Shield state and returns its snapshot with `VpnService` intent plan.
pub fn collect_android_plan() -> AndroidStateSnapshot {
    AndroidController::with_default_storage().snapshot()
}

/// Loads persisted Browser Companion state and returns its snapshot with Chrome/Firefox host manifests.
pub fn collect_browser_plan() -> BrowserCompanionStateSnapshot {
    BrowserCompanionController::with_default_storage().snapshot()
}

/// Collects a one-shot live bandwidth telemetry snapshot using the default platform inspector.
pub fn collect_live_telemetry() -> LiveTelemetrySnapshot {
    let inspector = neteye_platform::default_inspector();
    let mut controller = TelemetryController::new();
    controller.sample(inspector.as_ref())
}

/// Collects live host network, traffic, firewall, privacy, and telemetry state into a
/// secret-free Markdown security audit report.
pub fn collect_security_report_markdown() -> String {
    let inspector = neteye_platform::default_inspector();
    let overview = inspector.collect_overview();
    let inventory = inspector.collect_deep_inventory();
    let traffic = inspector.collect_live_traffic();
    let mut telemetry_controller = TelemetryController::new();
    let telemetry = telemetry_controller.sample_with_snapshots(&overview, &traffic);
    let firewall = FirewallController::with_default_storage().snapshot();
    let privacy = PrivacyController::with_default_storage().snapshot();

    build_security_audit_markdown(
        &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
    )
}

/// Collects live host state into a structured, secret-free JSON security audit report.
pub fn collect_security_report_json() -> Result<String, String> {
    let inspector = neteye_platform::default_inspector();
    let overview = inspector.collect_overview();
    let inventory = inspector.collect_deep_inventory();
    let traffic = inspector.collect_live_traffic();
    let mut telemetry_controller = TelemetryController::new();
    let telemetry = telemetry_controller.sample_with_snapshots(&overview, &traffic);
    let firewall = FirewallController::with_default_storage().snapshot();
    let privacy = PrivacyController::with_default_storage().snapshot();

    build_security_audit_json(
        &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
    )
}

/// Probes the local IPC socket and returns the running daemon's live status (or disconnected state).
pub fn collect_daemon_ipc_status() -> DaemonIpcStatus {
    probe_daemon_ipc_status()
}

/// Runs the persistent `neteye-daemon` IPC server until a clean IPC `Shutdown` command is received.
pub fn run_persistent_ipc_server(socket_override: Option<PathBuf>) -> Result<(), String> {
    let socket_path = socket_override.unwrap_or_else(resolve_default_server_socket_path);
    let firewall = FirewallController::with_default_storage();
    let privacy = PrivacyController::with_default_storage();

    let mut server = DaemonIpcServerHandle::start(&socket_path, firewall, privacy)?;
    eprintln!(
        "neteye-daemon v{} listening on {}",
        env!("CARGO_PKG_VERSION"),
        server.socket_path().display()
    );
    server.wait_until_stopped();
    Ok(())
}

/// Runs the Chrome/Firefox Native Messaging 4-byte LE stdio loop against persisted NetEye state.
pub fn run_native_messaging_stdio() -> Result<usize, String> {
    let kill_switch_active = FirewallController::with_default_storage()
        .snapshot()
        .kill_switch_active;
    let dns_proxy_running = PrivacyController::with_default_storage()
        .snapshot()
        .runtime
        .dns_proxy_running;

    let mut controller = BrowserCompanionController::with_default_storage();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    controller.run_native_messaging_loop(
        &mut reader,
        &mut writer,
        kill_switch_active,
        dns_proxy_running,
    )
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
    fn collect_phase1_snapshots_serialize() {
        let inventory = collect_deep_inventory();
        assert!(inventory.collected_at_unix_ms > 0);
        let inv_json = serde_json::to_string(&inventory).expect("serialize DeepNetworkInventory");
        let inv_parsed: DeepNetworkInventory =
            serde_json::from_str(&inv_json).expect("deserialize DeepNetworkInventory");
        assert_eq!(inv_parsed.interfaces.len(), inventory.interfaces.len());

        let traffic = collect_live_traffic();
        assert!(traffic.collected_at_unix_ms > 0);
        assert!(traffic.threat_db_entries > 0);
        let traffic_json = serde_json::to_string(&traffic).expect("serialize LiveTrafficSnapshot");
        let traffic_parsed: LiveTrafficSnapshot =
            serde_json::from_str(&traffic_json).expect("deserialize LiveTrafficSnapshot");
        assert_eq!(
            traffic_parsed.summary.total_connections,
            traffic.summary.total_connections
        );
    }

    #[test]
    fn default_config_has_sane_values() {
        let config = DaemonConfig::default();
        assert!(!config.socket_path.is_empty());
        assert!(config.poll_interval_ms > 0);
    }

    #[test]
    fn collect_firewall_plan_emits_atomic_nftables_preview() {
        let plan = collect_firewall_plan();
        assert!(plan.nftables_preview.contains("add table inet neteye"));
        assert!(plan.nftables_preview.contains("table inet neteye {"));
        assert!(!plan.capabilities.backend_name.is_empty());

        let json = serde_json::to_string(&plan).expect("serialize FirewallStateSnapshot");
        let parsed: FirewallStateSnapshot =
            serde_json::from_str(&json).expect("deserialize FirewallStateSnapshot");
        assert_eq!(parsed.nftables_preview, plan.nftables_preview);
    }

    #[test]
    fn collect_privacy_plan_emits_atomic_privacy_nftables_preview() {
        let plan = collect_privacy_plan();
        assert!(
            plan.privacy_nftables_preview
                .contains("add table inet neteye_privacy")
        );
        assert!(
            plan.privacy_nftables_preview
                .contains("table inet neteye_privacy {")
        );
        assert!(plan.total_blocklist_entries >= 50);

        let json = serde_json::to_string(&plan).expect("serialize PrivacyStateSnapshot");
        let parsed: PrivacyStateSnapshot =
            serde_json::from_str(&json).expect("deserialize PrivacyStateSnapshot");
        assert_eq!(parsed.privacy_nftables_preview, plan.privacy_nftables_preview);
    }

    #[test]
    fn collect_android_plan_emits_valid_vpn_intent_plan() {
        let plan = collect_android_plan();
        assert!(!plan.runtime_platform.is_empty());
        assert!(plan.total_apps_count >= 6);
        assert!(
            plan.vpn_intent_plan
                .disallowed_from_vpn_packages
                .contains(&neteye_core::NETEYE_ANDROID_PACKAGE.to_string())
        );
        assert!(plan.vpn_plan_json_preview.contains("com.owog.neteye"));

        let json = serde_json::to_string(&plan).expect("serialize AndroidStateSnapshot");
        let parsed: AndroidStateSnapshot =
            serde_json::from_str(&json).expect("deserialize AndroidStateSnapshot");
        assert_eq!(parsed.vpn_intent_plan, plan.vpn_intent_plan);
    }

    #[test]
    fn collect_browser_plan_emits_valid_host_manifests_and_targets() {
        let plan = collect_browser_plan();
        assert_eq!(plan.native_host_name, neteye_core::NATIVE_HOST_NAME);
        assert_eq!(plan.extension_version, neteye_core::BROWSER_EXTENSION_VERSION);
        assert_eq!(plan.firefox_extension_id, neteye_core::FIREFOX_EXTENSION_ID);
        assert_eq!(
            plan.stripped_params_count,
            neteye_core::BUILTIN_TRACKING_PARAM_COUNT
        );
        assert_eq!(plan.native_host_targets.len(), 3);
        assert!(plan.chrome_host_manifest_json.contains(neteye_core::NATIVE_HOST_NAME));
        assert!(
            plan.firefox_host_manifest_json
                .contains(neteye_core::FIREFOX_EXTENSION_ID)
        );

        let json = serde_json::to_string(&plan).expect("serialize BrowserCompanionStateSnapshot");
        let parsed: BrowserCompanionStateSnapshot =
            serde_json::from_str(&json).expect("deserialize BrowserCompanionStateSnapshot");
        assert_eq!(parsed.native_host_name, plan.native_host_name);
        assert_eq!(parsed.stripped_params_count, plan.stripped_params_count);
    }

    #[test]
    fn collect_service_app_atlas_builds_and_serializes_cleanly() {
        let atlas = collect_service_app_atlas();
        assert!(atlas.collected_at_unix_ms > 0);
        assert_eq!(atlas.total_services, atlas.services.len());
        assert_eq!(atlas.total_apps, atlas.apps.len());

        let json = serde_json::to_string(&atlas).expect("serialize ServiceAppAtlas");
        let parsed: ServiceAppAtlas =
            serde_json::from_str(&json).expect("deserialize ServiceAppAtlas");
        assert_eq!(parsed.total_services, atlas.total_services);
        assert_eq!(parsed.total_apps, atlas.total_apps);
        assert_eq!(parsed.total_connections, atlas.total_connections);
    }

    #[test]
    fn collect_live_telemetry_and_security_reports_work_cleanly() {
        let telemetry = collect_live_telemetry();
        assert!(telemetry.sampled_at_unix_ms > 0);
        assert_eq!(telemetry.history.len(), 1);
        assert!(!telemetry.interfaces.is_empty());

        let json = serde_json::to_string(&telemetry).expect("serialize LiveTelemetrySnapshot");
        let parsed: LiveTelemetrySnapshot =
            serde_json::from_str(&json).expect("deserialize LiveTelemetrySnapshot");
        assert_eq!(parsed.sampled_at_unix_ms, telemetry.sampled_at_unix_ms);
        assert_eq!(parsed.interfaces.len(), telemetry.interfaces.len());

        let report_md = collect_security_report_markdown();
        assert!(report_md.contains("# NetEye Security Audit Report"));
        assert!(report_md.contains("Live Throughput Telemetry"));
        assert!(report_md.contains("Active Risk Summary"));
        assert!(report_md.contains("Firewall Rules & Kill-Switch State"));
        assert!(report_md.contains("Privacy Score & Leak Audit Summary"));
        assert!(!report_md.contains("PrivateKey"));

        let report_json =
            collect_security_report_json().expect("collect_security_report_json should succeed");
        let parsed_report: neteye_core::SecurityAuditReport =
            serde_json::from_str(&report_json).expect("deserialize SecurityAuditReport");
        assert_eq!(
            parsed_report.schema_version,
            neteye_core::SECURITY_AUDIT_SCHEMA_VERSION
        );
        assert!(!parsed_report.host.hostname.is_empty());
    }
}
