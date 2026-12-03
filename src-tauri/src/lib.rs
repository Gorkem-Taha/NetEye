use neteye_core::{
    DeepNetworkInventory, LiveTrafficSnapshot, NetworkDiagnostics, NetworkOverview,
};

/// Collects a snapshot of host network interfaces, routing, DNS, and risk posture.
#[tauri::command]
fn get_network_overview() -> Result<NetworkOverview, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.collect_overview())
}

/// Collects detailed per-interface stats, routing table, ARP neighbors, and Wi-Fi posture.
#[tauri::command]
fn get_deep_network_inventory() -> Result<DeepNetworkInventory, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.collect_deep_inventory())
}

/// Collects live active connections, listening ports, and threat risk summary.
#[tauri::command]
fn get_live_traffic_snapshot() -> Result<LiveTrafficSnapshot, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.collect_live_traffic())
}

/// Runs on-demand latency probes and optional public IP lookup.
#[tauri::command]
fn run_network_diagnostics(include_external_ip: bool) -> Result<NetworkDiagnostics, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.run_diagnostics(include_external_ip))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_network_overview,
            get_deep_network_inventory,
            get_live_traffic_snapshot,
            run_network_diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_network_overview_returns_valid_snapshot() {
        let overview = get_network_overview().expect("get_network_overview should succeed");
        assert!(!overview.hostname.is_empty());
        assert!(!overview.os_arch.is_empty());
        assert!(!overview.risk_reasons.is_empty());
        assert!(overview.collected_at_unix_ms > 0);
    }

    #[test]
    fn get_deep_network_inventory_returns_valid_snapshot() {
        let inventory =
            get_deep_network_inventory().expect("get_deep_network_inventory should succeed");
        assert!(inventory.collected_at_unix_ms > 0);
        assert!(!inventory.interfaces.is_empty());
    }

    #[test]
    fn get_live_traffic_snapshot_returns_valid_snapshot() {
        let snapshot =
            get_live_traffic_snapshot().expect("get_live_traffic_snapshot should succeed");
        assert!(snapshot.collected_at_unix_ms > 0);
        assert!(snapshot.threat_db_entries > 0);
        assert_eq!(snapshot.summary.total_connections, snapshot.connections.len());
        assert_eq!(
            snapshot.summary.listening_count,
            snapshot.listening_ports.len()
        );
    }
}
