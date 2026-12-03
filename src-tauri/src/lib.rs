use neteye_core::NetworkOverview;

/// Collects a snapshot of host network interfaces, routing, DNS, and risk posture.
#[tauri::command]
fn get_network_overview() -> Result<NetworkOverview, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.collect_overview())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![get_network_overview])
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
}
