use std::sync::Mutex;

use neteye_core::{
    DeepNetworkInventory, FirewallStateSnapshot, LiveTrafficSnapshot, NetworkDiagnostics,
    NetworkOverview, PromptDecision, QuickActionResult, RuleAction, RuleTargetType,
};
use neteye_platform::FirewallController;
use tauri::State;

type FirewallState = Mutex<FirewallController>;

fn lock_firewall<'a>(
    state: &'a FirewallState,
) -> Result<std::sync::MutexGuard<'a, FirewallController>, String> {
    state
        .lock()
        .map_err(|_| "Firewall controller state lock was poisoned.".to_string())
}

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

/// Returns the current interactive firewall policy, prompts, events, capabilities, and nftables preview.
#[tauri::command]
fn get_firewall_state(state: State<'_, FirewallState>) -> Result<FirewallStateSnapshot, String> {
    get_firewall_state_impl(state.inner())
}

fn get_firewall_state_impl(state: &FirewallState) -> Result<FirewallStateSnapshot, String> {
    let controller = lock_firewall(state)?;
    Ok(controller.snapshot())
}

/// Validates, persists, and syncs a new (or updated) firewall rule.
#[tauri::command]
fn add_firewall_rule(
    state: State<'_, FirewallState>,
    target_type: RuleTargetType,
    target_value: String,
    action: RuleAction,
    note: Option<String>,
) -> Result<QuickActionResult, String> {
    add_firewall_rule_impl(state.inner(), target_type, target_value, action, note)
}

fn add_firewall_rule_impl(
    state: &FirewallState,
    target_type: RuleTargetType,
    target_value: String,
    action: RuleAction,
    note: Option<String>,
) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.add_rule(target_type, target_value, action, note)
}

/// Enables or disables an existing managed firewall rule by ID.
#[tauri::command]
fn toggle_firewall_rule(
    state: State<'_, FirewallState>,
    rule_id: String,
    enabled: bool,
) -> Result<QuickActionResult, String> {
    toggle_firewall_rule_impl(state.inner(), &rule_id, enabled)
}

fn toggle_firewall_rule_impl(
    state: &FirewallState,
    rule_id: &str,
    enabled: bool,
) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.toggle_rule(rule_id, enabled)
}

/// Removes an existing managed firewall rule by ID.
#[tauri::command]
fn remove_firewall_rule(
    state: State<'_, FirewallState>,
    rule_id: String,
) -> Result<QuickActionResult, String> {
    remove_firewall_rule_impl(state.inner(), &rule_id)
}

fn remove_firewall_rule_impl(
    state: &FirewallState,
    rule_id: &str,
) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.remove_rule(rule_id)
}

/// Activates or deactivates the global emergency Kill-Switch.
#[tauri::command]
fn set_kill_switch(
    state: State<'_, FirewallState>,
    active: bool,
) -> Result<QuickActionResult, String> {
    set_kill_switch_impl(state.inner(), active)
}

fn set_kill_switch_impl(state: &FirewallState, active: bool) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.set_kill_switch(active)
}

/// Updates interactive prompt mode and upload exfiltration threshold settings.
#[tauri::command]
fn set_firewall_settings(
    state: State<'_, FirewallState>,
    interactive_mode_enabled: bool,
    exfiltration_threshold_kbps: u64,
) -> Result<FirewallStateSnapshot, String> {
    set_firewall_settings_impl(
        state.inner(),
        interactive_mode_enabled,
        exfiltration_threshold_kbps,
    )
}

fn set_firewall_settings_impl(
    state: &FirewallState,
    interactive_mode_enabled: bool,
    exfiltration_threshold_kbps: u64,
) -> Result<FirewallStateSnapshot, String> {
    let mut controller = lock_firewall(state)?;
    Ok(controller.set_settings(interactive_mode_enabled, exfiltration_threshold_kbps))
}

/// Resolves a pending interactive firewall or security alert prompt.
#[tauri::command]
fn resolve_security_prompt(
    state: State<'_, FirewallState>,
    prompt_id: String,
    decision: PromptDecision,
) -> Result<QuickActionResult, String> {
    resolve_security_prompt_impl(state.inner(), &prompt_id, decision)
}

fn resolve_security_prompt_impl(
    state: &FirewallState,
    prompt_id: &str,
    decision: PromptDecision,
) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.resolve_prompt(prompt_id, decision)
}

/// Scans live host traffic and deep inventory to refresh pending interactive prompts and alerts.
#[tauri::command]
fn scan_and_evaluate_prompts(
    state: State<'_, FirewallState>,
) -> Result<FirewallStateSnapshot, String> {
    scan_and_evaluate_prompts_impl(state.inner())
}

fn scan_and_evaluate_prompts_impl(state: &FirewallState) -> Result<FirewallStateSnapshot, String> {
    // Collect OS network snapshots before taking the firewall mutex lock.
    let inspector = neteye_platform::default_inspector();
    let traffic = inspector.collect_live_traffic();
    let inventory = inspector.collect_deep_inventory();

    let mut controller = lock_firewall(state)?;
    Ok(controller.evaluate_collected_snapshots(&traffic, &inventory))
}

/// Removes an application from the trusted SHA-256 process integrity registry.
#[tauri::command]
fn remove_trusted_process(
    state: State<'_, FirewallState>,
    process_name: String,
) -> Result<FirewallStateSnapshot, String> {
    remove_trusted_process_impl(state.inner(), &process_name)
}

fn remove_trusted_process_impl(
    state: &FirewallState,
    process_name: &str,
) -> Result<FirewallStateSnapshot, String> {
    let mut controller = lock_firewall(state)?;
    Ok(controller.remove_trusted_process(process_name))
}

/// Terminates a flagged process by PID (subject to system and self-PID safety guards).
#[tauri::command]
fn terminate_flagged_process(
    state: State<'_, FirewallState>,
    pid: u32,
    process_name: Option<String>,
) -> Result<QuickActionResult, String> {
    terminate_flagged_process_impl(state.inner(), pid, process_name)
}

fn terminate_flagged_process_impl(
    state: &FirewallState,
    pid: u32,
    process_name: Option<String>,
) -> Result<QuickActionResult, String> {
    let mut controller = lock_firewall(state)?;
    controller.terminate_flagged_process(pid, process_name)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(Mutex::new(FirewallController::with_default_storage()))
        .invoke_handler(tauri::generate_handler![
            get_network_overview,
            get_deep_network_inventory,
            get_live_traffic_snapshot,
            run_network_diagnostics,
            get_firewall_state,
            add_firewall_rule,
            toggle_firewall_rule,
            remove_firewall_rule,
            set_kill_switch,
            set_firewall_settings,
            resolve_security_prompt,
            scan_and_evaluate_prompts,
            remove_trusted_process,
            terminate_flagged_process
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

    #[test]
    fn phase2_firewall_commands_manage_rules_kill_switch_and_settings() {
        let state = Mutex::new(FirewallController::new_in_memory());

        let initial = get_firewall_state_impl(&state).expect("initial firewall state");
        assert!(!initial.kill_switch_active);
        assert!(initial.interactive_mode_enabled);
        assert!(initial.nftables_preview.contains("table inet neteye"));

        let added = add_firewall_rule_impl(
            &state,
            RuleTargetType::Ip,
            "198.51.100.66".to_string(),
            RuleAction::Block,
            Some("C2 test".to_string()),
        )
        .expect("add rule");
        assert!(added.success);
        assert_eq!(added.state.rules.len(), 1);
        let rule_id = added.state.rules[0].id.clone();

        let toggled = toggle_firewall_rule_impl(&state, &rule_id, false).expect("toggle rule");
        assert!(!toggled.state.rules[0].enabled);

        let ks_on = set_kill_switch_impl(&state, true).expect("enable kill switch");
        assert!(ks_on.state.kill_switch_active);
        assert!(ks_on.state.nftables_preview.contains("policy drop;"));

        let updated = set_firewall_settings_impl(&state, false, 4096).expect("update settings");
        assert!(!updated.interactive_mode_enabled);
        assert_eq!(updated.exfiltration_threshold_kbps, 4096);

        let removed = remove_firewall_rule_impl(&state, &rule_id).expect("remove rule");
        assert!(removed.state.rules.is_empty());

        let untrusted = remove_trusted_process_impl(&state, "curl").expect("remove trusted");
        assert!(untrusted.trusted_processes.is_empty());

        assert!(
            resolve_security_prompt_impl(&state, "nonexistent", PromptDecision::AllowOnce).is_err()
        );
        assert!(
            terminate_flagged_process_impl(&state, std::process::id(), Some("neteye".to_string()))
                .is_err()
        );
    }

    #[test]
    fn scan_and_evaluate_prompts_runs_cleanly_against_host() {
        let state = Mutex::new(FirewallController::new_in_memory());
        let snapshot = scan_and_evaluate_prompts_impl(&state).expect("scan prompts");
        assert!(snapshot.nftables_preview.contains("table inet neteye"));
    }
}
