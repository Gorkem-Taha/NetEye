use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use neteye_core::{
    AndroidActionResult, AndroidAppCategory, AndroidStateSnapshot, AndroidUpstreamExit,
    AndroidVpnMode, BlocklistCategory, BrowserActionResult, BrowserCompanionStateSnapshot,
    BrowserTelemetryCounters, DaemonIpcStatus, DeepNetworkInventory, DnsCheckResult, DnsProtocol,
    DnsProviderPreset, FirewallStateSnapshot, LiveTelemetrySnapshot, LiveTrafficSnapshot,
    NativeHostBrowser, NetworkDiagnostics, NetworkOverview, PrivacyActionResult,
    PrivacyStateSnapshot, PromptDecision, QuickActionResult, RuleAction, RuleTargetType,
    ServiceAppAtlas, SplitTunnelMode, TorRoutingMode, TrafficHistorySnapshot,
    build_security_audit_json, build_security_audit_markdown, build_service_app_atlas,
};
use neteye_platform::{
    AndroidController, BrowserCompanionController, DaemonIpcClient, FirewallController,
    PrivacyController, TelemetryController, probe_daemon_ipc_status,
};
use serde::{Deserialize, Serialize};
use tauri::State;

type FirewallState = Mutex<FirewallController>;
type PrivacyState = Mutex<PrivacyController>;
type AndroidState = Mutex<AndroidController>;
type BrowserState = Mutex<BrowserCompanionController>;
type TelemetryState = Mutex<TelemetryController>;

/// User desktop shell behavior preferences (tray behavior and background monitoring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopPreferences {
    pub minimize_to_tray: bool,
    pub tray_supported: bool,
}

struct DesktopPreferencesState {
    minimize_to_tray: AtomicBool,
}

impl Default for DesktopPreferencesState {
    fn default() -> Self {
        Self {
            minimize_to_tray: AtomicBool::new(true),
        }
    }
}

/// Discovers a running local `neteye-daemon` IPC server in production runs (disabled in unit tests
/// to keep isolated in-memory tests completely deterministic).
fn discover_live_daemon() -> Option<DaemonIpcClient> {
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        DaemonIpcClient::discover()
    }
}

fn lock_firewall<'a>(
    state: &'a FirewallState,
) -> Result<std::sync::MutexGuard<'a, FirewallController>, String> {
    state
        .lock()
        .map_err(|_| "Firewall controller state lock was poisoned.".to_string())
}

fn lock_privacy<'a>(
    state: &'a PrivacyState,
) -> Result<std::sync::MutexGuard<'a, PrivacyController>, String> {
    state
        .lock()
        .map_err(|_| "Privacy controller state lock was poisoned.".to_string())
}

fn lock_android<'a>(
    state: &'a AndroidState,
) -> Result<std::sync::MutexGuard<'a, AndroidController>, String> {
    state
        .lock()
        .map_err(|_| "Android controller state lock was poisoned.".to_string())
}

fn lock_browser<'a>(
    state: &'a BrowserState,
) -> Result<std::sync::MutexGuard<'a, BrowserCompanionController>, String> {
    state
        .lock()
        .map_err(|_| "Browser companion controller state lock was poisoned.".to_string())
}

fn lock_telemetry<'a>(
    state: &'a TelemetryState,
) -> Result<std::sync::MutexGuard<'a, TelemetryController>, String> {
    state
        .lock()
        .map_err(|_| "Telemetry controller state lock was poisoned.".to_string())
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

/// Collects live host traffic and active firewall rules to build a bidirectional Service-App Atlas.
#[tauri::command]
fn get_service_app_atlas(
    firewall: State<'_, FirewallState>,
) -> Result<ServiceAppAtlas, String> {
    get_service_app_atlas_impl(firewall.inner())
}

fn get_service_app_atlas_impl(firewall: &FirewallState) -> Result<ServiceAppAtlas, String> {
    // Collect OS traffic snapshot before acquiring the firewall mutex lock.
    let snapshot = neteye_platform::default_inspector().collect_live_traffic();
    let rules = {
        let controller = lock_firewall(firewall)?;
        controller.snapshot().rules
    };
    Ok(build_service_app_atlas(&snapshot, &rules))
}

/// Runs on-demand latency probes and optional public IP lookup.
#[tauri::command]
fn run_network_diagnostics(include_external_ip: bool) -> Result<NetworkDiagnostics, String> {
    let inspector = neteye_platform::default_inspector();
    Ok(inspector.run_diagnostics(include_external_ip))
}

/// Returns live connection and privilege status of the background `neteye-daemon` IPC server.
#[tauri::command]
fn get_daemon_status() -> Result<DaemonIpcStatus, String> {
    Ok(probe_daemon_ipc_status())
}

/// Returns current desktop shell preferences (such as minimize-to-tray behavior).
#[tauri::command]
fn get_desktop_preferences(
    prefs: State<'_, DesktopPreferencesState>,
) -> Result<DesktopPreferences, String> {
    Ok(DesktopPreferences {
        minimize_to_tray: prefs.minimize_to_tray.load(Ordering::Relaxed),
        tray_supported: cfg!(desktop),
    })
}

/// Updates whether closing the desktop window minimizes NetEye to the system tray.
#[tauri::command]
fn set_minimize_to_tray(
    prefs: State<'_, DesktopPreferencesState>,
    enabled: bool,
) -> Result<DesktopPreferences, String> {
    prefs.minimize_to_tray.store(enabled, Ordering::SeqCst);
    Ok(DesktopPreferences {
        minimize_to_tray: enabled,
        tray_supported: cfg!(desktop),
    })
}

/// Returns the current interactive firewall policy, prompts, events, capabilities, and nftables preview.
#[tauri::command]
fn get_firewall_state(state: State<'_, FirewallState>) -> Result<FirewallStateSnapshot, String> {
    get_firewall_state_impl(state.inner())
}

fn get_firewall_state_impl(state: &FirewallState) -> Result<FirewallStateSnapshot, String> {
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) = daemon.get_firewall_state()
    {
        return Ok(remote);
    }
    let controller = lock_firewall(state)?;
    Ok(controller.snapshot())
}

/// Validates, persists, and syncs a new (or updated) firewall rule.
///
/// Domain block rules are automatically mirrored into the local encrypted DNS proxy blocklist
/// so both DNS resolution and resolved kernel IPs are blocked together.
#[tauri::command]
fn add_firewall_rule(
    state: State<'_, FirewallState>,
    privacy: State<'_, PrivacyState>,
    target_type: RuleTargetType,
    target_value: String,
    action: RuleAction,
    note: Option<String>,
) -> Result<QuickActionResult, String> {
    let result = add_firewall_rule_impl(
        state.inner(),
        target_type,
        target_value.clone(),
        action,
        note,
    )?;
    if target_type == RuleTargetType::Domain
        && action == RuleAction::Block
        && let Ok(mut priv_ctrl) = lock_privacy(privacy.inner())
    {
        let _ = priv_ctrl.add_custom_domain(target_value, true);
    }
    Ok(result)
}

fn add_firewall_rule_impl(
    state: &FirewallState,
    target_type: RuleTargetType,
    target_value: String,
    action: RuleAction,
    note: Option<String>,
) -> Result<QuickActionResult, String> {
    if let Some(daemon) = discover_live_daemon() {
        return daemon.add_firewall_rule(target_type, target_value, action, note);
    }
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
    if let Some(daemon) = discover_live_daemon() {
        return daemon.toggle_firewall_rule(rule_id.to_string(), enabled);
    }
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
    if let Some(daemon) = discover_live_daemon() {
        return daemon.remove_firewall_rule(rule_id.to_string());
    }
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
    if let Some(daemon) = discover_live_daemon() {
        return daemon.set_kill_switch(active);
    }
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
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) =
            daemon.set_firewall_settings(interactive_mode_enabled, exfiltration_threshold_kbps)
    {
        return Ok(remote);
    }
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

// ============================================================================
// Phase 3: Privacy & Anonymity Shield (DNS, WireGuard, Tor & Leak Protection)
// ============================================================================

/// Returns the current Privacy Shield snapshot (DNS filter, WireGuard, Tor, leak protection, audit).
#[tauri::command]
fn get_privacy_state(state: State<'_, PrivacyState>) -> Result<PrivacyStateSnapshot, String> {
    get_privacy_state_impl(state.inner())
}

fn get_privacy_state_impl(state: &PrivacyState) -> Result<PrivacyStateSnapshot, String> {
    let controller = lock_privacy(state)?;
    Ok(controller.snapshot())
}

/// Updates encrypted DNS protocol, provider preset, custom endpoint, port, and blocklist categories.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn update_dns_settings(
    state: State<'_, PrivacyState>,
    enabled: bool,
    protocol: DnsProtocol,
    provider: DnsProviderPreset,
    custom_endpoint: Option<String>,
    listen_port: u16,
    enabled_categories: Vec<BlocklistCategory>,
) -> Result<PrivacyActionResult, String> {
    update_dns_settings_impl(
        state.inner(),
        enabled,
        protocol,
        provider,
        custom_endpoint,
        listen_port,
        enabled_categories,
    )
}

fn update_dns_settings_impl(
    state: &PrivacyState,
    enabled: bool,
    protocol: DnsProtocol,
    provider: DnsProviderPreset,
    custom_endpoint: Option<String>,
    listen_port: u16,
    enabled_categories: Vec<BlocklistCategory>,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.update_dns_settings(
        enabled,
        protocol,
        provider,
        custom_endpoint,
        listen_port,
        enabled_categories,
    )
}

/// Starts or stops the local loopback UDP DNS filter proxy.
#[tauri::command]
fn set_dns_proxy_running(
    state: State<'_, PrivacyState>,
    running: bool,
) -> Result<PrivacyActionResult, String> {
    set_dns_proxy_running_impl(state.inner(), running)
}

fn set_dns_proxy_running_impl(
    state: &PrivacyState,
    running: bool,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.set_dns_proxy_running(running)
}

/// Adds a domain to the custom DNS blocklist (`blocked = true`) or allowlist (`blocked = false`).
#[tauri::command]
fn add_dns_custom_domain(
    state: State<'_, PrivacyState>,
    domain: String,
    blocked: bool,
) -> Result<PrivacyActionResult, String> {
    add_dns_custom_domain_impl(state.inner(), domain, blocked)
}

fn add_dns_custom_domain_impl(
    state: &PrivacyState,
    domain: String,
    blocked: bool,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.add_custom_domain(domain, blocked)
}

/// Removes a domain from the custom DNS blocklist (`blocked = true`) or allowlist (`blocked = false`).
#[tauri::command]
fn remove_dns_custom_domain(
    state: State<'_, PrivacyState>,
    domain: String,
    blocked: bool,
) -> Result<PrivacyActionResult, String> {
    remove_dns_custom_domain_impl(state.inner(), domain, blocked)
}

fn remove_dns_custom_domain_impl(
    state: &PrivacyState,
    domain: String,
    blocked: bool,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.remove_custom_domain(domain, blocked)
}

/// Evaluates a domain against the active DNS blocklist engine, updating query counters and logs.
#[tauri::command]
fn test_dns_domain(
    state: State<'_, PrivacyState>,
    domain: String,
) -> Result<DnsCheckResult, String> {
    test_dns_domain_impl(state.inner(), &domain)
}

fn test_dns_domain_impl(state: &PrivacyState, domain: &str) -> Result<DnsCheckResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.test_dns_domain(domain)
}

/// Bulk-imports domains from hosts, AdGuard `||domain^`, or plain domain list text.
#[tauri::command]
fn import_dns_blocklist(
    state: State<'_, PrivacyState>,
    content: String,
) -> Result<PrivacyActionResult, String> {
    import_dns_blocklist_impl(state.inner(), &content)
}

fn import_dns_blocklist_impl(
    state: &PrivacyState,
    content: &str,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.import_blocklist_text(content)
}

/// Redirects host OS DNS to NetEye's local encrypted DNS proxy with automatic backup.
#[tauri::command]
fn apply_system_dns_redirect(
    state: State<'_, PrivacyState>,
) -> Result<PrivacyActionResult, String> {
    apply_system_dns_redirect_impl(state.inner())
}

fn apply_system_dns_redirect_impl(state: &PrivacyState) -> Result<PrivacyActionResult, String> {
    let listen_port = {
        let controller = lock_privacy(state)?;
        controller.snapshot().dns.listen_port
    };
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) = daemon.apply_system_dns(listen_port)
    {
        return Ok(remote);
    }
    let mut controller = lock_privacy(state)?;
    controller.apply_system_dns_redirect()
}

/// Restores host OS DNS settings from NetEye's saved backup.
#[tauri::command]
fn restore_system_dns(state: State<'_, PrivacyState>) -> Result<PrivacyActionResult, String> {
    restore_system_dns_impl(state.inner())
}

fn restore_system_dns_impl(state: &PrivacyState) -> Result<PrivacyActionResult, String> {
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) = daemon.restore_system_dns()
    {
        return Ok(remote);
    }
    let mut controller = lock_privacy(state)?;
    controller.restore_system_dns()
}

/// Explicitly downloads (opt-in HTTPS), caches offline, and activates a curated blocklist feed.
#[tauri::command]
fn refresh_blocklist_feed(
    state: State<'_, PrivacyState>,
    feed_id: String,
) -> Result<PrivacyActionResult, String> {
    refresh_blocklist_feed_impl(state.inner(), &feed_id)
}

fn refresh_blocklist_feed_impl(
    state: &PrivacyState,
    feed_id: &str,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.refresh_blocklist_feed(feed_id)
}

/// Parses and imports a WireGuard `.conf` profile (private keys stay in memory only).
#[tauri::command]
fn import_wireguard_profile(
    state: State<'_, PrivacyState>,
    name: String,
    config_text: String,
) -> Result<PrivacyActionResult, String> {
    import_wireguard_profile_impl(state.inner(), name, config_text)
}

fn import_wireguard_profile_impl(
    state: &PrivacyState,
    name: String,
    config_text: String,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.import_wireguard_profile(name, config_text)
}

/// Activates or deactivates a WireGuard profile (enforcing a single active profile).
#[tauri::command]
fn set_wireguard_profile_active(
    state: State<'_, PrivacyState>,
    profile_id: String,
    active: bool,
) -> Result<PrivacyActionResult, String> {
    set_wireguard_profile_active_impl(state.inner(), &profile_id, active)
}

fn set_wireguard_profile_active_impl(
    state: &PrivacyState,
    profile_id: &str,
    active: bool,
) -> Result<PrivacyActionResult, String> {
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) = daemon.set_wireguard_profile_active(profile_id.to_string(), active)
    {
        return Ok(remote);
    }
    let mut controller = lock_privacy(state)?;
    controller.set_wireguard_profile_active(profile_id, active)
}

/// Updates application split-tunneling mode and target apps for a WireGuard profile.
#[tauri::command]
fn update_wireguard_split_tunnel(
    state: State<'_, PrivacyState>,
    profile_id: String,
    mode: SplitTunnelMode,
    apps: Vec<String>,
) -> Result<PrivacyActionResult, String> {
    update_wireguard_split_tunnel_impl(state.inner(), &profile_id, mode, apps)
}

fn update_wireguard_split_tunnel_impl(
    state: &PrivacyState,
    profile_id: &str,
    mode: SplitTunnelMode,
    apps: Vec<String>,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.update_wireguard_split_tunnel(profile_id, mode, apps)
}

/// Removes an imported WireGuard profile by ID.
#[tauri::command]
fn remove_wireguard_profile(
    state: State<'_, PrivacyState>,
    profile_id: String,
) -> Result<PrivacyActionResult, String> {
    remove_wireguard_profile_impl(state.inner(), &profile_id)
}

fn remove_wireguard_profile_impl(
    state: &PrivacyState,
    profile_id: &str,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.remove_wireguard_profile(profile_id)
}

/// Updates Tor SOCKS5 routing, bridge, exit-country, and per-app routing settings.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn update_tor_config(
    state: State<'_, PrivacyState>,
    enabled: bool,
    routing_mode: TorRoutingMode,
    socks_port: u16,
    exit_country: Option<String>,
    use_bridges: bool,
    routed_apps: Vec<String>,
) -> Result<PrivacyActionResult, String> {
    update_tor_config_impl(
        state.inner(),
        enabled,
        routing_mode,
        socks_port,
        exit_country,
        use_bridges,
        routed_apps,
    )
}

fn update_tor_config_impl(
    state: &PrivacyState,
    enabled: bool,
    routing_mode: TorRoutingMode,
    socks_port: u16,
    exit_country: Option<String>,
    use_bridges: bool,
    routed_apps: Vec<String>,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    controller.update_tor_config(
        enabled,
        routing_mode,
        socks_port,
        exit_country,
        use_bridges,
        routed_apps,
    )
}

/// Updates leak-protection policy toggles and synchronizes `table inet neteye_privacy`.
#[tauri::command]
fn update_leak_protection(
    state: State<'_, PrivacyState>,
    strict_tunnel_kill_switch: bool,
    block_plain_dns: bool,
    block_ipv6_leaks: bool,
    webrtc_guard_planned: Option<bool>,
) -> Result<PrivacyActionResult, String> {
    update_leak_protection_impl(
        state.inner(),
        strict_tunnel_kill_switch,
        block_plain_dns,
        block_ipv6_leaks,
        webrtc_guard_planned,
    )
}

fn update_leak_protection_impl(
    state: &PrivacyState,
    strict_tunnel_kill_switch: bool,
    block_plain_dns: bool,
    block_ipv6_leaks: bool,
    webrtc_guard_planned: Option<bool>,
) -> Result<PrivacyActionResult, String> {
    let mut controller = lock_privacy(state)?;
    let mut local_result = controller.update_leak_protection(
        strict_tunnel_kill_switch,
        block_plain_dns,
        block_ipv6_leaks,
        webrtc_guard_planned,
    )?;

    // Mirror privacy leak-protection nftables rules through the privileged daemon when available.
    if let Some(daemon) = discover_live_daemon()
        && let Ok(remote) = daemon.sync_privacy_leak_protection(
            strict_tunnel_kill_switch,
            block_plain_dns,
            block_ipv6_leaks,
            webrtc_guard_planned,
        )
    {
        local_result.enforcement_mode = remote.enforcement_mode;
        local_result.state.runtime.enforcement_mode = remote.enforcement_mode;
    }

    Ok(local_result)
}

/// Runs a live privacy & leak audit against the current host network overview and returns the result.
#[tauri::command]
fn run_privacy_leak_audit(state: State<'_, PrivacyState>) -> Result<PrivacyActionResult, String> {
    run_privacy_leak_audit_impl(state.inner())
}

fn run_privacy_leak_audit_impl(state: &PrivacyState) -> Result<PrivacyActionResult, String> {
    // Collect OS network snapshot before taking the privacy controller mutex lock.
    let overview = neteye_platform::default_inspector().collect_overview();
    let mut controller = lock_privacy(state)?;
    Ok(controller.run_leak_audit_with_overview(&overview))
}

// ============================================================================
// Phase 4: Android APK Shield (VPN Policy Engine, ADB Bridge & Root Consent)
// ============================================================================

/// Returns the current Android Shield policy snapshot, `VpnService` intent plan, and ADB state.
#[tauri::command]
fn get_android_state(state: State<'_, AndroidState>) -> Result<AndroidStateSnapshot, String> {
    get_android_state_impl(state.inner())
}

fn get_android_state_impl(state: &AndroidState) -> Result<AndroidStateSnapshot, String> {
    let controller = lock_android(state)?;
    Ok(controller.snapshot())
}

/// Validates and updates Android `VpnService` tunnel and lockdown configuration.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn update_android_vpn_config(
    state: State<'_, AndroidState>,
    enabled: bool,
    mode: AndroidVpnMode,
    upstream_exit: AndroidUpstreamExit,
    dns_server: String,
    block_ads_trackers: bool,
    block_background_by_default: bool,
    strict_lockdown: bool,
    notify_new_app_connections: bool,
) -> Result<AndroidActionResult, String> {
    update_android_vpn_config_impl(
        state.inner(),
        enabled,
        mode,
        upstream_exit,
        dns_server,
        block_ads_trackers,
        block_background_by_default,
        strict_lockdown,
        notify_new_app_connections,
    )
}

#[allow(clippy::too_many_arguments)]
fn update_android_vpn_config_impl(
    state: &AndroidState,
    enabled: bool,
    mode: AndroidVpnMode,
    upstream_exit: AndroidUpstreamExit,
    dns_server: String,
    block_ads_trackers: bool,
    block_background_by_default: bool,
    strict_lockdown: bool,
    notify_new_app_connections: bool,
) -> Result<AndroidActionResult, String> {
    let mut controller = lock_android(state)?;
    controller.update_vpn_config(
        enabled,
        mode,
        upstream_exit,
        dns_server,
        block_ads_trackers,
        block_background_by_default,
        strict_lockdown,
        notify_new_app_connections,
    )
}

/// Updates per-app firewall, Wi-Fi/cellular, background, and upstream exit routing policies.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn set_android_app_policy(
    state: State<'_, AndroidState>,
    package_name: String,
    blocked: bool,
    allow_wifi: bool,
    allow_cellular: bool,
    allow_background: bool,
    route_via_exit: AndroidUpstreamExit,
) -> Result<AndroidActionResult, String> {
    set_android_app_policy_impl(
        state.inner(),
        package_name,
        blocked,
        allow_wifi,
        allow_cellular,
        allow_background,
        route_via_exit,
    )
}

fn set_android_app_policy_impl(
    state: &AndroidState,
    package_name: String,
    blocked: bool,
    allow_wifi: bool,
    allow_cellular: bool,
    allow_background: bool,
    route_via_exit: AndroidUpstreamExit,
) -> Result<AndroidActionResult, String> {
    let mut controller = lock_android(state)?;
    controller.set_app_policy(
        package_name,
        blocked,
        allow_wifi,
        allow_cellular,
        allow_background,
        route_via_exit,
    )
}

/// Validates and adds a new Android package entry to the policy catalog.
#[tauri::command]
fn add_android_app_entry(
    state: State<'_, AndroidState>,
    package_name: String,
    app_name: String,
    category: AndroidAppCategory,
) -> Result<AndroidActionResult, String> {
    add_android_app_entry_impl(state.inner(), package_name, app_name, category)
}

fn add_android_app_entry_impl(
    state: &AndroidState,
    package_name: String,
    app_name: String,
    category: AndroidAppCategory,
) -> Result<AndroidActionResult, String> {
    let mut controller = lock_android(state)?;
    controller.add_app_entry(package_name, app_name, category)
}

/// Updates explicit user consent for optional root-assisted Android diagnostics.
#[tauri::command]
fn set_android_root_consent(
    state: State<'_, AndroidState>,
    consented: bool,
) -> Result<AndroidActionResult, String> {
    set_android_root_consent_impl(state.inner(), consented)
}

fn set_android_root_consent_impl(
    state: &AndroidState,
    consented: bool,
) -> Result<AndroidActionResult, String> {
    let mut controller = lock_android(state)?;
    Ok(controller.set_root_consent(consented))
}

/// Probes connected Android devices/emulators via `adb devices -l`.
#[tauri::command]
fn scan_adb_devices(state: State<'_, AndroidState>) -> Result<AndroidActionResult, String> {
    scan_adb_devices_impl(state.inner())
}

fn scan_adb_devices_impl(state: &AndroidState) -> Result<AndroidActionResult, String> {
    let mut controller = lock_android(state)?;
    Ok(controller.scan_adb_devices())
}

// ============================================================================
// Phase 5: Browser Companion (Native Messaging Bridge, Manifests & Telemetry)
// ============================================================================

/// Returns the current Browser Companion posture snapshot, settings, telemetry, and host manifests.
#[tauri::command]
fn get_browser_companion_state(
    state: State<'_, BrowserState>,
) -> Result<BrowserCompanionStateSnapshot, String> {
    get_browser_companion_state_impl(state.inner())
}

fn get_browser_companion_state_impl(
    state: &BrowserState,
) -> Result<BrowserCompanionStateSnapshot, String> {
    let controller = lock_browser(state)?;
    Ok(controller.snapshot())
}

/// Updates browser privacy, WebRTC, fingerprinting, GPC, and kill-switch sync toggles.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn update_browser_shield_settings(
    state: State<'_, BrowserState>,
    webrtc_leak_block: bool,
    fingerprint_hardening: bool,
    canvas_noise: bool,
    webgl_masking: bool,
    audio_noise: bool,
    tracking_param_stripping: bool,
    global_privacy_control: bool,
    sync_with_desktop_kill_switch: bool,
) -> Result<BrowserActionResult, String> {
    update_browser_shield_settings_impl(
        state.inner(),
        webrtc_leak_block,
        fingerprint_hardening,
        canvas_noise,
        webgl_masking,
        audio_noise,
        tracking_param_stripping,
        global_privacy_control,
        sync_with_desktop_kill_switch,
    )
}

#[allow(clippy::too_many_arguments)]
fn update_browser_shield_settings_impl(
    state: &BrowserState,
    webrtc_leak_block: bool,
    fingerprint_hardening: bool,
    canvas_noise: bool,
    webgl_masking: bool,
    audio_noise: bool,
    tracking_param_stripping: bool,
    global_privacy_control: bool,
    sync_with_desktop_kill_switch: bool,
) -> Result<BrowserActionResult, String> {
    let mut controller = lock_browser(state)?;
    Ok(controller.update_settings(
        webrtc_leak_block,
        fingerprint_hardening,
        canvas_noise,
        webgl_masking,
        audio_noise,
        tracking_param_stripping,
        global_privacy_control,
        sync_with_desktop_kill_switch,
    ))
}

/// Validates and adds an exempt domain to the Browser Companion shield policy.
#[tauri::command]
fn add_browser_exempt_domain(
    state: State<'_, BrowserState>,
    domain: String,
) -> Result<BrowserActionResult, String> {
    add_browser_exempt_domain_impl(state.inner(), domain)
}

fn add_browser_exempt_domain_impl(
    state: &BrowserState,
    domain: String,
) -> Result<BrowserActionResult, String> {
    let mut controller = lock_browser(state)?;
    controller.add_exempt_domain(domain)
}

/// Removes an exempt domain from the Browser Companion shield policy.
#[tauri::command]
fn remove_browser_exempt_domain(
    state: State<'_, BrowserState>,
    domain: String,
) -> Result<BrowserActionResult, String> {
    remove_browser_exempt_domain_impl(state.inner(), domain)
}

fn remove_browser_exempt_domain_impl(
    state: &BrowserState,
    domain: String,
) -> Result<BrowserActionResult, String> {
    let mut controller = lock_browser(state)?;
    Ok(controller.remove_exempt_domain(domain))
}

/// Synchronizes live browser companion telemetry counters and records a fresh heartbeat.
#[tauri::command]
fn sync_browser_companion_telemetry(
    state: State<'_, BrowserState>,
    telemetry: BrowserTelemetryCounters,
) -> Result<BrowserActionResult, String> {
    sync_browser_companion_telemetry_impl(state.inner(), telemetry)
}

fn sync_browser_companion_telemetry_impl(
    state: &BrowserState,
    telemetry: BrowserTelemetryCounters,
) -> Result<BrowserActionResult, String> {
    let mut controller = lock_browser(state)?;
    Ok(controller.sync_telemetry(telemetry))
}

/// Installs the Native Messaging host manifest for Chrome, Chromium, or Firefox in one click.
#[tauri::command]
fn install_browser_native_host(
    state: State<'_, BrowserState>,
    browser: NativeHostBrowser,
    chrome_extension_id: Option<String>,
) -> Result<BrowserActionResult, String> {
    let controller = lock_browser(state.inner())?;
    controller.install_native_host_manifest(browser, chrome_extension_id.as_deref())
}

/// Removes the installed Native Messaging host manifest for the selected browser.
#[tauri::command]
fn uninstall_browser_native_host(
    state: State<'_, BrowserState>,
    browser: NativeHostBrowser,
) -> Result<BrowserActionResult, String> {
    let controller = lock_browser(state.inner())?;
    controller.uninstall_native_host_manifest(browser)
}

// ============================================================================
// Live Bandwidth Telemetry (HWiNFO Min/Avg/Peak), Diff Timeline & Audit Export
// ============================================================================

/// Samples live host bandwidth telemetry, HWiNFO Min/Avg/Peak counters, and connection diffs.
#[tauri::command]
fn sample_live_telemetry(
    state: State<'_, TelemetryState>,
) -> Result<LiveTelemetrySnapshot, String> {
    sample_live_telemetry_impl(state.inner())
}

fn sample_live_telemetry_impl(state: &TelemetryState) -> Result<LiveTelemetrySnapshot, String> {
    // Collect OS network snapshots before acquiring the telemetry mutex lock.
    let inspector = neteye_platform::default_inspector();
    let overview = inspector.collect_overview();
    let traffic = inspector.collect_live_traffic();

    let mut controller = lock_telemetry(state)?;
    Ok(controller.sample_with_snapshots(&overview, &traffic))
}

/// Resets HWiNFO Min/Avg/Peak counters, session totals, and history while keeping baselines.
#[tauri::command]
fn reset_telemetry_stats(
    state: State<'_, TelemetryState>,
) -> Result<LiveTelemetrySnapshot, String> {
    reset_telemetry_stats_impl(state.inner())
}

fn reset_telemetry_stats_impl(state: &TelemetryState) -> Result<LiveTelemetrySnapshot, String> {
    let mut controller = lock_telemetry(state)?;
    Ok(controller.reset_stats())
}

/// Returns the local offline 24h / 7d / 30d and per-application traffic history snapshot.
#[tauri::command]
fn get_traffic_history(state: State<'_, TelemetryState>) -> Result<TrafficHistorySnapshot, String> {
    get_traffic_history_impl(state.inner())
}

fn get_traffic_history_impl(state: &TelemetryState) -> Result<TrafficHistorySnapshot, String> {
    let controller = lock_telemetry(state)?;
    Ok(controller.traffic_history_snapshot())
}

/// Clears all local offline traffic history records.
#[tauri::command]
fn clear_traffic_history(
    state: State<'_, TelemetryState>,
) -> Result<TrafficHistorySnapshot, String> {
    clear_traffic_history_impl(state.inner())
}

fn clear_traffic_history_impl(state: &TelemetryState) -> Result<TrafficHistorySnapshot, String> {
    let mut controller = lock_telemetry(state)?;
    Ok(controller.clear_traffic_history())
}

/// Exports a comprehensive, secret-free security audit report in `"markdown"`/`"md"` or `"json"` format.
#[tauri::command]
fn export_security_report(
    telemetry: State<'_, TelemetryState>,
    firewall: State<'_, FirewallState>,
    privacy: State<'_, PrivacyState>,
    format: String,
) -> Result<String, String> {
    export_security_report_impl(
        telemetry.inner(),
        firewall.inner(),
        privacy.inner(),
        &format,
    )
}

fn export_security_report_impl(
    telemetry_state: &TelemetryState,
    firewall_state: &FirewallState,
    privacy_state: &PrivacyState,
    format: &str,
) -> Result<String, String> {
    let normalized = format.trim().to_ascii_lowercase();
    if !matches!(normalized.as_str(), "markdown" | "md" | "json") {
        return Err(format!(
            "Unsupported security report format '{format}'. Expected 'markdown', 'md', or 'json'."
        ));
    }

    // Collect OS network snapshots before acquiring any controller mutex lock.
    let inspector = neteye_platform::default_inspector();
    let overview = inspector.collect_overview();
    let inventory = inspector.collect_deep_inventory();
    let traffic = inspector.collect_live_traffic();

    let telemetry = {
        let mut controller = lock_telemetry(telemetry_state)?;
        controller.sample_with_snapshots(&overview, &traffic)
    };
    let firewall = {
        let controller = lock_firewall(firewall_state)?;
        controller.snapshot()
    };
    let privacy = {
        let controller = lock_privacy(privacy_state)?;
        controller.snapshot()
    };

    match normalized.as_str() {
        "markdown" | "md" => Ok(build_security_audit_markdown(
            &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
        )),
        "json" => build_security_audit_json(
            &overview, &inventory, &traffic, &firewall, &privacy, &telemetry,
        ),
        _ => unreachable!(),
    }
}

#[cfg(desktop)]
fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use tauri::Manager;

    let show_hide = MenuItem::with_id(app, "tray_show_hide", "Show / Hide NetEye", true, None::<&str>)?;
    let kill_switch = MenuItem::with_id(
        app,
        "tray_toggle_kill_switch",
        "Toggle Emergency Kill-Switch",
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(app, "tray_quit", "Quit NetEye", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_hide, &kill_switch, &quit])?;

    let mut builder = TrayIconBuilder::with_id("neteye-tray")
        .menu(&menu)
        .tooltip("NetEye — Network Intelligence & Firewall")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_show_hide" => {
                if let Some(window) = app.get_webview_window("main") {
                    if window.is_visible().unwrap_or(false) {
                        let _ = window.hide();
                    } else {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                }
            }
            "tray_toggle_kill_switch" => {
                let fw_state = app.state::<FirewallState>();
                let currently_active = get_firewall_state_impl(fw_state.inner())
                    .map(|s| s.kill_switch_active)
                    .unwrap_or(false);
                let _ = set_kill_switch_impl(fw_state.inner(), !currently_active);
            }
            "tray_quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _tray = builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(DesktopPreferencesState::default())
        .manage(Mutex::new(FirewallController::with_default_storage()))
        .manage(Mutex::new(PrivacyController::with_default_storage()))
        .manage(Mutex::new(AndroidController::with_default_storage()))
        .manage(Mutex::new(BrowserCompanionController::with_default_storage()))
        .manage(Mutex::new(TelemetryController::with_default_history_storage()));

    #[cfg(desktop)]
    let builder = builder
        .setup(|app| {
            if let Err(err) = setup_system_tray(app) {
                eprintln!("neteye: system tray initialization skipped: {err}");
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            use tauri::{Manager, WindowEvent};
            if let WindowEvent::CloseRequested { api, .. } = event {
                let prefs = window.app_handle().state::<DesktopPreferencesState>();
                if prefs.minimize_to_tray.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        });

    builder
        .invoke_handler(tauri::generate_handler![
            get_daemon_status,
            get_desktop_preferences,
            set_minimize_to_tray,
            get_network_overview,
            get_deep_network_inventory,
            get_live_traffic_snapshot,
            get_service_app_atlas,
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
            terminate_flagged_process,
            get_privacy_state,
            update_dns_settings,
            set_dns_proxy_running,
            add_dns_custom_domain,
            remove_dns_custom_domain,
            test_dns_domain,
            import_dns_blocklist,
            apply_system_dns_redirect,
            restore_system_dns,
            refresh_blocklist_feed,
            import_wireguard_profile,
            set_wireguard_profile_active,
            update_wireguard_split_tunnel,
            remove_wireguard_profile,
            update_tor_config,
            update_leak_protection,
            run_privacy_leak_audit,
            get_android_state,
            update_android_vpn_config,
            set_android_app_policy,
            add_android_app_entry,
            set_android_root_consent,
            scan_adb_devices,
            get_browser_companion_state,
            update_browser_shield_settings,
            add_browser_exempt_domain,
            remove_browser_exempt_domain,
            sync_browser_companion_telemetry,
            install_browser_native_host,
            uninstall_browser_native_host,
            sample_live_telemetry,
            reset_telemetry_stats,
            get_traffic_history,
            clear_traffic_history,
            export_security_report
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
    fn get_service_app_atlas_returns_valid_atlas_with_firewall_rules() {
        let state = Mutex::new(FirewallController::new_in_memory());
        let atlas = get_service_app_atlas_impl(&state).expect("get_service_app_atlas should succeed");
        assert!(atlas.collected_at_unix_ms > 0);
        assert_eq!(atlas.total_services, atlas.services.len());
        assert_eq!(atlas.total_apps, atlas.apps.len());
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

    #[test]
    fn phase3_privacy_commands_manage_dns_wireguard_tor_leak_and_audit() {
        let state = Mutex::new(PrivacyController::new_in_memory());

        let initial = get_privacy_state_impl(&state).expect("initial privacy state");
        assert!(initial.dns.enabled);
        assert!(initial.total_blocklist_entries >= 50);
        assert!(
            initial
                .privacy_nftables_preview
                .contains("table inet neteye_privacy")
        );

        let updated_dns = update_dns_settings_impl(
            &state,
            true,
            DnsProtocol::Doh,
            DnsProviderPreset::Mullvad,
            None,
            0,
            vec![BlocklistCategory::Ads, BlocklistCategory::Malware],
        )
        .expect("update dns settings");
        assert_eq!(updated_dns.state.dns.provider, DnsProviderPreset::Mullvad);

        let started = set_dns_proxy_running_impl(&state, true).expect("start dns proxy");
        assert!(started.state.runtime.dns_proxy_running);

        let added = add_dns_custom_domain_impl(&state, "ads.custom.test".to_string(), true)
            .expect("add custom blocked");
        assert_eq!(added.state.dns.custom_blocked_domains, vec!["ads.custom.test"]);

        let check = test_dns_domain_impl(&state, "sub.ads.custom.test").expect("test domain");
        assert!(check.blocked);
        assert_eq!(check.category.as_deref(), Some("custom"));

        let removed = remove_dns_custom_domain_impl(&state, "ads.custom.test".to_string(), true)
            .expect("remove custom blocked");
        assert!(removed.state.dns.custom_blocked_domains.is_empty());

        let wg_conf = "\
[Interface]\n\
PrivateKey = c2VjcmV0LWtleS10YXVyaS10ZXN0=\n\
Address = 10.90.0.2/32\n\
[Peer]\n\
PublicKey = cHVibGljLWtleS10YXVyaS10ZXN0LTEyMzQ1Ng==\n\
Endpoint = 198.51.100.77:51820\n\
AllowedIPs = 0.0.0.0/0\n";

        let imported = import_wireguard_profile_impl(
            &state,
            "Lab WG".to_string(),
            wg_conf.to_string(),
        )
        .expect("import wireguard");
        assert_eq!(imported.state.wireguard_profiles.len(), 1);
        let wg_id = imported.state.wireguard_profiles[0].id.clone();

        let activated = set_wireguard_profile_active_impl(&state, &wg_id, true)
            .expect("activate wireguard");
        assert_eq!(
            activated.state.runtime.active_wireguard_profile_id.as_deref(),
            Some(wg_id.as_str())
        );

        let split = update_wireguard_split_tunnel_impl(
            &state,
            &wg_id,
            SplitTunnelMode::IncludeApps,
            vec!["firefox".to_string()],
        )
        .expect("update split tunnel");
        assert_eq!(
            split.state.wireguard_profiles[0].split_tunnel_mode,
            SplitTunnelMode::IncludeApps
        );

        let tor_res = update_tor_config_impl(
            &state,
            false,
            TorRoutingMode::SelectedApps,
            9050,
            Some("SE".to_string()),
            true,
            vec!["curl".to_string()],
        )
        .expect("update tor");
        assert_eq!(tor_res.state.tor.exit_country.as_deref(), Some("SE"));

        let leak_res = update_leak_protection_impl(&state, true, true, true, None)
            .expect("update leak protection");
        assert!(
            leak_res
                .state
                .privacy_nftables_preview
                .contains("ip daddr 198.51.100.77 udp dport 51820 accept")
        );

        let audited = run_privacy_leak_audit_impl(&state).expect("run privacy leak audit");
        assert!(audited.success);
        let report = audited
            .state
            .last_leak_audit
            .expect("audit report present");
        assert_eq!(report.checks.len(), 6);
        assert!(report.privacy_score <= 100);

        let removed_wg = remove_wireguard_profile_impl(&state, &wg_id).expect("remove wg");
        assert!(removed_wg.state.wireguard_profiles.is_empty());

        let stopped = set_dns_proxy_running_impl(&state, false).expect("stop dns proxy");
        assert!(!stopped.state.runtime.dns_proxy_running);
    }

    #[test]
    fn phase4_android_commands_manage_vpn_apps_root_consent_and_adb() {
        let state = Mutex::new(AndroidController::new_in_memory());

        let initial = get_android_state_impl(&state).expect("initial android state");
        assert!(!initial.vpn_config.enabled);
        assert_eq!(initial.vpn_config.mode, AndroidVpnMode::RootlessVpn);
        assert!(!initial.root_diagnostics.root_mode_consented);
        assert!(initial.total_apps_count >= 6);
        assert!(
            initial
                .vpn_intent_plan
                .disallowed_from_vpn_packages
                .contains(&neteye_core::NETEYE_ANDROID_PACKAGE.to_string())
        );

        // RootAssisted must fail before explicit root consent.
        assert!(
            update_android_vpn_config_impl(
                &state,
                true,
                AndroidVpnMode::RootAssisted,
                AndroidUpstreamExit::Wireguard,
                "9.9.9.9".to_string(),
                true,
                true,
                false,
                true,
            )
            .is_err()
        );

        let consented = set_android_root_consent_impl(&state, true).expect("grant root consent");
        assert!(consented.success);
        assert!(consented.state.root_diagnostics.root_mode_consented);

        let updated_vpn = update_android_vpn_config_impl(
            &state,
            true,
            AndroidVpnMode::RootAssisted,
            AndroidUpstreamExit::Wireguard,
            "https://dns.quad9.net/dns-query".to_string(),
            true,
            true,
            false,
            true,
        )
        .expect("update android vpn config");
        assert!(updated_vpn.success);
        assert!(updated_vpn.state.vpn_config.enabled);
        assert_eq!(updated_vpn.state.vpn_config.mode, AndroidVpnMode::RootAssisted);
        assert_eq!(
            updated_vpn.state.vpn_config.dns_server,
            "https://dns.quad9.net/dns-query"
        );

        let added = add_android_app_entry_impl(
            &state,
            "com.protonvpn.android".to_string(),
            "Proton VPN".to_string(),
            AndroidAppCategory::User,
        )
        .expect("add android app entry");
        assert!(added.success);
        assert!(
            added
                .state
                .apps
                .iter()
                .any(|app| app.package_name == "com.protonvpn.android")
        );

        let updated_app = set_android_app_policy_impl(
            &state,
            "com.protonvpn.android".to_string(),
            true,
            false,
            false,
            false,
            AndroidUpstreamExit::Tor,
        )
        .expect("set android app policy");
        assert!(updated_app.success);
        assert!(
            updated_app
                .state
                .vpn_intent_plan
                .blocked_packages
                .contains(&"com.protonvpn.android".to_string())
        );

        // Self-block guard prevents blocking NetEye itself.
        assert!(
            set_android_app_policy_impl(
                &state,
                neteye_core::NETEYE_ANDROID_PACKAGE.to_string(),
                true,
                true,
                true,
                true,
                AndroidUpstreamExit::DirectFiltered,
            )
            .is_err()
        );

        let scanned = scan_adb_devices_impl(&state).expect("scan adb devices");
        assert!(scanned.success);
        assert!(!scanned.message.is_empty());

        let revoked = set_android_root_consent_impl(&state, false).expect("revoke root consent");
        assert!(!revoked.state.root_diagnostics.root_mode_consented);
        assert_eq!(revoked.state.vpn_config.mode, AndroidVpnMode::RootlessVpn);
    }

    #[test]
    fn phase5_browser_companion_commands_manage_settings_exemptions_and_telemetry() {
        let state = Mutex::new(BrowserCompanionController::new_in_memory());

        let initial = get_browser_companion_state_impl(&state).expect("initial browser state");
        assert_eq!(initial.native_host_name, neteye_core::NATIVE_HOST_NAME);
        assert_eq!(
            initial.extension_version,
            neteye_core::BROWSER_EXTENSION_VERSION
        );
        assert_eq!(
            initial.firefox_extension_id,
            neteye_core::FIREFOX_EXTENSION_ID
        );
        assert_eq!(
            initial.stripped_params_count,
            neteye_core::BUILTIN_TRACKING_PARAM_COUNT
        );
        assert!(!initial.companion_connected);
        assert_eq!(initial.native_host_targets.len(), 3);

        let updated = update_browser_shield_settings_impl(
            &state,
            true,
            true,
            false,
            true,
            false,
            true,
            true,
            false,
        )
        .expect("update browser settings");
        assert!(updated.success);
        assert!(updated.state.settings.webrtc_leak_block);
        assert!(!updated.state.settings.canvas_noise);
        assert!(!updated.state.settings.audio_noise);
        assert!(!updated.state.settings.sync_with_desktop_kill_switch);

        let added = add_browser_exempt_domain_impl(&state, "https://Call.Example.org/".to_string())
            .expect("add exempt domain");
        assert!(added.success);
        assert_eq!(added.state.settings.exempt_domains, vec!["call.example.org"]);

        // Invalid exempt domain is rejected.
        assert!(add_browser_exempt_domain_impl(&state, "not valid/domain".to_string()).is_err());

        let synced = sync_browser_companion_telemetry_impl(
            &state,
            BrowserTelemetryCounters {
                tracking_params_stripped: 54,
                fingerprint_attempts_mitigated: 11,
                webrtc_leaks_blocked: 4,
                blocked_trackers_count: 27,
                active_protected_tabs: 8,
            },
        )
        .expect("sync browser telemetry");
        assert!(synced.success);
        assert!(synced.state.companion_connected);
        assert!(synced.state.last_heartbeat_unix_ms.is_some());
        assert_eq!(synced.state.telemetry.tracking_params_stripped, 54);
        assert_eq!(synced.state.telemetry.active_protected_tabs, 8);

        let removed = remove_browser_exempt_domain_impl(&state, "call.example.org".to_string())
            .expect("remove exempt domain");
        assert!(removed.success);
        assert!(removed.state.settings.exempt_domains.is_empty());
    }

    #[test]
    fn telemetry_and_security_report_commands_sample_reset_and_export() {
        let telemetry = Mutex::new(TelemetryController::new());
        let firewall = Mutex::new(FirewallController::new_in_memory());
        let privacy = Mutex::new(PrivacyController::new_in_memory());

        let first = sample_live_telemetry_impl(&telemetry).expect("first telemetry sample");
        assert!(first.sampled_at_unix_ms > 0);
        assert_eq!(first.history.len(), 1);
        assert!(!first.interfaces.is_empty());

        let reset = reset_telemetry_stats_impl(&telemetry).expect("reset telemetry stats");
        assert_eq!(reset.session_rx_bytes, 0);
        assert_eq!(reset.session_tx_bytes, 0);
        assert_eq!(reset.peak_rx_bps, 0);
        assert!(reset.history.is_empty());

        let md = export_security_report_impl(&telemetry, &firewall, &privacy, "markdown")
            .expect("export markdown report");
        assert!(md.contains("# NetEye Security Audit Report"));
        assert!(md.contains("Live Throughput Telemetry"));
        assert!(md.contains("Active Risk Summary"));
        assert!(md.contains("Firewall Rules & Kill-Switch State"));
        assert!(md.contains("Privacy Score & Leak Audit Summary"));
        assert!(!md.contains("PrivateKey"));

        let md_alias = export_security_report_impl(&telemetry, &firewall, &privacy, "MD")
            .expect("export md alias report");
        assert!(md_alias.contains("# NetEye Security Audit Report"));

        let json = export_security_report_impl(&telemetry, &firewall, &privacy, "json")
            .expect("export json report");
        let parsed: neteye_core::SecurityAuditReport =
            serde_json::from_str(&json).expect("deserialize SecurityAuditReport");
        assert_eq!(
            parsed.schema_version,
            neteye_core::SECURITY_AUDIT_SCHEMA_VERSION
        );
        assert!(!parsed.host.hostname.is_empty());
        assert_eq!(parsed.privacy.leak_audit.checks.len(), 6);

        assert!(
            export_security_report_impl(&telemetry, &firewall, &privacy, "xml").is_err(),
            "unsupported export format must be rejected"
        );
    }
}
