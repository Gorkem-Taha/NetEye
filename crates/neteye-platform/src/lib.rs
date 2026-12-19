pub mod android;
pub mod blocklist_feeds;
pub mod browser;
pub mod daemon_ipc;
pub mod diagnostics;
pub mod firewall;
pub mod history;
pub mod inventory;
pub mod parsers;
pub mod privacy;
pub mod system_dns;
pub mod telemetry;
pub mod tls_dns;
pub mod traffic;
pub mod windows;
pub mod wireguard;

pub use android::{AndroidController, parse_adb_devices_output, probe_adb_devices};
pub use blocklist_feeds::{BlocklistFeedStore, CURATED_BLOCKLIST_FEEDS, CuratedFeedSpec};
pub use browser::{
    BrowserCompanionController, COMPANION_HEARTBEAT_TIMEOUT_MS, detect_native_host_targets,
};
pub use daemon_ipc::{
    DaemonIpcClient, DaemonIpcServerHandle, DaemonSharedControllers, daemon_socket_candidates,
    probe_daemon_ipc_status, resolve_default_server_socket_path,
};
pub use firewall::{
    FirewallBackend, FirewallController, KernelRuleContext, SystemFirewallBackend,
    collect_kernel_rule_context, default_firewall_backend, generate_nftables_script,
    generate_nftables_script_with_context, parse_proc_cgroup_v2_path,
};
pub use history::TrafficHistoryStore;
pub use privacy::{
    DnsProxySharedState, LocalDnsProxyHandle, PrivacyController, check_tor_socks_reachable,
    generate_privacy_nftables_script,
};
pub use system_dns::{
    SystemDnsManager, build_system_dns_command_preview, is_safe_interface_name,
};
pub use telemetry::TelemetryController;
pub use tls_dns::{
    DnsSnoopingCache, describe_upstream_transport, forward_dns_over_https, forward_dns_over_tls,
    global_dns_snooping_cache, https_get_plain_text,
};

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use neteye_core::{
    DaemonStatus, DeepNetworkInventory, LiveTrafficSnapshot, NetworkDiagnostics,
    NetworkInterfaceSummary, NetworkOverview, evaluate_overview_risk,
};
use sysinfo::{InterfaceOperationalState, Networks, System};

use crate::parsers::classify_interface;

/// Cross-platform interface for inspecting host network state.
pub trait NetworkInspector: Send + Sync {
    fn collect_overview(&self) -> NetworkOverview;
    fn collect_deep_inventory(&self) -> DeepNetworkInventory;
    fn collect_live_traffic(&self) -> LiveTrafficSnapshot;
    fn run_diagnostics(&self, include_external_ip: bool) -> NetworkDiagnostics;
}

/// Default host-backed network inspector using `sysinfo` and OS-native files.
#[derive(Debug, Default)]
pub struct SystemNetworkInspector;

/// Returns the default platform [`NetworkInspector`].
pub fn default_inspector() -> Box<dyn NetworkInspector> {
    Box::new(SystemNetworkInspector)
}

impl NetworkInspector for SystemNetworkInspector {
    fn collect_overview(&self) -> NetworkOverview {
        let hostname = System::host_name().unwrap_or_else(|| "unknown".to_string());
        let os_name = System::name().unwrap_or_else(|| std::env::consts::OS.to_string());
        let os_arch = std::env::consts::ARCH.to_string();

        #[cfg(target_os = "windows")]
        let (primary_interface, default_gateway, dns_servers) =
            windows::collect_windows_gateway_and_dns();

        #[cfg(not(target_os = "windows"))]
        let ((primary_interface, default_gateway), dns_servers) =
            (read_default_route(), read_dns_servers());

        let networks = Networks::new_with_refreshed_list();
        let mut interfaces = Vec::with_capacity(networks.len());

        for (name, data) in &networks {
            let is_wireless = detect_wireless(name);
            let (kind, is_loopback) = classify_interface(name, is_wireless);

            let mut ipv4_addresses = Vec::new();
            let mut ipv6_addresses = Vec::new();
            for ip_net in data.ip_networks() {
                match ip_net.addr {
                    IpAddr::V4(v4) => {
                        let addr = v4.to_string();
                        if !ipv4_addresses.contains(&addr) {
                            ipv4_addresses.push(addr);
                        }
                    }
                    IpAddr::V6(v6) => {
                        let addr = v6.to_string();
                        if !ipv6_addresses.contains(&addr) {
                            ipv6_addresses.push(addr);
                        }
                    }
                }
            }
            ipv4_addresses.sort();
            ipv6_addresses.sort();

            let has_addresses = !ipv4_addresses.is_empty() || !ipv6_addresses.is_empty();
            let is_primary = primary_interface.as_deref() == Some(name.as_str());
            let is_up = detect_is_up(
                name,
                data.operational_state(),
                is_loopback,
                has_addresses || is_primary,
            );

            let mac = data.mac_address();
            let mac_address = if mac.is_unspecified() {
                None
            } else {
                Some(mac.to_string())
            };

            let mtu = read_interface_mtu(name)
                .or_else(|| u32::try_from(data.mtu()).ok().filter(|&value| value > 0));

            interfaces.push(NetworkInterfaceSummary {
                name: name.clone(),
                kind,
                is_up,
                is_loopback,
                mac_address,
                ipv4_addresses,
                ipv6_addresses,
                mtu,
                rx_bytes: data.total_received(),
                tx_bytes: data.total_transmitted(),
            });
        }

        sort_interfaces(&mut interfaces, primary_interface.as_deref());

        let online = default_gateway.is_some()
            || interfaces.iter().any(|iface| {
                iface.is_up
                    && !iface.is_loopback
                    && (!iface.ipv4_addresses.is_empty() || !iface.ipv6_addresses.is_empty())
            });

        let (overall_risk, risk_reasons) =
            evaluate_overview_risk(&interfaces, &dns_servers, online);

        NetworkOverview {
            hostname,
            os_name,
            os_arch,
            online,
            default_gateway,
            primary_interface,
            dns_servers,
            interfaces,
            overall_risk,
            risk_reasons,
            daemon_status: DaemonStatus::Standalone,
            collected_at_unix_ms: current_unix_ms(),
        }
    }

    fn collect_deep_inventory(&self) -> DeepNetworkInventory {
        inventory::collect_deep_inventory()
    }

    fn collect_live_traffic(&self) -> LiveTrafficSnapshot {
        traffic::collect_live_traffic()
    }

    fn run_diagnostics(&self, include_external_ip: bool) -> NetworkDiagnostics {
        diagnostics::run_diagnostics(include_external_ip)
    }
}

/// Sorts interfaces deterministically: primary first, then active non-loopback, then rest by name.
pub fn sort_interfaces(
    interfaces: &mut [NetworkInterfaceSummary],
    primary_interface: Option<&str>,
) {
    interfaces.sort_by(|a, b| {
        let rank = |iface: &NetworkInterfaceSummary| -> u8 {
            if primary_interface.is_some_and(|primary| primary == iface.name) {
                0
            } else if iface.is_up && !iface.is_loopback {
                1
            } else {
                2
            }
        };

        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });
}

pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_default_route() -> (Option<String>, Option<String>) {
    let Ok(content) = std::fs::read_to_string("/proc/net/route") else {
        return (None, None);
    };

    match parsers::parse_proc_net_route(&content) {
        Some((iface, gateway)) => (Some(iface), Some(gateway)),
        None => (None, None),
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn read_default_route() -> (Option<String>, Option<String>) {
    let (iface, gateway, _dns) = windows::collect_windows_gateway_and_dns();
    (iface, gateway)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) fn read_default_route() -> (Option<String>, Option<String>) {
    (None, None)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_dns_servers() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|content| parsers::parse_resolv_conf(&content))
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
pub(crate) fn read_dns_servers() -> Vec<String> {
    let (_iface, _gateway, dns) = windows::collect_windows_gateway_and_dns();
    dns
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) fn read_dns_servers() -> Vec<String> {
    Vec::new()
}

#[cfg(target_os = "linux")]
pub(crate) fn detect_wireless(interface_name: &str) -> bool {
    std::path::Path::new("/sys/class/net")
        .join(interface_name)
        .join("wireless")
        .exists()
}

#[cfg(target_os = "windows")]
pub(crate) fn detect_wireless(interface_name: &str) -> bool {
    let lower = interface_name.to_ascii_lowercase();
    lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wireless")
        || lower.contains("wlan")
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) fn detect_wireless(_interface_name: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub(crate) fn read_interface_mtu(interface_name: &str) -> Option<u32> {
    let path = std::path::Path::new("/sys/class/net")
        .join(interface_name)
        .join("mtu");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .filter(|&mtu| mtu > 0)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_interface_mtu(_interface_name: &str) -> Option<u32> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn detect_is_up(
    interface_name: &str,
    fallback_state: InterfaceOperationalState,
    is_loopback: bool,
    has_active_signal: bool,
) -> bool {
    let path = std::path::Path::new("/sys/class/net")
        .join(interface_name)
        .join("operstate");

    if let Ok(raw) = std::fs::read_to_string(path) {
        match raw.trim().to_ascii_lowercase().as_str() {
            "up" => return true,
            "down" | "lowerlayerdown" | "notpresent" | "testing" => return false,
            "unknown" | "dormant" => return is_loopback || has_active_signal,
            _ => {}
        }
    }

    operational_state_is_up(fallback_state, is_loopback, has_active_signal)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn detect_is_up(
    _interface_name: &str,
    fallback_state: InterfaceOperationalState,
    is_loopback: bool,
    has_active_signal: bool,
) -> bool {
    operational_state_is_up(fallback_state, is_loopback, has_active_signal)
}

fn operational_state_is_up(
    state: InterfaceOperationalState,
    is_loopback: bool,
    has_active_signal: bool,
) -> bool {
    match state {
        InterfaceOperationalState::Up => true,
        InterfaceOperationalState::Unknown | InterfaceOperationalState::Dormant => {
            is_loopback || has_active_signal
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use neteye_core::{DaemonStatus, InterfaceKind};

    use super::*;

    fn iface(
        name: &str,
        kind: InterfaceKind,
        is_up: bool,
        is_loopback: bool,
    ) -> NetworkInterfaceSummary {
        NetworkInterfaceSummary {
            name: name.to_string(),
            kind,
            is_up,
            is_loopback,
            mac_address: None,
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            mtu: Some(1500),
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    #[test]
    fn sorts_interfaces_deterministically() {
        let mut list = vec![
            iface("lo", InterfaceKind::Loopback, true, true),
            iface("eth1", InterfaceKind::Ethernet, false, false),
            iface("wg0", InterfaceKind::Vpn, true, false),
            iface("wlan0", InterfaceKind::Wifi, true, false),
            iface("docker0", InterfaceKind::Virtual, true, false),
            iface("eth0", InterfaceKind::Ethernet, false, false),
        ];

        sort_interfaces(&mut list, Some("wlan0"));

        let names: Vec<&str> = list.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["wlan0", "docker0", "wg0", "eth0", "eth1", "lo"]
        );
    }

    #[test]
    fn default_inspector_collects_valid_overview() {
        let overview = default_inspector().collect_overview();
        assert!(!overview.hostname.is_empty());
        assert!(!overview.os_name.is_empty());
        assert!(!overview.os_arch.is_empty());
        assert_eq!(overview.daemon_status, DaemonStatus::Standalone);
        assert!(!overview.risk_reasons.is_empty());
        assert!(overview.collected_at_unix_ms > 0);
    }

    #[test]
    fn default_inspector_collects_deep_inventory() {
        let inventory = default_inspector().collect_deep_inventory();
        assert!(inventory.collected_at_unix_ms > 0);
        assert!(!inventory.interfaces.is_empty());
    }

    #[test]
    fn default_inspector_collects_live_traffic() {
        let snapshot = default_inspector().collect_live_traffic();
        assert!(snapshot.collected_at_unix_ms > 0);
        assert!(snapshot.threat_db_entries > 0);
        assert_eq!(snapshot.summary.total_connections, snapshot.connections.len());
        assert_eq!(
            snapshot.summary.listening_count,
            snapshot.listening_ports.len()
        );
        assert_eq!(
            snapshot.summary.safe_count
                + snapshot.summary.suspicious_count
                + snapshot.summary.danger_count,
            snapshot.summary.total_connections
        );
    }
}
