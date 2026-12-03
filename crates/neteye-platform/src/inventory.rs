use std::net::IpAddr;

use neteye_core::{
    ArpNeighbor, DeepNetworkInventory, InterfaceDetailedStats, RouteEntry, WifiDetails,
    detect_arp_spoofing,
};
use sysinfo::Networks;

use crate::parsers::classify_interface;
use crate::{
    current_unix_ms, detect_is_up, detect_wireless, read_default_route, read_interface_mtu,
};

/// Collects detailed per-interface stats, routes, ARP table, and Wi-Fi details.
pub(crate) fn collect_deep_inventory() -> DeepNetworkInventory {
    let (primary_interface, default_gateway) = read_default_route();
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

        let speed_mbps = read_interface_speed_mbps(name);
        let counters = read_interface_counters(
            name,
            data.total_packets_received(),
            data.total_packets_transmitted(),
            data.total_errors_on_received(),
            data.total_errors_on_transmitted(),
        );

        interfaces.push(InterfaceDetailedStats {
            name: name.clone(),
            kind,
            is_up,
            is_loopback,
            mac_address,
            ipv4_addresses,
            ipv6_addresses,
            mtu,
            speed_mbps,
            rx_bytes: data.total_received(),
            tx_bytes: data.total_transmitted(),
            rx_packets: counters.rx_packets,
            tx_packets: counters.tx_packets,
            rx_errors: counters.rx_errors,
            tx_errors: counters.tx_errors,
            rx_dropped: counters.rx_dropped,
            tx_dropped: counters.tx_dropped,
        });
    }

    sort_detailed_interfaces(&mut interfaces, primary_interface.as_deref());

    let routes = read_all_routes();
    let mut arp_neighbors = read_arp_neighbors(default_gateway.as_deref());
    let arp_spoof_suspected = detect_arp_spoofing(&mut arp_neighbors);
    let wifi = read_wifi_details(&interfaces);

    DeepNetworkInventory {
        interfaces,
        routes,
        arp_neighbors,
        wifi,
        arp_spoof_suspected,
        collected_at_unix_ms: current_unix_ms(),
    }
}

struct InterfaceCounters {
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
}

fn sort_detailed_interfaces(
    interfaces: &mut [InterfaceDetailedStats],
    primary_interface: Option<&str>,
) {
    interfaces.sort_by(|a, b| {
        let rank = |iface: &InterfaceDetailedStats| -> u8 {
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

#[cfg(target_os = "linux")]
fn read_interface_speed_mbps(interface_name: &str) -> Option<u64> {
    let path = std::path::Path::new("/sys/class/net")
        .join(interface_name)
        .join("speed");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .and_then(|speed| (speed > 0).then_some(speed as u64))
}

#[cfg(not(target_os = "linux"))]
fn read_interface_speed_mbps(_interface_name: &str) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn read_interface_counters(
    interface_name: &str,
    fallback_rx_packets: u64,
    fallback_tx_packets: u64,
    fallback_rx_errors: u64,
    fallback_tx_errors: u64,
) -> InterfaceCounters {
    let base = std::path::Path::new("/sys/class/net")
        .join(interface_name)
        .join("statistics");

    let read_stat = |file: &str| -> Option<u64> {
        std::fs::read_to_string(base.join(file))
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
    };

    InterfaceCounters {
        rx_packets: read_stat("rx_packets").unwrap_or(fallback_rx_packets),
        tx_packets: read_stat("tx_packets").unwrap_or(fallback_tx_packets),
        rx_errors: read_stat("rx_errors").unwrap_or(fallback_rx_errors),
        tx_errors: read_stat("tx_errors").unwrap_or(fallback_tx_errors),
        rx_dropped: read_stat("rx_dropped").unwrap_or(0),
        tx_dropped: read_stat("tx_dropped").unwrap_or(0),
    }
}

#[cfg(not(target_os = "linux"))]
fn read_interface_counters(
    _interface_name: &str,
    fallback_rx_packets: u64,
    fallback_tx_packets: u64,
    fallback_rx_errors: u64,
    fallback_tx_errors: u64,
) -> InterfaceCounters {
    InterfaceCounters {
        rx_packets: fallback_rx_packets,
        tx_packets: fallback_tx_packets,
        rx_errors: fallback_rx_errors,
        tx_errors: fallback_tx_errors,
        rx_dropped: 0,
        tx_dropped: 0,
    }
}

#[cfg(target_os = "linux")]
fn read_all_routes() -> Vec<RouteEntry> {
    std::fs::read_to_string("/proc/net/route")
        .map(|content| crate::parsers::parse_proc_net_routes_all(&content))
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn read_all_routes() -> Vec<RouteEntry> {
    crate::windows::collect_windows_routes()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_all_routes() -> Vec<RouteEntry> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn read_arp_neighbors(default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
    std::fs::read_to_string("/proc/net/arp")
        .map(|content| crate::parsers::parse_proc_net_arp(&content, default_gateway))
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn read_arp_neighbors(default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
    crate::windows::collect_windows_arp(default_gateway)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_arp_neighbors(_default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn read_wifi_details(interfaces: &[InterfaceDetailedStats]) -> Option<WifiDetails> {
    use std::process::Command;

    use neteye_core::{InterfaceKind, assess_wifi_security};

    use crate::parsers::{
        freq_mhz_to_channel, parse_iw_link_output, parse_nmcli_wifi_security,
        parse_proc_net_wireless,
    };

    let proc_wifi = std::fs::read_to_string("/proc/net/wireless")
        .ok()
        .and_then(|content| parse_proc_net_wireless(&content));

    let candidate_iface = proc_wifi
        .as_ref()
        .map(|(iface, _, _)| iface.clone())
        .or_else(|| {
            interfaces
                .iter()
                .find(|iface| iface.is_up && iface.kind == InterfaceKind::Wifi)
                .map(|iface| iface.name.clone())
        })?;

    let (proc_signal, link_quality_percent) = match &proc_wifi {
        Some((iface, sig, quality)) if iface == &candidate_iface => (*sig, *quality),
        _ => (None, None),
    };

    let (ssid, bssid, frequency_mhz, iw_signal) = Command::new("iw")
        .args(["dev", &candidate_iface, "link"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_iw_link_output(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or((None, None, None, None));

    let signal_dbm = iw_signal.or(proc_signal);
    if proc_wifi.is_none() && ssid.is_none() && bssid.is_none() && frequency_mhz.is_none() {
        return None;
    }

    let channel = frequency_mhz.and_then(freq_mhz_to_channel);

    let security = Command::new("nmcli")
        .args(["-t", "-f", "ACTIVE,SECURITY", "dev", "wifi", "list", "--rescan", "no"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| parse_nmcli_wifi_security(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_else(|| "Unknown".to_string());

    let security_risk = assess_wifi_security(&security);

    Some(WifiDetails {
        interface: candidate_iface,
        ssid,
        bssid,
        frequency_mhz,
        channel,
        signal_dbm,
        link_quality_percent,
        security,
        security_risk,
    })
}

#[cfg(target_os = "windows")]
fn read_wifi_details(_interfaces: &[InterfaceDetailedStats]) -> Option<WifiDetails> {
    crate::windows::collect_windows_wifi()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_wifi_details(_interfaces: &[InterfaceDetailedStats]) -> Option<WifiDetails> {
    None
}
