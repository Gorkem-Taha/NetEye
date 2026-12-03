use serde::{Deserialize, Serialize};

use crate::models::{InterfaceKind, RiskLevel};

/// Detailed per-interface statistics including packet, error, drop counters and link speed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceDetailedStats {
    pub name: String,
    pub kind: InterfaceKind,
    pub is_up: bool,
    pub is_loopback: bool,
    pub mac_address: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub mtu: Option<u32>,
    pub speed_mbps: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// Entry from the host IPv4 routing table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    pub interface: String,
    pub destination: String,
    pub gateway: String,
    pub netmask: String,
    pub metric: u32,
    pub is_default: bool,
}

/// Entry from the host ARP neighbor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpNeighbor {
    pub ip_address: String,
    pub mac_address: String,
    pub interface: String,
    pub state: String,
    pub is_gateway: bool,
    pub duplicate_mac_warning: bool,
}

/// Wireless link metadata and security posture for an active Wi-Fi interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiDetails {
    pub interface: String,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub frequency_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub link_quality_percent: Option<u8>,
    pub security: String,
    pub security_risk: RiskLevel,
}

/// Deep host network inventory combining interface telemetry, routing, ARP, and Wi-Fi state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepNetworkInventory {
    pub interfaces: Vec<InterfaceDetailedStats>,
    pub routes: Vec<RouteEntry>,
    pub arp_neighbors: Vec<ArpNeighbor>,
    pub wifi: Option<WifiDetails>,
    pub arp_spoof_suspected: bool,
    pub collected_at_unix_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_deep_inventory_with_camel_case_and_lowercase_enums() {
        let inventory = DeepNetworkInventory {
            interfaces: vec![InterfaceDetailedStats {
                name: "wlan0".to_string(),
                kind: InterfaceKind::Wifi,
                is_up: true,
                is_loopback: false,
                mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                ipv4_addresses: vec!["192.168.1.42".to_string()],
                ipv6_addresses: vec!["fe80::1".to_string()],
                mtu: Some(1500),
                speed_mbps: Some(866),
                rx_bytes: 1000,
                tx_bytes: 2000,
                rx_packets: 10,
                tx_packets: 20,
                rx_errors: 0,
                tx_errors: 1,
                rx_dropped: 2,
                tx_dropped: 3,
            }],
            routes: vec![RouteEntry {
                interface: "wlan0".to_string(),
                destination: "0.0.0.0".to_string(),
                gateway: "192.168.1.1".to_string(),
                netmask: "0.0.0.0".to_string(),
                metric: 600,
                is_default: true,
            }],
            arp_neighbors: vec![ArpNeighbor {
                ip_address: "192.168.1.1".to_string(),
                mac_address: "11:22:33:44:55:66".to_string(),
                interface: "wlan0".to_string(),
                state: "reachable".to_string(),
                is_gateway: true,
                duplicate_mac_warning: false,
            }],
            wifi: Some(WifiDetails {
                interface: "wlan0".to_string(),
                ssid: Some("HomeNet".to_string()),
                bssid: Some("11:22:33:44:55:66".to_string()),
                frequency_mhz: Some(5180),
                channel: Some(36),
                signal_dbm: Some(-52),
                link_quality_percent: Some(82),
                security: "WPA3".to_string(),
                security_risk: RiskLevel::Safe,
            }),
            arp_spoof_suspected: false,
            collected_at_unix_ms: 1_700_000_000_000,
        };

        let val = serde_json::to_value(&inventory).expect("serialize DeepNetworkInventory");
        assert_eq!(val["interfaces"][0]["speedMbps"], 866);
        assert_eq!(val["interfaces"][0]["rxPackets"], 10);
        assert_eq!(val["interfaces"][0]["txDropped"], 3);
        assert_eq!(val["interfaces"][0]["kind"], "wifi");
        assert_eq!(val["routes"][0]["isDefault"], true);
        assert_eq!(val["arpNeighbors"][0]["ipAddress"], "192.168.1.1");
        assert_eq!(val["arpNeighbors"][0]["duplicateMacWarning"], false);
        assert_eq!(val["wifi"]["frequencyMhz"], 5180);
        assert_eq!(val["wifi"]["linkQualityPercent"], 82);
        assert_eq!(val["wifi"]["securityRisk"], "safe");
        assert_eq!(val["arpSpoofSuspected"], false);
        assert_eq!(val["collectedAtUnixMs"], 1_700_000_000_000_u64);

        let round_trip: DeepNetworkInventory =
            serde_json::from_value(val).expect("deserialize DeepNetworkInventory");
        assert_eq!(round_trip, inventory);
    }
}
