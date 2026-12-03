use serde::{Deserialize, Serialize};

/// Overall security risk classification for a network state or connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Suspicious,
    Danger,
}

/// Connectivity status between the desktop app and the privileged NetEye daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonStatus {
    Standalone,
    Connected,
    Disconnected,
}

/// Classification of a host network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceKind {
    Wifi,
    Ethernet,
    Loopback,
    Vpn,
    Virtual,
    Unknown,
}

/// Summary snapshot of a single host network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceSummary {
    pub name: String,
    pub kind: InterfaceKind,
    pub is_up: bool,
    pub is_loopback: bool,
    pub mac_address: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub mtu: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// High-level host network snapshot returned to the UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkOverview {
    pub hostname: String,
    pub os_name: String,
    pub os_arch: String,
    pub online: bool,
    pub default_gateway: Option<String>,
    pub primary_interface: Option<String>,
    pub dns_servers: Vec<String>,
    pub interfaces: Vec<NetworkInterfaceSummary>,
    pub overall_risk: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub daemon_status: DaemonStatus,
    pub collected_at_unix_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn serializes_overview_with_camel_case_and_lowercase_enums() {
        let overview = NetworkOverview {
            hostname: "workstation".to_string(),
            os_name: "Linux".to_string(),
            os_arch: "x86_64".to_string(),
            online: true,
            default_gateway: Some("192.168.1.1".to_string()),
            primary_interface: Some("wlan0".to_string()),
            dns_servers: vec!["127.0.0.1".to_string()],
            interfaces: vec![NetworkInterfaceSummary {
                name: "wlan0".to_string(),
                kind: InterfaceKind::Wifi,
                is_up: true,
                is_loopback: false,
                mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                ipv4_addresses: vec!["192.168.1.42".to_string()],
                ipv6_addresses: vec!["fe80::1".to_string()],
                mtu: Some(1500),
                rx_bytes: 1024,
                tx_bytes: 2048,
            }],
            overall_risk: RiskLevel::Safe,
            risk_reasons: vec!["clean".to_string()],
            daemon_status: DaemonStatus::Standalone,
            collected_at_unix_ms: 1_700_000_000_000,
        };

        let json_value = serde_json::to_value(&overview).expect("serialize NetworkOverview");
        assert_eq!(json_value["hostname"], "workstation");
        assert_eq!(json_value["osName"], "Linux");
        assert_eq!(json_value["osArch"], "x86_64");
        assert_eq!(json_value["online"], true);
        assert_eq!(json_value["defaultGateway"], "192.168.1.1");
        assert_eq!(json_value["primaryInterface"], "wlan0");
        assert_eq!(json_value["dnsServers"][0], "127.0.0.1");
        assert_eq!(json_value["overallRisk"], "safe");
        assert_eq!(json_value["riskReasons"][0], "clean");
        assert_eq!(json_value["daemonStatus"], "standalone");
        assert_eq!(json_value["collectedAtUnixMs"], 1_700_000_000_000_u64);

        let iface = &json_value["interfaces"][0];
        assert_eq!(iface["name"], "wlan0");
        assert_eq!(iface["kind"], "wifi");
        assert_eq!(iface["isUp"], true);
        assert_eq!(iface["isLoopback"], false);
        assert_eq!(iface["macAddress"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(iface["ipv4Addresses"][0], "192.168.1.42");
        assert_eq!(iface["ipv6Addresses"][0], "fe80::1");
        assert_eq!(iface["mtu"], 1500);
        assert_eq!(iface["rxBytes"], 1024);
        assert_eq!(iface["txBytes"], 2048);

        let round_trip: NetworkOverview =
            serde_json::from_value(json_value).expect("deserialize NetworkOverview");
        assert_eq!(round_trip, overview);
    }

    #[test]
    fn serializes_all_enum_variants_as_lowercase() {
        assert_eq!(
            serde_json::to_value(RiskLevel::Safe).unwrap(),
            Value::String("safe".to_string())
        );
        assert_eq!(
            serde_json::to_value(RiskLevel::Suspicious).unwrap(),
            Value::String("suspicious".to_string())
        );
        assert_eq!(
            serde_json::to_value(RiskLevel::Danger).unwrap(),
            Value::String("danger".to_string())
        );

        assert_eq!(
            serde_json::to_value(DaemonStatus::Standalone).unwrap(),
            Value::String("standalone".to_string())
        );
        assert_eq!(
            serde_json::to_value(DaemonStatus::Connected).unwrap(),
            Value::String("connected".to_string())
        );
        assert_eq!(
            serde_json::to_value(DaemonStatus::Disconnected).unwrap(),
            Value::String("disconnected".to_string())
        );

        assert_eq!(
            serde_json::to_value(InterfaceKind::Wifi).unwrap(),
            Value::String("wifi".to_string())
        );
        assert_eq!(
            serde_json::to_value(InterfaceKind::Ethernet).unwrap(),
            Value::String("ethernet".to_string())
        );
        assert_eq!(
            serde_json::to_value(InterfaceKind::Loopback).unwrap(),
            Value::String("loopback".to_string())
        );
        assert_eq!(
            serde_json::to_value(InterfaceKind::Vpn).unwrap(),
            Value::String("vpn".to_string())
        );
        assert_eq!(
            serde_json::to_value(InterfaceKind::Virtual).unwrap(),
            Value::String("virtual".to_string())
        );
        assert_eq!(
            serde_json::to_value(InterfaceKind::Unknown).unwrap(),
            Value::String("unknown".to_string())
        );
    }
}
