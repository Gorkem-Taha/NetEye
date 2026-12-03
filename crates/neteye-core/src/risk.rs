use serde::{Deserialize, Serialize};

use crate::models::{InterfaceKind, NetworkInterfaceSummary, RiskLevel};

/// Direction of an observed network connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionDirection {
    Outbound,
    Inbound,
}

/// Signals used to score an individual process network connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRiskInput {
    pub process_name: String,
    pub is_verified_binary: bool,
    pub is_encrypted: bool,
    pub is_known_destination: bool,
    pub is_blocklisted: bool,
    pub direction: ConnectionDirection,
    pub upload_bytes_per_sec: u64,
    pub exfiltration_threshold_bps: u64,
}

/// Risk evaluation outcome for a single network connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub reasons: Vec<String>,
    pub prompt_user: bool,
}

/// Evaluates host-wide network posture from interface state, DNS configuration, and connectivity.
pub fn evaluate_overview_risk(
    interfaces: &[NetworkInterfaceSummary],
    dns_servers: &[String],
    online: bool,
) -> (RiskLevel, Vec<String>) {
    if !online {
        return (RiskLevel::Suspicious, vec!["offline".to_string()]);
    }

    let mut reasons = Vec::new();

    let active_physical_uplinks = interfaces
        .iter()
        .filter(|iface| {
            iface.is_up
                && !iface.is_loopback
                && matches!(iface.kind, InterfaceKind::Wifi | InterfaceKind::Ethernet)
        })
        .count();

    if dns_servers.is_empty() {
        reasons.push("no_dns".to_string());
    } else if !dns_servers
        .iter()
        .any(|server| matches!(server.trim(), "127.0.0.1" | "::1"))
    {
        reasons.push("plain_dns".to_string());
    }

    if active_physical_uplinks > 1 {
        reasons.push("multiple_active_uplinks".to_string());
    }

    if reasons.is_empty() {
        reasons.push("clean".to_string());
        (RiskLevel::Safe, reasons)
    } else {
        (RiskLevel::Suspicious, reasons)
    }
}

/// Evaluates risk for a single connection and decides whether to prompt the user.
pub fn evaluate_connection_risk(input: &ConnectionRiskInput) -> RiskAssessment {
    let mut reasons = Vec::new();
    let mut is_danger = false;
    let mut is_suspicious = false;

    if input.is_blocklisted {
        is_danger = true;
        reasons.push("blocklisted_destination".to_string());
    }

    if input.direction == ConnectionDirection::Inbound && !input.is_known_destination {
        is_danger = true;
        reasons.push("unknown_inbound_connection".to_string());
    }

    if input.upload_bytes_per_sec > 0
        && input.upload_bytes_per_sec >= input.exfiltration_threshold_bps
        && !input.is_known_destination
    {
        is_danger = true;
        reasons.push("high_upload_to_unknown_destination".to_string());
    }

    if !input.is_encrypted {
        is_suspicious = true;
        reasons.push("unencrypted_traffic".to_string());
    }

    if !input.is_verified_binary {
        is_suspicious = true;
        reasons.push("unverified_binary".to_string());
    }

    if !input.is_known_destination {
        is_suspicious = true;
        reasons.push("unknown_destination".to_string());
    }

    if is_danger {
        RiskAssessment {
            level: RiskLevel::Danger,
            reasons,
            prompt_user: true,
        }
    } else if is_suspicious {
        RiskAssessment {
            level: RiskLevel::Suspicious,
            reasons,
            prompt_user: !input.is_known_destination,
        }
    } else {
        RiskAssessment {
            level: RiskLevel::Safe,
            reasons: vec!["clean".to_string()],
            prompt_user: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_iface(name: &str, kind: InterfaceKind, is_up: bool, is_loopback: bool) -> NetworkInterfaceSummary {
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
    fn overview_offline_returns_suspicious_with_offline_reason() {
        let interfaces = vec![make_iface("wlan0", InterfaceKind::Wifi, false, false)];
        let (level, reasons) = evaluate_overview_risk(&interfaces, &["1.1.1.1".to_string()], false);
        assert_eq!(level, RiskLevel::Suspicious);
        assert_eq!(reasons, vec!["offline"]);
    }

    #[test]
    fn overview_clean_with_loopback_dns_and_single_uplink() {
        let interfaces = vec![
            make_iface("wlan0", InterfaceKind::Wifi, true, false),
            make_iface("wg0", InterfaceKind::Vpn, true, false),
            make_iface("docker0", InterfaceKind::Virtual, true, false),
            make_iface("lo", InterfaceKind::Loopback, true, true),
        ];
        let (level, reasons) =
            evaluate_overview_risk(&interfaces, &["127.0.0.1".to_string()], true);
        assert_eq!(level, RiskLevel::Safe);
        assert_eq!(reasons, vec!["clean"]);
    }

    #[test]
    fn overview_clean_with_ipv6_loopback_dns() {
        let interfaces = vec![make_iface("eth0", InterfaceKind::Ethernet, true, false)];
        let (level, reasons) = evaluate_overview_risk(&interfaces, &["::1".to_string()], true);
        assert_eq!(level, RiskLevel::Safe);
        assert_eq!(reasons, vec!["clean"]);
    }

    #[test]
    fn overview_detects_no_dns() {
        let interfaces = vec![make_iface("eth0", InterfaceKind::Ethernet, true, false)];
        let (level, reasons) = evaluate_overview_risk(&interfaces, &[], true);
        assert_eq!(level, RiskLevel::Suspicious);
        assert_eq!(reasons, vec!["no_dns"]);
    }

    #[test]
    fn overview_detects_plain_dns() {
        let interfaces = vec![make_iface("wlan0", InterfaceKind::Wifi, true, false)];
        let (level, reasons) = evaluate_overview_risk(
            &interfaces,
            &["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            true,
        );
        assert_eq!(level, RiskLevel::Suspicious);
        assert_eq!(reasons, vec!["plain_dns"]);
    }

    #[test]
    fn overview_detects_multiple_active_physical_uplinks() {
        let interfaces = vec![
            make_iface("wlan0", InterfaceKind::Wifi, true, false),
            make_iface("eth0", InterfaceKind::Ethernet, true, false),
        ];
        let (level, reasons) =
            evaluate_overview_risk(&interfaces, &["127.0.0.1".to_string()], true);
        assert_eq!(level, RiskLevel::Suspicious);
        assert_eq!(reasons, vec!["multiple_active_uplinks"]);
    }

    #[test]
    fn overview_combines_plain_dns_and_multiple_uplinks() {
        let interfaces = vec![
            make_iface("wlan0", InterfaceKind::Wifi, true, false),
            make_iface("enp0s3", InterfaceKind::Ethernet, true, false),
        ];
        let (level, reasons) = evaluate_overview_risk(&interfaces, &["9.9.9.9".to_string()], true);
        assert_eq!(level, RiskLevel::Suspicious);
        assert_eq!(reasons, vec!["plain_dns", "multiple_active_uplinks"]);
    }

    fn safe_connection_input() -> ConnectionRiskInput {
        ConnectionRiskInput {
            process_name: "firefox".to_string(),
            is_verified_binary: true,
            is_encrypted: true,
            is_known_destination: true,
            is_blocklisted: false,
            direction: ConnectionDirection::Outbound,
            upload_bytes_per_sec: 1024,
            exfiltration_threshold_bps: 10_000_000,
        }
    }

    #[test]
    fn connection_safe_when_all_checks_pass() {
        let result = evaluate_connection_risk(&safe_connection_input());
        assert_eq!(result.level, RiskLevel::Safe);
        assert_eq!(result.reasons, vec!["clean"]);
        assert!(!result.prompt_user);
    }

    #[test]
    fn connection_danger_when_blocklisted() {
        let mut input = safe_connection_input();
        input.is_blocklisted = true;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Danger);
        assert!(result.prompt_user);
        assert!(result.reasons.contains(&"blocklisted_destination".to_string()));
    }

    #[test]
    fn connection_danger_when_inbound_from_unknown_destination() {
        let mut input = safe_connection_input();
        input.direction = ConnectionDirection::Inbound;
        input.is_known_destination = false;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Danger);
        assert!(result.prompt_user);
        assert!(result.reasons.contains(&"unknown_inbound_connection".to_string()));
    }

    #[test]
    fn connection_danger_on_exfiltration_threshold_to_unknown_destination() {
        let mut input = safe_connection_input();
        input.is_known_destination = false;
        input.upload_bytes_per_sec = 10_000_000;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Danger);
        assert!(result.prompt_user);
        assert!(result
            .reasons
            .contains(&"high_upload_to_unknown_destination".to_string()));
    }

    #[test]
    fn connection_suspicious_without_prompt_when_known_destination_unencrypted() {
        let mut input = safe_connection_input();
        input.is_encrypted = false;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert!(!result.prompt_user);
        assert!(result.reasons.contains(&"unencrypted_traffic".to_string()));
    }

    #[test]
    fn connection_suspicious_without_prompt_when_unverified_binary_known_dest() {
        let mut input = safe_connection_input();
        input.is_verified_binary = false;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert!(!result.prompt_user);
        assert!(result.reasons.contains(&"unverified_binary".to_string()));
    }

    #[test]
    fn connection_suspicious_with_prompt_when_outbound_unknown_destination() {
        let mut input = safe_connection_input();
        input.is_known_destination = false;
        let result = evaluate_connection_risk(&input);
        assert_eq!(result.level, RiskLevel::Suspicious);
        assert!(result.prompt_user);
        assert!(result.reasons.contains(&"unknown_destination".to_string()));
    }
}
