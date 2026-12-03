use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::inventory::ArpNeighbor;
use crate::models::RiskLevel;
use crate::traffic::TrafficDirection;

/// High-level category for an offline threat intelligence signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatCategory {
    C2,
    Backdoor,
    Malware,
    Tracker,
    Cleartext,
    Exposed,
    Custom,
}

impl ThreatCategory {
    /// Returns the lowercase string identifier for this threat category.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::C2 => "c2",
            Self::Backdoor => "backdoor",
            Self::Malware => "malware",
            Self::Tracker => "tracker",
            Self::Cleartext => "cleartext",
            Self::Exposed => "exposed",
            Self::Custom => "custom",
        }
    }
}

/// Match result returned when a connection or socket hits a threat signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatMatch {
    pub category: String,
    pub reason: String,
}

/// Curated in-memory offline threat intelligence database for IPs, domains, and ports.
#[derive(Debug, Clone, Default)]
pub struct ThreatIntelDb {
    blocked_ips: HashMap<String, ThreatMatch>,
    blocked_domains: HashMap<String, ThreatMatch>,
    suspicious_ports: HashMap<u16, ThreatMatch>,
}

impl ThreatIntelDb {
    /// Creates an empty threat intelligence database.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a database pre-populated with curated offline signatures.
    pub fn default_offline() -> Self {
        let mut db = Self::new();

        // High-risk, C2, backdoor, and dangerous remote-access ports.
        let suspicious_ports: &[(u16, ThreatCategory, &str)] = &[
            (23, ThreatCategory::Cleartext, "Telnet cleartext remote administration port"),
            (1337, ThreatCategory::Backdoor, "Common backdoor and reverse-shell port"),
            (3389, ThreatCategory::Exposed, "Remote Desktop Protocol (RDP) high-value target port"),
            (4444, ThreatCategory::C2, "Metasploit default reverse shell / C2 port"),
            (5555, ThreatCategory::Exposed, "Android Debug Bridge (ADB) over TCP port"),
            (6667, ThreatCategory::C2, "IRC port frequently abused by botnet C2 channels"),
            (9001, ThreatCategory::C2, "Tor ORPort / common C2 relay port"),
            (31337, ThreatCategory::Backdoor, "Legacy backdoor / remote trojan port"),
        ];
        for &(port, category, reason) in suspicious_ports {
            db.add_suspicious_port(port, category.as_str(), reason);
        }

        // Known advertising, analytics, and telemetry tracker domains.
        let tracker_domains: &[(&str, &str)] = &[
            ("doubleclick.net", "Advertising tracker network"),
            ("googlesyndication.com", "Advertising syndication tracker"),
            ("google-analytics.com", "Web analytics telemetry endpoint"),
            ("graph.facebook.com", "Social graph telemetry endpoint"),
            ("pixel.facebook.com", "Cross-site tracking pixel"),
            ("telemetry.microsoft.com", "OS and application telemetry collector"),
            ("vortex.data.microsoft.com", "Telemetry event ingestion endpoint"),
            ("ads.tiktok.com", "Advertising tracker endpoint"),
            ("analytics.tiktok.com", "Behavioral analytics tracker"),
            ("mixpanel.com", "Product analytics tracker"),
            ("segment.io", "Customer data and telemetry pipeline"),
            ("hotjar.com", "Session recording and behavioral tracker"),
            ("scorecardresearch.com", "Audience measurement tracker"),
        ];
        for &(domain, reason) in tracker_domains {
            db.add_blocked_domain(domain, ThreatCategory::Tracker.as_str(), reason);
        }

        // RFC 5737 documentation IPs reserved for safe offline threat detection testing.
        db.add_blocked_ip(
            "198.51.100.66",
            ThreatCategory::C2.as_str(),
            "RFC 5737 documentation test C2 indicator",
        );
        db.add_blocked_ip(
            "203.0.113.99",
            ThreatCategory::Malware.as_str(),
            "RFC 5737 documentation test malware indicator",
        );

        db
    }

    /// Registers a blocklisted IP address.
    pub fn add_blocked_ip(
        &mut self,
        ip: impl Into<String>,
        category: impl Into<String>,
        reason: impl Into<String>,
    ) {
        let normalized = normalize_ip_key(&ip.into());
        self.blocked_ips.insert(
            normalized,
            ThreatMatch {
                category: category.into(),
                reason: reason.into(),
            },
        );
    }

    /// Registers a blocklisted domain (matches exact domain and subdomains).
    pub fn add_blocked_domain(
        &mut self,
        domain: impl Into<String>,
        category: impl Into<String>,
        reason: impl Into<String>,
    ) {
        let normalized = normalize_domain_key(&domain.into());
        if !normalized.is_empty() {
            self.blocked_domains.insert(
                normalized,
                ThreatMatch {
                    category: category.into(),
                    reason: reason.into(),
                },
            );
        }
    }

    /// Registers a high-risk or suspicious port number.
    pub fn add_suspicious_port(
        &mut self,
        port: u16,
        category: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.suspicious_ports.insert(
            port,
            ThreatMatch {
                category: category.into(),
                reason: reason.into(),
            },
        );
    }

    /// Returns the total number of signatures across all offline tables.
    pub fn entry_count(&self) -> usize {
        self.blocked_ips.len() + self.blocked_domains.len() + self.suspicious_ports.len()
    }

    /// Checks whether an IP address matches a blocklisted indicator.
    pub fn check_ip(&self, ip: &str) -> Option<&ThreatMatch> {
        let normalized = normalize_ip_key(ip);
        self.blocked_ips.get(&normalized)
    }

    /// Checks whether a domain (or any parent domain suffix) matches a blocklisted indicator.
    pub fn check_domain(&self, domain: &str) -> Option<&ThreatMatch> {
        let normalized = normalize_domain_key(domain);
        if normalized.is_empty() {
            return None;
        }

        if let Some(found) = self.blocked_domains.get(&normalized) {
            return Some(found);
        }

        let mut remaining = normalized.as_str();
        while let Some(dot_index) = remaining.find('.') {
            remaining = &remaining[dot_index + 1..];
            if let Some(found) = self.blocked_domains.get(remaining) {
                return Some(found);
            }
        }

        None
    }

    /// Checks whether a transport port is flagged in the suspicious port database.
    pub fn check_port(&self, port: u16) -> Option<&ThreatMatch> {
        self.suspicious_ports.get(&port)
    }
}

/// Returns `true` when `port` is a well-known encrypted transport port.
pub fn is_encrypted_standard_port(port: u16) -> bool {
    matches!(
        port,
        22 | 443 | 465 | 587 | 853 | 993 | 995 | 1194 | 8443 | 41641 | 51820
    )
}

/// Returns `true` when `port` is associated with a cleartext protocol.
pub fn is_cleartext_port(port: u16) -> bool {
    matches!(port, 21 | 23 | 25 | 69 | 80 | 110 | 143 | 8080)
}

/// Returns a human-readable service hint for common TCP/UDP ports.
pub fn service_hint_for_port(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        69 => Some("TFTP"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        123 => Some("NTP"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        465 => Some("SMTPS"),
        587 => Some("Submission"),
        631 => Some("CUPS"),
        853 => Some("DoT"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1194 => Some("OpenVPN"),
        1883 => Some("MQTT"),
        3000 => Some("Dev HTTP"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5353 => Some("mDNS"),
        5432 => Some("PostgreSQL"),
        5555 => Some("ADB"),
        5900 => Some("VNC"),
        6379 => Some("Redis"),
        8000 | 8080 => Some("HTTP-Alt"),
        8443 => Some("HTTPS-Alt"),
        27017 => Some("MongoDB"),
        41641 => Some("Tailscale"),
        51820 => Some("WireGuard"),
        _ => None,
    }
}

/// Returns `true` when `ip` is loopback, RFC 1918 private, link-local, unique-local, or unspecified.
pub fn is_local_or_private_ip(ip: &str) -> bool {
    let cleaned = strip_zone_id(ip.trim());
    let Ok(parsed) = cleaned.parse::<IpAddr>() else {
        return false;
    };

    match parsed {
        IpAddr::V4(v4) => is_local_or_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_local_or_private_v4(mapped);
            }
            let first = v6.segments()[0];
            let is_unique_local = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || is_unique_local || is_link_local
        }
    }
}

/// Returns `true` when `ip` is strictly a loopback address (`127.0.0.0/8` or `::1`).
pub fn is_loopback_ip(ip: &str) -> bool {
    let cleaned = strip_zone_id(ip.trim());
    let Ok(parsed) = cleaned.parse::<IpAddr>() else {
        return false;
    };

    match parsed {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback();
            }
            v6.is_loopback()
        }
    }
}

/// Returns `true` when a listening bind address is reachable beyond local loopback.
pub fn is_exposed_bind_address(address: &str) -> bool {
    !is_loopback_ip(address)
}

/// Scores a live connection against offline threat intel and transport heuristics.
///
/// Returns `(risk_level, risk_reasons, threat_category, prompt_recommended)`.
pub fn assess_live_connection(
    direction: TrafficDirection,
    remote_address: &str,
    remote_port: u16,
    remote_host: Option<&str>,
    process_known: bool,
    threat_db: &ThreatIntelDb,
) -> (RiskLevel, Vec<String>, Option<String>, bool) {
    let mut reasons = Vec::new();
    let mut threat_category: Option<String> = None;
    let mut is_danger = false;
    let mut is_suspicious = false;

    let is_local = is_local_or_private_ip(remote_address);
    let is_loopback = is_loopback_ip(remote_address);

    if let Some(matched) = threat_db.check_ip(remote_address) {
        is_danger = true;
        reasons.push("blocklisted_ip".to_string());
        threat_category = Some(matched.category.clone());
    }

    if let Some(host) = remote_host
        && let Some(matched) = threat_db.check_domain(host)
    {
        is_danger = true;
        reasons.push("blocklisted_domain".to_string());
        if threat_category.is_none() {
            threat_category = Some(matched.category.clone());
        }
    }

    if let Some(matched) = threat_db.check_port(remote_port) {
        is_danger = true;
        reasons.push("suspicious_port".to_string());
        if threat_category.is_none() {
            threat_category = Some(matched.category.clone());
        }
    }

    if direction == TrafficDirection::Inbound && !is_local {
        is_danger = true;
        reasons.push("inbound_unknown".to_string());
    }

    let mut flagged_cleartext = false;
    if is_cleartext_port(remote_port) && !is_loopback {
        is_suspicious = true;
        flagged_cleartext = true;
        reasons.push("cleartext_protocol".to_string());
    }

    if !process_known {
        is_suspicious = true;
        reasons.push("unverified_process".to_string());
    }

    let mut flagged_unknown_dest = false;
    if !is_local && !is_encrypted_standard_port(remote_port) && !flagged_cleartext {
        is_suspicious = true;
        flagged_unknown_dest = true;
        reasons.push("unknown_destination".to_string());
    }

    if is_danger {
        return (RiskLevel::Danger, reasons, threat_category, true);
    }

    if is_suspicious {
        let prompt_recommended = flagged_unknown_dest || (!process_known && !is_local);
        return (
            RiskLevel::Suspicious,
            reasons,
            threat_category,
            prompt_recommended,
        );
    }

    if is_local {
        reasons.push("local_network_peer".to_string());
    } else if is_encrypted_standard_port(remote_port) {
        reasons.push("encrypted_known_service".to_string());
    }

    (RiskLevel::Safe, reasons, None, false)
}

/// Scores a listening port based on bind exposure, process visibility, and threat signatures.
pub fn assess_listening_port(
    address: &str,
    port: u16,
    process_known: bool,
    threat_db: &ThreatIntelDb,
) -> (RiskLevel, Vec<String>) {
    let mut reasons = Vec::new();
    let mut is_danger = false;
    let mut is_suspicious = false;

    let is_exposed = is_exposed_bind_address(address);

    if threat_db.check_port(port).is_some() {
        is_danger = true;
        reasons.push("suspicious_port".to_string());
    }

    if is_exposed {
        is_suspicious = true;
        reasons.push("exposed_listening_port".to_string());
    }

    if !process_known {
        is_suspicious = true;
        reasons.push("unverified_process".to_string());
    }

    if is_danger {
        (RiskLevel::Danger, reasons)
    } else if is_suspicious {
        (RiskLevel::Suspicious, reasons)
    } else {
        (
            RiskLevel::Safe,
            vec!["local_only_port".to_string(), "clean".to_string()],
        )
    }
}

/// Classifies Wi-Fi security posture from a security descriptor string.
pub fn assess_wifi_security(security: &str) -> RiskLevel {
    let normalized = security.trim().to_ascii_uppercase();

    if normalized.contains("WPA3")
        || normalized.contains("WPA2")
        || normalized.contains("SAE")
        || normalized.contains("RSN")
    {
        return RiskLevel::Safe;
    }

    if normalized.is_empty()
        || normalized == "--"
        || normalized == "OPEN"
        || normalized == "NONE"
        || normalized.contains("WEP")
    {
        return RiskLevel::Danger;
    }

    RiskLevel::Suspicious
}

/// Flags ARP neighbors that share an identical non-zero MAC address across distinct IPs.
///
/// Returns `true` if potential ARP spoofing is detected.
pub fn detect_arp_spoofing(neighbors: &mut [ArpNeighbor]) -> bool {
    let mut ips_by_mac: HashMap<String, HashSet<String>> = HashMap::new();

    for neighbor in neighbors.iter() {
        let mac = neighbor.mac_address.trim().to_ascii_lowercase();
        if mac.is_empty() || mac == "00:00:00:00:00:00" || mac.contains("incomplete") {
            continue;
        }
        ips_by_mac
            .entry(mac)
            .or_default()
            .insert(neighbor.ip_address.trim().to_string());
    }

    let duplicate_macs: HashSet<String> = ips_by_mac
        .into_iter()
        .filter_map(|(mac, ips)| (ips.len() > 1).then_some(mac))
        .collect();

    for neighbor in neighbors.iter_mut() {
        let mac = neighbor.mac_address.trim().to_ascii_lowercase();
        neighbor.duplicate_mac_warning = duplicate_macs.contains(&mac);
    }

    !duplicate_macs.is_empty()
}

fn is_local_or_private_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
}

fn strip_zone_id(ip: &str) -> &str {
    ip.split('%').next().unwrap_or(ip)
}

fn normalize_ip_key(ip: &str) -> String {
    let cleaned = strip_zone_id(ip.trim());
    if let Ok(parsed) = cleaned.parse::<IpAddr>() {
        match parsed {
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return mapped.to_string();
                }
                v6.to_string()
            }
            IpAddr::V4(v4) => v4.to_string(),
        }
    } else {
        cleaned.to_ascii_lowercase()
    }
}

fn normalize_domain_key(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_offline_db_contains_curated_entries_and_matches_correctly() {
        let db = ThreatIntelDb::default_offline();
        assert!(db.entry_count() >= 20);

        assert!(db.check_ip("198.51.100.66").is_some());
        assert!(db.check_ip("::ffff:198.51.100.66").is_some());
        assert!(db.check_ip("203.0.113.99").is_some());
        assert!(db.check_ip("1.1.1.1").is_none());

        assert!(db.check_domain("doubleclick.net").is_some());
        assert!(db.check_domain("ad.doubleclick.net.").is_some());
        assert!(db.check_domain("TELEMETRY.MICROSOFT.COM").is_some());
        assert!(db.check_domain("notdoubleclick.net").is_none());

        assert!(db.check_port(4444).is_some());
        assert!(db.check_port(23).is_some());
        assert!(db.check_port(5555).is_some());
        assert!(db.check_port(443).is_none());
    }

    #[test]
    fn custom_entries_increment_count_and_match() {
        let mut db = ThreatIntelDb::new();
        assert_eq!(db.entry_count(), 0);

        db.add_blocked_ip("198.51.100.1", "custom", "test ip");
        db.add_blocked_domain("evil.example", "malware", "test domain");
        db.add_suspicious_port(12345, "backdoor", "test port");

        assert_eq!(db.entry_count(), 3);
        assert_eq!(db.check_ip("198.51.100.1").unwrap().category, "custom");
        assert_eq!(
            db.check_domain("c2.evil.example").unwrap().category,
            "malware"
        );
        assert_eq!(db.check_port(12345).unwrap().category, "backdoor");
    }

    #[test]
    fn classifies_ports_and_private_ips() {
        assert!(is_encrypted_standard_port(443));
        assert!(is_encrypted_standard_port(853));
        assert!(is_encrypted_standard_port(51820));
        assert!(!is_encrypted_standard_port(80));

        assert!(is_cleartext_port(80));
        assert!(is_cleartext_port(23));
        assert!(is_cleartext_port(8080));
        assert!(!is_cleartext_port(443));

        assert_eq!(service_hint_for_port(22), Some("SSH"));
        assert_eq!(service_hint_for_port(5432), Some("PostgreSQL"));
        assert_eq!(service_hint_for_port(631), Some("CUPS"));
        assert_eq!(service_hint_for_port(65000), None);

        assert!(is_local_or_private_ip("127.0.0.1"));
        assert!(is_local_or_private_ip("10.0.0.5"));
        assert!(is_local_or_private_ip("172.16.4.1"));
        assert!(is_local_or_private_ip("192.168.1.1"));
        assert!(is_local_or_private_ip("169.254.10.2"));
        assert!(is_local_or_private_ip("0.0.0.0"));
        assert!(is_local_or_private_ip("::1"));
        assert!(is_local_or_private_ip("::"));
        assert!(is_local_or_private_ip("fe80::1%eth0"));
        assert!(is_local_or_private_ip("fd12:3456:789a::1"));
        assert!(is_local_or_private_ip("fc00::1"));
        assert!(!is_local_or_private_ip("1.1.1.1"));
        assert!(!is_local_or_private_ip("2606:4700:4700::1111"));
    }

    #[test]
    fn assesses_live_connections_across_risk_levels() {
        let db = ThreatIntelDb::default_offline();

        let (level, reasons, category, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "1.1.1.1",
            443,
            Some("one.one.one.one"),
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Safe);
        assert_eq!(reasons, vec!["encrypted_known_service"]);
        assert_eq!(category, None);
        assert!(!prompt);

        let (level, reasons, _, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "192.168.1.10",
            5432,
            None,
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Safe);
        assert_eq!(reasons, vec!["local_network_peer"]);
        assert!(!prompt);

        let (level, reasons, category, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "198.51.100.66",
            443,
            None,
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Danger);
        assert!(reasons.contains(&"blocklisted_ip".to_string()));
        assert_eq!(category.as_deref(), Some("c2"));
        assert!(prompt);

        let (level, reasons, category, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "93.184.216.34",
            443,
            Some("ads.doubleclick.net"),
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Danger);
        assert!(reasons.contains(&"blocklisted_domain".to_string()));
        assert_eq!(category.as_deref(), Some("tracker"));
        assert!(prompt);

        let (level, reasons, _, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "93.184.216.34",
            4444,
            None,
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Danger);
        assert!(reasons.contains(&"suspicious_port".to_string()));
        assert!(prompt);

        let (level, reasons, _, prompt) = assess_live_connection(
            TrafficDirection::Inbound,
            "93.184.216.34",
            51234,
            None,
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Danger);
        assert!(reasons.contains(&"inbound_unknown".to_string()));
        assert!(prompt);

        let (level, reasons, _, _) = assess_live_connection(
            TrafficDirection::Outbound,
            "93.184.216.34",
            80,
            None,
            true,
            &db,
        );
        assert_eq!(level, RiskLevel::Suspicious);
        assert!(reasons.contains(&"cleartext_protocol".to_string()));

        let (level, reasons, _, prompt) = assess_live_connection(
            TrafficDirection::Outbound,
            "93.184.216.34",
            19999,
            None,
            false,
            &db,
        );
        assert_eq!(level, RiskLevel::Suspicious);
        assert!(reasons.contains(&"unverified_process".to_string()));
        assert!(reasons.contains(&"unknown_destination".to_string()));
        assert!(prompt);
    }

    #[test]
    fn assesses_listening_ports() {
        let db = ThreatIntelDb::default_offline();

        let (level, reasons) = assess_listening_port("127.0.0.1", 5432, true, &db);
        assert_eq!(level, RiskLevel::Safe);
        assert!(reasons.contains(&"local_only_port".to_string()));
        assert!(reasons.contains(&"clean".to_string()));

        let (level, reasons) = assess_listening_port("0.0.0.0", 8080, true, &db);
        assert_eq!(level, RiskLevel::Suspicious);
        assert!(reasons.contains(&"exposed_listening_port".to_string()));

        let (level, reasons) = assess_listening_port("0.0.0.0", 5555, false, &db);
        assert_eq!(level, RiskLevel::Danger);
        assert!(reasons.contains(&"suspicious_port".to_string()));
        assert!(reasons.contains(&"exposed_listening_port".to_string()));
        assert!(reasons.contains(&"unverified_process".to_string()));
    }

    #[test]
    fn assesses_wifi_security_levels() {
        assert_eq!(assess_wifi_security("WPA3"), RiskLevel::Safe);
        assert_eq!(assess_wifi_security("WPA2-PSK"), RiskLevel::Safe);
        assert_eq!(assess_wifi_security("WPA2 WPA3"), RiskLevel::Safe);
        assert_eq!(assess_wifi_security("WPA"), RiskLevel::Suspicious);
        assert_eq!(assess_wifi_security("Unknown"), RiskLevel::Suspicious);
        assert_eq!(assess_wifi_security("Open"), RiskLevel::Danger);
        assert_eq!(assess_wifi_security("WEP"), RiskLevel::Danger);
        assert_eq!(assess_wifi_security("--"), RiskLevel::Danger);
    }

    #[test]
    fn detects_arp_spoofing_for_duplicate_non_zero_macs() {
        let mut neighbors = vec![
            ArpNeighbor {
                ip_address: "192.168.1.1".to_string(),
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                interface: "wlan0".to_string(),
                state: "reachable".to_string(),
                is_gateway: true,
                duplicate_mac_warning: false,
            },
            ArpNeighbor {
                ip_address: "192.168.1.50".to_string(),
                mac_address: "AA:BB:CC:DD:EE:FF".to_string(),
                interface: "wlan0".to_string(),
                state: "reachable".to_string(),
                is_gateway: false,
                duplicate_mac_warning: false,
            },
            ArpNeighbor {
                ip_address: "192.168.1.99".to_string(),
                mac_address: "00:00:00:00:00:00".to_string(),
                interface: "wlan0".to_string(),
                state: "incomplete".to_string(),
                is_gateway: false,
                duplicate_mac_warning: false,
            },
            ArpNeighbor {
                ip_address: "192.168.1.100".to_string(),
                mac_address: "00:00:00:00:00:00".to_string(),
                interface: "wlan0".to_string(),
                state: "incomplete".to_string(),
                is_gateway: false,
                duplicate_mac_warning: false,
            },
        ];

        assert!(detect_arp_spoofing(&mut neighbors));
        assert!(neighbors[0].duplicate_mac_warning);
        assert!(neighbors[1].duplicate_mac_warning);
        assert!(!neighbors[2].duplicate_mac_warning);
        assert!(!neighbors[3].duplicate_mac_warning);
    }
}
