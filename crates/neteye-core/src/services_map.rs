use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::firewall::{ManagedFirewallRule, RuleTargetType};
use crate::models::RiskLevel;
use crate::rules::RuleAction;
use crate::threat_intel::is_encrypted_standard_port;
use crate::traffic::{LiveTrafficSnapshot, TrafficDirection, TransportProtocol};

const UNKNOWN_PROCESS_NAME: &str = "Unknown";

/// High-level functional category for an observed network service or port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceCategory {
    Web,
    Dns,
    Remote,
    LocalNetwork,
    VpnPrivacy,
    Database,
    Mail,
    System,
    Danger,
    Custom,
}

/// Process-level consumer participating in a specific [`ServiceUsageGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAppConsumer {
    pub process_name: String,
    pub known_app_key: Option<String>,
    pub pids: Vec<u32>,
    pub process_path: Option<String>,
    pub process_sha256: Option<String>,
    pub connection_count: usize,
    pub outbound_count: usize,
    pub inbound_count: usize,
    pub listening_count: usize,
    pub remote_addresses: Vec<String>,
    pub is_blocked_by_rule: bool,
    pub risk_level: RiskLevel,
}

/// Aggregated network service group showing which processes consume or expose a port/protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceUsageGroup {
    pub id: String,
    pub service_key: String,
    pub service_name: String,
    pub port: u16,
    pub protocols: Vec<TransportProtocol>,
    pub category: ServiceCategory,
    pub is_encrypted: bool,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub total_connections: usize,
    pub outbound_count: usize,
    pub inbound_count: usize,
    pub listening_count: usize,
    pub apps: Vec<ServiceAppConsumer>,
}

/// Aggregated application group showing all services, listening ports, and remotes used by a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUsageGroup {
    pub process_name: String,
    pub known_app_key: Option<String>,
    pub is_system_process: bool,
    pub pids: Vec<u32>,
    pub process_path: Option<String>,
    pub process_sha256: Option<String>,
    pub total_connections: usize,
    pub outbound_count: usize,
    pub inbound_count: usize,
    pub listening_ports: Vec<u16>,
    pub services_used: Vec<String>,
    pub service_keys: Vec<String>,
    pub remote_addresses: Vec<String>,
    pub is_blocked_by_rule: bool,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
}

/// Bidirectional Service ↔ Application network usage atlas built from live host traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAppAtlas {
    pub services: Vec<ServiceUsageGroup>,
    pub apps: Vec<AppUsageGroup>,
    pub total_services: usize,
    pub total_apps: usize,
    pub total_connections: usize,
    pub collected_at_unix_ms: u64,
}

/// Classifies a `(port, protocol)` pair into `(service_key, display_name, category, is_encrypted)`.
pub fn classify_service(
    port: u16,
    protocol: TransportProtocol,
) -> (&'static str, String, ServiceCategory, bool) {
    match port {
        443 if matches!(protocol, TransportProtocol::Udp | TransportProtocol::Udp6) => {
            ("quic", "QUIC / HTTP3".to_string(), ServiceCategory::Web, true)
        }
        443 => ("https", "HTTPS".to_string(), ServiceCategory::Web, true),
        8443 => ("https_alt", "HTTPS-Alt".to_string(), ServiceCategory::Web, true),
        80 | 8080 => ("http", "HTTP".to_string(), ServiceCategory::Web, false),
        53 => ("dns", "DNS".to_string(), ServiceCategory::Dns, false),
        853 => ("dot", "DNS-over-TLS".to_string(), ServiceCategory::Dns, true),
        5353 => (
            "mdns",
            "mDNS".to_string(),
            ServiceCategory::LocalNetwork,
            false,
        ),
        123 => ("ntp", "NTP".to_string(), ServiceCategory::System, false),
        22 => ("ssh", "SSH".to_string(), ServiceCategory::Remote, true),
        3389 => ("rdp", "RDP".to_string(), ServiceCategory::Remote, false),
        5900 => ("vnc", "VNC".to_string(), ServiceCategory::Remote, false),
        51820 | 41641 | 1194 => (
            "vpn_tunnel",
            "WireGuard / VPN".to_string(),
            ServiceCategory::VpnPrivacy,
            true,
        ),
        9050 | 9051 | 9150 => (
            "tor",
            "Tor".to_string(),
            ServiceCategory::VpnPrivacy,
            true,
        ),
        5432 | 3306 | 6379 | 27017 => (
            "database",
            "Database".to_string(),
            ServiceCategory::Database,
            false,
        ),
        25 | 465 | 587 | 143 | 993 | 110 | 995 => (
            "mail",
            "Mail".to_string(),
            ServiceCategory::Mail,
            matches!(port, 465 | 587 | 993 | 995),
        ),
        631 => (
            "cups",
            "CUPS Printing".to_string(),
            ServiceCategory::LocalNetwork,
            false,
        ),
        445 | 139 => (
            "smb",
            "SMB File Sharing".to_string(),
            ServiceCategory::LocalNetwork,
            false,
        ),
        21 => ("ftp", "FTP".to_string(), ServiceCategory::Remote, false),
        23 | 4444 | 5555 | 6667 | 1337 | 31337 => (
            "suspicious_service",
            format!("High-Risk Port {port}"),
            ServiceCategory::Danger,
            false,
        ),
        _ => (
            "custom",
            format!("Port {port}"),
            ServiceCategory::Custom,
            is_encrypted_standard_port(port),
        ),
    }
}

/// Identifies well-known Linux/Windows user applications and system daemons.
///
/// Returns `(known_app_key, is_system_process)`.
pub fn identify_known_process(process_name: &str) -> (Option<&'static str>, bool) {
    let trimmed = process_name.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(UNKNOWN_PROCESS_NAME) {
        return (None, false);
    }

    let lower = trimmed.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);

    match stem {
        // Web browsers
        "firefox" | "firefox-bin" | "firefox-esr" | "librewolf" | "waterfox" | "zen-bin"
        | "floorp" => (Some("firefox"), false),
        "chrome" | "google-chrome" | "chromium" | "chromium-browser" => (Some("chrome"), false),
        "brave" | "brave-browser" => (Some("brave"), false),
        "msedge" | "microsoft-edge" => (Some("msedge"), false),
        "vivaldi" | "vivaldi-bin" | "opera" => (Some("browser"), false),

        // Editors & developer tools
        "code" | "code-oss" | "codium" | "vscodium" | "cursor" | "windsurf" => (Some("code"), false),
        "git" | "git-remote-http" | "git-remote-https" | "git-remote-ssh" => (Some("git"), false),
        "curl" => (Some("curl"), false),
        "wget" => (Some("wget"), false),
        "node" | "nodejs" | "bun" | "deno" | "npm" | "pnpm" | "yarn" => (Some("node"), false),
        "cargo" | "rustc" | "rustup" => (Some("cargo"), false),
        "ssh" | "scp" | "sftp" => (Some("ssh"), false),

        // Messaging & social
        "discord" | "discordcanary" | "discordptb" | "vesktop" | "equibop" | "ewog" => {
            (Some("discord"), false)
        }
        "telegram" | "telegram-desktop" | "telegram-deskto" | "ayugram-desktop" => {
            (Some("telegram"), false)
        }
        "signal" | "signal-desktop" => (Some("signal"), false),
        "slack" => (Some("slack"), false),
        "thunderbird" => (Some("thunderbird"), false),

        // Media, gaming & file transfer
        "spotify" => (Some("spotify"), false),
        "steam" | "steamwebhelper" => (Some("steam"), false),
        "vlc" | "mpv" => (Some("media"), false),
        "qbittorrent" | "transmission-gtk" | "transmission-daemon" | "deluged" => {
            (Some("torrent"), false)
        }

        // NetEye components
        "neteye" | "neteye-daemon" | "neteye-app" => (Some("neteye"), false),

        // Privacy, VPN & container daemons
        "tor" => (Some("tor"), true),
        "tailscaled" => (Some("tailscaled"), true),
        "openvpn" | "wg-quick" | "mullvad-daemon" | "protonvpn" => (Some("vpn"), true),
        "dockerd" | "containerd" | "containerd-shim" | "docker-proxy" | "podman" => {
            (Some("docker"), true)
        }

        // Linux system networking & core daemons (including 15-char /proc/<pid>/comm names)
        "systemd-resolved" | "systemd-resolve" => (Some("systemd_resolved"), true),
        "systemd-timesyncd" | "systemd-timesyn" | "chronyd" | "ntpd" => {
            (Some("systemd_timesyncd"), true)
        }
        "systemd-networkd" | "systemd-network" => (Some("systemd_networkd"), true),
        "networkmanager" => (Some("network_manager"), true),
        "avahi-daemon" => (Some("avahi"), true),
        "cupsd" | "cups-browsed" => (Some("cups"), true),
        "sshd" => (Some("sshd"), true),
        "wpa_supplicant" => (Some("wpa_supplicant"), true),
        "dhclient" | "dhcpcd" | "dnsmasq" | "unbound" => (Some("dhcp_client"), true),
        "postgres" | "mysqld" | "mariadbd" | "redis-server" | "mongod" => (Some("database"), true),
        "nginx" | "apache2" | "httpd" | "caddy" => (Some("web_server"), true),

        // Windows core OS processes
        "svchost" => (Some("windows_svchost"), true),
        "lsass" => (Some("windows_lsass"), true),
        "explorer" => (Some("windows_explorer"), true),
        "system" | "ntoskrnl" | "services" | "wininit" | "csrss" | "smss" | "spoolsv"
        | "msmpeng" | "searchhost" | "runtimebroker" | "taskhostw" | "smartscreen" | "wuauclt"
        | "tiworker" => (Some("windows_system"), true),

        _ if stem == "python" || stem.starts_with("python3") || stem == "pip" || stem == "uv" => {
            (Some("python"), false)
        }
        _ if stem.starts_with("systemd-") => (Some("systemd"), true),
        _ => (None, false),
    }
}

struct ConsumerAcc {
    process_name: String,
    known_app_key: Option<String>,
    pids: BTreeSet<u32>,
    process_path: Option<String>,
    process_sha256: Option<String>,
    connection_count: usize,
    outbound_count: usize,
    inbound_count: usize,
    listening_count: usize,
    remote_addresses: BTreeSet<String>,
    risk_level: RiskLevel,
}

struct ServiceAcc {
    service_key: &'static str,
    service_name: String,
    port: u16,
    protocols: Vec<TransportProtocol>,
    category: ServiceCategory,
    is_encrypted: bool,
    risk_level: RiskLevel,
    risk_reasons: Vec<String>,
    seen_reasons: HashSet<String>,
    total_connections: usize,
    outbound_count: usize,
    inbound_count: usize,
    listening_count: usize,
    apps: HashMap<String, ConsumerAcc>,
}

struct AppAcc {
    process_name: String,
    known_app_key: Option<String>,
    is_system_process: bool,
    pids: BTreeSet<u32>,
    process_path: Option<String>,
    process_sha256: Option<String>,
    total_connections: usize,
    outbound_count: usize,
    inbound_count: usize,
    listening_ports: BTreeSet<u16>,
    used_ports: HashSet<u16>,
    services_used: BTreeSet<String>,
    service_keys: BTreeSet<String>,
    remote_addresses: BTreeSet<String>,
    risk_level: RiskLevel,
    risk_reasons: Vec<String>,
    seen_reasons: HashSet<String>,
}

struct BlockRuleLookup {
    blocked_apps: HashSet<String>,
    blocked_ports: HashSet<u16>,
}

impl BlockRuleLookup {
    fn from_rules(rules: &[ManagedFirewallRule]) -> Self {
        let mut blocked_apps = HashSet::new();
        let mut blocked_ports = HashSet::new();

        for rule in rules
            .iter()
            .filter(|rule| rule.enabled && rule.action == RuleAction::Block)
        {
            match rule.target_type {
                RuleTargetType::App => {
                    let normalized = rule.target_value.trim().to_ascii_lowercase();
                    if !normalized.is_empty() {
                        blocked_apps.insert(normalized);
                    }
                }
                RuleTargetType::Port => {
                    if let Ok(port) = rule.target_value.trim().parse::<u16>()
                        && port > 0
                    {
                        blocked_ports.insert(port);
                    }
                }
                RuleTargetType::Domain | RuleTargetType::Ip => {}
            }
        }

        Self {
            blocked_apps,
            blocked_ports,
        }
    }

    fn is_process_blocked(&self, process_name: &str) -> bool {
        if process_name.eq_ignore_ascii_case(UNKNOWN_PROCESS_NAME) {
            return false;
        }
        let lower = process_name.trim().to_ascii_lowercase();
        if self.blocked_apps.contains(&lower) {
            return true;
        }
        if let Some(stem) = lower.strip_suffix(".exe") {
            return self.blocked_apps.contains(stem);
        }
        false
    }

    fn is_port_blocked(&self, port: u16) -> bool {
        self.blocked_ports.contains(&port)
    }
}

/// Builds a bidirectional Service ↔ App usage atlas from a live traffic snapshot and firewall rules.
pub fn build_service_app_atlas(
    snapshot: &LiveTrafficSnapshot,
    rules: &[ManagedFirewallRule],
) -> ServiceAppAtlas {
    let block_lookup = BlockRuleLookup::from_rules(rules);
    let mut service_map: HashMap<(&'static str, u16), ServiceAcc> = HashMap::new();
    let mut app_map: HashMap<String, AppAcc> = HashMap::new();

    for conn in &snapshot.connections {
        let service_port = match conn.direction {
            TrafficDirection::Outbound => conn.remote_port,
            TrafficDirection::Inbound | TrafficDirection::Listening => conn.local_port,
        };
        let (service_key, service_name, category, is_encrypted) =
            classify_service(service_port, conn.protocol);

        let (display_name, app_key_norm) = normalize_process_name(conn.process_name.as_deref());
        let (known_app_key, is_system_process) = identify_known_process(&display_name);
        let known_app_key_owned = known_app_key.map(str::to_string);

        let effective_risk = if category == ServiceCategory::Danger {
            max_risk(conn.risk_level, RiskLevel::Danger)
        } else {
            conn.risk_level
        };

        let service_acc = service_map
            .entry((service_key, service_port))
            .or_insert_with(|| ServiceAcc {
                service_key,
                service_name: service_name.clone(),
                port: service_port,
                protocols: Vec::new(),
                category,
                is_encrypted,
                risk_level: if category == ServiceCategory::Danger {
                    RiskLevel::Danger
                } else {
                    RiskLevel::Safe
                },
                risk_reasons: Vec::new(),
                seen_reasons: HashSet::new(),
                total_connections: 0,
                outbound_count: 0,
                inbound_count: 0,
                listening_count: 0,
                apps: HashMap::new(),
            });

        push_unique_protocol(&mut service_acc.protocols, conn.protocol);
        service_acc.risk_level = max_risk(service_acc.risk_level, effective_risk);
        extend_unique_reasons(
            &mut service_acc.risk_reasons,
            &mut service_acc.seen_reasons,
            &conn.risk_reasons,
        );
        service_acc.total_connections += 1;
        match conn.direction {
            TrafficDirection::Outbound => service_acc.outbound_count += 1,
            TrafficDirection::Inbound => service_acc.inbound_count += 1,
            TrafficDirection::Listening => service_acc.listening_count += 1,
        }

        let consumer = service_acc
            .apps
            .entry(app_key_norm.clone())
            .or_insert_with(|| ConsumerAcc {
                process_name: display_name.clone(),
                known_app_key: known_app_key_owned.clone(),
                pids: BTreeSet::new(),
                process_path: None,
                process_sha256: None,
                connection_count: 0,
                outbound_count: 0,
                inbound_count: 0,
                listening_count: 0,
                remote_addresses: BTreeSet::new(),
                risk_level: effective_risk,
            });
        if let Some(pid) = conn.pid {
            consumer.pids.insert(pid);
        }
        if consumer.process_path.is_none() {
            consumer.process_path = conn.process_path.clone();
        }
        if consumer.process_sha256.is_none() {
            consumer.process_sha256 = conn.process_sha256.clone();
        }
        consumer.connection_count += 1;
        match conn.direction {
            TrafficDirection::Outbound => consumer.outbound_count += 1,
            TrafficDirection::Inbound => consumer.inbound_count += 1,
            TrafficDirection::Listening => consumer.listening_count += 1,
        }
        if is_meaningful_remote(&conn.remote_address) {
            consumer.remote_addresses.insert(conn.remote_address.clone());
        }
        consumer.risk_level = max_risk(consumer.risk_level, effective_risk);

        let app_acc = app_map.entry(app_key_norm).or_insert_with(|| AppAcc {
            process_name: display_name,
            known_app_key: known_app_key_owned,
            is_system_process,
            pids: BTreeSet::new(),
            process_path: None,
            process_sha256: None,
            total_connections: 0,
            outbound_count: 0,
            inbound_count: 0,
            listening_ports: BTreeSet::new(),
            used_ports: HashSet::new(),
            services_used: BTreeSet::new(),
            service_keys: BTreeSet::new(),
            remote_addresses: BTreeSet::new(),
            risk_level: RiskLevel::Safe,
            risk_reasons: Vec::new(),
            seen_reasons: HashSet::new(),
        });
        if let Some(pid) = conn.pid {
            app_acc.pids.insert(pid);
        }
        if app_acc.process_path.is_none() {
            app_acc.process_path = conn.process_path.clone();
        }
        if app_acc.process_sha256.is_none() {
            app_acc.process_sha256 = conn.process_sha256.clone();
        }
        app_acc.total_connections += 1;
        match conn.direction {
            TrafficDirection::Outbound => app_acc.outbound_count += 1,
            TrafficDirection::Inbound => app_acc.inbound_count += 1,
            TrafficDirection::Listening => {
                app_acc.listening_ports.insert(service_port);
            }
        }
        app_acc.used_ports.insert(service_port);
        app_acc.services_used.insert(service_name);
        app_acc.service_keys.insert(service_key.to_string());
        if is_meaningful_remote(&conn.remote_address) {
            app_acc.remote_addresses.insert(conn.remote_address.clone());
        }
        app_acc.risk_level = max_risk(app_acc.risk_level, effective_risk);
        extend_unique_reasons(
            &mut app_acc.risk_reasons,
            &mut app_acc.seen_reasons,
            &conn.risk_reasons,
        );
    }

    for lp in &snapshot.listening_ports {
        let service_port = lp.port;
        let (service_key, service_name, category, is_encrypted) =
            classify_service(service_port, lp.protocol);

        let (display_name, app_key_norm) = normalize_process_name(lp.process_name.as_deref());
        let (known_app_key, is_system_process) = identify_known_process(&display_name);
        let known_app_key_owned = known_app_key.map(str::to_string);

        let effective_risk = if category == ServiceCategory::Danger {
            max_risk(lp.risk_level, RiskLevel::Danger)
        } else {
            lp.risk_level
        };

        let service_acc = service_map
            .entry((service_key, service_port))
            .or_insert_with(|| ServiceAcc {
                service_key,
                service_name: service_name.clone(),
                port: service_port,
                protocols: Vec::new(),
                category,
                is_encrypted,
                risk_level: if category == ServiceCategory::Danger {
                    RiskLevel::Danger
                } else {
                    RiskLevel::Safe
                },
                risk_reasons: Vec::new(),
                seen_reasons: HashSet::new(),
                total_connections: 0,
                outbound_count: 0,
                inbound_count: 0,
                listening_count: 0,
                apps: HashMap::new(),
            });

        push_unique_protocol(&mut service_acc.protocols, lp.protocol);
        service_acc.risk_level = max_risk(service_acc.risk_level, effective_risk);
        extend_unique_reasons(
            &mut service_acc.risk_reasons,
            &mut service_acc.seen_reasons,
            &lp.risk_reasons,
        );
        service_acc.listening_count += 1;

        let consumer = service_acc
            .apps
            .entry(app_key_norm.clone())
            .or_insert_with(|| ConsumerAcc {
                process_name: display_name.clone(),
                known_app_key: known_app_key_owned.clone(),
                pids: BTreeSet::new(),
                process_path: None,
                process_sha256: None,
                connection_count: 0,
                outbound_count: 0,
                inbound_count: 0,
                listening_count: 0,
                remote_addresses: BTreeSet::new(),
                risk_level: effective_risk,
            });
        if let Some(pid) = lp.pid {
            consumer.pids.insert(pid);
        }
        if consumer.process_path.is_none() {
            consumer.process_path = lp.process_path.clone();
        }
        consumer.listening_count += 1;
        consumer.risk_level = max_risk(consumer.risk_level, effective_risk);

        let app_acc = app_map.entry(app_key_norm).or_insert_with(|| AppAcc {
            process_name: display_name,
            known_app_key: known_app_key_owned,
            is_system_process,
            pids: BTreeSet::new(),
            process_path: None,
            process_sha256: None,
            total_connections: 0,
            outbound_count: 0,
            inbound_count: 0,
            listening_ports: BTreeSet::new(),
            used_ports: HashSet::new(),
            services_used: BTreeSet::new(),
            service_keys: BTreeSet::new(),
            remote_addresses: BTreeSet::new(),
            risk_level: RiskLevel::Safe,
            risk_reasons: Vec::new(),
            seen_reasons: HashSet::new(),
        });
        if let Some(pid) = lp.pid {
            app_acc.pids.insert(pid);
        }
        if app_acc.process_path.is_none() {
            app_acc.process_path = lp.process_path.clone();
        }
        app_acc.listening_ports.insert(service_port);
        app_acc.used_ports.insert(service_port);
        app_acc.services_used.insert(service_name);
        app_acc.service_keys.insert(service_key.to_string());
        app_acc.risk_level = max_risk(app_acc.risk_level, effective_risk);
        extend_unique_reasons(
            &mut app_acc.risk_reasons,
            &mut app_acc.seen_reasons,
            &lp.risk_reasons,
        );
    }

    let mut services: Vec<ServiceUsageGroup> = service_map
        .into_values()
        .map(|mut acc| {
            acc.protocols.sort_by_key(|proto| protocol_order(*proto));

            let port_blocked = block_lookup.is_port_blocked(acc.port);
            let mut apps: Vec<ServiceAppConsumer> = acc
                .apps
                .into_values()
                .map(|consumer| {
                    let is_blocked_by_rule =
                        port_blocked || block_lookup.is_process_blocked(&consumer.process_name);
                    ServiceAppConsumer {
                        process_name: consumer.process_name,
                        known_app_key: consumer.known_app_key,
                        pids: consumer.pids.into_iter().collect(),
                        process_path: consumer.process_path,
                        process_sha256: consumer.process_sha256,
                        connection_count: consumer.connection_count,
                        outbound_count: consumer.outbound_count,
                        inbound_count: consumer.inbound_count,
                        listening_count: consumer.listening_count,
                        remote_addresses: consumer.remote_addresses.into_iter().collect(),
                        is_blocked_by_rule,
                        risk_level: consumer.risk_level,
                    }
                })
                .collect();

            apps.sort_by(|a, b| {
                b.connection_count
                    .cmp(&a.connection_count)
                    .then_with(|| compare_names(&a.process_name, &b.process_name))
            });

            let risk_reasons = finalize_risk_reasons(acc.risk_reasons, acc.risk_level);

            ServiceUsageGroup {
                id: format!("{}:{}", acc.service_key, acc.port),
                service_key: acc.service_key.to_string(),
                service_name: acc.service_name,
                port: acc.port,
                protocols: acc.protocols,
                category: acc.category,
                is_encrypted: acc.is_encrypted,
                risk_level: acc.risk_level,
                risk_reasons,
                total_connections: acc.total_connections,
                outbound_count: acc.outbound_count,
                inbound_count: acc.inbound_count,
                listening_count: acc.listening_count,
                apps,
            }
        })
        .collect();

    services.sort_by(|a, b| {
        risk_severity_rank(a.risk_level)
            .cmp(&risk_severity_rank(b.risk_level))
            .then_with(|| b.total_connections.cmp(&a.total_connections))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.service_key.cmp(&b.service_key))
    });

    let mut apps: Vec<AppUsageGroup> = app_map
        .into_values()
        .map(|acc| {
            let is_blocked_by_rule = block_lookup.is_process_blocked(&acc.process_name)
                || acc
                    .used_ports
                    .iter()
                    .any(|&port| block_lookup.is_port_blocked(port));
            let risk_reasons = finalize_risk_reasons(acc.risk_reasons, acc.risk_level);

            AppUsageGroup {
                process_name: acc.process_name,
                known_app_key: acc.known_app_key,
                is_system_process: acc.is_system_process,
                pids: acc.pids.into_iter().collect(),
                process_path: acc.process_path,
                process_sha256: acc.process_sha256,
                total_connections: acc.total_connections,
                outbound_count: acc.outbound_count,
                inbound_count: acc.inbound_count,
                listening_ports: acc.listening_ports.into_iter().collect(),
                services_used: acc.services_used.into_iter().collect(),
                service_keys: acc.service_keys.into_iter().collect(),
                remote_addresses: acc.remote_addresses.into_iter().collect(),
                is_blocked_by_rule,
                risk_level: acc.risk_level,
                risk_reasons,
            }
        })
        .collect();

    apps.sort_by(|a, b| {
        risk_severity_rank(a.risk_level)
            .cmp(&risk_severity_rank(b.risk_level))
            .then_with(|| b.total_connections.cmp(&a.total_connections))
            .then_with(|| compare_names(&a.process_name, &b.process_name))
    });

    let total_services = services.len();
    let total_apps = apps.len();

    ServiceAppAtlas {
        services,
        apps,
        total_services,
        total_apps,
        total_connections: snapshot.connections.len(),
        collected_at_unix_ms: snapshot.collected_at_unix_ms,
    }
}

fn normalize_process_name(raw: Option<&str>) -> (String, String) {
    match raw.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => (name.to_string(), name.to_ascii_lowercase()),
        None => (
            UNKNOWN_PROCESS_NAME.to_string(),
            UNKNOWN_PROCESS_NAME.to_ascii_lowercase(),
        ),
    }
}

fn is_meaningful_remote(addr: &str) -> bool {
    let trimmed = addr.trim();
    !trimmed.is_empty() && trimmed != "0.0.0.0" && trimmed != "::" && trimmed != "*"
}

fn push_unique_protocol(protocols: &mut Vec<TransportProtocol>, protocol: TransportProtocol) {
    if !protocols.contains(&protocol) {
        protocols.push(protocol);
    }
}

fn protocol_order(protocol: TransportProtocol) -> u8 {
    match protocol {
        TransportProtocol::Tcp => 0,
        TransportProtocol::Tcp6 => 1,
        TransportProtocol::Udp => 2,
        TransportProtocol::Udp6 => 3,
    }
}

fn risk_severity_rank(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Danger => 0,
        RiskLevel::Suspicious => 1,
        RiskLevel::Safe => 2,
    }
}

fn max_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel {
    if risk_severity_rank(a) <= risk_severity_rank(b) {
        a
    } else {
        b
    }
}

fn compare_names(a: &str, b: &str) -> Ordering {
    a.to_ascii_lowercase()
        .cmp(&b.to_ascii_lowercase())
        .then_with(|| a.cmp(b))
}

fn extend_unique_reasons(
    target: &mut Vec<String>,
    seen: &mut HashSet<String>,
    reasons: &[String],
) {
    for reason in reasons {
        if seen.insert(reason.clone()) {
            target.push(reason.clone());
        }
    }
}

fn finalize_risk_reasons(mut reasons: Vec<String>, risk_level: RiskLevel) -> Vec<String> {
    if risk_level != RiskLevel::Safe && reasons.iter().any(|reason| reason != "clean") {
        reasons.retain(|reason| reason != "clean");
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{ListeningPort, LiveConnection, TrafficRiskSummary};

    #[allow(clippy::too_many_arguments)]
    fn sample_connection(
        id: &str,
        protocol: TransportProtocol,
        direction: TrafficDirection,
        local_port: u16,
        remote_address: &str,
        remote_port: u16,
        pid: Option<u32>,
        process_name: Option<&str>,
        risk_level: RiskLevel,
        risk_reasons: &[&str],
    ) -> LiveConnection {
        LiveConnection {
            id: id.to_string(),
            protocol,
            direction,
            state: "ESTABLISHED".to_string(),
            local_address: "192.168.1.50".to_string(),
            local_port,
            remote_address: remote_address.to_string(),
            remote_port,
            remote_host: None,
            remote_org: None,
            remote_category: None,
            domain_source: None,
            pid,
            process_name: process_name.map(str::to_string),
            process_path: process_name.map(|name| format!("/usr/bin/{name}")),
            process_sha256: process_name.map(|name| format!("sha256-{name}")),
            is_encrypted_port: is_encrypted_standard_port(remote_port),
            risk_level,
            risk_reasons: risk_reasons.iter().map(|s| (*s).to_string()).collect(),
            threat_category: None,
            prompt_recommended: risk_level == RiskLevel::Danger,
        }
    }

    #[test]
    fn classifies_standard_and_high_risk_services_accurately() {
        assert_eq!(
            classify_service(443, TransportProtocol::Tcp),
            ("https", "HTTPS".to_string(), ServiceCategory::Web, true)
        );
        assert_eq!(
            classify_service(443, TransportProtocol::Udp),
            (
                "quic",
                "QUIC / HTTP3".to_string(),
                ServiceCategory::Web,
                true
            )
        );
        assert_eq!(
            classify_service(443, TransportProtocol::Udp6),
            (
                "quic",
                "QUIC / HTTP3".to_string(),
                ServiceCategory::Web,
                true
            )
        );
        assert_eq!(
            classify_service(8443, TransportProtocol::Tcp),
            (
                "https_alt",
                "HTTPS-Alt".to_string(),
                ServiceCategory::Web,
                true
            )
        );
        assert_eq!(
            classify_service(80, TransportProtocol::Tcp),
            ("http", "HTTP".to_string(), ServiceCategory::Web, false)
        );
        assert_eq!(
            classify_service(53, TransportProtocol::Udp),
            ("dns", "DNS".to_string(), ServiceCategory::Dns, false)
        );
        assert_eq!(
            classify_service(853, TransportProtocol::Tcp),
            (
                "dot",
                "DNS-over-TLS".to_string(),
                ServiceCategory::Dns,
                true
            )
        );
        assert_eq!(
            classify_service(5353, TransportProtocol::Udp),
            (
                "mdns",
                "mDNS".to_string(),
                ServiceCategory::LocalNetwork,
                false
            )
        );
        assert_eq!(
            classify_service(51820, TransportProtocol::Udp),
            (
                "vpn_tunnel",
                "WireGuard / VPN".to_string(),
                ServiceCategory::VpnPrivacy,
                true
            )
        );
        assert_eq!(
            classify_service(9050, TransportProtocol::Tcp),
            (
                "tor",
                "Tor".to_string(),
                ServiceCategory::VpnPrivacy,
                true
            )
        );
        assert_eq!(
            classify_service(5432, TransportProtocol::Tcp),
            (
                "database",
                "Database".to_string(),
                ServiceCategory::Database,
                false
            )
        );
        assert_eq!(
            classify_service(465, TransportProtocol::Tcp),
            ("mail", "Mail".to_string(), ServiceCategory::Mail, true)
        );
        assert_eq!(
            classify_service(25, TransportProtocol::Tcp),
            ("mail", "Mail".to_string(), ServiceCategory::Mail, false)
        );
        assert_eq!(
            classify_service(4444, TransportProtocol::Tcp),
            (
                "suspicious_service",
                "High-Risk Port 4444".to_string(),
                ServiceCategory::Danger,
                false
            )
        );
        assert_eq!(
            classify_service(3000, TransportProtocol::Tcp),
            (
                "custom",
                "Port 3000".to_string(),
                ServiceCategory::Custom,
                false
            )
        );
    }

    #[test]
    fn identifies_known_linux_and_windows_processes() {
        assert_eq!(identify_known_process("firefox"), (Some("firefox"), false));
        assert_eq!(identify_known_process("msedge.exe"), (Some("msedge"), false));
        assert_eq!(identify_known_process("ewog"), (Some("discord"), false));
        assert_eq!(identify_known_process("code"), (Some("code"), false));
        assert_eq!(identify_known_process("python3.12"), (Some("python"), false));
        assert_eq!(identify_known_process("bun"), (Some("node"), false));
        assert_eq!(identify_known_process("neteye-daemon"), (Some("neteye"), false));
        assert_eq!(
            identify_known_process("systemd-resolved"),
            (Some("systemd_resolved"), true)
        );
        assert_eq!(
            identify_known_process("systemd-resolve"),
            (Some("systemd_resolved"), true)
        );
        assert_eq!(
            identify_known_process("NetworkManager"),
            (Some("network_manager"), true)
        );
        assert_eq!(
            identify_known_process("svchost.exe"),
            (Some("windows_svchost"), true)
        );
        assert_eq!(
            identify_known_process("lsass.exe"),
            (Some("windows_lsass"), true)
        );
        assert_eq!(
            identify_known_process("System"),
            (Some("windows_system"), true)
        );
        assert_eq!(identify_known_process("custom-binary-xyz"), (None, false));
        assert_eq!(identify_known_process("Unknown"), (None, false));
    }

    #[test]
    fn builds_service_and_app_groups_with_rules_and_sorting() {
        let snapshot = LiveTrafficSnapshot {
            connections: vec![
                sample_connection(
                    "c1",
                    TransportProtocol::Tcp,
                    TrafficDirection::Outbound,
                    50001,
                    "1.1.1.1",
                    443,
                    Some(1001),
                    Some("firefox"),
                    RiskLevel::Safe,
                    &["clean"],
                ),
                sample_connection(
                    "c2",
                    TransportProtocol::Tcp6,
                    TrafficDirection::Outbound,
                    50002,
                    "2606:4700:4700::1111",
                    443,
                    Some(1002),
                    Some("firefox"),
                    RiskLevel::Safe,
                    &["clean"],
                ),
                sample_connection(
                    "c3",
                    TransportProtocol::Udp,
                    TrafficDirection::Outbound,
                    50003,
                    "1.1.1.1",
                    443,
                    Some(1001),
                    Some("firefox"),
                    RiskLevel::Safe,
                    &["clean"],
                ),
                sample_connection(
                    "c4",
                    TransportProtocol::Tcp,
                    TrafficDirection::Outbound,
                    50004,
                    "198.51.100.66",
                    4444,
                    Some(2001),
                    Some("curl"),
                    RiskLevel::Danger,
                    &["threat_intel_c2", "high_risk_port"],
                ),
                sample_connection(
                    "c5",
                    TransportProtocol::Tcp,
                    TrafficDirection::Inbound,
                    22,
                    "192.168.1.99",
                    55123,
                    Some(3001),
                    Some("sshd"),
                    RiskLevel::Suspicious,
                    &["inbound_ssh"],
                ),
            ],
            listening_ports: vec![
                ListeningPort {
                    protocol: TransportProtocol::Tcp,
                    address: "0.0.0.0".to_string(),
                    port: 22,
                    is_exposed: true,
                    pid: Some(3001),
                    process_name: Some("sshd".to_string()),
                    process_path: Some("/usr/sbin/sshd".to_string()),
                    service_hint: Some("SSH".to_string()),
                    risk_level: RiskLevel::Suspicious,
                    risk_reasons: vec!["exposed_listening_port".to_string()],
                },
                ListeningPort {
                    protocol: TransportProtocol::Udp,
                    address: "127.0.0.53".to_string(),
                    port: 53,
                    is_exposed: false,
                    pid: Some(4001),
                    process_name: Some("systemd-resolved".to_string()),
                    process_path: Some("/usr/lib/systemd/systemd-resolved".to_string()),
                    service_hint: Some("DNS".to_string()),
                    risk_level: RiskLevel::Safe,
                    risk_reasons: vec!["local_only_port".to_string()],
                },
            ],
            summary: TrafficRiskSummary {
                total_connections: 5,
                outbound_count: 4,
                inbound_count: 1,
                listening_count: 2,
                safe_count: 3,
                suspicious_count: 1,
                danger_count: 1,
            },
            threat_db_entries: 23,
            collected_at_unix_ms: 1_700_000_123_456,
        };

        let rules = vec![
            ManagedFirewallRule {
                id: "rule-app-curl".to_string(),
                target_type: RuleTargetType::App,
                target_value: "curl".to_string(),
                action: RuleAction::Block,
                enabled: true,
                note: Some("Block curl".to_string()),
                created_at_unix_ms: 1_700_000_000_000,
            },
            ManagedFirewallRule {
                id: "rule-port-53-disabled".to_string(),
                target_type: RuleTargetType::Port,
                target_value: "53".to_string(),
                action: RuleAction::Block,
                enabled: false,
                note: None,
                created_at_unix_ms: 1_700_000_000_001,
            },
            ManagedFirewallRule {
                id: "rule-port-22-allow".to_string(),
                target_type: RuleTargetType::Port,
                target_value: "22".to_string(),
                action: RuleAction::Allow,
                enabled: true,
                note: None,
                created_at_unix_ms: 1_700_000_000_002,
            },
        ];

        let atlas = build_service_app_atlas(&snapshot, &rules);

        assert_eq!(atlas.collected_at_unix_ms, 1_700_000_123_456);
        assert_eq!(atlas.total_connections, 5);
        assert_eq!(atlas.total_services, 5); // 4444, ssh:22, https:443, quic:443, dns:53
        assert_eq!(atlas.total_apps, 4); // curl, sshd, firefox, systemd-resolved

        // Services sorted: Danger -> Suspicious -> Safe (then totalConnections desc, port asc)
        assert_eq!(atlas.services[0].port, 4444);
        assert_eq!(atlas.services[0].risk_level, RiskLevel::Danger);
        assert_eq!(atlas.services[0].category, ServiceCategory::Danger);
        assert!(atlas.services[0].apps[0].is_blocked_by_rule);

        assert_eq!(atlas.services[1].port, 22);
        assert_eq!(atlas.services[1].service_key, "ssh");
        assert_eq!(atlas.services[1].risk_level, RiskLevel::Suspicious);
        assert_eq!(atlas.services[1].inbound_count, 1);
        assert_eq!(atlas.services[1].listening_count, 1);
        assert!(!atlas.services[1].apps[0].is_blocked_by_rule);

        // HTTPS merges Tcp + Tcp6 (2 connections) ahead of QUIC (1 connection) and DNS (0 active, 1 listening)
        assert_eq!(atlas.services[2].id, "https:443");
        assert_eq!(atlas.services[2].total_connections, 2);
        assert_eq!(
            atlas.services[2].protocols,
            vec![TransportProtocol::Tcp, TransportProtocol::Tcp6]
        );
        assert_eq!(atlas.services[2].apps[0].pids, vec![1001, 1002]);

        assert_eq!(atlas.services[3].id, "quic:443");
        assert_eq!(atlas.services[3].service_name, "QUIC / HTTP3");
        assert_eq!(atlas.services[3].total_connections, 1);

        assert_eq!(atlas.services[4].id, "dns:53");
        assert_eq!(atlas.services[4].listening_count, 1);
        assert!(!atlas.services[4].apps[0].is_blocked_by_rule);

        // Apps sorted: Danger (curl) -> Suspicious (sshd) -> Safe (firefox: 3 conns) -> Safe (systemd-resolved: 0 conns)
        assert_eq!(atlas.apps[0].process_name, "curl");
        assert!(atlas.apps[0].is_blocked_by_rule);
        assert_eq!(atlas.apps[0].risk_level, RiskLevel::Danger);

        assert_eq!(atlas.apps[1].process_name, "sshd");
        assert!(atlas.apps[1].is_system_process);
        assert_eq!(atlas.apps[1].listening_ports, vec![22]);
        assert_eq!(atlas.apps[1].inbound_count, 1);

        assert_eq!(atlas.apps[2].process_name, "firefox");
        assert!(!atlas.apps[2].is_system_process);
        assert_eq!(atlas.apps[2].known_app_key.as_deref(), Some("firefox"));
        assert_eq!(atlas.apps[2].total_connections, 3);
        assert_eq!(atlas.apps[2].services_used, vec!["HTTPS", "QUIC / HTTP3"]);
        assert_eq!(atlas.apps[2].service_keys, vec!["https", "quic"]);

        assert_eq!(atlas.apps[3].process_name, "systemd-resolved");
        assert!(atlas.apps[3].is_system_process);
        assert_eq!(atlas.apps[3].listening_ports, vec![53]);
    }

    #[test]
    fn flags_port_block_rules_on_matching_consumers_and_apps() {
        let snapshot = LiveTrafficSnapshot {
            connections: vec![sample_connection(
                "c-http",
                TransportProtocol::Tcp,
                TrafficDirection::Outbound,
                51000,
                "93.184.216.34",
                80,
                Some(500),
                Some("wget"),
                RiskLevel::Suspicious,
                &["cleartext_http"],
            )],
            listening_ports: Vec::new(),
            summary: TrafficRiskSummary {
                total_connections: 1,
                outbound_count: 1,
                inbound_count: 0,
                listening_count: 0,
                safe_count: 0,
                suspicious_count: 1,
                danger_count: 0,
            },
            threat_db_entries: 23,
            collected_at_unix_ms: 1_700_000_000_000,
        };

        let rules = vec![ManagedFirewallRule {
            id: "block-http".to_string(),
            target_type: RuleTargetType::Port,
            target_value: "80".to_string(),
            action: RuleAction::Block,
            enabled: true,
            note: None,
            created_at_unix_ms: 1_700_000_000_000,
        }];

        let atlas = build_service_app_atlas(&snapshot, &rules);
        assert_eq!(atlas.services.len(), 1);
        assert!(atlas.services[0].apps[0].is_blocked_by_rule);
        assert_eq!(atlas.apps.len(), 1);
        assert!(atlas.apps[0].is_blocked_by_rule);
    }

    #[test]
    fn serializes_service_app_atlas_with_exact_camel_case_and_snake_case_contract() {
        let atlas = ServiceAppAtlas {
            services: vec![ServiceUsageGroup {
                id: "vpn_tunnel:51820".to_string(),
                service_key: "vpn_tunnel".to_string(),
                service_name: "WireGuard / VPN".to_string(),
                port: 51820,
                protocols: vec![TransportProtocol::Udp],
                category: ServiceCategory::VpnPrivacy,
                is_encrypted: true,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec!["encrypted_known_service".to_string()],
                total_connections: 1,
                outbound_count: 1,
                inbound_count: 0,
                listening_count: 0,
                apps: vec![ServiceAppConsumer {
                    process_name: "tailscaled".to_string(),
                    known_app_key: Some("tailscaled".to_string()),
                    pids: vec![777],
                    process_path: Some("/usr/bin/tailscaled".to_string()),
                    process_sha256: Some("abc123".to_string()),
                    connection_count: 1,
                    outbound_count: 1,
                    inbound_count: 0,
                    listening_count: 0,
                    remote_addresses: vec!["198.51.100.10".to_string()],
                    is_blocked_by_rule: false,
                    risk_level: RiskLevel::Safe,
                }],
            }],
            apps: vec![AppUsageGroup {
                process_name: "tailscaled".to_string(),
                known_app_key: Some("tailscaled".to_string()),
                is_system_process: true,
                pids: vec![777],
                process_path: Some("/usr/bin/tailscaled".to_string()),
                process_sha256: Some("abc123".to_string()),
                total_connections: 1,
                outbound_count: 1,
                inbound_count: 0,
                listening_ports: vec![],
                services_used: vec!["WireGuard / VPN".to_string()],
                service_keys: vec!["vpn_tunnel".to_string()],
                remote_addresses: vec!["198.51.100.10".to_string()],
                is_blocked_by_rule: false,
                risk_level: RiskLevel::Safe,
                risk_reasons: vec!["encrypted_known_service".to_string()],
            }],
            total_services: 1,
            total_apps: 1,
            total_connections: 1,
            collected_at_unix_ms: 1_700_000_000_000,
        };

        let val = serde_json::to_value(&atlas).expect("serialize ServiceAppAtlas");
        assert_eq!(val["totalServices"], 1);
        assert_eq!(val["totalApps"], 1);
        assert_eq!(val["totalConnections"], 1);
        assert_eq!(val["collectedAtUnixMs"], 1_700_000_000_000_u64);

        let svc = &val["services"][0];
        assert_eq!(svc["serviceKey"], "vpn_tunnel");
        assert_eq!(svc["serviceName"], "WireGuard / VPN");
        assert_eq!(svc["category"], "vpn_privacy");
        assert_eq!(svc["isEncrypted"], true);
        assert_eq!(svc["riskLevel"], "safe");
        assert_eq!(svc["totalConnections"], 1);
        assert_eq!(svc["outboundCount"], 1);
        assert_eq!(svc["inboundCount"], 0);
        assert_eq!(svc["listeningCount"], 0);

        let consumer = &svc["apps"][0];
        assert_eq!(consumer["processName"], "tailscaled");
        assert_eq!(consumer["knownAppKey"], "tailscaled");
        assert_eq!(consumer["processPath"], "/usr/bin/tailscaled");
        assert_eq!(consumer["processSha256"], "abc123");
        assert_eq!(consumer["connectionCount"], 1);
        assert_eq!(consumer["isBlockedByRule"], false);

        let app = &val["apps"][0];
        assert_eq!(app["processName"], "tailscaled");
        assert_eq!(app["isSystemProcess"], true);
        assert_eq!(app["listeningPorts"], serde_json::json!([]));
        assert_eq!(app["servicesUsed"][0], "WireGuard / VPN");
        assert_eq!(app["serviceKeys"][0], "vpn_tunnel");
        assert_eq!(app["remoteAddresses"][0], "198.51.100.10");
        assert_eq!(app["isBlockedByRule"], false);

        // Verify all ServiceCategory snake_case serializations.
        assert_eq!(
            serde_json::to_value(ServiceCategory::LocalNetwork).unwrap(),
            "local_network"
        );
        assert_eq!(
            serde_json::to_value(ServiceCategory::VpnPrivacy).unwrap(),
            "vpn_privacy"
        );

        let round_trip: ServiceAppAtlas =
            serde_json::from_value(val).expect("deserialize ServiceAppAtlas");
        assert_eq!(round_trip, atlas);
    }
}
