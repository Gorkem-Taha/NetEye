use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use neteye_core::{
    ArpNeighbor, LeakProtectionConfig, LiveTrafficSnapshot, ManagedFirewallRule, RouteEntry,
    RuleAction, RuleTargetType, ThreatIntelDb, TransportProtocol, WifiDetails,
    assess_wifi_security,
};

use crate::parsers::RawSocketEntry;
use crate::traffic::{ProcessSocketInfo, build_traffic_snapshot};

/// Parsed socket row from Windows `netstat -ano`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSocketRow {
    pub protocol: TransportProtocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpconfigField {
    None,
    DefaultGateway,
    DnsServers,
}

/// Parses Windows `ipconfig /all` output and returns `(default_ipv4_gateway, dns_servers)`.
///
/// Handles CRLF line endings, multi-line continuation entries (for both Default Gateway and
/// DNS Servers), IPv6 zone suffixes (`%12`), `(Preferred)` annotations, and common localized
/// field labels.
pub fn parse_windows_ipconfig_all(output: &str) -> (Option<String>, Vec<String>) {
    let (_iface, gateway, dns_servers) = parse_windows_ipconfig_all_with_interface(output);
    (gateway, dns_servers)
}

/// Parses Windows `ipconfig /all` output and returns
/// `(primary_interface, default_ipv4_gateway, dns_servers)`.
pub fn parse_windows_ipconfig_all_with_interface(
    output: &str,
) -> (Option<String>, Option<String>, Vec<String>) {
    let mut primary_interface: Option<String> = None;
    let mut default_gateway: Option<String> = None;
    let mut dns_servers: Vec<String> = Vec::new();
    let mut seen_dns: HashSet<String> = HashSet::new();

    let mut current_adapter: Option<String> = None;
    let mut active_field = IpconfigField::None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.is_empty() {
            active_field = IpconfigField::None;
            continue;
        }

        // Top-level adapter section headers are not indented and end with ':'.
        if !line.starts_with(' ') && !line.starts_with('\t') {
            active_field = IpconfigField::None;
            if let Some(header) = trimmed.strip_suffix(':') {
                current_adapter = extract_windows_adapter_name(header);
            }
            continue;
        }

        // Handle multi-line continuation IPs (including IPv6 addresses containing ':').
        if active_field != IpconfigField::None
            && let Some(ip) = parse_ipconfig_ip_token(trimmed)
        {
            record_ipconfig_value(
                active_field,
                ip,
                current_adapter.as_deref(),
                &mut primary_interface,
                &mut default_gateway,
                &mut dns_servers,
                &mut seen_dns,
            );
            continue;
        }

        let Some((raw_key, raw_value)) = line.split_once(':') else {
            active_field = IpconfigField::None;
            continue;
        };

        let normalized_key = raw_key
            .trim()
            .trim_end_matches(|ch: char| ch == '.' || ch.is_whitespace())
            .to_lowercase();

        if is_default_gateway_label(&normalized_key) {
            active_field = IpconfigField::DefaultGateway;
            if let Some(ip) = parse_ipconfig_ip_token(raw_value.trim()) {
                record_ipconfig_value(
                    active_field,
                    ip,
                    current_adapter.as_deref(),
                    &mut primary_interface,
                    &mut default_gateway,
                    &mut dns_servers,
                    &mut seen_dns,
                );
            }
        } else if is_dns_servers_label(&normalized_key) {
            active_field = IpconfigField::DnsServers;
            if let Some(ip) = parse_ipconfig_ip_token(raw_value.trim()) {
                record_ipconfig_value(
                    active_field,
                    ip,
                    current_adapter.as_deref(),
                    &mut primary_interface,
                    &mut default_gateway,
                    &mut dns_servers,
                    &mut seen_dns,
                );
            }
        } else {
            active_field = IpconfigField::None;
        }
    }

    (primary_interface, default_gateway, dns_servers)
}

fn record_ipconfig_value(
    field: IpconfigField,
    ip: IpAddr,
    current_adapter: Option<&str>,
    primary_interface: &mut Option<String>,
    default_gateway: &mut Option<String>,
    dns_servers: &mut Vec<String>,
    seen_dns: &mut HashSet<String>,
) {
    if ip.is_unspecified() || is_windows_legacy_site_local_dns(ip) {
        return;
    }

    match field {
        IpconfigField::DefaultGateway => {
            if let IpAddr::V4(v4) = ip
                && default_gateway.is_none()
            {
                *default_gateway = Some(v4.to_string());
                if primary_interface.is_none() {
                    *primary_interface = current_adapter.map(str::to_string);
                }
            }
        }
        IpconfigField::DnsServers => {
            let formatted = ip.to_string();
            if seen_dns.insert(formatted.clone()) {
                dns_servers.push(formatted);
            }
        }
        IpconfigField::None => {}
    }
}

fn is_windows_legacy_site_local_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfec0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0xffff
        }
        IpAddr::V4(_) => false,
    }
}

fn extract_windows_adapter_name(header: &str) -> Option<String> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_lowercase();
    for marker in ["adapter ", "bağdaştırıcısı ", "bagdastiricisi ", "carte "] {
        if let Some(pos) = lower.find(marker) {
            let name = trimmed[pos + marker.len()..].trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }

    Some(trimmed.to_string())
}

fn is_default_gateway_label(key: &str) -> bool {
    key.contains("default gateway")
        || key.contains("standardgateway")
        || key.contains("varsayılan ağ geçidi")
        || key.contains("varsayilan ag gecidi")
        || key.contains("passerelle par défaut")
        || key.contains("passerelle par defaut")
        || key.contains("puerta de enlace predeterminada")
}

fn is_dns_servers_label(key: &str) -> bool {
    let is_suffix = key.contains("suffix")
        || key.contains("sonek")
        || key.contains("suffixe")
        || key.contains("sufijo");
    if is_suffix {
        return false;
    }

    key.contains("dns server")
        || key.contains("dns-server")
        || key.contains("dns sunucu")
        || key.contains("serveurs dns")
        || key.contains("servidores dns")
}

fn parse_ipconfig_ip_token(raw: &str) -> Option<IpAddr> {
    let before_paren = raw.split('(').next().unwrap_or("").trim();
    let before_zone = before_paren.split('%').next().unwrap_or("").trim();
    if before_zone.is_empty() {
        return None;
    }
    before_zone.parse::<IpAddr>().ok()
}

/// Parses Windows `route print` / `route print -4` IPv4 Active Routes table.
///
/// Marks `0.0.0.0 / 0.0.0.0` as `is_default = true`, normalizes on-link gateways to
/// `"0.0.0.0"`, stops before `Persistent Routes` or `IPv6 Route Table`, and sorts default
/// routes first followed by ascending metric.
pub fn parse_windows_route_print(output: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut skip_section = false;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let lower = line.to_lowercase();
        if lower.contains("ipv6 route table")
            || lower.contains("ipv6 yol tablosu")
            || lower.contains("ipv6-routentabelle")
        {
            break;
        }
        if lower.contains("persistent routes")
            || lower.contains("kalıcı yollar")
            || lower.contains("kalici yollar")
            || lower.contains("ständige routen")
            || lower.contains("itinéraires persistants")
            || lower.contains("rutas persistentes")
        {
            skip_section = true;
            continue;
        }
        if lower.contains("active routes")
            || lower.contains("etkin yollar")
            || lower.contains("aktive routen")
            || lower.contains("itinéraires actifs")
            || lower.contains("rutas activas")
        {
            skip_section = false;
            continue;
        }
        if skip_section {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }

        let Ok(dest) = fields[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mask) = fields[1].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(metric) = fields[fields.len() - 1].parse::<u32>() else {
            continue;
        };
        let Ok(interface_ip) = fields[fields.len() - 2].parse::<Ipv4Addr>() else {
            continue;
        };

        let gateway_raw = fields[2..fields.len() - 2].join(" ");
        let gateway = match gateway_raw.parse::<Ipv4Addr>() {
            Ok(gw) => gw.to_string(),
            Err(_) => "0.0.0.0".to_string(),
        };

        let is_default = dest.is_unspecified() && mask.is_unspecified();

        routes.push(RouteEntry {
            interface: interface_ip.to_string(),
            destination: dest.to_string(),
            gateway,
            netmask: mask.to_string(),
            metric,
            is_default,
        });
    }

    routes.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.metric.cmp(&b.metric))
            .then_with(|| a.interface.cmp(&b.interface))
            .then_with(|| a.destination.cmp(&b.destination))
    });

    routes
}

/// Parses Windows `arp -a` output into [`ArpNeighbor`] entries.
///
/// Normalizes hyphenated MAC addresses (`aa-bb-cc-dd-ee-ff`) to lowercase colon-separated
/// format (`aa:bb:cc:dd:ee:ff`), maps `dynamic` -> `"reachable"` and `static` -> `"permanent"`,
/// filters broadcast/multicast entries (`ff:ff:ff:ff:ff:ff`, `224.0.0.0/4`, `255.255.255.255`),
/// and marks gateway rows.
pub fn parse_windows_arp_a(output: &str, default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
    let mut neighbors = Vec::new();
    let mut current_interface = "unknown".to_string();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        // Interface header, e.g.:
        //   "Interface: 192.168.1.42 --- 0xc"
        //   "Arabirim: 192.168.1.42 --- 0xc"
        if line.contains("---")
            && let Some((_, rest)) = line.split_once(':')
            && let Some(iface_token) = rest.split_whitespace().next()
            && let Ok(iface_ip) = iface_token.parse::<Ipv4Addr>()
        {
            current_interface = iface_ip.to_string();
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }

        let Ok(ip) = fields[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Some(mac_address) = normalize_windows_mac(fields[1]) else {
            continue;
        };

        // Skip broadcast and multicast entries.
        if mac_address == "ff:ff:ff:ff:ff:ff" || ip.is_broadcast() || ip.is_multicast() {
            continue;
        }

        let state = match fields[2].to_lowercase().as_str() {
            "dynamic" | "dinamik" | "dynamisch" | "dynamique" | "dinámico" | "dinamico" => {
                "reachable"
            }
            "static" | "statik" | "statisch" | "statique" | "estático" | "estatico" => "permanent",
            _ => "stale",
        };

        let ip_address = ip.to_string();
        let is_gateway = default_gateway.is_some_and(|gw| gw == ip_address);

        neighbors.push(ArpNeighbor {
            ip_address,
            mac_address,
            interface: current_interface.clone(),
            state: state.to_string(),
            is_gateway,
            duplicate_mac_warning: false,
        });
    }

    neighbors.sort_by(|a, b| {
        b.is_gateway
            .cmp(&a.is_gateway)
            .then_with(|| a.interface.cmp(&b.interface))
            .then_with(|| a.ip_address.cmp(&b.ip_address))
    });

    neighbors
}

fn normalize_windows_mac(raw: &str) -> Option<String> {
    let sep = if raw.contains('-') {
        '-'
    } else if raw.contains(':') {
        ':'
    } else {
        return None;
    };

    let parts: Vec<&str> = raw.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }

    let mut normalized = Vec::with_capacity(6);
    for part in parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        normalized.push(part.to_ascii_lowercase());
    }

    Some(normalized.join(":"))
}

/// Parses Windows `netsh wlan show interfaces` output into [`WifiDetails`].
///
/// Returns the first connected wireless interface, estimating dBm via `(pct / 2) - 100`,
/// estimating frequency in MHz from IEEE channel (`1..=14` -> `2407 + ch * 5`,
/// `36..=177` -> `5000 + ch * 5`), and scoring security posture via [`assess_wifi_security`].
/// Returns `None` if no wireless interface is connected.
pub fn parse_windows_netsh_wlan(output: &str) -> Option<WifiDetails> {
    #[derive(Default)]
    struct WlanBlock {
        interface: Option<String>,
        connected: bool,
        ssid: Option<String>,
        bssid: Option<String>,
        channel: Option<u32>,
        signal_pct: Option<u8>,
        security: Option<String>,
    }

    impl WlanBlock {
        fn into_wifi_details(self) -> Option<WifiDetails> {
            if !self.connected {
                return None;
            }
            let interface = self.interface.unwrap_or_else(|| "Wi-Fi".to_string());
            let frequency_mhz = self.channel.and_then(wifi_channel_to_mhz);
            let signal_dbm = self.signal_pct.map(|pct| (i32::from(pct) / 2) - 100);
            let security = self.security.unwrap_or_else(|| "Unknown".to_string());
            let security_risk = assess_wifi_security(&security);

            Some(WifiDetails {
                interface,
                ssid: self.ssid,
                bssid: self.bssid,
                frequency_mhz,
                channel: self.channel,
                signal_dbm,
                link_quality_percent: self.signal_pct,
                security,
                security_risk,
            })
        }
    }

    let mut current: Option<WlanBlock> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let Some((raw_key, raw_value)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_lowercase();
        let value = raw_value.trim();

        if matches!(key.as_str(), "name" | "ad" | "nom" | "nombre") {
            if let Some(prev) = current.take()
                && let Some(details) = prev.into_wifi_details()
            {
                return Some(details);
            }
            current = Some(WlanBlock {
                interface: (!value.is_empty()).then(|| value.to_string()),
                ..WlanBlock::default()
            });
            continue;
        }

        let block = current.get_or_insert_with(WlanBlock::default);

        match key.as_str() {
            "state" | "durum" | "status" | "état" | "estado" => {
                let lower_val = value.to_lowercase();
                block.connected = matches!(
                    lower_val.as_str(),
                    "connected" | "bağlandı" | "baglandi" | "verbunden" | "connecté" | "conectado"
                );
            }
            "ssid" => {
                if !value.is_empty() {
                    block.ssid = Some(value.to_string());
                }
            }
            "bssid" | "ap bssid" => {
                if let Some(mac) = normalize_windows_mac(value) {
                    block.bssid = Some(mac);
                } else if !value.is_empty() {
                    block.bssid = Some(value.to_ascii_lowercase());
                }
            }
            "channel" | "kanal" | "canal" => {
                if let Ok(ch) = value.parse::<u32>()
                    && ch > 0
                {
                    block.channel = Some(ch);
                }
            }
            "signal" | "sinyal" | "señal" => {
                let digits = value.trim_end_matches('%').trim();
                if let Ok(pct) = digits.parse::<u8>() {
                    block.signal_pct = Some(pct.min(100));
                }
            }
            "authentication"
            | "kimlik doğrulama"
            | "kimlik dogrulama"
            | "authentifizierung"
            | "authentification"
            | "autenticación"
                if !value.is_empty() =>
            {
                let normalized = match value.to_lowercase().as_str() {
                    "open" | "açık" | "acik" | "offen" | "ouvert" | "abierta" => "Open".to_string(),
                    _ => value.to_string(),
                };
                block.security = Some(normalized);
            }
            _ => {}
        }
    }

    current.and_then(WlanBlock::into_wifi_details)
}

fn wifi_channel_to_mhz(channel: u32) -> Option<u32> {
    if (1..=14).contains(&channel) {
        Some(2407 + channel * 5)
    } else if (36..=177).contains(&channel) {
        Some(5000 + channel * 5)
    } else {
        None
    }
}

/// Parses Windows `netstat -ano` output for TCP/UDP IPv4 and IPv6 sockets with PIDs.
pub fn parse_windows_netstat_ano(output: &str) -> Vec<WindowsSocketRow> {
    let mut rows = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }

        let proto_upper = fields[0].to_ascii_uppercase();
        let is_tcp = proto_upper == "TCP";
        let is_udp = proto_upper == "UDP";
        if !is_tcp && !is_udp {
            continue;
        }

        let Some((local_address, local_port, local_is_v6)) =
            parse_windows_socket_endpoint(fields[1], false)
        else {
            continue;
        };
        let Some((remote_address, remote_port, remote_is_v6)) =
            parse_windows_socket_endpoint(fields[2], local_is_v6)
        else {
            continue;
        };

        let is_v6 = local_is_v6 || remote_is_v6;
        let protocol = match (is_tcp, is_v6) {
            (true, false) => TransportProtocol::Tcp,
            (true, true) => TransportProtocol::Tcp6,
            (false, false) => TransportProtocol::Udp,
            (false, true) => TransportProtocol::Udp6,
        };

        let (state, pid_str) = if is_tcp {
            if fields.len() < 5 {
                continue;
            }
            (normalize_windows_tcp_state(fields[3]), fields[4])
        } else {
            ("UNCONN".to_string(), fields[3])
        };

        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        rows.push(WindowsSocketRow {
            protocol,
            local_address,
            local_port,
            remote_address,
            remote_port,
            state,
            pid,
        });
    }

    rows
}

fn parse_windows_socket_endpoint(token: &str, default_ipv6: bool) -> Option<(String, u16, bool)> {
    if token == "*:*" {
        let addr = if default_ipv6 { "::" } else { "0.0.0.0" };
        return Some((addr.to_string(), 0, default_ipv6));
    }

    if let Some(rest) = token.strip_prefix('[') {
        let (addr_with_zone, port_str) = rest.split_once("]:")?;
        let addr_raw = addr_with_zone.split('%').next().unwrap_or("");
        let v6 = addr_raw.parse::<Ipv6Addr>().ok()?;
        let port = parse_windows_port_token(port_str)?;
        return Some((v6.to_string(), port, true));
    }

    let (addr_raw, port_str) = token.rsplit_once(':')?;
    let v4 = addr_raw.parse::<Ipv4Addr>().ok()?;
    let port = parse_windows_port_token(port_str)?;
    Some((v4.to_string(), port, false))
}

fn parse_windows_port_token(token: &str) -> Option<u16> {
    if token == "*" {
        Some(0)
    } else {
        token.parse::<u16>().ok()
    }
}

fn normalize_windows_tcp_state(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "LISTENING" | "LISTEN" | "ABHÖREN" | "DİNLİYOR" | "DINLIYOR" => "LISTEN".to_string(),
        "ESTABLISHED" | "KURULDU" | "HERGESTELLT" => "ESTABLISHED".to_string(),
        "SYN_SENT" => "SYN_SENT".to_string(),
        "SYN_RECEIVED" | "SYN_RECV" => "SYN_RECV".to_string(),
        "FIN_WAIT_1" | "FIN_WAIT1" => "FIN_WAIT1".to_string(),
        "FIN_WAIT_2" | "FIN_WAIT2" => "FIN_WAIT2".to_string(),
        "TIME_WAIT" => "TIME_WAIT".to_string(),
        "CLOSE_WAIT" => "CLOSE_WAIT".to_string(),
        "LAST_ACK" => "LAST_ACK".to_string(),
        "CLOSING" => "CLOSING".to_string(),
        "CLOSED" | "CLOSE" => "CLOSE".to_string(),
        other => other.to_string(),
    }
}

/// Converts parsed Windows socket rows and resolved PID metadata into a scored
/// [`LiveTrafficSnapshot`] using the shared traffic scoring pipeline.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn build_windows_traffic_snapshot(
    rows: Vec<WindowsSocketRow>,
    process_by_pid: &HashMap<u32, ProcessSocketInfo>,
    threat_db: &ThreatIntelDb,
    collected_at_unix_ms: u64,
) -> LiveTrafficSnapshot {
    let mut raw_sockets = Vec::with_capacity(rows.len());
    let mut inode_map: HashMap<u64, ProcessSocketInfo> = HashMap::new();

    for (idx, row) in rows.into_iter().enumerate() {
        let synthetic_inode = (idx as u64) + 1;
        if row.pid > 0
            && let Some(info) = process_by_pid.get(&row.pid)
        {
            inode_map.insert(synthetic_inode, info.clone());
        }

        raw_sockets.push(RawSocketEntry {
            protocol: row.protocol,
            local_address: row.local_address,
            local_port: row.local_port,
            remote_address: row.remote_address,
            remote_port: row.remote_port,
            state: row.state,
            inode: synthetic_inode,
        });
    }

    build_traffic_snapshot(raw_sockets, &inode_map, threat_db, collected_at_unix_ms)
}

/// Extracts Windows Defender Firewall rule names matching `prefix` from
/// `netsh advfirewall firewall show rule name=all` output.
pub fn parse_windows_netsh_rule_names(output: &str, prefix: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_lowercase();
        let is_rule_name_key = key_lower == "rule name"
            || key_lower == "kural adı"
            || key_lower == "kural adi"
            || key_lower == "regelname"
            || key_lower == "nom de la règle"
            || key_lower == "nombre de regla";

        if !is_rule_name_key {
            continue;
        }

        let name = value.trim();
        if name.starts_with(prefix) && seen.insert(name.to_string()) {
            names.push(name.to_string());
        }
    }

    names
}

fn parse_validated_windows_ip_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
        let addr = addr_part.trim().parse::<IpAddr>().ok()?;
        let prefix = prefix_part.trim().parse::<u8>().ok()?;
        match addr {
            IpAddr::V4(v4) if prefix <= 32 => Some(format!("{v4}/{prefix}")),
            IpAddr::V6(v6) if prefix <= 128 => Some(format!("{v6}/{prefix}")),
            _ => None,
        }
    } else {
        let addr = trimmed.parse::<IpAddr>().ok()?;
        Some(addr.to_string())
    }
}

fn parse_strict_ip_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let sock = raw.trim().parse::<SocketAddr>().ok()?;
    if sock.port() == 0 {
        return None;
    }
    Some((sock.ip(), sock.port()))
}

fn sanitize_windows_rule_id(raw: &str, fallback_index: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        format!("rule_{fallback_index}")
    } else {
        cleaned
    }
}

fn sanitize_windows_comment(raw: &str) -> String {
    raw.chars()
        .filter(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    ' ' | '.' | ':' | '-' | '_' | '\\' | '/' | '[' | ']' | '(' | ')'
                )
        })
        .take(96)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Validates that `raw` is a clean absolute Windows `.exe` path without shell metacharacters
/// or path traversal components.
fn is_safe_windows_exe_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 7 || trimmed.len() > 260 {
        return false;
    }

    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\') {
        return false;
    }

    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }

    if trimmed.contains("..") {
        return false;
    }

    !trimmed.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '"' | '\''
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '`'
                    | '$'
                    | '%'
                    | '!'
                    | '^'
                    | '('
                    | ')'
                    | '?'
                    | '*'
            )
    })
}

#[derive(Debug, Clone)]
enum WindowsNetshItem {
    Comment(String),
    Command(Vec<String>),
}

fn format_netsh_command_line(args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push("netsh".to_string());
    for arg in args {
        if let Some((key, val)) = arg.split_once('=')
            && (key == "name" || key == "program")
        {
            parts.push(format!("{key}=\"{val}\""));
        } else {
            parts.push(arg.clone());
        }
    }
    parts.join(" ")
}

fn plan_windows_firewall_items(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
) -> Vec<WindowsNetshItem> {
    plan_windows_firewall_items_with_context(rules, kill_switch_active, &HashMap::new())
}

fn plan_windows_firewall_items_with_context(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
    domain_ips: &HashMap<String, Vec<IpAddr>>,
) -> Vec<WindowsNetshItem> {
    let mut items = vec![
        WindowsNetshItem::Comment(
            "# NetEye Windows Defender Firewall Policy (prefix: NetEye_)".to_string(),
        ),
        WindowsNetshItem::Comment(
            "# Clean previous NetEye_Block_* rules before applying updated policy".to_string(),
        ),
    ];

    if kill_switch_active {
        items.push(WindowsNetshItem::Comment(
            "# NetEye Kill-Switch ACTIVE: block all inbound and outbound traffic across all profiles"
                .to_string(),
        ));
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "set".to_string(),
            "allprofiles".to_string(),
            "firewallpolicy".to_string(),
            "blockinbound,blockoutbound".to_string(),
        ]));
        return items;
    }

    items.push(WindowsNetshItem::Command(vec![
        "advfirewall".to_string(),
        "set".to_string(),
        "allprofiles".to_string(),
        "firewallpolicy".to_string(),
        "blockinbound,allowoutbound".to_string(),
    ]));

    let mut emitted_rule = false;

    for (idx, rule) in rules
        .iter()
        .filter(|rule| rule.enabled && rule.action == RuleAction::Block)
        .enumerate()
    {
        let safe_id = sanitize_windows_rule_id(&rule.id, idx + 1);

        match rule.target_type {
            RuleTargetType::Ip => {
                if let Some(ip) = parse_validated_windows_ip_target(&rule.target_value) {
                    items.push(WindowsNetshItem::Command(vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "add".to_string(),
                        "rule".to_string(),
                        format!("name=NetEye_Block_IP_{safe_id}_Out"),
                        "dir=out".to_string(),
                        "action=block".to_string(),
                        format!("remoteip={ip}"),
                    ]));
                    items.push(WindowsNetshItem::Command(vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "add".to_string(),
                        "rule".to_string(),
                        format!("name=NetEye_Block_IP_{safe_id}_In"),
                        "dir=in".to_string(),
                        "action=block".to_string(),
                        format!("remoteip={ip}"),
                    ]));
                    emitted_rule = true;
                }
            }
            RuleTargetType::Port => {
                if let Ok(port) = rule.target_value.trim().parse::<u16>()
                    && port > 0
                {
                    for proto in ["TCP", "UDP"] {
                        items.push(WindowsNetshItem::Command(vec![
                            "advfirewall".to_string(),
                            "firewall".to_string(),
                            "add".to_string(),
                            "rule".to_string(),
                            format!("name=NetEye_Block_Port_{safe_id}_{proto}_Out"),
                            "dir=out".to_string(),
                            "action=block".to_string(),
                            format!("protocol={proto}"),
                            format!("remoteport={port}"),
                        ]));
                        items.push(WindowsNetshItem::Command(vec![
                            "advfirewall".to_string(),
                            "firewall".to_string(),
                            "add".to_string(),
                            "rule".to_string(),
                            format!("name=NetEye_Block_Port_{safe_id}_{proto}_In"),
                            "dir=in".to_string(),
                            "action=block".to_string(),
                            format!("protocol={proto}"),
                            format!("localport={port}"),
                        ]));
                    }
                    emitted_rule = true;
                }
            }
            RuleTargetType::App => {
                let trimmed = rule.target_value.trim();
                if is_safe_windows_exe_path(trimmed) {
                    items.push(WindowsNetshItem::Command(vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "add".to_string(),
                        "rule".to_string(),
                        format!("name=NetEye_Block_App_{safe_id}_Out"),
                        "dir=out".to_string(),
                        "action=block".to_string(),
                        format!("program={trimmed}"),
                    ]));
                    items.push(WindowsNetshItem::Command(vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "add".to_string(),
                        "rule".to_string(),
                        format!("name=NetEye_Block_App_{safe_id}_In"),
                        "dir=in".to_string(),
                        "action=block".to_string(),
                        format!("program={trimmed}"),
                    ]));
                    emitted_rule = true;
                } else {
                    let safe_label = sanitize_windows_comment(trimmed);
                    if !safe_label.is_empty() {
                        items.push(WindowsNetshItem::Comment(format!(
                            "# App block '{safe_label}' (process-name policy; provide an absolute .exe path for netsh program rule)"
                        )));
                    }
                }
            }
            RuleTargetType::Domain => {
                let safe_label = sanitize_windows_comment(&rule.target_value);
                let domain_key = rule.target_value.trim().trim_matches('.').to_ascii_lowercase();
                if let Some(ips) = domain_ips.get(&domain_key)
                    && !ips.is_empty()
                {
                    for (ip_idx, ip) in ips.iter().enumerate() {
                        let ip_str = ip.to_string();
                        items.push(WindowsNetshItem::Command(vec![
                            "advfirewall".to_string(),
                            "firewall".to_string(),
                            "add".to_string(),
                            "rule".to_string(),
                            format!("name=NetEye_Block_Domain_{safe_id}_{ip_idx}_Out"),
                            "dir=out".to_string(),
                            "action=block".to_string(),
                            format!("remoteip={ip_str}"),
                        ]));
                        items.push(WindowsNetshItem::Command(vec![
                            "advfirewall".to_string(),
                            "firewall".to_string(),
                            "add".to_string(),
                            "rule".to_string(),
                            format!("name=NetEye_Block_Domain_{safe_id}_{ip_idx}_In"),
                            "dir=in".to_string(),
                            "action=block".to_string(),
                            format!("remoteip={ip_str}"),
                        ]));
                    }
                    emitted_rule = true;
                } else if !safe_label.is_empty() {
                    items.push(WindowsNetshItem::Comment(format!(
                        "# Domain block '{safe_label}' (enforced by NetEye local DNS filter proxy)"
                    )));
                }
            }
        }
    }

    if !emitted_rule {
        items.push(WindowsNetshItem::Comment(
            "# No active Windows Firewall block rules".to_string(),
        ));
    }

    items
}

/// Generates an injection-safe Windows Firewall (`netsh advfirewall`) policy script prefixed
/// with `NetEye_`.
pub fn generate_windows_firewall_script(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
) -> String {
    plan_windows_firewall_items(rules, kill_switch_active)
        .into_iter()
        .map(|item| match item {
            WindowsNetshItem::Comment(text) => text,
            WindowsNetshItem::Command(args) => format_netsh_command_line(&args),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Generates a Windows Firewall (`netsh advfirewall`) script enriched with resolved domain→IP
/// mappings so blocked domains also emit kernel remoteip rules.
pub fn generate_windows_firewall_script_with_context(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
    domain_ips: &HashMap<String, Vec<IpAddr>>,
) -> String {
    plan_windows_firewall_items_with_context(rules, kill_switch_active, domain_ips)
        .into_iter()
        .map(|item| match item {
            WindowsNetshItem::Comment(text) => text,
            WindowsNetshItem::Command(args) => format_netsh_command_line(&args),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn plan_windows_privacy_items(
    leak: &LeakProtectionConfig,
    active_wg_endpoint: Option<&str>,
    tor_enabled: bool,
    tor_socks_port: u16,
) -> Vec<WindowsNetshItem> {
    let mut items = vec![
        WindowsNetshItem::Comment(
            "# NetEye Windows Privacy Firewall Policy (prefix: NetEye_Privacy_)".to_string(),
        ),
        WindowsNetshItem::Comment(
            "# Clean previous NetEye_Privacy_* rules before applying updated policy".to_string(),
        ),
    ];

    let mut emitted_rule = false;

    if leak.strict_tunnel_kill_switch {
        items.push(WindowsNetshItem::Comment(
            "# Strict tunnel kill-switch: block non-tunnel outbound traffic across all profiles"
                .to_string(),
        ));
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "set".to_string(),
            "allprofiles".to_string(),
            "firewallpolicy".to_string(),
            "blockinbound,blockoutbound".to_string(),
        ]));

        if let Some(endpoint_raw) = active_wg_endpoint {
            if let Some((ip, port)) = parse_strict_ip_endpoint(endpoint_raw) {
                items.push(WindowsNetshItem::Command(vec![
                    "advfirewall".to_string(),
                    "firewall".to_string(),
                    "add".to_string(),
                    "rule".to_string(),
                    "name=NetEye_Privacy_Allow_WG_Endpoint".to_string(),
                    "dir=out".to_string(),
                    "action=allow".to_string(),
                    "protocol=UDP".to_string(),
                    format!("remoteip={ip}"),
                    format!("remoteport={port}"),
                ]));
            } else {
                let safe_label = sanitize_windows_comment(endpoint_raw);
                if !safe_label.is_empty() {
                    items.push(WindowsNetshItem::Comment(format!(
                        "# Skipped non-IP WireGuard endpoint '{safe_label}' (resolve to literal IP for strict kill-switch)"
                    )));
                }
            }
        }

        if tor_enabled && tor_socks_port > 0 {
            items.push(WindowsNetshItem::Command(vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                "name=NetEye_Privacy_Allow_Tor_V4".to_string(),
                "dir=out".to_string(),
                "action=allow".to_string(),
                "protocol=TCP".to_string(),
                "remoteip=127.0.0.1".to_string(),
                format!("remoteport={tor_socks_port}"),
            ]));
            items.push(WindowsNetshItem::Command(vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                "name=NetEye_Privacy_Allow_Tor_V6".to_string(),
                "dir=out".to_string(),
                "action=allow".to_string(),
                "protocol=TCP".to_string(),
                "remoteip=::1".to_string(),
                format!("remoteport={tor_socks_port}"),
            ]));
        }

        emitted_rule = true;
    } else {
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "set".to_string(),
            "allprofiles".to_string(),
            "firewallpolicy".to_string(),
            "blockinbound,allowoutbound".to_string(),
        ]));
    }

    if leak.block_plain_dns {
        items.push(WindowsNetshItem::Comment(
            "# Block plaintext outbound DNS (UDP/TCP 53)".to_string(),
        ));
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            "name=NetEye_Privacy_Block_PlainDNS_UDP".to_string(),
            "dir=out".to_string(),
            "action=block".to_string(),
            "protocol=UDP".to_string(),
            "remoteport=53".to_string(),
        ]));
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            "name=NetEye_Privacy_Block_PlainDNS_TCP".to_string(),
            "dir=out".to_string(),
            "action=block".to_string(),
            "protocol=TCP".to_string(),
            "remoteport=53".to_string(),
        ]));
        emitted_rule = true;
    }

    if leak.block_ipv6_leaks {
        items.push(WindowsNetshItem::Comment(
            "# Block global unicast IPv6 leak paths (2000::/3)".to_string(),
        ));
        items.push(WindowsNetshItem::Command(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            "name=NetEye_Privacy_Block_IPv6_Leaks".to_string(),
            "dir=out".to_string(),
            "action=block".to_string(),
            "remoteip=2000::/3".to_string(),
        ]));
        emitted_rule = true;
    }

    if !emitted_rule {
        items.push(WindowsNetshItem::Comment(
            "# No active Windows privacy leak-protection drop rules".to_string(),
        ));
    }

    items
}

/// Generates an injection-safe Windows Firewall (`netsh advfirewall`) privacy leak-protection
/// script for plaintext DNS blocking, IPv6 leak blocking, and strict tunnel kill-switch.
pub fn generate_windows_privacy_firewall_script(
    leak: &LeakProtectionConfig,
    active_wg_endpoint: Option<&str>,
    tor_enabled: bool,
    tor_socks_port: u16,
) -> String {
    plan_windows_privacy_items(leak, active_wg_endpoint, tor_enabled, tor_socks_port)
        .into_iter()
        .map(|item| match item {
            WindowsNetshItem::Comment(text) => text,
            WindowsNetshItem::Command(args) => format_netsh_command_line(&args),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(target_os = "windows")]
mod runtime {
    use std::collections::{HashMap, HashSet};
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use neteye_core::{
        ArpNeighbor, FirewallEnforcementMode, LeakProtectionConfig, LiveTrafficSnapshot,
        ManagedFirewallRule, RouteEntry, WifiDetails,
    };
    use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System};

    use super::{
        WindowsNetshItem, build_windows_traffic_snapshot, generate_windows_firewall_script,
        generate_windows_privacy_firewall_script, parse_windows_arp_a,
        parse_windows_ipconfig_all_with_interface, parse_windows_netsh_rule_names,
        parse_windows_netsh_wlan, parse_windows_netstat_ano, parse_windows_route_print,
        plan_windows_firewall_items, plan_windows_privacy_items,
    };
    use crate::current_unix_ms;
    use crate::traffic::{ProcessSocketInfo, cached_threat_intel_db, compute_file_sha256_hex};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Creates a [`Command`] configured with `CREATE_NO_WINDOW` so GUI apps never flash
    /// transient console windows on Windows desktops.
    pub(crate) fn hidden_command(program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    fn run_command_stdout(program: &str, args: &[&str]) -> Option<String> {
        let output = hidden_command(program).args(args).output().ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Collects Windows `(primary_interface, default_gateway, dns_servers)` via `ipconfig /all`
    /// with a fallback to `route print -4` for the default gateway.
    pub fn collect_windows_gateway_and_dns() -> (Option<String>, Option<String>, Vec<String>) {
        let (primary_interface, mut default_gateway, dns_servers) =
            run_command_stdout("ipconfig", &["/all"])
                .map(|stdout| parse_windows_ipconfig_all_with_interface(&stdout))
                .unwrap_or((None, None, Vec::new()));

        if default_gateway.is_none() {
            let routes = collect_windows_routes();
            if let Some(default_route) = routes
                .into_iter()
                .find(|r| r.is_default && r.gateway != "0.0.0.0")
            {
                default_gateway = Some(default_route.gateway);
            }
        }

        (primary_interface, default_gateway, dns_servers)
    }

    /// Collects active IPv4 routes via `route print -4`.
    pub fn collect_windows_routes() -> Vec<RouteEntry> {
        run_command_stdout("route", &["print", "-4"])
            .map(|stdout| parse_windows_route_print(&stdout))
            .unwrap_or_default()
    }

    /// Collects ARP neighbor entries via `arp -a`.
    pub fn collect_windows_arp(default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
        run_command_stdout("arp", &["-a"])
            .map(|stdout| parse_windows_arp_a(&stdout, default_gateway))
            .unwrap_or_default()
    }

    /// Collects active Wi-Fi interface details via `netsh wlan show interfaces`.
    pub fn collect_windows_wifi() -> Option<WifiDetails> {
        run_command_stdout("netsh", &["wlan", "show", "interfaces"])
            .and_then(|stdout| parse_windows_netsh_wlan(&stdout))
    }

    /// Collects live Windows TCP/UDP connections and listening ports via `netstat -ano`,
    /// resolves process metadata via `sysinfo`, hashes executable binaries with SHA-256
    /// caching, and scores connections against the offline [`ThreatIntelDb`].
    pub fn collect_windows_live_traffic() -> LiveTrafficSnapshot {
        let threat_db = cached_threat_intel_db();
        let rows = run_command_stdout("netstat", &["-ano"])
            .map(|stdout| parse_windows_netstat_ano(&stdout))
            .unwrap_or_default();

        let unique_pids: HashSet<u32> = rows
            .iter()
            .filter_map(|row| (row.pid > 0).then_some(row.pid))
            .collect();

        let mut process_by_pid: HashMap<u32, ProcessSocketInfo> =
            HashMap::with_capacity(unique_pids.len());

        if !unique_pids.is_empty() {
            let system = System::new_with_specifics(
                RefreshKind::nothing().with_processes(ProcessRefreshKind::everything()),
            );

            for pid in unique_pids {
                if let Some(proc_ref) = system.process(Pid::from_u32(pid)) {
                    let name = Some(proc_ref.name().to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty());
                    let exe_path = proc_ref.exe().map(PathBuf::from);
                    let path = exe_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned());
                    let sha256 = exe_path.as_deref().and_then(compute_file_sha256_hex);

                    process_by_pid.insert(
                        pid,
                        ProcessSocketInfo {
                            pid,
                            name,
                            path,
                            sha256,
                        },
                    );
                } else if pid == 4 {
                    process_by_pid.insert(
                        pid,
                        ProcessSocketInfo {
                            pid,
                            name: Some("System".to_string()),
                            path: None,
                            sha256: None,
                        },
                    );
                }
            }
        }

        build_windows_traffic_snapshot(rows, &process_by_pid, threat_db, current_unix_ms())
    }

    fn is_ci_dry_run_environment() -> bool {
        std::env::var_os("NETEYE_DRY_RUN").is_some()
            || std::env::var_os("GITHUB_ACTIONS").is_some()
            || std::env::var_os("CI").is_some()
    }

    /// Returns `true` when running in an elevated Windows Administrator context
    /// (`net session` exits with code 0) and not constrained to CI dry-run mode.
    pub fn is_windows_elevated() -> bool {
        if is_ci_dry_run_environment() {
            return false;
        }
        hidden_command("net")
            .arg("session")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Returns `true` when `netsh advfirewall` is available on the host.
    pub fn is_windows_netsh_available() -> bool {
        hidden_command("netsh")
            .args(["advfirewall", "/?"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn delete_neteye_firewall_rules_with_prefix(prefix: &str) -> Result<(), String> {
        let output = hidden_command("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .output()
            .map_err(|err| format!("Failed to query Windows Firewall rules: {err}"))?;

        if !output.status.success() {
            return Ok(());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for rule_name in parse_windows_netsh_rule_names(&stdout, prefix) {
            let del_out = hidden_command("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={rule_name}"),
                ])
                .output()
                .map_err(|err| {
                    format!("Failed to remove previous Windows Firewall rule '{rule_name}': {err}")
                })?;

            if !del_out.status.success() {
                let stderr = String::from_utf8_lossy(&del_out.stderr).trim().to_string();
                let stdout_msg = String::from_utf8_lossy(&del_out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else {
                    stdout_msg
                };
                return Err(format!(
                    "Failed to delete Windows Firewall rule '{rule_name}': {detail}"
                ));
            }
        }

        Ok(())
    }

    fn execute_netsh_plan(items: &[WindowsNetshItem]) -> Result<(), String> {
        for item in items {
            if let WindowsNetshItem::Command(args) = item {
                let output = hidden_command("netsh")
                    .args(args)
                    .output()
                    .map_err(|err| format!("Failed to execute netsh: {err}"))?;

                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    let stdout_msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    let detail = if !stderr.is_empty() {
                        stderr
                    } else {
                        stdout_msg
                    };
                    return Err(format!(
                        "Windows Firewall netsh command failed (exit {:?}): {detail}",
                        output.status.code()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Synchronizes Windows Defender Firewall rules directly via `netsh advfirewall` (never via
    /// `cmd /C` shell interpolation) when elevated; otherwise returns `DryRun` with script preview.
    pub fn apply_windows_firewall_rules(
        rules: &[ManagedFirewallRule],
        kill_switch_active: bool,
    ) -> Result<(FirewallEnforcementMode, String), String> {
        let script = generate_windows_firewall_script(rules, kill_switch_active);
        if !is_windows_elevated() || !is_windows_netsh_available() {
            return Ok((FirewallEnforcementMode::DryRun, script));
        }

        delete_neteye_firewall_rules_with_prefix("NetEye_Block_")?;
        let items = plan_windows_firewall_items(rules, kill_switch_active);
        execute_netsh_plan(&items)?;

        Ok((FirewallEnforcementMode::Enforced, script))
    }

    /// Synchronizes Windows Defender Firewall privacy leak-protection rules directly via
    /// `netsh advfirewall` when elevated; otherwise returns `DryRun` with script preview.
    pub fn apply_windows_privacy_firewall_rules(
        leak: &LeakProtectionConfig,
        active_wg_endpoint: Option<&str>,
        tor_enabled: bool,
        tor_socks_port: u16,
    ) -> Result<(FirewallEnforcementMode, String), String> {
        let script = generate_windows_privacy_firewall_script(
            leak,
            active_wg_endpoint,
            tor_enabled,
            tor_socks_port,
        );
        if !is_windows_elevated() || !is_windows_netsh_available() {
            return Ok((FirewallEnforcementMode::DryRun, script));
        }

        delete_neteye_firewall_rules_with_prefix("NetEye_Privacy_")?;
        let items =
            plan_windows_privacy_items(leak, active_wg_endpoint, tor_enabled, tor_socks_port);
        execute_netsh_plan(&items)?;

        Ok((FirewallEnforcementMode::Enforced, script))
    }
}

#[cfg(target_os = "windows")]
pub(crate) use runtime::hidden_command;
#[cfg(target_os = "windows")]
pub use runtime::{
    apply_windows_firewall_rules, apply_windows_privacy_firewall_rules, collect_windows_arp,
    collect_windows_gateway_and_dns, collect_windows_live_traffic, collect_windows_routes,
    collect_windows_wifi, is_windows_elevated, is_windows_netsh_available,
};

#[cfg(test)]
mod tests {
    use neteye_core::{RiskLevel, detect_arp_spoofing};

    use super::*;

    fn fw_rule(
        id: &str,
        target_type: RuleTargetType,
        target_value: &str,
        action: RuleAction,
        enabled: bool,
    ) -> ManagedFirewallRule {
        ManagedFirewallRule {
            id: id.to_string(),
            target_type,
            target_value: target_value.to_string(),
            action,
            enabled,
            note: None,
            created_at_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn parses_windows_ipconfig_all_with_multiline_dns_and_gateway() {
        let sample = concat!(
            "Windows IP Configuration\r\n",
            "\r\n",
            "Ethernet adapter Ethernet:\r\n",
            "\r\n",
            "   Media State . . . . . . . . . . . : Media disconnected\r\n",
            "   DNS Servers . . . . . . . . . . . : fec0:0:0:ffff::1%1\r\n",
            "\r\n",
            "Wireless LAN adapter Wi-Fi:\r\n",
            "\r\n",
            "   Connection-specific DNS Suffix  . : home.lan\r\n",
            "   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz\r\n",
            "   Physical Address. . . . . . . . . : AA-BB-CC-DD-EE-FF\r\n",
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.42(Preferred)\r\n",
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n",
            "   Default Gateway . . . . . . . . . : fe80::1%12\r\n",
            "                                       192.168.1.1\r\n",
            "   DNS Servers . . . . . . . . . . . : 1.1.1.1\r\n",
            "                                       8.8.8.8\r\n",
            "                                       1.1.1.1\r\n",
            "                                       2606:4700:4700::1111\r\n",
            "   NetBIOS over Tcpip. . . . . . . . : Enabled\r\n",
        );

        let (gateway, dns) = parse_windows_ipconfig_all(sample);
        assert_eq!(gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(
            dns,
            vec![
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string(),
                "2606:4700:4700::1111".to_string(),
            ]
        );

        let (iface, gw_with_iface, dns_with_iface) =
            parse_windows_ipconfig_all_with_interface(sample);
        assert_eq!(iface.as_deref(), Some("Wi-Fi"));
        assert_eq!(gw_with_iface.as_deref(), Some("192.168.1.1"));
        assert_eq!(dns_with_iface, dns);
    }

    #[test]
    fn parses_windows_ipconfig_all_localized_turkish_labels() {
        let sample = concat!(
            "Kablosuz LAN bağdaştırıcısı Wi-Fi:\r\n",
            "   Varsayılan Ağ Geçidi . . . . . . : 10.0.0.1\r\n",
            "   DNS Sunucuları. . . . . . . . . . : 9.9.9.9\r\n",
            "                                       149.112.112.112\r\n",
        );

        let (iface, gateway, dns) = parse_windows_ipconfig_all_with_interface(sample);
        assert_eq!(iface.as_deref(), Some("Wi-Fi"));
        assert_eq!(gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(
            dns,
            vec!["9.9.9.9".to_string(), "149.112.112.112".to_string()]
        );
    }

    #[test]
    fn parses_windows_route_print_default_first_and_sorts_by_metric() {
        let sample = concat!(
            "===========================================================================\r\n",
            "IPv4 Route Table\r\n",
            "===========================================================================\r\n",
            "Active Routes:\r\n",
            "Network Destination        Netmask          Gateway       Interface  Metric\r\n",
            "        192.168.1.0    255.255.255.0         On-link      192.168.1.42    281\r\n",
            "          127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r\n",
            "            0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.42     25\r\n",
            "            0.0.0.0          0.0.0.0      10.0.0.1           10.0.0.5      50\r\n",
            "         10.0.0.0      255.255.255.0    Auf Verbindung       10.0.0.5     260\r\n",
            "===========================================================================\r\n",
            "Persistent Routes:\r\n",
            "  Network Address          Netmask  Gateway Address  Metric\r\n",
            "          0.0.0.0          0.0.0.0      192.168.99.1       1\r\n",
            "===========================================================================\r\n",
            "IPv6 Route Table\r\n",
        );

        let routes = parse_windows_route_print(sample);
        assert_eq!(routes.len(), 5);

        // Lowest-metric default route comes first, then higher-metric default route.
        assert!(routes[0].is_default);
        assert_eq!(routes[0].destination, "0.0.0.0");
        assert_eq!(routes[0].netmask, "0.0.0.0");
        assert_eq!(routes[0].gateway, "192.168.1.1");
        assert_eq!(routes[0].interface, "192.168.1.42");
        assert_eq!(routes[0].metric, 25);

        assert!(routes[1].is_default);
        assert_eq!(routes[1].gateway, "10.0.0.1");
        assert_eq!(routes[1].metric, 50);

        // Remaining non-default routes sorted by ascending metric, including multi-word on-link.
        assert!(!routes[2].is_default);
        assert_eq!(routes[2].destination, "10.0.0.0");
        assert_eq!(routes[2].gateway, "0.0.0.0");
        assert_eq!(routes[2].metric, 260);

        assert_eq!(routes[3].destination, "192.168.1.0");
        assert_eq!(routes[3].gateway, "0.0.0.0");
        assert_eq!(routes[3].metric, 281);

        assert_eq!(routes[4].destination, "127.0.0.0");
        assert_eq!(routes[4].metric, 331);
    }

    #[test]
    fn parses_windows_arp_a_normalizes_mac_filters_broadcast_and_detects_spoofing() {
        let sample = concat!(
            "\r\n",
            "Interface: 192.168.1.42 --- 0xc\r\n",
            "  Internet Address      Physical Address      Type\r\n",
            "  192.168.1.1           AA-BB-CC-DD-EE-FF     dynamic\r\n",
            "  192.168.1.50          aa-bb-cc-dd-ee-ff     dynamic\r\n",
            "  192.168.1.10          11-22-33-44-55-66     static\r\n",
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n",
            "  224.0.0.22            01-00-5e-00-00-16     static\r\n",
            "  239.255.255.250       01-00-5e-7f-ff-fa     static\r\n",
            "  255.255.255.255       ff-ff-ff-ff-ff-ff     static\r\n",
        );

        let mut neighbors = parse_windows_arp_a(sample, Some("192.168.1.1"));
        assert_eq!(neighbors.len(), 3);

        // Gateway sorted first with lowercase colon-separated MAC.
        assert_eq!(neighbors[0].ip_address, "192.168.1.1");
        assert_eq!(neighbors[0].mac_address, "aa:bb:cc:dd:ee:ff");
        assert_eq!(neighbors[0].interface, "192.168.1.42");
        assert_eq!(neighbors[0].state, "reachable");
        assert!(neighbors[0].is_gateway);

        assert_eq!(neighbors[1].ip_address, "192.168.1.10");
        assert_eq!(neighbors[1].mac_address, "11:22:33:44:55:66");
        assert_eq!(neighbors[1].state, "permanent");
        assert!(!neighbors[1].is_gateway);

        assert_eq!(neighbors[2].ip_address, "192.168.1.50");
        assert_eq!(neighbors[2].mac_address, "aa:bb:cc:dd:ee:ff");
        assert_eq!(neighbors[2].state, "reachable");

        // Shared MAC across 192.168.1.1 and 192.168.1.50 triggers ARP spoof detection.
        assert!(detect_arp_spoofing(&mut neighbors));
        assert!(neighbors[0].duplicate_mac_warning);
        assert!(!neighbors[1].duplicate_mac_warning);
        assert!(neighbors[2].duplicate_mac_warning);
    }

    #[test]
    fn parses_windows_netsh_wlan_across_security_postures_and_disconnected_state() {
        let wpa3_sample = concat!(
            "There is 1 interface on the system:\r\n",
            "\r\n",
            "    Name                   : Wi-Fi\r\n",
            "    Description            : Intel(R) Wi-Fi 6 AX201 160MHz\r\n",
            "    State                  : connected\r\n",
            "    SSID                   : StudioNet-5G\r\n",
            "    BSSID                  : 11:22:33:44:55:66\r\n",
            "    Authentication         : WPA3-Personal\r\n",
            "    Channel                : 36\r\n",
            "    Signal                 : 84%\r\n",
        );

        let wpa3 = parse_windows_netsh_wlan(wpa3_sample).expect("parse connected WPA3 Wi-Fi");
        assert_eq!(wpa3.interface, "Wi-Fi");
        assert_eq!(wpa3.ssid.as_deref(), Some("StudioNet-5G"));
        assert_eq!(wpa3.bssid.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(wpa3.channel, Some(36));
        assert_eq!(wpa3.frequency_mhz, Some(5180));
        assert_eq!(wpa3.link_quality_percent, Some(84));
        assert_eq!(wpa3.signal_dbm, Some(-58));
        assert_eq!(wpa3.security, "WPA3-Personal");
        assert_eq!(wpa3.security_risk, RiskLevel::Safe);

        let wpa2_sample = concat!(
            "    Name                   : Wi-Fi 2\r\n",
            "    State                  : connected\r\n",
            "    SSID                   : Home24\r\n",
            "    BSSID                  : AA-BB-CC-DD-EE-FF\r\n",
            "    Authentication         : WPA2-Personal\r\n",
            "    Channel                : 6\r\n",
            "    Signal                 : 100%\r\n",
        );
        let wpa2 = parse_windows_netsh_wlan(wpa2_sample).expect("parse connected WPA2 Wi-Fi");
        assert_eq!(wpa2.frequency_mhz, Some(2437));
        assert_eq!(wpa2.signal_dbm, Some(-50));
        assert_eq!(wpa2.bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(wpa2.security_risk, RiskLevel::Safe);

        let open_sample = concat!(
            "    Name                   : Wi-Fi\r\n",
            "    State                  : connected\r\n",
            "    SSID                   : AirportFreeWiFi\r\n",
            "    Authentication         : Open\r\n",
            "    Channel                : 11\r\n",
            "    Signal                 : 60%\r\n",
        );
        let open = parse_windows_netsh_wlan(open_sample).expect("parse open Wi-Fi");
        assert_eq!(open.frequency_mhz, Some(2462));
        assert_eq!(open.signal_dbm, Some(-70));
        assert_eq!(open.security, "Open");
        assert_eq!(open.security_risk, RiskLevel::Danger);

        let disconnected_sample = concat!(
            "    Name                   : Wi-Fi\r\n",
            "    State                  : disconnected\r\n",
            "    SSID                   : OldNet\r\n",
        );
        assert_eq!(parse_windows_netsh_wlan(disconnected_sample), None);
    }

    #[test]
    fn parses_windows_netstat_ano_ipv4_ipv6_tcp_udp_and_scores_snapshot() {
        let sample = concat!(
            "\r\n",
            "Active Connections\r\n",
            "\r\n",
            "  Proto  Local Address          Foreign Address        State           PID\r\n",
            "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1120\r\n",
            "  TCP    192.168.1.42:54321     198.51.100.66:443      ESTABLISHED     4568\r\n",
            "  TCP    [::]:443               [::]:0                 LISTENING       4\r\n",
            "  TCP    [::1]:8080             [::1]:51234            TIME_WAIT       0\r\n",
            "  TCP    [2001:db8::1]:54322    [2001:db8::2]:443      SYN_SENT        7777\r\n",
            "  UDP    0.0.0.0:5353           *:*                                    2212\r\n",
            "  UDP    [fe80::1%12]:1900      *:*                                    3004\r\n",
        );

        let rows = parse_windows_netstat_ano(sample);
        assert_eq!(rows.len(), 7);

        assert_eq!(rows[0].protocol, TransportProtocol::Tcp);
        assert_eq!(rows[0].local_address, "0.0.0.0");
        assert_eq!(rows[0].local_port, 135);
        assert_eq!(rows[0].remote_address, "0.0.0.0");
        assert_eq!(rows[0].remote_port, 0);
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].pid, 1120);

        assert_eq!(rows[1].protocol, TransportProtocol::Tcp);
        assert_eq!(rows[1].remote_address, "198.51.100.66");
        assert_eq!(rows[1].remote_port, 443);
        assert_eq!(rows[1].state, "ESTABLISHED");
        assert_eq!(rows[1].pid, 4568);

        assert_eq!(rows[2].protocol, TransportProtocol::Tcp6);
        assert_eq!(rows[2].local_address, "::");
        assert_eq!(rows[2].local_port, 443);
        assert_eq!(rows[2].remote_address, "::");
        assert_eq!(rows[2].remote_port, 0);
        assert_eq!(rows[2].state, "LISTEN");
        assert_eq!(rows[2].pid, 4);

        assert_eq!(rows[3].protocol, TransportProtocol::Tcp6);
        assert_eq!(rows[3].local_address, "::1");
        assert_eq!(rows[3].state, "TIME_WAIT");
        assert_eq!(rows[3].pid, 0);

        assert_eq!(rows[4].protocol, TransportProtocol::Tcp6);
        assert_eq!(rows[4].local_address, "2001:db8::1");
        assert_eq!(rows[4].remote_address, "2001:db8::2");
        assert_eq!(rows[4].remote_port, 443);
        assert_eq!(rows[4].state, "SYN_SENT");
        assert_eq!(rows[4].pid, 7777);

        assert_eq!(rows[5].protocol, TransportProtocol::Udp);
        assert_eq!(rows[5].local_port, 5353);
        assert_eq!(rows[5].remote_address, "0.0.0.0");
        assert_eq!(rows[5].remote_port, 0);
        assert_eq!(rows[5].state, "UNCONN");
        assert_eq!(rows[5].pid, 2212);

        assert_eq!(rows[6].protocol, TransportProtocol::Udp6);
        assert_eq!(rows[6].local_address, "fe80::1");
        assert_eq!(rows[6].local_port, 1900);
        assert_eq!(rows[6].remote_address, "::");
        assert_eq!(rows[6].remote_port, 0);
        assert_eq!(rows[6].state, "UNCONN");
        assert_eq!(rows[6].pid, 3004);

        // Verify shared snapshot builder scores C2 IP as Danger and resolves PID metadata.
        let mut proc_map = HashMap::new();
        proc_map.insert(
            4568,
            ProcessSocketInfo {
                pid: 4568,
                name: Some("powershell.exe".to_string()),
                path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
                sha256: Some("abc123".to_string()),
            },
        );
        let db = ThreatIntelDb::default_offline();
        let snap = build_windows_traffic_snapshot(rows, &proc_map, &db, 1_700_000_000_000);
        assert_eq!(snap.listening_ports.len(), 4);
        assert_eq!(snap.connections.len(), 3);
        assert_eq!(snap.connections[0].risk_level, RiskLevel::Danger);
        assert_eq!(
            snap.connections[0].process_name.as_deref(),
            Some("powershell.exe")
        );
    }

    #[test]
    fn generates_windows_firewall_script_for_kill_switch_rules_and_injection_safety() {
        let ks_script = generate_windows_firewall_script(&[], true);
        assert!(ks_script.contains("NetEye_"));
        assert!(ks_script.contains(
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound"
        ));

        let rules = vec![
            fw_rule("ip1", RuleTargetType::Ip, "198.51.100.66", RuleAction::Block, true),
            fw_rule("ip2", RuleTargetType::Ip, "2001:db8::/32", RuleAction::Block, true),
            fw_rule("p1", RuleTargetType::Port, "4444", RuleAction::Block, true),
            fw_rule(
                "app1",
                RuleTargetType::App,
                r"C:\Program Files\Suspicious\agent.exe",
                RuleAction::Block,
                true,
            ),
            fw_rule("app2", RuleTargetType::App, "curl", RuleAction::Block, true),
            fw_rule("dom1", RuleTargetType::Domain, "evil.example", RuleAction::Block, true),
            // Disabled and Allow rules must be excluded.
            fw_rule("off", RuleTargetType::Ip, "203.0.113.1", RuleAction::Block, false),
            fw_rule("ok", RuleTargetType::Ip, "1.1.1.1", RuleAction::Allow, true),
            // Injection payloads must NEVER be emitted as executable netsh commands.
            fw_rule(
                "bad\" & calc.exe",
                RuleTargetType::Ip,
                "1.2.3.4 & calc.exe",
                RuleAction::Block,
                true,
            ),
            fw_rule(
                "badport",
                RuleTargetType::Port,
                "80 & netsh advfirewall set allprofiles state off",
                RuleAction::Block,
                true,
            ),
            fw_rule(
                "badapp",
                RuleTargetType::App,
                r#"C:\bad\app.exe" & whoami"#,
                RuleAction::Block,
                true,
            ),
        ];

        let script = generate_windows_firewall_script(&rules, false);
        assert!(script.contains(
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Block_IP_ip1_Out\" dir=out action=block remoteip=198.51.100.66"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Block_IP_ip1_In\" dir=in action=block remoteip=198.51.100.66"
        ));
        assert!(script.contains("remoteip=2001:db8::/32"));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Block_Port_p1_TCP_Out\" dir=out action=block protocol=TCP remoteport=4444"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Block_Port_p1_UDP_Out\" dir=out action=block protocol=UDP remoteport=4444"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Block_Port_p1_TCP_In\" dir=in action=block protocol=TCP localport=4444"
        ));
        assert!(script.contains(
            r#"netsh advfirewall firewall add rule name="NetEye_Block_App_app1_Out" dir=out action=block program="C:\Program Files\Suspicious\agent.exe""#
        ));
        assert!(script.contains("# App block 'curl'"));
        assert!(script.contains("# Domain block 'evil.example'"));

        // Disabled, allowed, and injected values must not produce executable rules.
        assert!(!script.contains("203.0.113.1"));
        assert!(!script.contains("1.1.1.1"));
        assert!(!script.contains("1.2.3.4"));
        assert!(!script.contains("calc.exe"));
        assert!(!script.contains("state off"));
        assert!(!script.contains("program=\"C:\\bad\\app.exe"));
    }

    #[test]
    fn generates_windows_privacy_firewall_script_and_blocks_injection() {
        let leak = LeakProtectionConfig {
            strict_tunnel_kill_switch: true,
            block_plain_dns: true,
            block_ipv6_leaks: true,
            webrtc_guard_planned: true,
        };

        let script = generate_windows_privacy_firewall_script(
            &leak,
            Some("203.0.113.55:51820"),
            true,
            9050,
        );
        assert!(script.contains(
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Privacy_Allow_WG_Endpoint\" dir=out action=allow protocol=UDP remoteip=203.0.113.55 remoteport=51820"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Privacy_Allow_Tor_V4\" dir=out action=allow protocol=TCP remoteip=127.0.0.1 remoteport=9050"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Privacy_Block_PlainDNS_UDP\" dir=out action=block protocol=UDP remoteport=53"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Privacy_Block_PlainDNS_TCP\" dir=out action=block protocol=TCP remoteport=53"
        ));
        assert!(script.contains(
            "netsh advfirewall firewall add rule name=\"NetEye_Privacy_Block_IPv6_Leaks\" dir=out action=block remoteip=2000::/3"
        ));

        // Malicious WireGuard endpoint must NOT emit an executable allow rule.
        let malicious = generate_windows_privacy_firewall_script(
            &leak,
            Some("1.2.3.4:51820 & netsh advfirewall reset"),
            false,
            9050,
        );
        assert!(!malicious.contains("NetEye_Privacy_Allow_WG_Endpoint"));
        assert!(!malicious.contains("& netsh"));
    }

    #[test]
    fn parses_netsh_show_rule_names_by_prefix() {
        let sample = concat!(
            "Rule Name:                            NetEye_Block_IP_r1_Out\r\n",
            "Enabled:                              Yes\r\n",
            "Rule Name:                            Windows Defender Firewall Builtin\r\n",
            "Rule Name:                            NetEye_Block_IP_r1_In\r\n",
            "Rule Name:                            NetEye_Privacy_Block_PlainDNS_UDP\r\n",
            "Rule Name:                            NetEye_Block_IP_r1_Out\r\n",
        );

        let block_rules = parse_windows_netsh_rule_names(sample, "NetEye_Block_");
        assert_eq!(
            block_rules,
            vec![
                "NetEye_Block_IP_r1_Out".to_string(),
                "NetEye_Block_IP_r1_In".to_string(),
            ]
        );

        let privacy_rules = parse_windows_netsh_rule_names(sample, "NetEye_Privacy_");
        assert_eq!(
            privacy_rules,
            vec!["NetEye_Privacy_Block_PlainDNS_UDP".to_string()]
        );
    }
}
