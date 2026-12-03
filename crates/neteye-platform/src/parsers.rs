use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use neteye_core::{ArpNeighbor, InterfaceKind, RouteEntry, TransportProtocol};

const RTF_UP: u32 = 0x0001;
const ATF_COM: u32 = 0x0002;
const ATF_PERM: u32 = 0x0004;

/// Raw parsed socket entry from Linux `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocketEntry {
    pub protocol: TransportProtocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub inode: u64,
}

/// Parses Linux `/proc/net/route` content and returns `(primary_interface, default_gateway_ipv4)`.
///
/// When multiple default routes exist, the active route with the lowest metric is chosen.
pub fn parse_proc_net_route(content: &str) -> Option<(String, String)> {
    let mut best: Option<(u32, String, String)> = None;

    for (line_index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || (line_index == 0 && line.starts_with("Iface")) {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }

        let iface = fields[0];
        let destination = fields[1];
        let gateway_hex = fields[2];
        let flags_hex = fields[3];

        if destination != "00000000" {
            continue;
        }

        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if flags & RTF_UP == 0 {
            continue;
        }

        let Ok(gateway_raw) = u32::from_str_radix(gateway_hex, 16) else {
            continue;
        };
        if gateway_raw == 0 {
            continue;
        }

        let metric = fields
            .get(6)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(u32::MAX);

        let gateway_ip = Ipv4Addr::from(gateway_raw.to_le_bytes()).to_string();

        let should_replace = match &best {
            None => true,
            Some((best_metric, _, _)) => metric < *best_metric,
        };
        if should_replace {
            best = Some((metric, iface.to_string(), gateway_ip));
        }
    }

    best.map(|(_, iface, gateway)| (iface, gateway))
}

/// Parses all active IPv4 routes from Linux `/proc/net/route`.
pub fn parse_proc_net_routes_all(content: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();

    for (line_index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || (line_index == 0 && line.starts_with("Iface")) {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }

        let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
            continue;
        };
        if flags & RTF_UP == 0 {
            continue;
        }

        let Some(dest_raw) = parse_hex_u32(fields[1]) else {
            continue;
        };
        let Some(gateway_raw) = parse_hex_u32(fields[2]) else {
            continue;
        };
        let Some(mask_raw) = parse_hex_u32(fields[7]) else {
            continue;
        };

        let metric = fields[6].parse::<u32>().unwrap_or(0);
        let destination = Ipv4Addr::from(dest_raw.to_le_bytes()).to_string();
        let gateway = Ipv4Addr::from(gateway_raw.to_le_bytes()).to_string();
        let netmask = Ipv4Addr::from(mask_raw.to_le_bytes()).to_string();
        let is_default = dest_raw == 0 && mask_raw == 0;

        routes.push(RouteEntry {
            interface: fields[0].to_string(),
            destination,
            gateway,
            netmask,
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

/// Parses Linux `/proc/net/arp` into neighbor entries, marking gateway rows.
pub fn parse_proc_net_arp(content: &str, default_gateway: Option<&str>) -> Vec<ArpNeighbor> {
    let mut neighbors = Vec::new();

    for (line_index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || (line_index == 0 && line.starts_with("IP")) {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }

        let ip_address = fields[0].to_string();
        let flags_raw = fields[2]
            .strip_prefix("0x")
            .or_else(|| fields[2].strip_prefix("0X"))
            .unwrap_or(fields[2]);
        let flags = u32::from_str_radix(flags_raw, 16).unwrap_or(0);
        let mac_address = fields[3].to_ascii_lowercase();
        let interface = fields[5].to_string();

        let state = if flags == 0 || mac_address == "00:00:00:00:00:00" {
            "incomplete"
        } else if flags & ATF_PERM != 0 {
            "permanent"
        } else if flags & ATF_COM != 0 {
            "reachable"
        } else {
            "stale"
        };

        let is_gateway = default_gateway.is_some_and(|gw| gw == ip_address);

        neighbors.push(ArpNeighbor {
            ip_address,
            mac_address,
            interface,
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

/// Parses Linux `/proc/net/wireless` and returns `(interface, signal_dbm, link_quality_percent)`.
pub fn parse_proc_net_wireless(content: &str) -> Option<(String, Option<i32>, Option<u8>)> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Inter-") || line.starts_with("face") {
            continue;
        }

        let Some((iface_part, metrics_part)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_part.trim();
        if iface.is_empty() {
            continue;
        }

        let fields: Vec<&str> = metrics_part.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }

        let link_quality_percent = fields[1]
            .trim_end_matches('.')
            .parse::<f64>()
            .ok()
            .map(|raw| {
                let scaled = if raw <= 70.0 {
                    (raw / 70.0) * 100.0
                } else {
                    raw
                };
                scaled.round().clamp(0.0, 100.0) as u8
            });

        let signal_dbm = fields[2]
            .trim_end_matches('.')
            .parse::<f64>()
            .ok()
            .and_then(|raw| {
                if raw < 0.0 {
                    Some(raw.round() as i32)
                } else if raw > 110.0 && raw <= 256.0 {
                    Some((raw.round() as i32) - 256)
                } else {
                    None
                }
            });

        return Some((iface.to_string(), signal_dbm, link_quality_percent));
    }

    None
}

/// Parses `iw dev <iface> link` output into `(ssid, bssid, frequency_mhz, signal_dbm)`.
pub fn parse_iw_link_output(
    output: &str,
) -> (Option<String>, Option<String>, Option<u32>, Option<i32>) {
    if output.contains("Not connected.") {
        return (None, None, None, None);
    }

    let mut ssid = None;
    let mut bssid = None;
    let mut frequency_mhz = None;
    let mut signal_dbm = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Connected to ") {
            if let Some(mac) = rest.split_whitespace().next()
                && mac.contains(':')
            {
                bssid = Some(mac.to_ascii_lowercase());
            }
        } else if let Some(rest) = line.strip_prefix("SSID:") {
            let value = rest.trim();
            if !value.is_empty() {
                ssid = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("freq:") {
            if let Some(token) = rest.split_whitespace().next()
                && let Ok(freq) = token.parse::<f64>()
                && freq > 0.0
            {
                frequency_mhz = Some(freq.round() as u32);
            }
        } else if let Some(rest) = line.strip_prefix("signal:")
            && let Some(token) = rest.split_whitespace().next()
            && let Ok(sig) = token.parse::<f64>()
        {
            signal_dbm = Some(sig.round() as i32);
        }
    }

    (ssid, bssid, frequency_mhz, signal_dbm)
}

/// Converts a Wi-Fi center frequency in MHz (2.4 GHz, 5 GHz, or 6 GHz) to its IEEE channel number.
pub fn freq_mhz_to_channel(freq: u32) -> Option<u32> {
    if freq == 2484 {
        Some(14)
    } else if (2412..=2472).contains(&freq) && (freq - 2407).is_multiple_of(5) {
        Some((freq - 2407) / 5)
    } else if (5180..=5885).contains(&freq) && (freq - 5000).is_multiple_of(5) {
        Some((freq - 5000) / 5)
    } else if (5955..=7115).contains(&freq) && (freq - 5950).is_multiple_of(5) {
        Some((freq - 5950) / 5)
    } else {
        None
    }
}

/// Parses `nmcli -t -f ACTIVE,SECURITY dev wifi` output for the active Wi-Fi security suite.
pub fn parse_nmcli_wifi_security(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("yes:") {
            let trimmed = rest.trim();
            if trimmed.is_empty() || trimmed == "--" {
                return Some("Open".to_string());
            }
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Parses Linux `/proc/net/{tcp,tcp6,udp,udp6}` socket tables.
pub fn parse_proc_net_sockets(content: &str, protocol: TransportProtocol) -> Vec<RawSocketEntry> {
    let mut entries = Vec::new();
    let expect_ipv6 = matches!(protocol, TransportProtocol::Tcp6 | TransportProtocol::Udp6);

    for (line_index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || (line_index == 0 && line.starts_with("sl")) {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }

        let Some((local_address, local_port)) = parse_proc_endpoint(fields[1], expect_ipv6) else {
            continue;
        };
        let Some((remote_address, remote_port)) = parse_proc_endpoint(fields[2], expect_ipv6)
        else {
            continue;
        };

        let state = map_proc_socket_state(fields[3]).to_string();
        let inode = fields[9].parse::<u64>().unwrap_or(0);

        entries.push(RawSocketEntry {
            protocol,
            local_address,
            local_port,
            remote_address,
            remote_port,
            state,
            inode,
        });
    }

    entries
}

/// Extracts a validated plain-text IP address from an HTTP response body.
pub fn parse_http_plain_ip_response(raw: &str) -> Option<String> {
    let (headers, body) = if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (Some(h), b)
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (Some(h), b)
    } else {
        (None, raw)
    };

    if let Some(header_block) = headers
        && let Some(status_line) = header_block.lines().next()
        && status_line.starts_with("HTTP/")
    {
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())?;
        if !(200..300).contains(&status_code) {
            return None;
        }
    }

    let trimmed = body.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }

    // Handle chunked transfer encoding where the IP appears on its own line.
    for line in body.lines() {
        let candidate = line.trim();
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }

    None
}

/// Parses `/etc/resolv.conf` content and returns deduplicated `nameserver` entries in order.
pub fn parse_resolv_conf(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut servers = Vec::new();

    for raw_line in content.lines() {
        let uncommented = raw_line.split(['#', ';']).next().unwrap_or("");
        let mut parts = uncommented.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        if !directive.eq_ignore_ascii_case("nameserver") {
            continue;
        }

        if let Some(server) = parts.next()
            && seen.insert(server.to_string())
        {
            servers.push(server.to_string());
        }
    }

    servers
}

/// Classifies an interface by its name and wireless capability, returning `(InterfaceKind, is_loopback)`.
pub fn classify_interface(name: &str, is_wireless: bool) -> (InterfaceKind, bool) {
    let lower = name.to_ascii_lowercase();

    if lower == "lo" || lower == "lo0" {
        return (InterfaceKind::Loopback, true);
    }

    if is_wireless || lower.starts_with("wl") {
        return (InterfaceKind::Wifi, false);
    }

    if lower.starts_with("wg")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("tailscale")
        || lower.starts_with("utun")
    {
        return (InterfaceKind::Vpn, false);
    }

    if lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("vmnet")
    {
        return (InterfaceKind::Virtual, false);
    }

    if lower.starts_with("en")
        || lower.starts_with("eth")
        || lower.starts_with("eno")
        || lower.starts_with("enp")
    {
        return (InterfaceKind::Ethernet, false);
    }

    (InterfaceKind::Unknown, false)
}

fn parse_hex_u32(hex: &str) -> Option<u32> {
    u32::from_str_radix(hex, 16).ok()
}

fn parse_proc_endpoint(token: &str, expect_ipv6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let ip = if expect_ipv6 {
        parse_proc_ipv6_hex(ip_hex)?
    } else {
        parse_proc_ipv4_hex(ip_hex)?
    };

    Some((ip, port))
}

fn parse_proc_ipv4_hex(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()).to_string())
}

fn parse_proc_ipv6_hex(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }

    let mut octets = [0u8; 16];
    for word_index in 0..4 {
        let start = word_index * 8;
        let word = u32::from_str_radix(&hex[start..start + 8], 16).ok()?;
        let bytes = word.to_le_bytes();
        octets[word_index * 4..word_index * 4 + 4].copy_from_slice(&bytes);
    }

    Some(Ipv6Addr::from(octets).to_string())
}

fn map_proc_socket_state(hex_state: &str) -> &'static str {
    match hex_state.to_ascii_uppercase().as_str() {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_route_and_prefers_lowest_metric() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp3s0\t00000000\tFE00A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        let parsed = parse_proc_net_route(sample);
        assert_eq!(
            parsed,
            Some(("enp3s0".to_string(), "192.168.0.254".to_string()))
        );
    }

    #[test]
    fn ignores_down_or_missing_default_routes() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask
eth0\t00000000\t0101A8C0\t0000\t0\t0\t100\t00000000
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF
";
        assert_eq!(parse_proc_net_route(sample), None);
    }

    #[test]
    fn parses_all_active_routes_with_default_first() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\tFE00A8C0\t0000\t0\t0\t100\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        let routes = parse_proc_net_routes_all(sample);
        assert_eq!(routes.len(), 3);
        assert!(routes[0].is_default);
        assert_eq!(routes[0].interface, "wlan0");
        assert_eq!(routes[0].destination, "0.0.0.0");
        assert_eq!(routes[0].gateway, "192.168.1.1");
        assert_eq!(routes[0].netmask, "0.0.0.0");
        assert_eq!(routes[0].metric, 600);

        assert!(!routes[1].is_default);
        assert_eq!(routes[1].interface, "docker0");
        assert_eq!(routes[1].destination, "172.17.0.0");
        assert_eq!(routes[1].netmask, "255.255.0.0");

        assert_eq!(routes[2].destination, "192.168.1.0");
        assert_eq!(routes[2].netmask, "255.255.255.0");
    }

    #[test]
    fn parses_proc_net_arp_entries_and_flags() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        wlan0
192.168.1.10     0x1         0x6         11:22:33:44:55:66     *        eth0
";
        let neighbors = parse_proc_net_arp(sample, Some("192.168.1.1"));
        assert_eq!(neighbors.len(), 3);

        // Gateway sorted first.
        assert_eq!(neighbors[0].ip_address, "192.168.1.1");
        assert_eq!(neighbors[0].mac_address, "aa:bb:cc:dd:ee:ff");
        assert_eq!(neighbors[0].state, "reachable");
        assert!(neighbors[0].is_gateway);

        assert_eq!(neighbors[1].ip_address, "192.168.1.10");
        assert_eq!(neighbors[1].state, "permanent");
        assert!(!neighbors[1].is_gateway);

        assert_eq!(neighbors[2].ip_address, "192.168.1.50");
        assert_eq!(neighbors[2].state, "incomplete");
    }

    #[test]
    fn parses_proc_net_wireless_quality_and_signal() {
        let sample = "\
Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
 wlp2s0: 0000   56.  -54.  -256        0      0      0      0      3        0
";
        let parsed = parse_proc_net_wireless(sample).expect("should parse wireless stats");
        assert_eq!(parsed.0, "wlp2s0");
        assert_eq!(parsed.1, Some(-54));
        assert_eq!(parsed.2, Some(80));
    }

    #[test]
    fn parses_iw_link_output_and_maps_channels() {
        let sample = "\
Connected to AA:BB:CC:DD:EE:FF (on wlp2s0)
\tSSID: StudioNet-5G
\tfreq: 5180.0
\tRX: 123456 bytes (1000 packets)
\tTX: 654321 bytes (2000 packets)
\tsignal: -49 dBm
";
        let (ssid, bssid, freq, signal) = parse_iw_link_output(sample);
        assert_eq!(ssid.as_deref(), Some("StudioNet-5G"));
        assert_eq!(bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(freq, Some(5180));
        assert_eq!(signal, Some(-49));

        assert_eq!(freq_mhz_to_channel(2412), Some(1));
        assert_eq!(freq_mhz_to_channel(2437), Some(6));
        assert_eq!(freq_mhz_to_channel(2484), Some(14));
        assert_eq!(freq_mhz_to_channel(5180), Some(36));
        assert_eq!(freq_mhz_to_channel(5745), Some(149));
        assert_eq!(freq_mhz_to_channel(5955), Some(1));
        assert_eq!(freq_mhz_to_channel(1000), None);

        assert_eq!(
            parse_iw_link_output("Not connected.\n"),
            (None, None, None, None)
        );
    }

    #[test]
    fn parses_nmcli_wifi_security() {
        let sample = "no:WPA2\nyes:WPA2 WPA3\nno:--\n";
        assert_eq!(
            parse_nmcli_wifi_security(sample).as_deref(),
            Some("WPA2 WPA3")
        );

        let open_sample = "yes:--\n";
        assert_eq!(
            parse_nmcli_wifi_security(open_sample).as_deref(),
            Some("Open")
        );
    }

    #[test]
    fn parses_proc_net_tcp_ipv4_sockets() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 2A01A8C0:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 4 30 10 -1
";
        let sockets = parse_proc_net_sockets(sample, TransportProtocol::Tcp);
        assert_eq!(sockets.len(), 2);

        assert_eq!(sockets[0].local_address, "127.0.0.1");
        assert_eq!(sockets[0].local_port, 5432);
        assert_eq!(sockets[0].remote_address, "0.0.0.0");
        assert_eq!(sockets[0].remote_port, 0);
        assert_eq!(sockets[0].state, "LISTEN");
        assert_eq!(sockets[0].inode, 12345);

        assert_eq!(sockets[1].local_address, "192.168.1.42");
        assert_eq!(sockets[1].local_port, 50000);
        assert_eq!(sockets[1].remote_address, "1.1.1.1");
        assert_eq!(sockets[1].remote_port, 443);
        assert_eq!(sockets[1].state, "ESTABLISHED");
        assert_eq!(sockets[1].inode, 67890);
    }

    #[test]
    fn parses_proc_net_tcp6_ipv6_little_endian_words() {
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22222
   1: 000080FE000000000000000001000000:A000 00470626000000470000000011110000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333
   2: 0000000000000000FFFF00002A01A8C0:9C40 0000000000000000FFFF000001010101:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 44444
";
        let sockets = parse_proc_net_sockets(sample, TransportProtocol::Tcp6);
        assert_eq!(sockets.len(), 3);

        assert_eq!(sockets[0].local_address, "::1");
        assert_eq!(sockets[0].local_port, 5432);
        assert_eq!(sockets[0].remote_address, "::");
        assert_eq!(sockets[0].state, "LISTEN");
        assert_eq!(sockets[0].inode, 22222);

        assert_eq!(sockets[1].local_address, "fe80::1");
        assert_eq!(sockets[1].remote_address, "2606:4700:4700::1111");
        assert_eq!(sockets[1].remote_port, 443);
        assert_eq!(sockets[1].state, "ESTABLISHED");

        assert_eq!(sockets[2].local_address, "::ffff:192.168.1.42");
        assert_eq!(sockets[2].remote_address, "::ffff:1.1.1.1");
        assert_eq!(sockets[2].state, "TIME_WAIT");
    }

    #[test]
    fn parses_http_plain_ip_responses_strictly() {
        let ok_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n203.0.113.42\n";
        assert_eq!(
            parse_http_plain_ip_response(ok_resp).as_deref(),
            Some("203.0.113.42")
        );

        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n203.0.113.42\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_plain_ip_response(chunked).as_deref(),
            Some("203.0.113.42")
        );

        let error_resp = "HTTP/1.1 503 Service Unavailable\r\n\r\n203.0.113.42";
        assert_eq!(parse_http_plain_ip_response(error_resp), None);

        let garbage = "HTTP/1.1 200 OK\r\n\r\n<html>not an ip</html>";
        assert_eq!(parse_http_plain_ip_response(garbage), None);
    }

    #[test]
    fn parses_and_deduplicates_resolv_conf() {
        let sample = "\
# Generated by NetworkManager
search lan
nameserver 1.1.1.1 # cloudflare
nameserver 8.8.8.8
; nameserver 9.9.9.9
nameserver 1.1.1.1
nameserver 2606:4700:4700::1111
";
        assert_eq!(
            parse_resolv_conf(sample),
            vec![
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string(),
                "2606:4700:4700::1111".to_string(),
            ]
        );
    }

    #[test]
    fn classifies_all_interface_families() {
        assert_eq!(classify_interface("lo", false), (InterfaceKind::Loopback, true));
        assert_eq!(classify_interface("wlan0", false), (InterfaceKind::Wifi, false));
        assert_eq!(classify_interface("wlp2s0", false), (InterfaceKind::Wifi, false));
        assert_eq!(classify_interface("custom0", true), (InterfaceKind::Wifi, false));
        assert_eq!(classify_interface("wg0", false), (InterfaceKind::Vpn, false));
        assert_eq!(classify_interface("tun0", false), (InterfaceKind::Vpn, false));
        assert_eq!(classify_interface("tap0", false), (InterfaceKind::Vpn, false));
        assert_eq!(
            classify_interface("tailscale0", false),
            (InterfaceKind::Vpn, false)
        );
        assert_eq!(classify_interface("utun3", false), (InterfaceKind::Vpn, false));
        assert_eq!(
            classify_interface("docker0", false),
            (InterfaceKind::Virtual, false)
        );
        assert_eq!(
            classify_interface("br-123456", false),
            (InterfaceKind::Virtual, false)
        );
        assert_eq!(
            classify_interface("veth9a8b7c", false),
            (InterfaceKind::Virtual, false)
        );
        assert_eq!(
            classify_interface("virbr0", false),
            (InterfaceKind::Virtual, false)
        );
        assert_eq!(
            classify_interface("vmnet8", false),
            (InterfaceKind::Virtual, false)
        );
        assert_eq!(
            classify_interface("eth0", false),
            (InterfaceKind::Ethernet, false)
        );
        assert_eq!(
            classify_interface("eno1", false),
            (InterfaceKind::Ethernet, false)
        );
        assert_eq!(
            classify_interface("enp4s0", false),
            (InterfaceKind::Ethernet, false)
        );
        assert_eq!(
            classify_interface("mystery0", false),
            (InterfaceKind::Unknown, false)
        );
    }
}
