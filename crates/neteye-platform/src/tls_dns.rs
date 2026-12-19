use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use neteye_core::{DnsProtocol, DnsProviderPreset, resolve_upstream_endpoint};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::current_unix_ms;

const MAX_DNS_OVER_TLS_RESPONSE_BYTES: usize = 65_535;
const MAX_DOH_HTTP_RESPONSE_BYTES: usize = 128 * 1024;
const DNS_CACHE_TTL_MS: u64 = 30 * 60 * 1_000;
const DNS_CACHE_MAX_ENTRIES: usize = 8_192;

#[derive(Debug, Clone)]
struct CachedDomainEntry {
    domain: String,
    observed_at_unix_ms: u64,
}

/// Thread-safe IP→Domain cache populated passively from live DNS proxy responses.
#[derive(Debug, Default)]
pub struct DnsSnoopingCache {
    entries: Mutex<HashMap<IpAddr, CachedDomainEntry>>,
}

impl DnsSnoopingCache {
    /// Records one or more resolved IPs for `domain` at `observed_at_unix_ms`.
    pub fn record(&self, domain: &str, ips: &[IpAddr], observed_at_unix_ms: u64) {
        let cleaned = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if cleaned.is_empty() || ips.is_empty() {
            return;
        }
        let Ok(mut guard) = self.entries.lock() else {
            return;
        };

        if guard.len() >= DNS_CACHE_MAX_ENTRIES {
            let cutoff = observed_at_unix_ms.saturating_sub(DNS_CACHE_TTL_MS);
            guard.retain(|_, v| v.observed_at_unix_ms >= cutoff);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }

        for &ip in ips {
            guard.insert(
                ip,
                CachedDomainEntry {
                    domain: cleaned.clone(),
                    observed_at_unix_ms,
                },
            );
        }
    }

    /// Looks up the most recently observed domain for `ip` within the TTL window.
    pub fn lookup(&self, ip: IpAddr, now_unix_ms: u64) -> Option<String> {
        let guard = self.entries.lock().ok()?;
        let entry = guard.get(&ip)?;
        if now_unix_ms.saturating_sub(entry.observed_at_unix_ms) <= DNS_CACHE_TTL_MS {
            Some(entry.domain.clone())
        } else {
            None
        }
    }

    /// Looks up by IP string (handles IPv4-mapped IPv6 and zone suffixes).
    pub fn lookup_str(&self, raw_ip: &str, now_unix_ms: u64) -> Option<String> {
        let stripped = raw_ip.trim().split('%').next().unwrap_or(raw_ip.trim());
        let parsed = stripped.parse::<IpAddr>().ok()?;
        let normalized = match parsed {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        self.lookup(normalized, now_unix_ms)
    }

    /// Returns all non-expired IP addresses previously observed for `domain` (or its subdomains).
    pub fn lookup_ips_for_domain(&self, domain: &str, now_unix_ms: u64) -> Vec<IpAddr> {
        let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if target.is_empty() {
            return Vec::new();
        }
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        let mut ips = Vec::new();
        for (&ip, entry) in guard.iter() {
            if now_unix_ms.saturating_sub(entry.observed_at_unix_ms) > DNS_CACHE_TTL_MS {
                continue;
            }
            if neteye_core::domain_matches(&entry.domain, &target) && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips.sort();
        ips
    }

    /// Returns the number of currently cached IP→Domain mappings.
    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when the cache holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Returns the process-wide shared [`DnsSnoopingCache`] updated by the local DNS proxy and read
/// by live traffic collection.
pub fn global_dns_snooping_cache() -> &'static DnsSnoopingCache {
    static CACHE: OnceLock<DnsSnoopingCache> = OnceLock::new();
    CACHE.get_or_init(DnsSnoopingCache::default)
}

/// Returns a lazily initialized pure-Rust `rustls` client configuration backed by
/// Mozilla's `webpki-roots` trust store (ring CryptoProvider, zero GPL/OpenSSL).
pub fn shared_tls_client_config() -> Arc<ClientConfig> {
    static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(TLS_CONFIG.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("rustls safe default protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Arc::new(config)
    }))
}

/// Describes a parsed HTTPS endpoint (`https://host[:port]/path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses an `https://host[:port][/path]` URL safely without external URL crates.
pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| format!("Expected https:// URL, got '{trimmed}'."))?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(format!("Missing host in HTTPS URL '{trimmed}'."));
    }

    let (host, port) = parse_host_and_port(authority, 443)?;
    Ok(ParsedHttpsUrl {
        host,
        port,
        path: path.to_string(),
    })
}

/// Parses `tls://host[:port]` or `host[:port]` into `(host, port)`.
pub fn parse_dot_endpoint(endpoint: &str) -> Result<(String, u16), String> {
    let trimmed = endpoint.trim();
    let without_scheme = trimmed.strip_prefix("tls://").unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("Missing host in DoT endpoint '{trimmed}'."));
    }
    parse_host_and_port(authority, 853)
}

fn parse_host_and_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = bracketed.split_once(']') else {
            return Err(format!("Malformed bracketed host '{authority}'."));
        };
        let port = if let Some(port_str) = after_bracket.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in '{authority}'."))?
        } else if after_bracket.is_empty() {
            default_port
        } else {
            return Err(format!("Unexpected trailing characters in '{authority}'."));
        };
        if ipv6_host.is_empty() || port == 0 {
            return Err(format!("Invalid host/port in '{authority}'."));
        }
        return Ok((ipv6_host.to_string(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in '{authority}'."))?;
        if host.is_empty() || port == 0 {
            return Err(format!("Invalid host/port in '{authority}'."));
        }
        return Ok((host.to_string(), port));
    }

    Ok((authority.to_string(), default_port))
}

fn connect_tls_stream(
    connect_host: &str,
    port: u16,
    sni_name: &str,
    timeout: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let addrs: Vec<SocketAddr> = (connect_host, port)
        .to_socket_addrs()
        .map_err(|err| format!("Failed to resolve TLS host '{connect_host}:{port}': {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No socket addresses resolved for '{connect_host}:{port}'."));
    }

    let mut last_err = String::from("Unable to connect TCP socket");
    let mut tcp_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => {
                tcp_opt = Some(sock);
                break;
            }
            Err(err) => last_err = format!("{addr}: {err}"),
        }
    }

    let tcp = tcp_opt.ok_or_else(|| format!("TCP connect failed for '{connect_host}:{port}': {last_err}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let server_name = ServerName::try_from(sni_name.to_string())
        .map_err(|_| format!("Invalid TLS server name '{sni_name}'."))?;
    let conn = ClientConnection::new(shared_tls_client_config(), server_name)
        .map_err(|err| format!("Failed initializing TLS client for '{sni_name}': {err}"))?;

    Ok(StreamOwned::new(conn, tcp))
}

/// Resolves `(connect_host, sni_name)` for DoH/DoT, using direct bootstrap IPs for well-known
/// presets so encrypted DNS never suffers a chicken-and-egg DNS lookup failure.
fn bootstrap_connect_and_sni(
    provider: DnsProviderPreset,
    parsed_host: &str,
) -> (String, String) {
    match provider {
        DnsProviderPreset::Cloudflare => ("1.1.1.1".to_string(), "cloudflare-dns.com".to_string()),
        DnsProviderPreset::Quad9 => ("9.9.9.9".to_string(), "dns.quad9.net".to_string()),
        DnsProviderPreset::Mullvad => ("194.242.2.2".to_string(), "dns.mullvad.net".to_string()),
        DnsProviderPreset::Adguard => ("94.140.14.14".to_string(), "dns.adguard-dns.com".to_string()),
        DnsProviderPreset::Custom => (parsed_host.to_string(), parsed_host.to_string()),
    }
}

/// Forwards a raw RFC 1035 DNS query over **DNS-over-HTTPS (RFC 8484)** (`POST application/dns-message`).
pub fn forward_dns_over_https(
    packet: &[u8],
    provider: DnsProviderPreset,
    custom_endpoint: Option<&str>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let endpoint = resolve_upstream_endpoint(DnsProtocol::Doh, provider, custom_endpoint);
    let parsed = parse_https_url(&endpoint)?;
    let (connect_host, sni) = bootstrap_connect_and_sni(provider, &parsed.host);

    let mut tls = connect_tls_stream(&connect_host, parsed.port, &sni, timeout)?;
    let host_header = if parsed.port == 443 {
        sni.clone()
    } else {
        format!("{sni}:{}", parsed.port)
    };

    let request_head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: NetEye/{}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        parsed.path,
        host_header,
        env!("CARGO_PKG_VERSION"),
        packet.len()
    );

    tls.write_all(request_head.as_bytes())
        .map_err(|err| format!("DoH header write failed: {err}"))?;
    tls.write_all(packet)
        .map_err(|err| format!("DoH body write failed: {err}"))?;
    tls.flush()
        .map_err(|err| format!("DoH flush failed: {err}"))?;

    let mut raw_response = Vec::new();
    let mut limited = tls.take(MAX_DOH_HTTP_RESPONSE_BYTES as u64);
    limited
        .read_to_end(&mut raw_response)
        .map_err(|err| format!("DoH read failed: {err}"))?;

    parse_http_response_body(&raw_response)
}

/// Forwards a raw RFC 1035 DNS query over **DNS-over-TLS (RFC 7858)** (2-byte length-prefixed TLS).
pub fn forward_dns_over_tls(
    packet: &[u8],
    provider: DnsProviderPreset,
    custom_endpoint: Option<&str>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let len_u16 = u16::try_from(packet.len())
        .map_err(|_| "DNS query exceeds 65535-byte DoT frame limit.".to_string())?;
    let endpoint = resolve_upstream_endpoint(DnsProtocol::Dot, provider, custom_endpoint);
    let (parsed_host, port) = parse_dot_endpoint(&endpoint)?;
    let (connect_host, sni) = bootstrap_connect_and_sni(provider, &parsed_host);

    let mut tls = connect_tls_stream(&connect_host, port, &sni, timeout)?;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&len_u16.to_be_bytes());
    framed.extend_from_slice(packet);

    tls.write_all(&framed)
        .map_err(|err| format!("DoT write failed: {err}"))?;
    tls.flush()
        .map_err(|err| format!("DoT flush failed: {err}"))?;

    let mut len_buf = [0u8; 2];
    tls.read_exact(&mut len_buf)
        .map_err(|err| format!("DoT length prefix read failed: {err}"))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_DNS_OVER_TLS_RESPONSE_BYTES {
        return Err(format!("Invalid DoT response length: {resp_len}."));
    }

    let mut resp_buf = vec![0u8; resp_len];
    tls.read_exact(&mut resp_buf)
        .map_err(|err| format!("DoT body read failed: {err}"))?;
    Ok(resp_buf)
}

/// Performs an encrypted HTTPS `GET` request and returns the UTF-8 response body.
///
/// Used by opt-in network diagnostics (e.g. external IP lookup) so NetEye never sends
/// cleartext HTTP requests.
pub fn https_get_plain_text(
    url: &str,
    timeout: Duration,
    max_bytes: u64,
) -> Result<String, String> {
    let parsed = parse_https_url(url)?;
    let mut tls = connect_tls_stream(&parsed.host, parsed.port, &parsed.host, timeout)?;
    let host_header = if parsed.port == 443 {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let request = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: NetEye/{}\r\n\
         Accept: text/plain\r\n\
         Connection: close\r\n\r\n",
        parsed.path,
        host_header,
        env!("CARGO_PKG_VERSION"),
    );

    tls.write_all(request.as_bytes())
        .map_err(|err| format!("HTTPS GET write failed: {err}"))?;
    tls.flush()
        .map_err(|err| format!("HTTPS GET flush failed: {err}"))?;

    let mut raw = Vec::new();
    let mut limited = tls.take(max_bytes);
    limited
        .read_to_end(&mut raw)
        .map_err(|err| format!("HTTPS GET read failed: {err}"))?;

    let body = parse_http_response_body(&raw)?;
    String::from_utf8(body).map_err(|err| format!("HTTPS response was not valid UTF-8: {err}"))
}

/// Extracts the HTTP response body from a raw HTTP/1.x response buffer, verifying a `2xx`
/// status code and decoding `Transfer-Encoding: chunked` when present.
pub fn parse_http_response_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let sep_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response: missing header separator.".to_string())?;

    let headers_str = std::str::from_utf8(&raw[..sep_pos])
        .map_err(|_| "Malformed HTTP response headers.".to_string())?;
    let body_raw = &raw[sep_pos + 4..];

    let status_line = headers_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Malformed HTTP status line: '{status_line}'."))?;
    if !(200..300).contains(&status_code) {
        return Err(format!("Upstream HTTPS server returned HTTP {status_code}."));
    }

    let is_chunked = headers_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if is_chunked {
        decode_http_chunked_body(body_raw)
    } else {
        Ok(body_raw.to_vec())
    }
}

fn decode_http_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP body: missing chunk size CRLF.".to_string());
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "Invalid UTF-8 in chunk size.".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("Invalid hex chunk size '{hex_size}'."))?;
        data = &data[crlf + 2..];

        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len + 2 {
            return Err("Truncated chunked HTTP body.".to_string());
        }
        decoded.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len + 2..];
    }
    Ok(decoded)
}

/// Helper that extracts resolved IPs from a DNS response packet and feeds the global snooping cache.
pub fn record_dns_response_in_snooping_cache(response_packet: &[u8]) {
    if let Some((qname, ips)) = neteye_core::parse_dns_answer_ips(response_packet) {
        global_dns_snooping_cache().record(&qname, &ips, current_unix_ms());
    }
}

/// Human-readable description of the active upstream DNS transport protocol.
pub fn describe_upstream_transport(protocol: DnsProtocol) -> String {
    match protocol {
        DnsProtocol::Doh => "DoH (HTTPS / TLS 1.3)".to_string(),
        DnsProtocol::Dot => "DoT (TLS :853)".to_string(),
        DnsProtocol::System => "UDP :53 (System)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_and_dot_endpoints() {
        let doh = parse_https_url("https://dns.quad9.net/dns-query").expect("parse doh");
        assert_eq!(doh.host, "dns.quad9.net");
        assert_eq!(doh.port, 443);
        assert_eq!(doh.path, "/dns-query");

        let custom = parse_https_url("https://dns.example.org:8443/resolve").expect("parse custom");
        assert_eq!(custom.host, "dns.example.org");
        assert_eq!(custom.port, 8443);
        assert_eq!(custom.path, "/resolve");

        let (dot_host, dot_port) = parse_dot_endpoint("tls://dns.mullvad.net:853").expect("dot");
        assert_eq!(dot_host, "dns.mullvad.net");
        assert_eq!(dot_port, 853);

        let (dot_default_host, dot_default_port) =
            parse_dot_endpoint("dns.adguard-dns.com").expect("dot default");
        assert_eq!(dot_default_host, "dns.adguard-dns.com");
        assert_eq!(dot_default_port, 853);
    }

    #[test]
    fn parses_plain_and_chunked_http_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n\x12\x34";
        assert_eq!(parse_http_response_body(plain).unwrap(), vec![0x12, 0x34]);

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_http_response_body(chunked).unwrap(), b"abcde");

        let err_resp = b"HTTP/1.1 502 Bad Gateway\r\n\r\nfail";
        assert!(parse_http_response_body(err_resp).is_err());
    }

    #[test]
    fn dns_snooping_cache_stores_and_expires_entries() {
        let cache = DnsSnoopingCache::default();
        let ip: IpAddr = "140.82.121.6".parse().unwrap();
        let t0 = 1_700_000_000_000_u64;
        cache.record("api.github.com.", &[ip], t0);

        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.lookup_str("140.82.121.6", t0 + 1_000).as_deref(),
            Some("api.github.com")
        );
        assert_eq!(
            cache.lookup_str("::ffff:140.82.121.6", t0 + 1_000).as_deref(),
            Some("api.github.com")
        );
        // Expired after TTL
        assert_eq!(
            cache.lookup_str("140.82.121.6", t0 + DNS_CACHE_TTL_MS + 1),
            None
        );
    }

    #[test]
    fn tls_client_config_initializes_cleanly() {
        let cfg = shared_tls_client_config();
        assert!(!cfg.alpn_protocols.contains(&b"invalid".to_vec()));
    }
}
