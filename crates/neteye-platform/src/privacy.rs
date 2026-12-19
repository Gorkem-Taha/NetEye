use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use neteye_core::{
    BlocklistCategory, DnsBlocklistEngine, DnsCheckResult, DnsFilterSettings, DnsProtocol,
    DnsProviderPreset, DnsQueryLogEntry, FirewallEnforcementMode, LeakAuditReport,
    LeakProtectionConfig, MAX_RECENT_DNS_QUERIES, NetworkOverview, PrivacyActionResult,
    PrivacyPolicyState, PrivacyRuntimeStatus, PrivacyStateSnapshot, SplitTunnelMode, TorConfig,
    TorRoutingMode, WireGuardProfileSummary, build_dns_nxdomain_response,
    build_dns_servfail_response, evaluate_leak_audit, normalize_domain, parse_blocklist_text,
    parse_dns_query_name, parse_wireguard_config, validate_custom_dns_endpoint,
    validate_dns_domain,
};

use crate::blocklist_feeds::BlocklistFeedStore;
use crate::system_dns::SystemDnsManager;
use crate::tls_dns::{
    describe_upstream_transport, forward_dns_over_https, forward_dns_over_tls,
    global_dns_snooping_cache, record_dns_response_in_snooping_cache,
};
use crate::wireguard::{WireGuardVault, check_wg_quick_available, render_wireguard_conf};
use crate::{NetworkInspector, current_unix_ms};

/// Secret WireGuard key material held exclusively in process memory (never serialized to disk).
#[allow(dead_code)]
struct WireGuardProfileSecrets {
    private_key: String,
    preshared_key: Option<String>,
    peer_public_key: String,
}

/// Shared DNS proxy configuration, blocklist engine, query counters, and recent query ring buffer.
#[derive(Debug, Clone)]
pub struct DnsProxySharedState {
    pub settings: DnsFilterSettings,
    pub engine: DnsBlocklistEngine,
    pub blocked_queries_count: u64,
    pub allowed_queries_count: u64,
    pub recent_dns_queries: Vec<DnsQueryLogEntry>,
}

impl DnsProxySharedState {
    fn new(settings: DnsFilterSettings) -> Self {
        Self {
            settings,
            engine: DnsBlocklistEngine::new(),
            blocked_queries_count: 0,
            allowed_queries_count: 0,
            recent_dns_queries: Vec::new(),
        }
    }

    fn record_query(&mut self, result: &DnsCheckResult, timestamp_unix_ms: u64) {
        if result.blocked {
            self.blocked_queries_count = self.blocked_queries_count.saturating_add(1);
        } else {
            self.allowed_queries_count = self.allowed_queries_count.saturating_add(1);
        }

        self.recent_dns_queries.insert(
            0,
            DnsQueryLogEntry {
                domain: result.domain.clone(),
                blocked: result.blocked,
                category: result.category.clone(),
                reason: result.reason.clone(),
                timestamp_unix_ms,
            },
        );
        self.recent_dns_queries.truncate(MAX_RECENT_DNS_QUERIES);
    }
}

/// Strictly parses an IP-literal `host:port` or `[ipv6]:port` endpoint safe for nftables emission.
fn parse_strict_ip_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let sock = raw.trim().parse::<SocketAddr>().ok()?;
    if sock.port() == 0 {
        return None;
    }
    Some((sock.ip(), sock.port()))
}

fn sanitize_nft_comment_token(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '_' | '[' | ']'))
        .take(96)
        .collect()
}

/// Generates an atomic `nftables` script for `table inet neteye_privacy`.
///
/// Strictly validates all IP addresses and ports before emitting rules so unsanitized
/// strings can never inject arbitrary nftables statements.
pub fn generate_privacy_nftables_script(
    leak: &LeakProtectionConfig,
    active_wg_endpoint: Option<&str>,
    tor_enabled: bool,
    tor_socks_port: u16,
) -> String {
    let mut lines = vec![
        "add table inet neteye_privacy".to_string(),
        "flush table inet neteye_privacy".to_string(),
        "table inet neteye_privacy {".to_string(),
        "    chain output {".to_string(),
    ];

    let policy = if leak.strict_tunnel_kill_switch {
        "drop"
    } else {
        "accept"
    };
    lines.push(format!(
        "        type filter hook output priority -10; policy {policy};"
    ));

    let mut emitted_rule = false;

    if leak.block_plain_dns {
        lines.push("        # Block plaintext non-loopback DNS (UDP/TCP 53)".to_string());
        lines.push("        oifname != \"lo\" udp dport 53 drop".to_string());
        lines.push("        oifname != \"lo\" tcp dport 53 drop".to_string());
        emitted_rule = true;
    }

    if leak.block_ipv6_leaks {
        lines.push("        # Block non-loopback IPv6 leak paths".to_string());
        lines.push("        meta nfproto ipv6 oifname != \"lo\" drop".to_string());
        emitted_rule = true;
    }

    if leak.strict_tunnel_kill_switch {
        lines.push("        # Strict tunnel kill-switch: allow only loopback and active tunnel egress".to_string());
        lines.push("        oifname \"lo\" accept".to_string());
        lines.push("        oifname \"wg*\" accept".to_string());
        lines.push("        oifname \"tun*\" accept".to_string());

        if let Some(endpoint_raw) = active_wg_endpoint {
            match parse_strict_ip_endpoint(endpoint_raw) {
                Some((IpAddr::V4(v4), port)) => {
                    lines.push(format!("        ip daddr {v4} udp dport {port} accept"));
                }
                Some((IpAddr::V6(v6), port)) => {
                    lines.push(format!("        ip6 daddr {v6} udp dport {port} accept"));
                }
                None => {
                    let safe_label = sanitize_nft_comment_token(endpoint_raw);
                    if !safe_label.is_empty() {
                        lines.push(format!(
                            "        # Skipped non-IP WireGuard endpoint '{safe_label}' (resolve to literal IP for strict kill-switch)"
                        ));
                    }
                }
            }
        }

        if tor_enabled && tor_socks_port > 0 {
            lines.push(format!(
                "        ip daddr 127.0.0.1 tcp dport {tor_socks_port} accept"
            ));
            lines.push(format!(
                "        ip6 daddr ::1 tcp dport {tor_socks_port} accept"
            ));
        }

        lines.push("        drop".to_string());
        emitted_rule = true;
    }

    if !emitted_rule {
        lines.push("        # No active privacy leak-protection drop rules".to_string());
    }

    lines.push("    }".to_string());
    lines.push("}".to_string());

    lines.join("\n")
}

/// Resolves the upstream UDP forwarding resolver address for allowed DNS queries.
fn resolve_upstream_udp_addr(
    provider: DnsProviderPreset,
    custom_endpoint: Option<&str>,
) -> SocketAddr {
    if provider == DnsProviderPreset::Custom
        && let Some(raw) = custom_endpoint
        && let Some(ip) = extract_ip_from_endpoint(raw)
    {
        return SocketAddr::new(ip, 53);
    }

    let addr_str = match provider {
        DnsProviderPreset::Cloudflare | DnsProviderPreset::Custom => "1.1.1.1:53",
        DnsProviderPreset::Quad9 => "9.9.9.9:53",
        DnsProviderPreset::Mullvad => "194.242.2.2:53",
        DnsProviderPreset::Adguard => "94.140.14.14:53",
    };

    addr_str
        .parse::<SocketAddr>()
        .expect("static upstream DNS socket address must be valid")
}

fn extract_ip_from_endpoint(raw: &str) -> Option<IpAddr> {
    let stripped = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("tls://"))
        .unwrap_or(raw.trim());
    let host_port = stripped.split('/').next()?;
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let host = bracketed.split(']').next()?;
        return host.parse::<IpAddr>().ok();
    }
    if let Ok(ip) = host_port.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, _port) = host_port.rsplit_once(':')?;
    host.parse::<IpAddr>().ok()
}

fn forward_dns_query_udp(packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = match upstream {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().ok()?,
        SocketAddr::V6(_) => "[::]:0".parse().ok()?,
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(1500)))
        .ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(1500)))
        .ok()?;
    sock.send_to(packet, upstream).ok()?;

    let mut response = [0u8; 4096];
    let (len, _) = sock.recv_from(&mut response).ok()?;
    Some(response[..len].to_vec())
}

fn forward_dns_upstream(
    packet: &[u8],
    protocol: DnsProtocol,
    provider: DnsProviderPreset,
    custom_endpoint: Option<&str>,
) -> Option<Vec<u8>> {
    let tls_timeout = Duration::from_millis(2_500);
    match protocol {
        DnsProtocol::Doh => {
            forward_dns_over_https(packet, provider, custom_endpoint, tls_timeout).ok()
        }
        DnsProtocol::Dot => {
            forward_dns_over_tls(packet, provider, custom_endpoint, tls_timeout).ok()
        }
        DnsProtocol::System => {
            let upstream = resolve_upstream_udp_addr(provider, custom_endpoint);
            forward_dns_query_udp(packet, upstream)
        }
    }
}

/// Running handle for the local loopback UDP DNS filter proxy (`127.0.0.1:<port>`).
///
/// Automatically signals shutdown and joins its background thread on [`Self::stop`] or `Drop`.
pub struct LocalDnsProxyHandle {
    bound_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl LocalDnsProxyHandle {
    /// Starts the local loopback UDP DNS filter proxy on `127.0.0.1:<listen_port>`.
    ///
    /// Passing `listen_port == 0` lets the OS bind an ephemeral free loopback port.
    pub fn start(
        listen_port: u16,
        shared: Arc<Mutex<DnsProxySharedState>>,
    ) -> Result<Self, String> {
        let socket = UdpSocket::bind(("127.0.0.1", listen_port)).map_err(|err| {
            format!("Failed to bind local DNS proxy on 127.0.0.1:{listen_port}: {err}")
        })?;
        let bound_addr = socket
            .local_addr()
            .map_err(|err| format!("Failed to inspect local DNS proxy address: {err}"))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|err| format!("Failed to configure DNS proxy read timeout: {err}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_flag);
        let join_handle = thread::Builder::new()
            .name("neteye-dns-proxy".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];

                while !worker_stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            let packet = &buf[..len];
                            let Some((_tx_id, qname, _qend)) = parse_dns_query_name(packet) else {
                                continue;
                            };

                            let (result, protocol, provider, custom_endpoint) = {
                                let Ok(mut guard) = shared.lock() else {
                                    break;
                                };
                                let result = guard.engine.evaluate_domain(&qname, &guard.settings);
                                let protocol = guard.settings.protocol;
                                let provider = guard.settings.provider;
                                let custom_endpoint = guard.settings.custom_endpoint.clone();
                                guard.record_query(&result, current_unix_ms());
                                (result, protocol, provider, custom_endpoint)
                            };

                            if result.blocked {
                                if let Some(resp) = build_dns_nxdomain_response(packet) {
                                    let _ = socket.send_to(&resp, src);
                                }
                            } else {
                                match forward_dns_upstream(
                                    packet,
                                    protocol,
                                    provider,
                                    custom_endpoint.as_deref(),
                                ) {
                                    Some(reply) => {
                                        record_dns_response_in_snooping_cache(&reply);
                                        let _ = socket.send_to(&reply, src);
                                    }
                                    None => {
                                        if let Some(servfail) = build_dns_servfail_response(packet)
                                        {
                                            let _ = socket.send_to(&servfail, src);
                                        }
                                    }
                                }
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            if worker_stop.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|err| format!("Failed to spawn local DNS proxy thread: {err}"))?;

        Ok(Self {
            bound_addr,
            stop_flag,
            join_handle: Some(join_handle),
        })
    }

    /// Returns the actual bound loopback `SocketAddr`.
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the bound loopback address formatted as `127.0.0.1:<port>`.
    pub fn address_string(&self) -> String {
        self.bound_addr.to_string()
    }

    /// Returns the bound UDP port number.
    pub fn port(&self) -> u16 {
        self.bound_addr.port()
    }

    /// Signals shutdown and waits cleanly for the DNS proxy worker thread to exit.
    pub fn stop(mut self) {
        self.shutdown_internal();
    }

    fn shutdown_internal(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LocalDnsProxyHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Probes whether a local Tor SOCKS5 daemon is reachable on `127.0.0.1:<port>` within 150ms.
pub fn check_tor_socks_reachable(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

#[cfg(target_os = "linux")]
fn check_linux_root_privilege() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|content| crate::firewall::parse_proc_status_is_root(&content))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn check_command_available(program: &str, arg: &str) -> bool {
    Command::new(program)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn detect_privacy_platform_caps() -> (bool, bool, bool, FirewallEnforcementMode, String) {
    #[cfg(target_os = "linux")]
    {
        let has_privilege = check_linux_root_privilege();
        let nft_available = check_command_available("nft", "--version");
        let wg_available = check_command_available("wg", "--version");
        let enforcement_mode = if has_privilege && nft_available {
            FirewallEnforcementMode::Enforced
        } else {
            FirewallEnforcementMode::DryRun
        };
        let hint = if !nft_available {
            "Install nftables ('nft') and run neteye-daemon with root/CAP_NET_ADMIN to enforce privacy leak-protection rules.".to_string()
        } else if !has_privilege {
            "Running in unprivileged Dry-Run mode for kernel nftables; local loopback DNS filter proxy runs without root. Start neteye-daemon with CAP_NET_ADMIN to enforce leak-protection rules.".to_string()
        } else {
            "Kernel nftables privacy leak-protection enforcement is active.".to_string()
        };
        (
            has_privilege,
            nft_available,
            wg_available,
            enforcement_mode,
            hint,
        )
    }

    #[cfg(target_os = "windows")]
    {
        let has_privilege = crate::windows::is_windows_elevated();
        let netsh_available = crate::windows::is_windows_netsh_available();
        let wg_available = crate::windows::hidden_command("wg")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        let enforcement_mode = if has_privilege && netsh_available {
            FirewallEnforcementMode::Enforced
        } else {
            FirewallEnforcementMode::DryRun
        };
        let hint = if !netsh_available {
            "Windows Firewall CLI ('netsh') is unavailable; local loopback DNS filter proxy runs in user space.".to_string()
        } else if !has_privilege {
            "Running in unprivileged Dry-Run mode for Windows Firewall privacy rules; local loopback DNS filter proxy runs without elevation. Restart NetEye as Administrator to enforce netsh advfirewall leak-protection rules.".to_string()
        } else {
            "Windows Defender Firewall (netsh advfirewall) privacy leak-protection enforcement is active.".to_string()
        };
        (
            has_privilege,
            netsh_available,
            wg_available,
            enforcement_mode,
            hint,
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        (
            false,
            false,
            false,
            FirewallEnforcementMode::DryRun,
            "Kernel privacy leak-protection enforcement is in Dry-Run preview mode on this OS.".to_string(),
        )
    }
}

fn wireguard_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "linux-wireguard"
    }
    #[cfg(target_os = "windows")]
    {
        "windows-wireguard"
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "generic-wireguard"
    }
}

/// Stateful Privacy Shield controller coordinating encrypted DNS filtering, local loopback
/// UDP DNS proxy lifecycle, WireGuard profile management, Tor configuration, leak-protection
/// nftables synchronization, and privacy leak auditing.
pub struct PrivacyController {
    shared_dns: Arc<Mutex<DnsProxySharedState>>,
    dns_engine: DnsBlocklistEngine,
    dns_proxy: Option<LocalDnsProxyHandle>,
    system_dns: SystemDnsManager,
    feed_store: BlocklistFeedStore,
    wg_vault: WireGuardVault,
    last_wg_command_preview: Option<String>,
    wireguard_profiles: Vec<WireGuardProfileSummary>,
    wireguard_secrets: HashMap<String, WireGuardProfileSecrets>,
    tor: TorConfig,
    leak_protection: LeakProtectionConfig,
    last_leak_audit: Option<LeakAuditReport>,
    storage_path: Option<PathBuf>,
    next_id_seq: u64,
}

impl PrivacyController {
    /// Creates a controller backed by `$XDG_DATA_HOME/neteye/privacy_state.json`
    /// (or `$HOME/.local/share/neteye/privacy_state.json`).
    ///
    /// Only non-secret settings and redacted profile summaries are stored on disk.
    pub fn with_default_storage() -> Self {
        Self::from_storage(
            default_privacy_storage_path(),
            WireGuardVault::with_default_storage(),
        )
    }

    /// Creates a controller persisted to an explicit file path.
    pub fn with_storage_path(path: PathBuf) -> Self {
        Self::from_storage(Some(path), WireGuardVault::new_in_memory())
    }

    /// Creates an isolated in-memory controller that never reads or writes user disk state.
    pub fn new_in_memory() -> Self {
        Self::from_storage(None, WireGuardVault::new_in_memory())
    }

    fn from_storage(storage_path: Option<PathBuf>, wg_vault: WireGuardVault) -> Self {
        let persisted = storage_path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|raw| serde_json::from_str::<PrivacyPolicyState>(&raw).ok())
            .unwrap_or_default();

        let (system_dns, feed_store) = if storage_path.is_some() {
            (
                SystemDnsManager::with_default_storage(),
                BlocklistFeedStore::with_default_storage(),
            )
        } else {
            (
                SystemDnsManager::new_in_memory(),
                BlocklistFeedStore::new_in_memory(),
            )
        };

        let mut shared_state = DnsProxySharedState::new(persisted.dns);
        // Load previously downloaded offline community blocklists without any network calls.
        let cached_domains = feed_store.load_all_cached_domains();
        if !cached_domains.is_empty() {
            shared_state.engine.import_domains(cached_domains);
        }

        Self {
            shared_dns: Arc::new(Mutex::new(shared_state)),
            dns_engine: DnsBlocklistEngine::new(),
            dns_proxy: None,
            system_dns,
            feed_store,
            wg_vault,
            last_wg_command_preview: None,
            wireguard_profiles: persisted.wireguard_profiles,
            wireguard_secrets: HashMap::new(),
            tor: persisted.tor,
            leak_protection: persisted.leak_protection,
            last_leak_audit: persisted.last_leak_audit,
            storage_path,
            next_id_seq: 1,
        }
    }

    /// Returns the complete current Privacy Shield snapshot.
    pub fn snapshot(&self) -> PrivacyStateSnapshot {
        let (
            dns,
            blocked_queries_count,
            allowed_queries_count,
            total_blocklist_entries,
            recent_dns_queries,
        ) = match self.shared_dns.lock() {
            Ok(guard) => (
                guard.settings.clone(),
                guard.blocked_queries_count,
                guard.allowed_queries_count,
                guard.engine.total_entries(),
                guard.recent_dns_queries.clone(),
            ),
            Err(_) => (
                DnsFilterSettings::default(),
                0,
                0,
                self.dns_engine.total_entries(),
                Vec::new(),
            ),
        };

        let runtime = self.build_runtime_status();
        let active_wg_endpoint = self.active_wireguard_endpoint();
        #[cfg(target_os = "windows")]
        let privacy_nftables_preview = format!(
            "{}\n\n# --- Cross-platform nftables reference ---\n{}",
            crate::windows::generate_windows_privacy_firewall_script(
                &self.leak_protection,
                active_wg_endpoint.as_deref(),
                self.tor.enabled,
                self.tor.socks_port,
            ),
            generate_privacy_nftables_script(
                &self.leak_protection,
                active_wg_endpoint.as_deref(),
                self.tor.enabled,
                self.tor.socks_port,
            ),
        );
        #[cfg(not(target_os = "windows"))]
        let privacy_nftables_preview = generate_privacy_nftables_script(
            &self.leak_protection,
            active_wg_endpoint.as_deref(),
            self.tor.enabled,
            self.tor.socks_port,
        );

        let listen_port = self
            .dns_proxy
            .as_ref()
            .map(LocalDnsProxyHandle::port)
            .unwrap_or(dns.listen_port);
        let system_dns = Some(self.system_dns.status(listen_port));
        let blocklist_feeds = self.feed_store.list_feeds();

        PrivacyStateSnapshot {
            dns,
            blocked_queries_count,
            allowed_queries_count,
            total_blocklist_entries,
            recent_dns_queries,
            wireguard_profiles: self.wireguard_profiles.clone(),
            tor: self.tor.clone(),
            leak_protection: self.leak_protection.clone(),
            runtime,
            privacy_nftables_preview,
            last_leak_audit: self.last_leak_audit.clone(),
            system_dns,
            blocklist_feeds,
        }
    }

    /// Updates encrypted DNS protocol, provider, listen port, and enabled blocklist categories.
    ///
    /// Preserves existing custom blocked/allowed domains and restarts the local DNS proxy
    /// automatically if it is already running and `listen_port` changed.
    pub fn update_dns_settings(
        &mut self,
        enabled: bool,
        protocol: DnsProtocol,
        provider: DnsProviderPreset,
        custom_endpoint: Option<String>,
        listen_port: u16,
        enabled_categories: Vec<BlocklistCategory>,
    ) -> Result<PrivacyActionResult, String> {
        let cleaned_endpoint = match custom_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            Some(ep) => Some(validate_custom_dns_endpoint(protocol, ep)?),
            None => {
                if provider == DnsProviderPreset::Custom && protocol != DnsProtocol::System {
                    return Err(
                        "Custom DNS provider requires a valid endpoint (https://... for DoH or host:port for DoT)."
                            .to_string(),
                    );
                }
                None
            }
        };

        let mut deduped_categories = Vec::new();
        for cat in enabled_categories {
            if !deduped_categories.contains(&cat) {
                deduped_categories.push(cat);
            }
        }

        let (prev_port, prev_settings) = {
            let mut guard = self.lock_dns()?;
            let prev = guard.settings.clone();
            let prev_port = prev.listen_port;
            guard.settings.enabled = enabled;
            guard.settings.protocol = protocol;
            guard.settings.provider = provider;
            guard.settings.custom_endpoint = cleaned_endpoint;
            guard.settings.listen_port = listen_port;
            guard.settings.enabled_categories = deduped_categories;
            (prev_port, prev)
        };

        // If the proxy is running and the configured port changed, rebind cleanly.
        if self.dns_proxy.is_some() && prev_port != listen_port {
            if let Some(existing) = self.dns_proxy.take() {
                existing.stop();
            }
            match LocalDnsProxyHandle::start(listen_port, Arc::clone(&self.shared_dns)) {
                Ok(handle) => {
                    self.dns_proxy = Some(handle);
                }
                Err(err) => {
                    if let Ok(mut guard) = self.shared_dns.lock() {
                        guard.settings = prev_settings;
                    }
                    // Attempt to restore previous proxy listener best-effort.
                    if let Ok(restored) =
                        LocalDnsProxyHandle::start(prev_port, Arc::clone(&self.shared_dns))
                    {
                        self.dns_proxy = Some(restored);
                    }
                    return Err(err);
                }
            }
        }

        self.persist_best_effort();
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!(
                "Updated DNS settings ({:?} / {:?}, port {}).",
                protocol, provider, listen_port
            ),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Starts or stops the real local loopback UDP DNS filter proxy.
    pub fn set_dns_proxy_running(&mut self, running: bool) -> Result<PrivacyActionResult, String> {
        let message = if running {
            if let Some(existing) = &self.dns_proxy {
                format!(
                    "Local DNS filter proxy is already running on {}.",
                    existing.address_string()
                )
            } else {
                let port = self.lock_dns()?.settings.listen_port;
                let handle = LocalDnsProxyHandle::start(port, Arc::clone(&self.shared_dns))?;
                let addr = handle.address_string();
                self.dns_proxy = Some(handle);
                format!("Started local DNS filter proxy on {addr}.")
            }
        } else if let Some(existing) = self.dns_proxy.take() {
            let port = existing.port();
            let addr = existing.address_string();
            existing.stop();
            // Failsafe: if OS DNS was redirected to NetEye, restore it cleanly when proxy stops.
            if self.system_dns.status(port).backup_present {
                let _ = self.system_dns.restore_original(port);
            }
            format!("Stopped local DNS filter proxy on {addr}.")
        } else {
            "Local DNS filter proxy is already stopped.".to_string()
        };

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message,
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Adds a validated domain to either the custom blocklist (`blocked = true`)
    /// or custom allowlist (`blocked = false`), removing any conflicting entry in the opposite list.
    pub fn add_custom_domain(
        &mut self,
        domain: String,
        blocked: bool,
    ) -> Result<PrivacyActionResult, String> {
        let normalized = validate_dns_domain(&domain)?;
        {
            let mut guard = self.lock_dns()?;
            if blocked {
                guard
                    .settings
                    .custom_allowed_domains
                    .retain(|d| normalize_domain(d) != normalized);
                if !guard
                    .settings
                    .custom_blocked_domains
                    .iter()
                    .any(|d| normalize_domain(d) == normalized)
                {
                    guard.settings.custom_blocked_domains.push(normalized.clone());
                }
            } else {
                guard
                    .settings
                    .custom_blocked_domains
                    .retain(|d| normalize_domain(d) != normalized);
                if !guard
                    .settings
                    .custom_allowed_domains
                    .iter()
                    .any(|d| normalize_domain(d) == normalized)
                {
                    guard.settings.custom_allowed_domains.push(normalized.clone());
                }
            }
        }

        self.persist_best_effort();
        let snapshot = self.snapshot();
        let list_name = if blocked { "blocklist" } else { "allowlist" };
        Ok(PrivacyActionResult {
            success: true,
            message: format!("Added '{normalized}' to custom DNS {list_name}."),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Removes a domain from the custom blocklist (`blocked = true`) or allowlist (`blocked = false`).
    pub fn remove_custom_domain(
        &mut self,
        domain: String,
        blocked: bool,
    ) -> Result<PrivacyActionResult, String> {
        let normalized = normalize_domain(&domain);
        if normalized.is_empty() {
            return Err("Domain cannot be empty.".to_string());
        }

        let removed = {
            let mut guard = self.lock_dns()?;
            let list = if blocked {
                &mut guard.settings.custom_blocked_domains
            } else {
                &mut guard.settings.custom_allowed_domains
            };
            let before = list.len();
            list.retain(|d| normalize_domain(d) != normalized);
            list.len() != before
        };

        let list_name = if blocked { "blocklist" } else { "allowlist" };
        if !removed {
            return Err(format!(
                "Domain '{normalized}' was not found in custom DNS {list_name}."
            ));
        }

        self.persist_best_effort();
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!("Removed '{normalized}' from custom DNS {list_name}."),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Evaluates a domain against the active DNS filter policy, updates query counters and logs,
    /// and returns the detailed [`DnsCheckResult`].
    pub fn test_dns_domain(&mut self, domain: &str) -> Result<DnsCheckResult, String> {
        let normalized = validate_dns_domain(domain)?;
        let now = current_unix_ms();
        let result = {
            let mut guard = self.lock_dns()?;
            let res = guard.engine.evaluate_domain(&normalized, &guard.settings);
            guard.record_query(&res, now);
            res
        };
        Ok(result)
    }

    /// Bulk-imports domains from hosts, AdGuard `||domain^`, or plain domain list text into the
    /// live DNS filter engine without requiring a restart.
    pub fn import_blocklist_text(&mut self, content: &str) -> Result<PrivacyActionResult, String> {
        let parsed = parse_blocklist_text(content);
        if parsed.is_empty() {
            return Err(
                "No valid domain entries found in the provided blocklist text.".to_string(),
            );
        }

        let (added, total) = {
            let mut guard = self.lock_dns()?;
            let added = guard.engine.import_domains(parsed);
            (added, guard.engine.total_entries())
        };

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!(
                "Imported {added} new blocklist domains (total active rules: {total})."
            ),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Redirects host OS DNS to NetEye's local encrypted DNS proxy (backing up original settings).
    pub fn apply_system_dns_redirect(&mut self) -> Result<PrivacyActionResult, String> {
        let port = self
            .dns_proxy
            .as_ref()
            .map(LocalDnsProxyHandle::port)
            .unwrap_or_else(|| {
                self.shared_dns
                    .lock()
                    .map(|g| g.settings.listen_port)
                    .unwrap_or(neteye_core::DEFAULT_DNS_PROXY_PORT)
            });
        let (dns_status, message) = self.system_dns.apply_redirect(port)?;
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message,
            enforcement_mode: dns_status.enforcement_mode,
            state: snapshot,
        })
    }

    /// Restores host OS DNS settings from the saved NetEye backup.
    pub fn restore_system_dns(&mut self) -> Result<PrivacyActionResult, String> {
        let port = self
            .dns_proxy
            .as_ref()
            .map(LocalDnsProxyHandle::port)
            .unwrap_or_else(|| {
                self.shared_dns
                    .lock()
                    .map(|g| g.settings.listen_port)
                    .unwrap_or(neteye_core::DEFAULT_DNS_PROXY_PORT)
            });
        let (dns_status, message) = self.system_dns.restore_original(port)?;
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message,
            enforcement_mode: dns_status.enforcement_mode,
            state: snapshot,
        })
    }

    /// Explicitly downloads and caches a curated community blocklist feed over HTTPS (opt-in)
    /// and immediately activates its domains in the live DNS engine.
    pub fn refresh_blocklist_feed(&mut self, feed_id: &str) -> Result<PrivacyActionResult, String> {
        let (info, domains) = self.feed_store.fetch_and_cache_feed(feed_id)?;
        let (added, total) = {
            let mut guard = self.lock_dns()?;
            let added = guard.engine.import_domains(domains);
            (added, guard.engine.total_entries())
        };
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!(
                "Updated '{}' ({} domains, {} newly activated; total rules: {}).",
                info.name, info.domain_count, added, total
            ),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Parses and imports a WireGuard `.conf` profile, keeping private key material in memory only.
    pub fn import_wireguard_profile(
        &mut self,
        name: String,
        config_text: String,
    ) -> Result<PrivacyActionResult, String> {
        let now = current_unix_ms();
        let mut parsed = parse_wireguard_config(&name, &config_text, now)?;

        let seq = self.next_id_seq;
        self.next_id_seq = self.next_id_seq.wrapping_add(1);
        parsed.summary.id = format!("{}-{seq}", parsed.summary.id);

        let profile_id = parsed.summary.id.clone();
        let profile_name = parsed.summary.name.clone();
        let endpoint = parsed.summary.endpoint.clone();

        let rendered_conf = render_wireguard_conf(
            &parsed.summary,
            &parsed.private_key,
            &parsed.peer_public_key,
            parsed.preshared_key.as_deref(),
        );
        let _ = self.wg_vault.store_config(&profile_id, &rendered_conf);

        self.wireguard_secrets.insert(
            profile_id,
            WireGuardProfileSecrets {
                private_key: parsed.private_key,
                preshared_key: parsed.preshared_key,
                peer_public_key: parsed.peer_public_key,
            },
        );
        self.wireguard_profiles.push(parsed.summary);
        self.persist_best_effort();

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!("Imported WireGuard profile '{profile_name}' ({endpoint})."),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Activates or deactivates a WireGuard profile (enforcing at most one active profile at a time)
    /// and synchronizes `table inet neteye_privacy` nftables rules.
    pub fn set_wireguard_profile_active(
        &mut self,
        profile_id: &str,
        active: bool,
    ) -> Result<PrivacyActionResult, String> {
        if !self.wireguard_profiles.iter().any(|p| p.id == profile_id) {
            return Err(format!("WireGuard profile '{profile_id}' not found."));
        }

        let mut profile_name = String::new();
        let mut previously_active: Vec<String> = Vec::new();
        for profile in &mut self.wireguard_profiles {
            if profile.id == profile_id {
                profile.active = active;
                profile_name = profile.name.clone();
            } else if active && profile.active {
                previously_active.push(profile.id.clone());
                profile.active = false;
            }
        }

        for old_id in previously_active {
            let _ = self.wg_vault.set_tunnel_state(&old_id, false);
        }
        let (_wg_mode, wg_preview) = self.wg_vault.set_tunnel_state(profile_id, active)?;
        self.last_wg_command_preview = Some(wg_preview);

        let enforcement_mode = self.sync_privacy_nftables()?;
        self.persist_best_effort();

        let state_word = if active { "activated" } else { "deactivated" };
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!("WireGuard profile '{profile_name}' {state_word}."),
            enforcement_mode,
            state: snapshot,
        })
    }

    /// Updates per-application split-tunnel mode and target app list for a WireGuard profile.
    pub fn update_wireguard_split_tunnel(
        &mut self,
        profile_id: &str,
        mode: SplitTunnelMode,
        apps: Vec<String>,
    ) -> Result<PrivacyActionResult, String> {
        let cleaned_apps = normalize_app_list(apps)?;
        let Some(profile) = self
            .wireguard_profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
        else {
            return Err(format!("WireGuard profile '{profile_id}' not found."));
        };

        profile.split_tunnel_mode = mode;
        profile.split_tunnel_apps = cleaned_apps;
        let profile_name = profile.name.clone();

        self.persist_best_effort();
        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!(
                "Updated split-tunnel settings for WireGuard profile '{profile_name}'."
            ),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        })
    }

    /// Removes a WireGuard profile and its in-memory secrets, syncing nftables if it was active.
    pub fn remove_wireguard_profile(
        &mut self,
        profile_id: &str,
    ) -> Result<PrivacyActionResult, String> {
        let Some(index) = self
            .wireguard_profiles
            .iter()
            .position(|p| p.id == profile_id)
        else {
            return Err(format!("WireGuard profile '{profile_id}' not found."));
        };

        let removed = self.wireguard_profiles.remove(index);
        if removed.active {
            let _ = self.wg_vault.set_tunnel_state(profile_id, false);
        }
        self.wg_vault.wipe_config(profile_id);
        self.wireguard_secrets.remove(profile_id);

        let enforcement_mode = if removed.active {
            self.sync_privacy_nftables()?
        } else {
            self.build_runtime_status().enforcement_mode
        };
        self.persist_best_effort();

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: format!("Removed WireGuard profile '{}'.", removed.name),
            enforcement_mode,
            state: snapshot,
        })
    }

    /// Updates Tor SOCKS5 routing settings and synchronizes privacy nftables rules.
    pub fn update_tor_config(
        &mut self,
        enabled: bool,
        routing_mode: TorRoutingMode,
        socks_port: u16,
        exit_country: Option<String>,
        use_bridges: bool,
        routed_apps: Vec<String>,
    ) -> Result<PrivacyActionResult, String> {
        if socks_port == 0 {
            return Err("Tor SOCKS5 port must be in 1..=65535.".to_string());
        }

        let normalized_country = match exit_country
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(code) => {
                let upper = code.to_ascii_uppercase();
                if upper.len() != 2 || !upper.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(format!(
                        "Invalid Tor exit country code '{code}': expected a 2-letter ISO code (e.g., DE, CH, SE)."
                    ));
                }
                Some(upper)
            }
            None => None,
        };

        let cleaned_apps = normalize_app_list(routed_apps)?;
        self.tor = TorConfig {
            enabled,
            routing_mode,
            socks_port,
            exit_country: normalized_country,
            use_bridges,
            routed_apps: cleaned_apps,
        };

        let enforcement_mode = self.sync_privacy_nftables()?;
        self.persist_best_effort();

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: if enabled {
                format!("Tor routing enabled (SOCKS5 127.0.0.1:{socks_port}).")
            } else {
                "Tor routing disabled.".to_string()
            },
            enforcement_mode,
            state: snapshot,
        })
    }

    /// Updates leak-protection switches and synchronizes `table inet neteye_privacy` nftables.
    pub fn update_leak_protection(
        &mut self,
        strict_tunnel_kill_switch: bool,
        block_plain_dns: bool,
        block_ipv6_leaks: bool,
        webrtc_guard_planned: Option<bool>,
    ) -> Result<PrivacyActionResult, String> {
        self.leak_protection = LeakProtectionConfig {
            strict_tunnel_kill_switch,
            block_plain_dns,
            block_ipv6_leaks,
            webrtc_guard_planned: webrtc_guard_planned
                .unwrap_or(self.leak_protection.webrtc_guard_planned),
        };

        let enforcement_mode = self.sync_privacy_nftables()?;
        self.persist_best_effort();

        let snapshot = self.snapshot();
        Ok(PrivacyActionResult {
            success: true,
            message: "Updated privacy leak-protection policy.".to_string(),
            enforcement_mode,
            state: snapshot,
        })
    }

    /// Runs a live privacy & leak audit using `inspector` and persists the resulting report.
    pub fn run_leak_audit(&mut self, inspector: &dyn NetworkInspector) -> PrivacyActionResult {
        let overview = inspector.collect_overview();
        self.run_leak_audit_with_overview(&overview)
    }

    /// Runs a privacy & leak audit against an already-collected [`NetworkOverview`].
    pub fn run_leak_audit_with_overview(
        &mut self,
        overview: &NetworkOverview,
    ) -> PrivacyActionResult {
        let dns = self
            .shared_dns
            .lock()
            .map(|guard| guard.settings.clone())
            .unwrap_or_default();
        let runtime = self.build_runtime_status();
        let report = evaluate_leak_audit(
            &dns,
            &self.leak_protection,
            &self.tor,
            &self.wireguard_profiles,
            &runtime,
            overview,
            current_unix_ms(),
        );
        let score = report.privacy_score;
        self.last_leak_audit = Some(report);
        self.persist_best_effort();
        let snapshot = self.snapshot();
        PrivacyActionResult {
            success: true,
            message: format!("Privacy leak audit completed — score {score}/100."),
            enforcement_mode: snapshot.runtime.enforcement_mode,
            state: snapshot,
        }
    }

    /// Returns the actual bound address of the local DNS proxy if running.
    pub fn dns_proxy_bound_addr(&self) -> Option<SocketAddr> {
        self.dns_proxy.as_ref().map(LocalDnsProxyHandle::bound_addr)
    }

    fn lock_dns(&self) -> Result<std::sync::MutexGuard<'_, DnsProxySharedState>, String> {
        self.shared_dns
            .lock()
            .map_err(|_| "DNS proxy shared state lock was poisoned.".to_string())
    }

    fn active_wireguard_profile_id(&self) -> Option<String> {
        self.wireguard_profiles
            .iter()
            .find(|p| p.active)
            .map(|p| p.id.clone())
    }

    fn active_wireguard_endpoint(&self) -> Option<String> {
        self.wireguard_profiles
            .iter()
            .find(|p| p.active)
            .map(|p| p.endpoint.clone())
    }

    fn build_runtime_status(&self) -> PrivacyRuntimeStatus {
        let (_has_priv, _nft_avail, wg_available, enforcement_mode, elevation_hint) =
            detect_privacy_platform_caps();
        let protocol = self
            .shared_dns
            .lock()
            .map(|g| g.settings.protocol)
            .unwrap_or(DnsProtocol::Doh);

        PrivacyRuntimeStatus {
            dns_proxy_running: self.dns_proxy.is_some(),
            dns_proxy_address: self.dns_proxy.as_ref().map(LocalDnsProxyHandle::address_string),
            upstream_transport: describe_upstream_transport(protocol),
            dns_cache_entries: global_dns_snooping_cache().len(),
            active_wireguard_profile_id: self.active_wireguard_profile_id(),
            wireguard_backend: wireguard_backend_name().to_string(),
            wireguard_tool_available: wg_available,
            wireguard_quick_available: check_wg_quick_available(),
            wireguard_command_preview: self.last_wg_command_preview.clone(),
            tor_socks_reachable: check_tor_socks_reachable(self.tor.socks_port),
            tor_backend: "tor-socks5".to_string(),
            enforcement_mode,
            elevation_hint,
        }
    }

    fn sync_privacy_nftables(&self) -> Result<FirewallEnforcementMode, String> {
        #[cfg(target_os = "windows")]
        {
            let (mode, _script) = crate::windows::apply_windows_privacy_firewall_rules(
                &self.leak_protection,
                self.active_wireguard_endpoint().as_deref(),
                self.tor.enabled,
                self.tor.socks_port,
            )?;
            Ok(mode)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let script = generate_privacy_nftables_script(
                &self.leak_protection,
                self.active_wireguard_endpoint().as_deref(),
                self.tor.enabled,
                self.tor.socks_port,
            );

            #[cfg(target_os = "linux")]
            {
                let (has_privilege, nft_available, _wg, _mode, _hint) =
                    detect_privacy_platform_caps();
                if has_privilege && nft_available {
                    let mut child = Command::new("nft")
                        .args(["-f", "-"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|err| format!("Failed to spawn 'nft -f -': {err}"))?;

                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(script.as_bytes()).map_err(|err| {
                            format!("Failed to write privacy nftables script: {err}")
                        })?;
                    }

                    let output = child
                        .wait_with_output()
                        .map_err(|err| format!("Failed waiting for 'nft': {err}"))?;

                    if output.status.success() {
                        return Ok(FirewallEnforcementMode::Enforced);
                    }

                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    return Err(format!(
                        "Privacy nftables synchronization failed (exit {:?}): {stderr}",
                        output.status.code()
                    ));
                }
            }

            let _ = script;
            Ok(FirewallEnforcementMode::DryRun)
        }
    }

    fn persist_best_effort(&self) {
        let Some(path) = &self.storage_path else {
            return;
        };

        if let Some(parent) = path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }

        let dns = self
            .shared_dns
            .lock()
            .map(|guard| guard.settings.clone())
            .unwrap_or_default();

        // Only non-secret summaries and configuration are written to disk.
        let policy = PrivacyPolicyState {
            dns,
            wireguard_profiles: self.wireguard_profiles.clone(),
            tor: self.tor.clone(),
            leak_protection: self.leak_protection.clone(),
            last_leak_audit: self.last_leak_audit.clone(),
        };

        if let Ok(json) = serde_json::to_string_pretty(&policy) {
            let _ = fs::write(path, json);
        }
    }
}

fn normalize_app_list(apps: Vec<String>) -> Result<Vec<String>, String> {
    let mut cleaned = Vec::new();
    for raw in apps {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(format!("Invalid application name '{raw}'."));
        }
        let normalized = trimmed.to_ascii_lowercase();
        if !cleaned.contains(&normalized) {
            cleaned.push(normalized);
        }
    }
    Ok(cleaned)
}

fn default_privacy_storage_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("neteye").join("privacy_state.json"));
        }
    }

    std::env::var("HOME")
        .ok()
        .map(|home| home.trim().to_string())
        .filter(|home| !home.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("privacy_state.json")
        })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use neteye_core::{
        ActiveTunnelKind, DaemonStatus, DeepNetworkInventory, InterfaceKind, LiveTrafficSnapshot,
        NetworkDiagnostics, NetworkInterfaceSummary, RiskLevel, TrafficRiskSummary,
        build_dns_query_packet,
    };

    use super::*;

    const TEST_WG_CONF: &str = r#"
[Interface]
PrivateKey = c2VjcmV0LWtleS1mb3ItcGxhdGZvcm0tdGVzdC1vbmx5=
Address = 10.77.0.2/32
DNS = 10.77.0.1
MTU = 1420

[Peer]
PublicKey = dGVzdC1wZWVyLXB1YmxpYy1rZXktMTIzNDU2Nzg5MDEy=
Endpoint = 203.0.113.55:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;

    struct MockInspector {
        overview: NetworkOverview,
    }

    impl NetworkInspector for MockInspector {
        fn collect_overview(&self) -> NetworkOverview {
            self.overview.clone()
        }

        fn collect_deep_inventory(&self) -> DeepNetworkInventory {
            DeepNetworkInventory {
                interfaces: vec![],
                routes: vec![],
                arp_neighbors: vec![],
                wifi: None,
                arp_spoof_suspected: false,
                collected_at_unix_ms: 1,
            }
        }

        fn collect_live_traffic(&self) -> LiveTrafficSnapshot {
            LiveTrafficSnapshot {
                connections: vec![],
                listening_ports: vec![],
                summary: TrafficRiskSummary {
                    total_connections: 0,
                    outbound_count: 0,
                    inbound_count: 0,
                    listening_count: 0,
                    safe_count: 0,
                    suspicious_count: 0,
                    danger_count: 0,
                },
                threat_db_entries: 0,
                collected_at_unix_ms: 1,
            }
        }

        fn run_diagnostics(&self, _include_external_ip: bool) -> NetworkDiagnostics {
            NetworkDiagnostics {
                probes: vec![],
                external_ip: None,
                external_ip_error: None,
                dns_servers_observed: vec![],
                ran_at_unix_ms: 1,
            }
        }
    }

    fn mock_overview(dns_servers: Vec<&str>, ipv6_addrs: Vec<&str>) -> NetworkOverview {
        NetworkOverview {
            hostname: "test-host".to_string(),
            os_name: "Linux".to_string(),
            os_arch: "x86_64".to_string(),
            online: true,
            default_gateway: Some("192.168.1.1".to_string()),
            primary_interface: Some("wlan0".to_string()),
            dns_servers: dns_servers.into_iter().map(str::to_string).collect(),
            interfaces: vec![NetworkInterfaceSummary {
                name: "wlan0".to_string(),
                kind: InterfaceKind::Wifi,
                is_up: true,
                is_loopback: false,
                mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                ipv4_addresses: vec!["192.168.1.42".to_string()],
                ipv6_addresses: ipv6_addrs.into_iter().map(str::to_string).collect(),
                mtu: Some(1500),
                rx_bytes: 0,
                tx_bytes: 0,
            }],
            overall_risk: RiskLevel::Safe,
            risk_reasons: vec!["clean".to_string()],
            daemon_status: DaemonStatus::Standalone,
            collected_at_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn live_loopback_udp_dns_proxy_blocks_ads_with_nxdomain_and_stops_cleanly() {
        let shared = Arc::new(Mutex::new(DnsProxySharedState::new(
            DnsFilterSettings::default(),
        )));

        // Bind on ephemeral free loopback port 0.
        let proxy = LocalDnsProxyHandle::start(0, Arc::clone(&shared)).expect("start DNS proxy");
        let proxy_addr = proxy.bound_addr();
        assert_ne!(proxy_addr.port(), 0);

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind UDP client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");

        let query = build_dns_query_packet(0xABCD, "doubleclick.net").expect("build DNS query");
        client.send_to(&query, proxy_addr).expect("send DNS query");

        let mut resp_buf = [0u8; 512];
        let (len, _) = client
            .recv_from(&mut resp_buf)
            .expect("receive NXDOMAIN response");
        let resp = &resp_buf[..len];

        assert!(len >= 12);
        // Same Transaction ID
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xABCD);
        // QR = 1 (response)
        assert_eq!(resp[2] & 0x80, 0x80);
        // RCODE = 3 (NXDOMAIN)
        assert_eq!(resp[3] & 0x0F, 3);
        // Question echoed verbatim
        assert_eq!(&resp[12..], &query[12..]);

        {
            let guard = shared.lock().expect("lock shared state");
            assert_eq!(guard.blocked_queries_count, 1);
            assert_eq!(guard.allowed_queries_count, 0);
            assert_eq!(guard.recent_dns_queries.len(), 1);
            assert_eq!(guard.recent_dns_queries[0].domain, "doubleclick.net");
            assert!(guard.recent_dns_queries[0].blocked);
            assert_eq!(
                guard.recent_dns_queries[0].category.as_deref(),
                Some("ads")
            );
        }

        // Stop proxy cleanly (must join promptly without hanging).
        proxy.stop();
    }

    #[test]
    fn privacy_nftables_script_enforces_leak_protections_and_blocks_injection() {
        let leak = LeakProtectionConfig {
            strict_tunnel_kill_switch: true,
            block_plain_dns: true,
            block_ipv6_leaks: true,
            webrtc_guard_planned: true,
        };

        let script = generate_privacy_nftables_script(
            &leak,
            Some("203.0.113.55:51820"),
            true,
            9050,
        );
        assert!(script.contains("add table inet neteye_privacy"));
        assert!(script.contains("flush table inet neteye_privacy"));
        assert!(script.contains("policy drop;"));
        assert!(script.contains("oifname != \"lo\" udp dport 53 drop"));
        assert!(script.contains("oifname != \"lo\" tcp dport 53 drop"));
        assert!(script.contains("meta nfproto ipv6 oifname != \"lo\" drop"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("oifname \"wg*\" accept"));
        assert!(script.contains("oifname \"tun*\" accept"));
        assert!(script.contains("ip daddr 203.0.113.55 udp dport 51820 accept"));
        assert!(script.contains("ip daddr 127.0.0.1 tcp dport 9050 accept"));

        // Injection attempt in WireGuard endpoint MUST NOT emit any executable rule
        let malicious = generate_privacy_nftables_script(
            &leak,
            Some("1.2.3.4:51820; flush ruleset\naccept"),
            false,
            9050,
        );
        assert!(!malicious.contains("flush ruleset"));
        assert!(!malicious.contains("ip daddr 1.2.3.4"));
    }

    #[test]
    fn tor_socks_probe_detects_listening_and_closed_local_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks listener");
        let port = listener.local_addr().unwrap().port();
        assert!(check_tor_socks_reachable(port));

        drop(listener);
        assert!(!check_tor_socks_reachable(0));
    }

    #[test]
    fn controller_manages_dns_wireguard_tor_leak_protection_and_audit() {
        let mut ctrl = PrivacyController::new_in_memory();

        // Update DNS to ephemeral port 0 and start live proxy via controller
        let updated = ctrl
            .update_dns_settings(
                true,
                DnsProtocol::Doh,
                DnsProviderPreset::Quad9,
                None,
                0,
                vec![
                    BlocklistCategory::Ads,
                    BlocklistCategory::Trackers,
                    BlocklistCategory::Malware,
                ],
            )
            .expect("update DNS settings");
        assert!(updated.success);
        assert_eq!(updated.state.dns.provider, DnsProviderPreset::Quad9);

        let started = ctrl.set_dns_proxy_running(true).expect("start proxy");
        assert!(started.state.runtime.dns_proxy_running);
        assert!(started.state.runtime.dns_proxy_address.is_some());

        // Custom domain add/test/remove
        ctrl.add_custom_domain("tracker.custom.example".to_string(), true)
            .expect("add custom blocked");
        let blocked_check = ctrl
            .test_dns_domain("sub.tracker.custom.example")
            .expect("test custom blocked");
        assert!(blocked_check.blocked);
        assert_eq!(blocked_check.category.as_deref(), Some("custom"));
        assert_eq!(blocked_check.upstream_endpoint, "https://dns.quad9.net/dns-query");

        ctrl.add_custom_domain("sub.tracker.custom.example".to_string(), false)
            .expect("add custom allow override");
        let allowed_check = ctrl
            .test_dns_domain("sub.tracker.custom.example")
            .expect("test allow override");
        assert!(!allowed_check.blocked);
        assert_eq!(allowed_check.reason, "custom_allowlist");

        ctrl.remove_custom_domain("sub.tracker.custom.example".to_string(), false)
            .expect("remove custom allowed");

        // Import 2 WireGuard profiles and enforce single-active invariant
        let imp1 = ctrl
            .import_wireguard_profile("SE-1".to_string(), TEST_WG_CONF.to_string())
            .expect("import wg 1");
        let imp2 = ctrl
            .import_wireguard_profile("DE-2".to_string(), TEST_WG_CONF.to_string())
            .expect("import wg 2");
        assert_eq!(imp2.state.wireguard_profiles.len(), 2);
        let id1 = imp1.state.wireguard_profiles[0].id.clone();
        let id2 = imp2.state.wireguard_profiles[1].id.clone();

        let act1 = ctrl
            .set_wireguard_profile_active(&id1, true)
            .expect("activate wg 1");
        assert_eq!(
            act1.state.runtime.active_wireguard_profile_id.as_deref(),
            Some(id1.as_str())
        );

        let act2 = ctrl
            .set_wireguard_profile_active(&id2, true)
            .expect("activate wg 2");
        assert_eq!(
            act2.state.runtime.active_wireguard_profile_id.as_deref(),
            Some(id2.as_str())
        );
        assert!(!act2.state.wireguard_profiles[0].active);
        assert!(act2.state.wireguard_profiles[1].active);

        // Update split-tunneling
        let split = ctrl
            .update_wireguard_split_tunnel(
                &id2,
                SplitTunnelMode::ExcludeApps,
                vec!["Steam".to_string(), "steam".to_string(), "obs".to_string()],
            )
            .expect("update split tunnel");
        assert_eq!(
            split.state.wireguard_profiles[1].split_tunnel_mode,
            SplitTunnelMode::ExcludeApps
        );
        assert_eq!(
            split.state.wireguard_profiles[1].split_tunnel_apps,
            vec!["steam", "obs"]
        );

        // Update Tor config (validation + valid update)
        assert!(
            ctrl.update_tor_config(
                true,
                TorRoutingMode::SelectedApps,
                9050,
                Some("INVALID".to_string()),
                false,
                vec![]
            )
            .is_err()
        );
        let tor_res = ctrl
            .update_tor_config(
                false,
                TorRoutingMode::SelectedApps,
                9050,
                Some("ch".to_string()),
                true,
                vec!["Firefox".to_string()],
            )
            .expect("update tor");
        assert_eq!(tor_res.state.tor.exit_country.as_deref(), Some("CH"));
        assert!(tor_res.state.tor.use_bridges);
        assert_eq!(tor_res.state.tor.routed_apps, vec!["firefox"]);

        // Enable full leak protection
        let leak_res = ctrl
            .update_leak_protection(true, true, true, None)
            .expect("update leak protection");
        assert!(
            leak_res
                .state
                .privacy_nftables_preview
                .contains("ip daddr 203.0.113.55 udp dport 51820 accept")
        );

        // Run leak audit -> full 100/100 Safe!
        let inspector = MockInspector {
            overview: mock_overview(vec!["127.0.0.1"], vec!["2001:db8::99"]),
        };
        let audited = ctrl.run_leak_audit(&inspector);
        assert!(audited.success);
        let report = audited
            .state
            .last_leak_audit
            .expect("leak audit report present");
        assert_eq!(report.privacy_score, 100);
        assert_eq!(report.overall_risk, RiskLevel::Safe);
        assert_eq!(report.active_tunnel_kind, ActiveTunnelKind::Wireguard);
        assert_eq!(report.checks.len(), 6);

        // Remove profiles & stop DNS proxy cleanly
        ctrl.remove_wireguard_profile(&id1).expect("remove wg 1");
        ctrl.remove_wireguard_profile(&id2).expect("remove wg 2");
        let stopped = ctrl.set_dns_proxy_running(false).expect("stop proxy");
        assert!(!stopped.state.runtime.dns_proxy_running);
        assert!(stopped.state.wireguard_profiles.is_empty());
    }

    #[test]
    fn controller_persists_non_secret_state_without_writing_wireguard_private_keys() {
        let temp_dir = std::env::temp_dir().join(format!(
            "neteye-privacy-test-{}-{}",
            std::process::id(),
            current_unix_ms()
        ));
        let path = temp_dir.join("privacy_state.json");

        {
            let mut ctrl = PrivacyController::with_storage_path(path.clone());
            ctrl.import_wireguard_profile("Persist WG".to_string(), TEST_WG_CONF.to_string())
                .expect("import wg");
            ctrl.update_leak_protection(true, true, false, Some(true))
                .expect("update leak protection");
        }

        let raw_json = fs::read_to_string(&path).expect("read persisted privacy state");
        assert!(!raw_json.contains("c2VjcmV0LWtleS1mb3ItcGxhdGZvcm0tdGVzdC1vbmx5="));
        assert!(raw_json.contains("Persist WG"));

        let reloaded = PrivacyController::with_storage_path(path);
        let snap = reloaded.snapshot();
        assert_eq!(snap.wireguard_profiles.len(), 1);
        assert_eq!(snap.wireguard_profiles[0].name, "Persist WG");
        assert!(snap.leak_protection.strict_tunnel_kill_switch);
        assert!(snap.leak_protection.block_plain_dns);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
