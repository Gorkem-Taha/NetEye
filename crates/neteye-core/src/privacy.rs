use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::firewall::FirewallEnforcementMode;
use crate::models::{InterfaceKind, NetworkOverview, RiskLevel};

/// Default loopback UDP port for the local NetEye DNS filter proxy.
pub const DEFAULT_DNS_PROXY_PORT: u16 = 5354;

/// Default local Tor SOCKS5 proxy port.
pub const DEFAULT_TOR_SOCKS_PORT: u16 = 9050;

/// Maximum number of recent DNS query log entries retained in runtime state.
pub const MAX_RECENT_DNS_QUERIES: usize = 100;

/// DNS transport protocol selected for upstream resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    Doh,
    Dot,
    System,
}

/// Well-known encrypted DNS provider preset or custom endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProviderPreset {
    Cloudflare,
    Quad9,
    Mullvad,
    Adguard,
    Custom,
}

/// Curated offline DNS blocklist category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlocklistCategory {
    Ads,
    Trackers,
    Telemetry,
    Malware,
    Phishing,
}

impl BlocklistCategory {
    /// Returns the lowercase identifier used in query logs and check results.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ads => "ads",
            Self::Trackers => "trackers",
            Self::Telemetry => "telemetry",
            Self::Malware => "malware",
            Self::Phishing => "phishing",
        }
    }

    /// Returns all supported blocklist categories in deterministic security-priority order.
    pub fn all() -> [Self; 5] {
        [
            Self::Malware,
            Self::Phishing,
            Self::Trackers,
            Self::Telemetry,
            Self::Ads,
        ]
    }
}

/// User-configured encrypted DNS and domain filtering settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFilterSettings {
    pub enabled: bool,
    pub protocol: DnsProtocol,
    pub provider: DnsProviderPreset,
    pub custom_endpoint: Option<String>,
    pub listen_port: u16,
    pub enabled_categories: Vec<BlocklistCategory>,
    pub custom_blocked_domains: Vec<String>,
    pub custom_allowed_domains: Vec<String>,
}

impl Default for DnsFilterSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol: DnsProtocol::Doh,
            provider: DnsProviderPreset::Cloudflare,
            custom_endpoint: None,
            listen_port: DEFAULT_DNS_PROXY_PORT,
            enabled_categories: vec![
                BlocklistCategory::Ads,
                BlocklistCategory::Trackers,
                BlocklistCategory::Telemetry,
                BlocklistCategory::Malware,
                BlocklistCategory::Phishing,
            ],
            custom_blocked_domains: Vec::new(),
            custom_allowed_domains: Vec::new(),
        }
    }
}

/// Single DNS query decision recorded by the local DNS proxy or test tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQueryLogEntry {
    pub domain: String,
    pub blocked: bool,
    pub category: Option<String>,
    pub reason: String,
    pub timestamp_unix_ms: u64,
}

/// Detailed result returned when evaluating a domain against the active DNS filter policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsCheckResult {
    pub domain: String,
    pub blocked: bool,
    pub category: Option<String>,
    pub reason: String,
    pub upstream_endpoint: String,
    pub protocol: DnsProtocol,
}

/// Application split-tunneling mode for a WireGuard profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode {
    AllTraffic,
    ExcludeApps,
    IncludeApps,
}

/// Redacted summary of an imported WireGuard configuration profile.
///
/// Raw `PrivateKey` and `PresharedKey` material is intentionally excluded from this struct
/// so secrets are never serialized to disk or transmitted to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardProfileSummary {
    pub id: String,
    pub name: String,
    pub interface_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u32>,
    pub endpoint: String,
    pub peer_public_key_preview: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub has_preshared_key: bool,
    pub active: bool,
    pub split_tunnel_mode: SplitTunnelMode,
    pub split_tunnel_apps: Vec<String>,
    pub imported_at_unix_ms: u64,
}

/// Parsed WireGuard profile keeping secret key material in memory only (never `Serialize`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedWireGuardProfile {
    pub summary: WireGuardProfileSummary,
    pub private_key: String,
    pub preshared_key: Option<String>,
    pub peer_public_key: String,
}

impl fmt::Debug for ParsedWireGuardProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedWireGuardProfile")
            .field("summary", &self.summary)
            .field("private_key", &"[REDACTED]")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("peer_public_key", &self.summary.peer_public_key_preview)
            .finish()
    }
}

/// Routing scope for Tor SOCKS5 anonymity integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorRoutingMode {
    SelectedApps,
    SystemWide,
}

/// Configuration for local Tor SOCKS5 routing and bridge/exit preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TorConfig {
    pub enabled: bool,
    pub routing_mode: TorRoutingMode,
    pub socks_port: u16,
    pub exit_country: Option<String>,
    pub use_bridges: bool,
    pub routed_apps: Vec<String>,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            routing_mode: TorRoutingMode::SelectedApps,
            socks_port: DEFAULT_TOR_SOCKS_PORT,
            exit_country: None,
            use_bridges: false,
            routed_apps: Vec::new(),
        }
    }
}

/// Network leak protection toggles translated into `table inet neteye_privacy` nftables rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakProtectionConfig {
    pub strict_tunnel_kill_switch: bool,
    pub block_plain_dns: bool,
    pub block_ipv6_leaks: bool,
    pub webrtc_guard_planned: bool,
}

impl Default for LeakProtectionConfig {
    fn default() -> Self {
        Self {
            strict_tunnel_kill_switch: false,
            block_plain_dns: false,
            block_ipv6_leaks: false,
            webrtc_guard_planned: true,
        }
    }
}

/// Live runtime capability and service status for the Privacy Shield subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyRuntimeStatus {
    pub dns_proxy_running: bool,
    pub dns_proxy_address: Option<String>,
    #[serde(default)]
    pub upstream_transport: String,
    #[serde(default)]
    pub dns_cache_entries: usize,
    pub active_wireguard_profile_id: Option<String>,
    pub wireguard_backend: String,
    pub wireguard_tool_available: bool,
    #[serde(default)]
    pub wireguard_quick_available: bool,
    #[serde(default)]
    pub wireguard_command_preview: Option<String>,
    pub tor_socks_reachable: bool,
    pub tor_backend: String,
    pub enforcement_mode: FirewallEnforcementMode,
    pub elevation_hint: String,
}

/// Individual pass/fail check produced by the privacy & leak audit engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakAuditCheck {
    pub id: String,
    pub passed: bool,
    pub severity: RiskLevel,
    pub summary: String,
    pub detail: String,
}

/// Active anonymity or encrypted tunnel mechanism detected during leak auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActiveTunnelKind {
    Wireguard,
    Tor,
    None,
}

/// Aggregated privacy posture and leak audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakAuditReport {
    pub privacy_score: u8,
    pub overall_risk: RiskLevel,
    pub dns_leak_risk: RiskLevel,
    pub ipv6_leak_risk: RiskLevel,
    pub active_tunnel_kind: ActiveTunnelKind,
    pub checks: Vec<LeakAuditCheck>,
    pub audited_at_unix_ms: u64,
}

/// Status of host OS DNS redirection to NetEye's local encrypted DNS proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemDnsStatus {
    pub backend: String,
    pub active_interface: Option<String>,
    pub redirected_to_neteye: bool,
    pub current_dns_servers: Vec<String>,
    pub backup_dns_servers: Vec<String>,
    pub backup_present: bool,
    pub enforcement_mode: FirewallEnforcementMode,
    pub command_preview: String,
    pub hint: String,
}

/// Metadata and local offline cache status for an opt-in curated community DNS blocklist feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistFeedInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub license: String,
    pub source_url: String,
    pub description: String,
    pub cached: bool,
    pub domain_count: usize,
    pub sha256_preview: Option<String>,
    pub updated_at_unix_ms: Option<u64>,
}

/// Complete privacy shield state snapshot returned to the UI and daemon CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyStateSnapshot {
    pub dns: DnsFilterSettings,
    pub blocked_queries_count: u64,
    pub allowed_queries_count: u64,
    pub total_blocklist_entries: usize,
    pub recent_dns_queries: Vec<DnsQueryLogEntry>,
    pub wireguard_profiles: Vec<WireGuardProfileSummary>,
    pub tor: TorConfig,
    pub leak_protection: LeakProtectionConfig,
    pub runtime: PrivacyRuntimeStatus,
    pub privacy_nftables_preview: String,
    pub last_leak_audit: Option<LeakAuditReport>,
    #[serde(default)]
    pub system_dns: Option<SystemDnsStatus>,
    #[serde(default)]
    pub blocklist_feeds: Vec<BlocklistFeedInfo>,
}

/// Result returned by Privacy Shield configuration and runtime mutation commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyActionResult {
    pub success: bool,
    pub message: String,
    pub enforcement_mode: FirewallEnforcementMode,
    pub state: PrivacyStateSnapshot,
}

/// Non-secret persisted Privacy Shield configuration stored in user data directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyPolicyState {
    pub dns: DnsFilterSettings,
    pub wireguard_profiles: Vec<WireGuardProfileSummary>,
    pub tor: TorConfig,
    pub leak_protection: LeakProtectionConfig,
    pub last_leak_audit: Option<LeakAuditReport>,
}

/// Normalizes a domain name for comparison (trimmed, lowercase, no leading/trailing dots).
pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_matches('.')
        .to_ascii_lowercase()
}

/// Validates a domain name suitable for custom DNS allow/block lists.
pub fn validate_dns_domain(raw: &str) -> Result<String, String> {
    let normalized = normalize_domain(raw);
    if normalized.is_empty() || normalized.len() > 253 {
        return Err("Domain name must be between 1 and 253 characters.".to_string());
    }
    if normalized.contains(char::is_whitespace) || normalized.chars().any(char::is_control) {
        return Err(format!("Domain '{raw}' contains invalid characters."));
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return Err(format!("Invalid domain label in '{raw}'."));
    }

    Ok(normalized)
}

/// Validates an optional custom encrypted DNS endpoint for the selected protocol.
pub fn validate_custom_dns_endpoint(
    protocol: DnsProtocol,
    endpoint: &str,
) -> Result<String, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("Custom DNS endpoint cannot be empty.".to_string());
    }
    if trimmed.len() > 256
        || trimmed.contains(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err("Custom DNS endpoint contains invalid characters or exceeds 256 chars.".to_string());
    }

    match protocol {
        DnsProtocol::Doh => {
            if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
                return Err("Custom DoH endpoint must start with 'https://'.".to_string());
            }
            Ok(trimmed.to_string())
        }
        DnsProtocol::Dot => {
            if let Some(rest) = trimmed.strip_prefix("tls://") {
                if rest.is_empty() {
                    return Err("Custom DoT endpoint must include a host after 'tls://'.".to_string());
                }
                Ok(trimmed.to_string())
            } else {
                Ok(format!("tls://{trimmed}"))
            }
        }
        DnsProtocol::System => Ok(trimmed.to_string()),
    }
}

/// Resolves the effective upstream DNS endpoint URI for the given protocol, preset, and custom URL.
pub fn resolve_upstream_endpoint(
    protocol: DnsProtocol,
    provider: DnsProviderPreset,
    custom_endpoint: Option<&str>,
) -> String {
    match protocol {
        DnsProtocol::System => "system://resolv.conf".to_string(),
        DnsProtocol::Doh => match provider {
            DnsProviderPreset::Cloudflare => "https://1.1.1.1/dns-query".to_string(),
            DnsProviderPreset::Quad9 => "https://dns.quad9.net/dns-query".to_string(),
            DnsProviderPreset::Mullvad => "https://dns.mullvad.net/dns-query".to_string(),
            DnsProviderPreset::Adguard => "https://dns.adguard-dns.com/dns-query".to_string(),
            DnsProviderPreset::Custom => custom_endpoint
                .and_then(|raw| validate_custom_dns_endpoint(DnsProtocol::Doh, raw).ok())
                .unwrap_or_else(|| "https://1.1.1.1/dns-query".to_string()),
        },
        DnsProtocol::Dot => match provider {
            DnsProviderPreset::Cloudflare => "tls://1.1.1.1:853".to_string(),
            DnsProviderPreset::Quad9 => "tls://9.9.9.9:853".to_string(),
            DnsProviderPreset::Mullvad => "tls://194.242.2.2:853".to_string(),
            DnsProviderPreset::Adguard => "tls://94.140.14.14:853".to_string(),
            DnsProviderPreset::Custom => custom_endpoint
                .and_then(|raw| validate_custom_dns_endpoint(DnsProtocol::Dot, raw).ok())
                .unwrap_or_else(|| "tls://1.1.1.1:853".to_string()),
        },
    }
}

const ADS_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "ads.tiktok.com",
    "ads.twitter.com",
    "adnxs.com",
    "amazon-adsystem.com",
    "taboola.com",
    "outbrain.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "criteo.com",
];

const TRACKER_DOMAINS: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "pixel.facebook.com",
    "connect.facebook.net",
    "mixpanel.com",
    "hotjar.com",
    "scorecardresearch.com",
    "segment.io",
    "amplitude.com",
    "fullstory.com",
    "clarity.ms",
    "quantserve.com",
    "bat.bing.com",
    "mc.yandex.ru",
];

const TELEMETRY_DOMAINS: &[&str] = &[
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "events.data.microsoft.com",
    "metrics.icloud.com",
    "xp.apple.com",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
    "telemetry.nvidia.com",
    "app-measurement.com",
    "crashlytics.com",
];

const MALWARE_DOMAINS: &[&str] = &[
    "malware.testcategory.invalid",
    "c2.botnet.invalid",
    "ransom-dropper.invalid",
    "cobalt-beacon.invalid",
    "cryptominer-pool.invalid",
    "exploit-kit.invalid",
    "trojan-loader.invalid",
    "keylogger-exfil.invalid",
    "stealer-gate.invalid",
    "botnet-cnc.invalid",
];

const PHISHING_DOMAINS: &[&str] = &[
    "phish-login.invalid",
    "secure-bank-verify.invalid",
    "account-recovery-alert.invalid",
    "wallet-seed-sync.invalid",
    "sso-credential-check.invalid",
    "tax-refund-claim.invalid",
    "delivery-fee-confirm.invalid",
    "cloud-storage-expired.invalid",
    "oauth-token-verify.invalid",
    "urgent-invoice-pay.invalid",
];

/// Offline DNS domain filtering engine supporting curated categories, exact/subdomain matching,
/// and user custom allowlist/blocklist precedence.
#[derive(Debug, Clone)]
pub struct DnsBlocklistEngine {
    ads: Vec<&'static str>,
    trackers: Vec<&'static str>,
    telemetry: Vec<&'static str>,
    malware: Vec<&'static str>,
    phishing: Vec<&'static str>,
    imported_domains: HashSet<String>,
}

impl Default for DnsBlocklistEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsBlocklistEngine {
    /// Creates an engine loaded with curated offline blocklists across all 5 categories.
    pub fn new() -> Self {
        Self {
            ads: ADS_DOMAINS.to_vec(),
            trackers: TRACKER_DOMAINS.to_vec(),
            telemetry: TELEMETRY_DOMAINS.to_vec(),
            malware: MALWARE_DOMAINS.to_vec(),
            phishing: PHISHING_DOMAINS.to_vec(),
            imported_domains: HashSet::new(),
        }
    }

    /// Bulk-imports normalized domains (e.g. from hosts, OISD, or Hagezi files) into the
    /// fast hash-indexed suffix lookup table. Returns the number of newly added entries.
    pub fn import_domains(&mut self, domains: impl IntoIterator<Item = String>) -> usize {
        let before = self.imported_domains.len();
        for domain in domains {
            let normalized = normalize_domain(&domain);
            if !normalized.is_empty() && validate_dns_domain(&normalized).is_ok() {
                self.imported_domains.insert(normalized);
            }
        }
        self.imported_domains.len().saturating_sub(before)
    }

    /// Returns the number of user-imported external blocklist domains currently loaded.
    pub fn imported_count(&self) -> usize {
        self.imported_domains.len()
    }

    /// Returns the total number of curated and imported domain entries.
    pub fn total_entries(&self) -> usize {
        self.ads.len()
            + self.trackers.len()
            + self.telemetry.len()
            + self.malware.len()
            + self.phishing.len()
            + self.imported_domains.len()
    }

    fn matches_imported_domain(&self, normalized: &str) -> bool {
        if self.imported_domains.is_empty() {
            return false;
        }
        if self.imported_domains.contains(normalized) {
            return true;
        }
        let mut remaining = normalized;
        while let Some(dot_idx) = remaining.find('.') {
            remaining = &remaining[dot_idx + 1..];
            if self.imported_domains.contains(remaining) {
                return true;
            }
        }
        false
    }

    /// Returns the curated domain slice for a specific category.
    pub fn domains_for_category(&self, category: BlocklistCategory) -> &[&'static str] {
        match category {
            BlocklistCategory::Ads => &self.ads,
            BlocklistCategory::Trackers => &self.trackers,
            BlocklistCategory::Telemetry => &self.telemetry,
            BlocklistCategory::Malware => &self.malware,
            BlocklistCategory::Phishing => &self.phishing,
        }
    }

    /// Evaluates a domain against `settings` using strict precedence:
    /// 1. Custom allowlist (overrides everything)
    /// 2. Custom blocklist (exact or subdomain)
    /// 3. Enabled curated categories when `settings.enabled` is true (exact or subdomain)
    /// 4. Allowed otherwise
    pub fn evaluate_domain(&self, domain: &str, settings: &DnsFilterSettings) -> DnsCheckResult {
        let normalized = normalize_domain(domain);
        let upstream_endpoint = resolve_upstream_endpoint(
            settings.protocol,
            settings.provider,
            settings.custom_endpoint.as_deref(),
        );

        if normalized.is_empty() {
            return DnsCheckResult {
                domain: normalized,
                blocked: false,
                category: None,
                reason: "allowed".to_string(),
                upstream_endpoint,
                protocol: settings.protocol,
            };
        }

        // 1. Custom allowlist always takes highest precedence.
        if settings.custom_allowed_domains.iter().any(|allowed| {
            let rule = normalize_domain(allowed);
            !rule.is_empty() && domain_matches(&normalized, &rule)
        }) {
            return DnsCheckResult {
                domain: normalized,
                blocked: false,
                category: None,
                reason: "custom_allowlist".to_string(),
                upstream_endpoint,
                protocol: settings.protocol,
            };
        }

        // 2. Custom blocklist applies exact and subdomain matches.
        if settings.custom_blocked_domains.iter().any(|blocked| {
            let rule = normalize_domain(blocked);
            !rule.is_empty() && domain_matches(&normalized, &rule)
        }) {
            return DnsCheckResult {
                domain: normalized,
                blocked: true,
                category: Some("custom".to_string()),
                reason: "custom_blocklist".to_string(),
                upstream_endpoint,
                protocol: settings.protocol,
            };
        }

        // 3. Curated offline category blocklists when filtering is enabled.
        if settings.enabled {
            for category in BlocklistCategory::all() {
                if !settings.enabled_categories.contains(&category) {
                    continue;
                }
                if self
                    .domains_for_category(category)
                    .iter()
                    .any(|entry| domain_matches(&normalized, entry))
                {
                    let cat_name = category.as_str();
                    return DnsCheckResult {
                        domain: normalized,
                        blocked: true,
                        category: Some(cat_name.to_string()),
                        reason: format!("blocklist_{cat_name}"),
                        upstream_endpoint,
                        protocol: settings.protocol,
                    };
                }
            }

            // 4. Imported community/hosts blocklists (O(label_count) hash suffix lookup).
            if self.matches_imported_domain(&normalized) {
                return DnsCheckResult {
                    domain: normalized,
                    blocked: true,
                    category: Some("imported".to_string()),
                    reason: "blocklist_imported".to_string(),
                    upstream_endpoint,
                    protocol: settings.protocol,
                };
            }
        }

        DnsCheckResult {
            domain: normalized,
            blocked: false,
            category: None,
            reason: "allowed".to_string(),
            upstream_endpoint,
            protocol: settings.protocol,
        }
    }
}

/// Returns `true` when `query` equals `rule` or is a subdomain of `rule`.
pub fn domain_matches(query: &str, rule: &str) -> bool {
    if query == rule {
        return true;
    }
    query.len() > rule.len()
        && query.ends_with(rule)
        && query.as_bytes()[query.len() - rule.len() - 1] == b'.'
}

/// Parses an RFC 1035 DNS query packet and extracts `(tx_id, qname, question_end_offset)`.
///
/// Validates header bounds, label lengths (1..=63), total wire length (<=255), question
/// trailer (`QTYPE` + `QCLASS`), and guards against malformed compression pointer loops.
pub fn parse_dns_query_name(packet: &[u8]) -> Option<(u16, String, usize)> {
    if packet.len() < 12 {
        return None;
    }

    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut offset: usize = 12;
    let mut end_after_qname: Option<usize> = None;
    let mut labels: Vec<String> = Vec::new();
    let mut visited_pointers: HashSet<usize> = HashSet::new();
    let mut total_wire_len: usize = 0;

    loop {
        if offset >= packet.len() {
            return None;
        }

        let len_byte = packet[offset];
        if len_byte == 0 {
            let after_name = end_after_qname.unwrap_or(offset + 1);
            // Question section requires 4 bytes after QNAME for QTYPE (u16) and QCLASS (u16).
            let question_end = after_name.checked_add(4)?;
            if question_end > packet.len() {
                return None;
            }
            let qname = labels.join(".").to_ascii_lowercase();
            return Some((tx_id, qname, question_end));
        }

        match len_byte & 0xC0 {
            0xC0 => {
                // RFC 1035 compression pointer: 14-bit offset into packet.
                if offset + 1 >= packet.len() {
                    return None;
                }
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
                if ptr < 12 || ptr >= packet.len() || !visited_pointers.insert(ptr) {
                    return None;
                }
                if visited_pointers.len() > 16 {
                    return None;
                }
                if end_after_qname.is_none() {
                    end_after_qname = Some(offset + 2);
                }
                offset = ptr;
            }
            0x00 => {
                let label_len = len_byte as usize;
                let start = offset + 1;
                let end = start.checked_add(label_len)?;
                if end > packet.len() {
                    return None;
                }
                total_wire_len = total_wire_len.checked_add(label_len + 1)?;
                if total_wire_len > 255 {
                    return None;
                }
                let label_str = std::str::from_utf8(&packet[start..end]).ok()?;
                if label_str.chars().any(char::is_control) {
                    return None;
                }
                labels.push(label_str.to_ascii_lowercase());
                offset = end;
            }
            _ => {
                // Reserved label type bits (0x40 / 0x80) are invalid in standard RFC 1035 queries.
                return None;
            }
        }
    }
}

/// Builds an RFC 1035 DNS response packet with the given RCODE, copying `tx_id`, `OPCODE`,
/// `RD`, and the original question section while setting `QR=1` and `RA=1`.
fn build_dns_error_response(query_packet: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let (tx_id, _qname, question_end_offset) = parse_dns_query_name(query_packet)?;
    let mut response = Vec::with_capacity(question_end_offset);

    response.extend_from_slice(&tx_id.to_be_bytes());
    let opcode = query_packet[2] & 0x78;
    let rd = query_packet[2] & 0x01;
    // QR=1 (0x80), copied OPCODE, AA=0, TC=0, copied RD
    response.push(0x80 | opcode | rd);
    // RA=1 (0x80), Z=0, RCODE (low 4 bits)
    response.push(0x80 | (rcode & 0x0F));
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    // Copy the first question section verbatim.
    response.extend_from_slice(&query_packet[12..question_end_offset]);

    Some(response)
}

/// Builds an RFC 1035 `NXDOMAIN` (RCODE=3) response for a blocked DNS query packet.
pub fn build_dns_nxdomain_response(query_packet: &[u8]) -> Option<Vec<u8>> {
    build_dns_error_response(query_packet, 3)
}

/// Builds an RFC 1035 `SERVFAIL` (RCODE=2) response when upstream forwarding fails.
pub fn build_dns_servfail_response(query_packet: &[u8]) -> Option<Vec<u8>> {
    build_dns_error_response(query_packet, 2)
}

/// Builds a standard RFC 1035 A-record DNS query packet for `domain` (useful for tests/probes).
pub fn build_dns_query_packet(tx_id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let normalized = validate_dns_domain(domain)?;
    let mut packet = Vec::with_capacity(12 + normalized.len() + 6);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    // Standard query, RD=1
    packet.extend_from_slice(&[0x01, 0x00]);
    // QDCOUNT=1, AN/NS/AR=0
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());

    for label in normalized.split('.') {
        let len = u8::try_from(label.len())
            .map_err(|_| format!("DNS label '{label}' exceeds 63 bytes."))?;
        packet.push(len);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    // QTYPE = A (1), QCLASS = IN (1)
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());

    Ok(packet)
}

/// Skips an RFC 1035 domain name starting at `offset` (handling compression pointers safely)
/// and returns the byte offset immediately following the name.
fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if offset >= packet.len() {
            return None;
        }
        let len_byte = packet[offset];
        if len_byte == 0 {
            return Some(offset + 1);
        }
        match len_byte & 0xC0 {
            0xC0 => {
                if offset + 1 >= packet.len() {
                    return None;
                }
                return Some(offset + 2);
            }
            0x00 => {
                let next = offset.checked_add(1 + len_byte as usize)?;
                if next > packet.len() {
                    return None;
                }
                offset = next;
                jumps += 1;
                if jumps > 128 {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Parses an RFC 1035 DNS response packet and extracts `(qname, resolved_ips)` from all
/// `A` (IPv4) and `AAAA` (IPv6) answer records.
///
/// Used by NetEye's local DNS proxy to populate the live IP→Domain snooping cache so active
/// connections display human-readable domains instead of raw IP addresses.
pub fn parse_dns_answer_ips(packet: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    if packet.len() < 12 {
        return None;
    }

    // QR bit (MSB of byte 2) must be 1 (response) and RCODE == 0 (NOERROR).
    let is_response = (packet[2] & 0x80) != 0;
    let rcode = packet[3] & 0x0F;
    if !is_response || rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    if qdcount == 0 || ancount == 0 {
        return None;
    }

    let (_tx_id, qname, mut offset) = parse_dns_query_name(packet)?;
    // Skip any additional questions beyond the first.
    for _ in 1..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > packet.len() {
            break;
        }
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;

        if rclass == 1 {
            if rtype == 1 && rdlength == 4 {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == 28 && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }

    if ips.is_empty() {
        None
    } else {
        Some((qname, ips))
    }
}

/// Parses common community DNS blocklist formats (hosts files, AdGuard/uBlock `||domain^`
/// syntax, and plain domain lists) into a deduplicated list of normalized domains.
pub fn parse_blocklist_text(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for raw_line in content.lines() {
        // Strip inline comments (# or !)
        let without_comment = raw_line
            .split(['#', '!'])
            .next()
            .unwrap_or("")
            .trim();
        if without_comment.is_empty() {
            continue;
        }

        // Handle AdGuard / ABP syntax: ||ads.example.com^ or ||ads.example.com^$third-party
        let candidate = if let Some(rest) = without_comment.strip_prefix("||") {
            let domain_part = rest.split(['^', '/', '$']).next().unwrap_or("");
            domain_part.trim()
        } else {
            let mut tokens = without_comment.split_whitespace();
            let Some(first) = tokens.next() else {
                continue;
            };
            // Hosts format: 0.0.0.0 domain.com / 127.0.0.1 domain.com / ::1 domain.com
            if first.parse::<IpAddr>().is_ok() {
                let Some(second) = tokens.next() else {
                    continue;
                };
                second
            } else {
                first
            }
        };

        let normalized = normalize_domain(candidate);
        if normalized.is_empty()
            || !normalized.contains('.')
            || normalized == "localhost"
            || normalized == "localhost.localdomain"
            || normalized == "broadcasthost"
            || normalized.parse::<IpAddr>().is_ok()
        {
            continue;
        }

        if validate_dns_domain(&normalized).is_ok() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }

    out
}

/// Masks a WireGuard public key into a short non-sensitive preview (`first8…last4`).
pub fn mask_wireguard_key(key: &str) -> String {
    let trimmed = key.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() > 12 {
        let prefix: String = chars[..8].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}…{suffix}")
    } else if chars.len() > 4 {
        let prefix: String = chars[..4].iter().collect();
        format!("{prefix}…")
    } else {
        "…".to_string()
    }
}

/// Validates a WireGuard endpoint in `host:port` or `[ipv6]:port` format.
fn validate_wireguard_endpoint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err("WireGuard Endpoint must be a valid host:port or [ipv6]:port.".to_string());
    }

    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_part, port_part)) = rest.split_once("]:") else {
            return Err(format!(
                "Invalid IPv6 WireGuard Endpoint '{trimmed}': expected '[ipv6]:port'."
            ));
        };
        if ipv6_part.parse::<Ipv6Addr>().is_err() {
            return Err(format!("Invalid IPv6 address in WireGuard Endpoint '{trimmed}'."));
        }
        (format!("[{ipv6_part}]"), port_part)
    } else {
        let Some((host_part, port_part)) = trimmed.rsplit_once(':') else {
            return Err(format!(
                "Invalid WireGuard Endpoint '{trimmed}': missing ':port'."
            ));
        };
        if host_part.is_empty() || host_part.contains(':') {
            return Err(format!(
                "Invalid WireGuard Endpoint host in '{trimmed}' (wrap IPv6 addresses in brackets)."
            ));
        }
        (host_part.to_string(), port_part)
    };

    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid port in WireGuard Endpoint '{trimmed}'."))?;
    if port == 0 {
        return Err("WireGuard Endpoint port must be in 1..=65535.".to_string());
    }

    Ok(format!("{host}:{port}"))
}

fn split_csv_values(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn strip_ini_comment(line: &str) -> &str {
    let hash_pos = line.find('#');
    let semi_pos = line.find(';');
    let cut = match (hash_pos, semi_pos) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => line.len(),
    };
    line[..cut].trim()
}

fn slugify_profile_name(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
        if slug.len() >= 24 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses a standard WireGuard `.conf` file into a validated profile and redacted summary.
///
/// Validates required fields (`PrivateKey`, `Address`, `PublicKey`, `Endpoint`) and ensures
/// secret keys are never exposed in [`WireGuardProfileSummary`].
pub fn parse_wireguard_config(
    name: &str,
    text: &str,
    now_ms: u64,
) -> Result<ParsedWireGuardProfile, String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut seen_peer_section = false;
    let mut private_key: Option<String> = None;
    let mut interface_addresses: Vec<String> = Vec::new();
    let mut dns_servers: Vec<String> = Vec::new();
    let mut mtu: Option<u32> = None;

    let mut peer_public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;

    for raw_line in text.lines() {
        let line = strip_ini_comment(raw_line);
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim().to_ascii_lowercase();
            match header.as_str() {
                "interface" => section = Section::Interface,
                "peer" => {
                    if !seen_peer_section {
                        seen_peer_section = true;
                        section = Section::Peer;
                    } else {
                        // Ignore additional peer blocks beyond the primary peer for now.
                        section = Section::None;
                    }
                }
                _ => section = Section::None,
            }
            continue;
        }

        let Some((key_raw, val_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let value = val_raw.trim();
        if value.is_empty() {
            continue;
        }

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => {
                    if value.contains(char::is_whitespace) || value.chars().any(char::is_control) {
                        return Err("WireGuard [Interface] PrivateKey contains invalid characters.".to_string());
                    }
                    private_key = Some(value.to_string());
                }
                "address" => {
                    interface_addresses.extend(split_csv_values(value));
                }
                "dns" => {
                    dns_servers.extend(split_csv_values(value));
                }
                "mtu" => {
                    let parsed = value
                        .parse::<u32>()
                        .map_err(|_| format!("Invalid WireGuard MTU '{value}'."))?;
                    if !(576..=65535).contains(&parsed) {
                        return Err(format!("WireGuard MTU {parsed} is out of valid range (576..=65535)."));
                    }
                    mtu = Some(parsed);
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => {
                    if value.contains(char::is_whitespace) || value.chars().any(char::is_control) {
                        return Err("WireGuard [Peer] PublicKey contains invalid characters.".to_string());
                    }
                    peer_public_key = Some(value.to_string());
                }
                "presharedkey" => {
                    if value.contains(char::is_whitespace) || value.chars().any(char::is_control) {
                        return Err("WireGuard [Peer] PresharedKey contains invalid characters.".to_string());
                    }
                    preshared_key = Some(value.to_string());
                }
                "endpoint" => {
                    endpoint = Some(validate_wireguard_endpoint(value)?);
                }
                "allowedips" => {
                    allowed_ips.extend(split_csv_values(value));
                }
                "persistentkeepalive" => {
                    let keepalive = value
                        .parse::<u16>()
                        .map_err(|_| format!("Invalid PersistentKeepalive '{value}'."))?;
                    persistent_keepalive = Some(keepalive);
                }
                _ => {}
            },
            Section::None => {}
        }
    }

    let private_key = private_key
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "WireGuard config is missing required [Interface] PrivateKey.".to_string())?;
    if interface_addresses.is_empty() {
        return Err("WireGuard config is missing required [Interface] Address.".to_string());
    }
    let peer_public_key = peer_public_key
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "WireGuard config is missing required [Peer] PublicKey.".to_string())?;
    let endpoint = endpoint
        .ok_or_else(|| "WireGuard config is missing required [Peer] Endpoint.".to_string())?;

    let display_name = {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            "WireGuard Profile".to_string()
        } else {
            trimmed.chars().take(64).collect()
        }
    };

    let summary = WireGuardProfileSummary {
        id: format!("wg-{now_ms}-{}", slugify_profile_name(&display_name)),
        name: display_name,
        interface_addresses,
        dns_servers,
        mtu,
        endpoint,
        peer_public_key_preview: mask_wireguard_key(&peer_public_key),
        allowed_ips,
        persistent_keepalive,
        has_preshared_key: preshared_key.is_some(),
        active: false,
        split_tunnel_mode: SplitTunnelMode::AllTraffic,
        split_tunnel_apps: Vec::new(),
        imported_at_unix_ms: now_ms,
    };

    Ok(ParsedWireGuardProfile {
        summary,
        private_key,
        preshared_key,
        peer_public_key,
    })
}

fn is_loopback_dns_server(raw: &str) -> bool {
    raw.trim()
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_global_routable_ipv6(raw: &str) -> bool {
    let addr_only = raw.split('%').next().unwrap_or(raw).trim();
    let Ok(v6) = addr_only.parse::<Ipv6Addr>() else {
        return false;
    };
    if v6.is_loopback() || v6.is_unspecified() {
        return false;
    }
    let seg0 = v6.segments()[0];
    // Exclude link-local fe80::/10 and multicast ff00::/8.
    let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
    let is_multicast = (seg0 & 0xFF00) == 0xFF00;
    !is_link_local && !is_multicast
}

/// Evaluates host network posture and Privacy Shield settings across 6 leak & anonymity checks.
pub fn evaluate_leak_audit(
    dns: &DnsFilterSettings,
    leak_protection: &LeakProtectionConfig,
    tor: &TorConfig,
    wireguard_profiles: &[WireGuardProfileSummary],
    runtime: &PrivacyRuntimeStatus,
    overview: &NetworkOverview,
    audited_at_unix_ms: u64,
) -> LeakAuditReport {
    let system_dns_is_loopback = !overview.dns_servers.is_empty()
        && overview
            .dns_servers
            .iter()
            .all(|server| is_loopback_dns_server(server));

    // Check 1: DNS encryption (25 pts)
    let dns_encryption_passed = dns.enabled
        && dns.protocol != DnsProtocol::System
        && (runtime.dns_proxy_running || system_dns_is_loopback);
    let dns_encryption_severity = if dns_encryption_passed {
        RiskLevel::Safe
    } else if !dns.enabled || dns.protocol == DnsProtocol::System {
        RiskLevel::Danger
    } else {
        RiskLevel::Suspicious
    };
    let dns_encryption_check = LeakAuditCheck {
        id: "dns_encryption".to_string(),
        passed: dns_encryption_passed,
        severity: dns_encryption_severity,
        summary: if dns_encryption_passed {
            "Encrypted DNS protection is active".to_string()
        } else {
            "Encrypted DNS proxy is not protecting host lookups".to_string()
        },
        detail: if dns_encryption_passed {
            format!(
                "Protocol {:?} configured with upstream {} (proxy_running={}, loopback_resolv={}).",
                dns.protocol,
                resolve_upstream_endpoint(
                    dns.protocol,
                    dns.provider,
                    dns.custom_endpoint.as_deref()
                ),
                runtime.dns_proxy_running,
                system_dns_is_loopback
            )
        } else if !dns.enabled || dns.protocol == DnsProtocol::System {
            "Enable DNS filtering with DoH or DoT to prevent plaintext ISP/LAN DNS snooping."
                .to_string()
        } else {
            "Encrypted DNS is configured, but the local DNS proxy is stopped and /etc/resolv.conf points to external servers."
                .to_string()
        },
    };

    // Check 2: Plain DNS port 53 blocking (15 pts)
    let plain_dns_passed = leak_protection.block_plain_dns;
    let plain_dns_check = LeakAuditCheck {
        id: "plain_dns_block".to_string(),
        passed: plain_dns_passed,
        severity: if plain_dns_passed {
            RiskLevel::Safe
        } else {
            RiskLevel::Suspicious
        },
        summary: if plain_dns_passed {
            "Plaintext UDP/TCP port 53 bypass is blocked".to_string()
        } else {
            "Plaintext DNS port 53 egress is currently allowed".to_string()
        },
        detail: if plain_dns_passed {
            "Privacy nftables policy drops outbound non-loopback UDP/TCP port 53 DNS leaks."
                .to_string()
        } else {
            "Apps with hardcoded DNS resolvers can bypass encrypted DNS until plain DNS blocking is enabled."
                .to_string()
        },
    };

    // Check 3: IPv6 leak posture (15 pts)
    let exposed_global_ipv6: Vec<String> = overview
        .interfaces
        .iter()
        .filter(|iface| iface.is_up && !iface.is_loopback)
        .flat_map(|iface| iface.ipv6_addresses.iter())
        .filter(|addr| is_global_routable_ipv6(addr))
        .cloned()
        .collect();
    let has_global_ipv6 = !exposed_global_ipv6.is_empty();
    let ipv6_leak_passed = leak_protection.block_ipv6_leaks || !has_global_ipv6;

    // Check 4: Active encrypted tunnel (20 pts)
    let has_active_wg_profile = wireguard_profiles.iter().any(|profile| profile.active);
    let has_host_wg_iface = overview.interfaces.iter().any(|iface| {
        iface.is_up && (iface.name.starts_with("wg") || iface.kind == InterfaceKind::Vpn && iface.name.contains("wg"))
    });
    let has_host_tun_iface = overview.interfaces.iter().any(|iface| {
        iface.is_up && (iface.kind == InterfaceKind::Vpn || iface.name.starts_with("tun"))
    });
    let tunnel_active_passed =
        has_active_wg_profile || tor.enabled || has_host_wg_iface || has_host_tun_iface;

    let active_tunnel_kind = if has_active_wg_profile || has_host_wg_iface {
        ActiveTunnelKind::Wireguard
    } else if tor.enabled {
        ActiveTunnelKind::Tor
    } else if has_host_tun_iface {
        ActiveTunnelKind::Wireguard
    } else {
        ActiveTunnelKind::None
    };

    let ipv6_leak_severity = if ipv6_leak_passed {
        RiskLevel::Safe
    } else if tunnel_active_passed {
        RiskLevel::Danger
    } else {
        RiskLevel::Suspicious
    };
    let ipv6_leak_check = LeakAuditCheck {
        id: "ipv6_leak".to_string(),
        passed: ipv6_leak_passed,
        severity: ipv6_leak_severity,
        summary: if ipv6_leak_passed {
            if leak_protection.block_ipv6_leaks {
                "Non-loopback IPv6 leak blocking is enabled".to_string()
            } else {
                "No global routable IPv6 addresses detected on active interfaces".to_string()
            }
        } else {
            format!(
                "Global IPv6 address(es) active without IPv6 leak block ({})",
                exposed_global_ipv6.len()
            )
        },
        detail: if ipv6_leak_passed {
            "Outbound IPv6 traffic cannot leak outside an IPv4-only VPN/Tor tunnel.".to_string()
        } else {
            format!(
                "Detected global IPv6 address(es): {}. Enable IPv6 leak blocking to prevent tunnel bypass.",
                exposed_global_ipv6.join(", ")
            )
        },
    };

    let tunnel_active_check = LeakAuditCheck {
        id: "tunnel_active".to_string(),
        passed: tunnel_active_passed,
        severity: if tunnel_active_passed {
            RiskLevel::Safe
        } else {
            RiskLevel::Suspicious
        },
        summary: if tunnel_active_passed {
            format!("Encrypted tunnel active ({:?})", active_tunnel_kind)
        } else {
            "No WireGuard, Tor, or host VPN tunnel is active".to_string()
        },
        detail: if has_active_wg_profile {
            "A managed WireGuard profile is marked active.".to_string()
        } else if tor.enabled {
            format!("Tor routing is enabled on SOCKS5 port {}.", tor.socks_port)
        } else if has_host_wg_iface || has_host_tun_iface {
            "Detected an active host VPN tunnel interface (wg*/tun*).".to_string()
        } else {
            "Import and activate a WireGuard profile or enable Tor routing to mask your origin IP."
                .to_string()
        },
    };

    // Check 5: Strict tunnel kill-switch (15 pts)
    let strict_ks_passed = leak_protection.strict_tunnel_kill_switch;
    let strict_ks_check = LeakAuditCheck {
        id: "strict_kill_switch".to_string(),
        passed: strict_ks_passed,
        severity: if strict_ks_passed {
            RiskLevel::Safe
        } else {
            RiskLevel::Suspicious
        },
        summary: if strict_ks_passed {
            "Strict tunnel kill-switch is armed".to_string()
        } else {
            "Strict tunnel kill-switch is disabled".to_string()
        },
        detail: if strict_ks_passed {
            "Outbound traffic is restricted to loopback, tunnel interfaces, and the active tunnel endpoint."
                .to_string()
        } else {
            "If a VPN or Tor tunnel drops unexpectedly, traffic could fall back to your regular gateway."
                .to_string()
        },
    };

    // Check 6: Tor SOCKS5 reachability (10 pts)
    let tor_socks_passed = !tor.enabled || runtime.tor_socks_reachable;
    let tor_socks_check = LeakAuditCheck {
        id: "tor_socks".to_string(),
        passed: tor_socks_passed,
        severity: if tor_socks_passed {
            RiskLevel::Safe
        } else {
            RiskLevel::Danger
        },
        summary: if !tor.enabled {
            "Tor SOCKS5 check skipped (Tor disabled)".to_string()
        } else if runtime.tor_socks_reachable {
            format!("Local Tor SOCKS5 daemon reachable on 127.0.0.1:{}", tor.socks_port)
        } else {
            format!("Tor is enabled but 127.0.0.1:{} is unreachable", tor.socks_port)
        },
        detail: if !tor.enabled {
            "Enable Tor routing when you want onion-routed app or system anonymity.".to_string()
        } else if runtime.tor_socks_reachable {
            "TCP connectivity probe to the configured local Tor SOCKS5 port succeeded.".to_string()
        } else {
            "Start the system Tor service or verify the configured SOCKS5 port.".to_string()
        },
    };

    let mut score: u8 = 0;
    if dns_encryption_passed {
        score += 25;
    }
    if plain_dns_passed {
        score += 15;
    }
    if ipv6_leak_passed {
        score += 15;
    }
    if tunnel_active_passed {
        score += 20;
    }
    if strict_ks_passed {
        score += 15;
    }
    if tor_socks_passed {
        score += 10;
    }

    let overall_risk = if score >= 80 {
        RiskLevel::Safe
    } else if score >= 45 {
        RiskLevel::Suspicious
    } else {
        RiskLevel::Danger
    };

    let dns_leak_risk = match (dns_encryption_passed, plain_dns_passed) {
        (true, true) => RiskLevel::Safe,
        (true, false) | (false, true) => RiskLevel::Suspicious,
        (false, false) => RiskLevel::Danger,
    };

    let ipv6_leak_risk = if ipv6_leak_passed {
        RiskLevel::Safe
    } else if tunnel_active_passed {
        RiskLevel::Danger
    } else {
        RiskLevel::Suspicious
    };

    LeakAuditReport {
        privacy_score: score,
        overall_risk,
        dns_leak_risk,
        ipv6_leak_risk,
        active_tunnel_kind,
        checks: vec![
            dns_encryption_check,
            plain_dns_check,
            ipv6_leak_check,
            tunnel_active_check,
            strict_ks_check,
            tor_socks_check,
        ],
        audited_at_unix_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DaemonStatus, NetworkInterfaceSummary};
    use serde_json::Value;

    const SAMPLE_WG_CONF: &str = r#"
# Example WireGuard configuration
[Interface]
PrivateKey = c3VwZXItc2VjcmV0LXByaXZhdGUta2V5LW5ldmVyLWxlYWs=
Address = 10.64.0.2/32, fc00:bbbb::2/128
DNS = 10.64.0.1, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=
PresharedKey = cHNrLXNlY3JldC1rZXktMTIzNDU2Nzg5MA==
Endpoint = 198.51.100.42:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;

    fn sample_overview(dns_servers: Vec<&str>, ipv6_addrs: Vec<&str>, with_wg: bool) -> NetworkOverview {
        let mut interfaces = vec![NetworkInterfaceSummary {
            name: "wlan0".to_string(),
            kind: InterfaceKind::Wifi,
            is_up: true,
            is_loopback: false,
            mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
            ipv4_addresses: vec!["192.168.1.42".to_string()],
            ipv6_addresses: ipv6_addrs.into_iter().map(str::to_string).collect(),
            mtu: Some(1500),
            rx_bytes: 1000,
            tx_bytes: 500,
        }];
        if with_wg {
            interfaces.push(NetworkInterfaceSummary {
                name: "wg0".to_string(),
                kind: InterfaceKind::Vpn,
                is_up: true,
                is_loopback: false,
                mac_address: None,
                ipv4_addresses: vec!["10.64.0.2".to_string()],
                ipv6_addresses: vec![],
                mtu: Some(1420),
                rx_bytes: 100,
                tx_bytes: 100,
            });
        }

        NetworkOverview {
            hostname: "workstation".to_string(),
            os_name: "Linux".to_string(),
            os_arch: "x86_64".to_string(),
            online: true,
            default_gateway: Some("192.168.1.1".to_string()),
            primary_interface: Some("wlan0".to_string()),
            dns_servers: dns_servers.into_iter().map(str::to_string).collect(),
            interfaces,
            overall_risk: RiskLevel::Safe,
            risk_reasons: vec!["clean".to_string()],
            daemon_status: DaemonStatus::Standalone,
            collected_at_unix_ms: 1_700_000_000_000,
        }
    }

    fn sample_runtime(dns_proxy_running: bool, tor_socks_reachable: bool) -> PrivacyRuntimeStatus {
        PrivacyRuntimeStatus {
            dns_proxy_running,
            dns_proxy_address: dns_proxy_running.then(|| "127.0.0.1:5354".to_string()),
            upstream_transport: "DoH (TLS)".to_string(),
            dns_cache_entries: 0,
            active_wireguard_profile_id: None,
            wireguard_backend: "linux-wireguard".to_string(),
            wireguard_tool_available: true,
            wireguard_quick_available: false,
            wireguard_command_preview: None,
            tor_socks_reachable,
            tor_backend: "tor-socks5".to_string(),
            enforcement_mode: FirewallEnforcementMode::DryRun,
            elevation_hint: "dry run".to_string(),
        }
    }

    #[test]
    fn resolves_official_upstream_endpoints_and_validates_custom() {
        assert_eq!(
            resolve_upstream_endpoint(DnsProtocol::Doh, DnsProviderPreset::Cloudflare, None),
            "https://1.1.1.1/dns-query"
        );
        assert_eq!(
            resolve_upstream_endpoint(DnsProtocol::Doh, DnsProviderPreset::Quad9, None),
            "https://dns.quad9.net/dns-query"
        );
        assert_eq!(
            resolve_upstream_endpoint(DnsProtocol::Doh, DnsProviderPreset::Mullvad, None),
            "https://dns.mullvad.net/dns-query"
        );
        assert_eq!(
            resolve_upstream_endpoint(DnsProtocol::Doh, DnsProviderPreset::Adguard, None),
            "https://dns.adguard-dns.com/dns-query"
        );
        assert_eq!(
            resolve_upstream_endpoint(DnsProtocol::Dot, DnsProviderPreset::Quad9, None),
            "tls://9.9.9.9:853"
        );
        assert_eq!(
            resolve_upstream_endpoint(
                DnsProtocol::Doh,
                DnsProviderPreset::Custom,
                Some("https://dns.example.org/dns-query")
            ),
            "https://dns.example.org/dns-query"
        );
        assert_eq!(
            resolve_upstream_endpoint(
                DnsProtocol::Dot,
                DnsProviderPreset::Custom,
                Some("1.0.0.1:853")
            ),
            "tls://1.0.0.1:853"
        );
        assert_eq!(
            resolve_upstream_endpoint(
                DnsProtocol::Doh,
                DnsProviderPreset::Custom,
                Some("http://insecure.example")
            ),
            "https://1.1.1.1/dns-query"
        );
    }

    #[test]
    fn blocklist_engine_handles_exact_subdomain_and_allowlist_precedence() {
        let engine = DnsBlocklistEngine::new();
        assert!(engine.total_entries() >= 50);

        let mut settings = DnsFilterSettings::default();

        // Exact & subdomain match on curated ads list
        let exact = engine.evaluate_domain("DoubleClick.NET.", &settings);
        assert!(exact.blocked);
        assert_eq!(exact.domain, "doubleclick.net");
        assert_eq!(exact.category.as_deref(), Some("ads"));
        assert_eq!(exact.reason, "blocklist_ads");

        let sub = engine.evaluate_domain("ad.foo.doubleclick.net", &settings);
        assert!(sub.blocked);
        assert_eq!(sub.category.as_deref(), Some("ads"));

        // Ensure partial suffix without dot boundary does NOT false-match
        let non_sub = engine.evaluate_domain("mydoubleclick.net", &settings);
        assert!(!non_sub.blocked);
        assert_eq!(non_sub.reason, "allowed");

        // Telemetry & malware categories
        let telemetry = engine.evaluate_domain("sub.telemetry.microsoft.com", &settings);
        assert!(telemetry.blocked);
        assert_eq!(telemetry.category.as_deref(), Some("telemetry"));

        let malware = engine.evaluate_domain("c2.botnet.invalid", &settings);
        assert!(malware.blocked);
        assert_eq!(malware.category.as_deref(), Some("malware"));

        // Custom blocklist works on exact & subdomains
        settings.custom_blocked_domains.push("noisy.example.org".to_string());
        let custom_blocked = engine.evaluate_domain("api.noisy.example.org", &settings);
        assert!(custom_blocked.blocked);
        assert_eq!(custom_blocked.category.as_deref(), Some("custom"));
        assert_eq!(custom_blocked.reason, "custom_blocklist");

        // Custom allowlist overrides both curated AND custom blocklists
        settings.custom_allowed_domains.push("doubleclick.net".to_string());
        settings.custom_allowed_domains.push("api.noisy.example.org".to_string());
        let allowed_curated = engine.evaluate_domain("sub.doubleclick.net", &settings);
        assert!(!allowed_curated.blocked);
        assert_eq!(allowed_curated.category, None);
        assert_eq!(allowed_curated.reason, "custom_allowlist");

        let allowed_custom = engine.evaluate_domain("api.noisy.example.org", &settings);
        assert!(!allowed_custom.blocked);
        assert_eq!(allowed_custom.reason, "custom_allowlist");

        // Disabling filter disables curated categories while still respecting custom blocklist
        settings.enabled = false;
        let disabled_curated = engine.evaluate_domain("mixpanel.com", &settings);
        assert!(!disabled_curated.blocked);
        let still_custom_blocked = engine.evaluate_domain("noisy.example.org", &settings);
        assert!(still_custom_blocked.blocked);
    }

    #[test]
    fn parses_dns_wire_query_and_builds_nxdomain_response() {
        let query = build_dns_query_packet(0xBEEF, "ads.doubleclick.net").expect("build query");
        let (tx_id, qname, qend) = parse_dns_query_name(&query).expect("parse query");
        assert_eq!(tx_id, 0xBEEF);
        assert_eq!(qname, "ads.doubleclick.net");
        assert_eq!(qend, query.len());

        let resp = build_dns_nxdomain_response(&query).expect("build nxdomain");
        assert_eq!(resp.len(), query.len());
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xBEEF);
        // QR=1, RD=1 copied
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(resp[2] & 0x01, 0x01);
        // RA=1, RCODE=3 (NXDOMAIN)
        assert_eq!(resp[3] & 0x80, 0x80);
        assert_eq!(resp[3] & 0x0F, 3);
        // QDCOUNT=1, ANCOUNT=0
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        // Question preserved verbatim
        assert_eq!(&resp[12..], &query[12..]);
    }

    #[test]
    fn rejects_malformed_truncated_and_looping_dns_packets() {
        // Truncated header
        assert!(parse_dns_query_name(&[0u8; 8]).is_none());

        // Zero questions
        let zero_qd = [0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dns_query_name(&zero_qd).is_none());

        // Out-of-bounds label length
        let oob_label = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 40, b'a', b'b',
        ];
        assert!(parse_dns_query_name(&oob_label).is_none());

        // Self-referential compression pointer loop at offset 12 -> 0xC0 0x0C
        let loop_pkt = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1,
        ];
        assert!(parse_dns_query_name(&loop_pkt).is_none());

        // Missing QTYPE/QCLASS bytes after root terminator
        let missing_qtype = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'f', b'o', b'o', 0, 0, 1,
        ];
        assert!(parse_dns_query_name(&missing_qtype).is_none());
    }

    #[test]
    fn parses_wireguard_config_and_redacts_secrets_from_summary() {
        let parsed = parse_wireguard_config("Mullvad SE", SAMPLE_WG_CONF, 1_700_000_000_000)
            .expect("parse valid WireGuard config");

        assert_eq!(parsed.summary.name, "Mullvad SE");
        assert_eq!(
            parsed.summary.interface_addresses,
            vec!["10.64.0.2/32", "fc00:bbbb::2/128"]
        );
        assert_eq!(parsed.summary.dns_servers, vec!["10.64.0.1", "1.1.1.1"]);
        assert_eq!(parsed.summary.mtu, Some(1420));
        assert_eq!(parsed.summary.endpoint, "198.51.100.42:51820");
        assert_eq!(parsed.summary.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(parsed.summary.persistent_keepalive, Some(25));
        assert!(parsed.summary.has_preshared_key);
        assert!(!parsed.summary.active);
        assert_eq!(parsed.summary.split_tunnel_mode, SplitTunnelMode::AllTraffic);
        assert!(parsed.summary.peer_public_key_preview.contains('…'));

        // Verify secret key material is NEVER present in serialized summary or Debug output.
        let summary_json = serde_json::to_string(&parsed.summary).expect("serialize summary");
        assert!(!summary_json.contains(&parsed.private_key));
        assert!(!summary_json.contains("c3VwZXItc2VjcmV0"));
        assert!(!summary_json.contains("cHNrLXNlY3JldA"));
        let debug_str = format!("{parsed:?}");
        assert!(!debug_str.contains(&parsed.private_key));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_invalid_wireguard_configs() {
        assert!(parse_wireguard_config("missing-priv", "[Interface]\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=abc\nEndpoint=1.2.3.4:51820", 1).is_err());
        assert!(parse_wireguard_config("missing-addr", "[Interface]\nPrivateKey=abc\n[Peer]\nPublicKey=def\nEndpoint=1.2.3.4:51820", 1).is_err());
        assert!(parse_wireguard_config("missing-endpoint", "[Interface]\nPrivateKey=abc\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=def", 1).is_err());
        assert!(parse_wireguard_config("bad-port", "[Interface]\nPrivateKey=abc\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=def\nEndpoint=1.2.3.4:0", 1).is_err());

        // IPv6 endpoint should be accepted
        let v6_conf = "[Interface]\nPrivateKey=abc\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=def1234567890123\nEndpoint=[2001:db8::1]:51820";
        let parsed = parse_wireguard_config("v6", v6_conf, 10).expect("ipv6 endpoint valid");
        assert_eq!(parsed.summary.endpoint, "[2001:db8::1]:51820");
    }

    #[test]
    fn evaluates_leak_audit_scoring_across_high_and_low_postures() {
        // Hardened posture: 100/100 Safe
        let dns = DnsFilterSettings::default();
        let leak = LeakProtectionConfig {
            strict_tunnel_kill_switch: true,
            block_plain_dns: true,
            block_ipv6_leaks: true,
            webrtc_guard_planned: true,
        };
        let tor = TorConfig::default();
        let mut wg = parse_wireguard_config("WG", SAMPLE_WG_CONF, 1)
            .unwrap()
            .summary;
        wg.active = true;
        let runtime = sample_runtime(true, false);
        let overview = sample_overview(vec!["127.0.0.1"], vec!["fe80::1"], false);

        let report = evaluate_leak_audit(&dns, &leak, &tor, &[wg], &runtime, &overview, 12345);
        assert_eq!(report.privacy_score, 100);
        assert_eq!(report.overall_risk, RiskLevel::Safe);
        assert_eq!(report.dns_leak_risk, RiskLevel::Safe);
        assert_eq!(report.ipv6_leak_risk, RiskLevel::Safe);
        assert_eq!(report.active_tunnel_kind, ActiveTunnelKind::Wireguard);
        assert_eq!(report.checks.len(), 6);
        assert!(report.checks.iter().all(|c| c.passed));

        // Exposed posture: plain DNS, global IPv6, no tunnel, Tor disabled -> 10/100 Danger
        let weak_dns = DnsFilterSettings {
            enabled: false,
            protocol: DnsProtocol::System,
            ..DnsFilterSettings::default()
        };
        let weak_leak = LeakProtectionConfig::default();
        let disabled_tor = TorConfig::default();
        let weak_runtime = sample_runtime(false, false);
        let exposed_overview = sample_overview(vec!["8.8.8.8"], vec!["2001:db8::42"], false);

        let weak_report = evaluate_leak_audit(
            &weak_dns,
            &weak_leak,
            &disabled_tor,
            &[],
            &weak_runtime,
            &exposed_overview,
            12345,
        );
        assert_eq!(weak_report.privacy_score, 10);
        assert_eq!(weak_report.overall_risk, RiskLevel::Danger);
        assert_eq!(weak_report.dns_leak_risk, RiskLevel::Danger);
        assert_eq!(weak_report.ipv6_leak_risk, RiskLevel::Suspicious);
        assert_eq!(weak_report.active_tunnel_kind, ActiveTunnelKind::None);

        // Tor enabled but unreachable + global IPv6 without block -> tor_socks fails, ipv6 Danger
        let unreachable_tor = TorConfig {
            enabled: true,
            ..TorConfig::default()
        };
        let tor_broken = evaluate_leak_audit(
            &weak_dns,
            &weak_leak,
            &unreachable_tor,
            &[],
            &weak_runtime,
            &exposed_overview,
            12345,
        );
        assert_eq!(tor_broken.privacy_score, 20);
        assert_eq!(tor_broken.overall_risk, RiskLevel::Danger);
        assert_eq!(tor_broken.ipv6_leak_risk, RiskLevel::Danger);
        assert_eq!(tor_broken.active_tunnel_kind, ActiveTunnelKind::Tor);
        assert!(
            tor_broken
                .checks
                .iter()
                .any(|c| c.id == "tor_socks" && !c.passed && c.severity == RiskLevel::Danger)
        );
    }

    #[test]
    fn serializes_privacy_contract_with_exact_camel_and_snake_case() {
        assert_eq!(serde_json::to_value(DnsProtocol::Doh).unwrap(), Value::String("doh".into()));
        assert_eq!(serde_json::to_value(DnsProtocol::Dot).unwrap(), Value::String("dot".into()));
        assert_eq!(serde_json::to_value(DnsProtocol::System).unwrap(), Value::String("system".into()));

        assert_eq!(serde_json::to_value(DnsProviderPreset::Cloudflare).unwrap(), Value::String("cloudflare".into()));
        assert_eq!(serde_json::to_value(DnsProviderPreset::Quad9).unwrap(), Value::String("quad9".into()));
        assert_eq!(serde_json::to_value(DnsProviderPreset::Mullvad).unwrap(), Value::String("mullvad".into()));
        assert_eq!(serde_json::to_value(DnsProviderPreset::Adguard).unwrap(), Value::String("adguard".into()));
        assert_eq!(serde_json::to_value(DnsProviderPreset::Custom).unwrap(), Value::String("custom".into()));

        assert_eq!(serde_json::to_value(BlocklistCategory::Ads).unwrap(), Value::String("ads".into()));
        assert_eq!(serde_json::to_value(BlocklistCategory::Trackers).unwrap(), Value::String("trackers".into()));
        assert_eq!(serde_json::to_value(BlocklistCategory::Telemetry).unwrap(), Value::String("telemetry".into()));
        assert_eq!(serde_json::to_value(BlocklistCategory::Malware).unwrap(), Value::String("malware".into()));
        assert_eq!(serde_json::to_value(BlocklistCategory::Phishing).unwrap(), Value::String("phishing".into()));

        assert_eq!(serde_json::to_value(SplitTunnelMode::AllTraffic).unwrap(), Value::String("all_traffic".into()));
        assert_eq!(serde_json::to_value(SplitTunnelMode::ExcludeApps).unwrap(), Value::String("exclude_apps".into()));
        assert_eq!(serde_json::to_value(SplitTunnelMode::IncludeApps).unwrap(), Value::String("include_apps".into()));

        assert_eq!(serde_json::to_value(TorRoutingMode::SelectedApps).unwrap(), Value::String("selected_apps".into()));
        assert_eq!(serde_json::to_value(TorRoutingMode::SystemWide).unwrap(), Value::String("system_wide".into()));

        assert_eq!(serde_json::to_value(ActiveTunnelKind::Wireguard).unwrap(), Value::String("wireguard".into()));
        assert_eq!(serde_json::to_value(ActiveTunnelKind::Tor).unwrap(), Value::String("tor".into()));
        assert_eq!(serde_json::to_value(ActiveTunnelKind::None).unwrap(), Value::String("none".into()));

        let snapshot = PrivacyStateSnapshot {
            dns: DnsFilterSettings::default(),
            blocked_queries_count: 12,
            allowed_queries_count: 34,
            total_blocklist_entries: 60,
            recent_dns_queries: vec![DnsQueryLogEntry {
                domain: "doubleclick.net".to_string(),
                blocked: true,
                category: Some("ads".to_string()),
                reason: "blocklist_ads".to_string(),
                timestamp_unix_ms: 1_700_000_000_000,
            }],
            wireguard_profiles: vec![
                parse_wireguard_config("Test", SAMPLE_WG_CONF, 1_700_000_000_000)
                    .unwrap()
                    .summary,
            ],
            tor: TorConfig::default(),
            leak_protection: LeakProtectionConfig::default(),
            runtime: sample_runtime(true, false),
            privacy_nftables_preview: "add table inet neteye_privacy".to_string(),
            last_leak_audit: None,
            system_dns: None,
            blocklist_feeds: vec![],
        };

        let val = serde_json::to_value(&snapshot).expect("serialize PrivacyStateSnapshot");
        assert_eq!(val["blockedQueriesCount"], 12);
        assert_eq!(val["allowedQueriesCount"], 34);
        assert_eq!(val["totalBlocklistEntries"], 60);
        assert_eq!(val["dns"]["listenPort"], 5354);
        assert_eq!(val["dns"]["enabledCategories"][0], "ads");
        assert_eq!(val["recentDnsQueries"][0]["timestampUnixMs"], 1_700_000_000_000_u64);
        assert_eq!(val["wireguardProfiles"][0]["hasPresharedKey"], true);
        assert_eq!(val["wireguardProfiles"][0]["splitTunnelMode"], "all_traffic");
        assert_eq!(val["tor"]["routingMode"], "selected_apps");
        assert_eq!(val["tor"]["socksPort"], 9050);
        assert_eq!(val["leakProtection"]["webrtcGuardPlanned"], true);
        assert_eq!(val["runtime"]["dnsProxyRunning"], true);
        assert_eq!(val["runtime"]["enforcementMode"], "dry_run");
        assert_eq!(val["privacyNftablesPreview"], "add table inet neteye_privacy");

        let round_trip: PrivacyStateSnapshot =
            serde_json::from_value(val).expect("deserialize PrivacyStateSnapshot");
        assert_eq!(round_trip, snapshot);
    }

    #[test]
    fn parses_dns_a_and_aaaa_answers_with_compression_pointers() {
        let query = build_dns_query_packet(0x4242, "api.github.com").expect("build query");
        let mut resp = query.clone();
        // Mark QR=1, RD=1, RA=1, NOERROR
        resp[2] = 0x81;
        resp[3] = 0x80;
        // ANCOUNT = 2
        resp[6] = 0x00;
        resp[7] = 0x02;

        // Answer 1: pointer to offset 12 (0xC00C), TYPE=A (1), CLASS=IN (1), TTL=60, RDLEN=4
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        resp.extend_from_slice(&[140, 82, 121, 6]);

        // Answer 2: pointer to offset 12 (0xC00C), TYPE=AAAA (28), CLASS=IN (1), TTL=60, RDLEN=16
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0, 16]);
        resp.extend_from_slice(&[
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ]);

        let (domain, ips) = parse_dns_answer_ips(&resp).expect("parse answer IPs");
        assert_eq!(domain, "api.github.com");
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].to_string(), "140.82.121.6");
        assert_eq!(ips[1].to_string(), "2606:4700::1111");
    }

    #[test]
    fn parses_hosts_adguard_and_plain_blocklists_and_matches_imported_domains() {
        let sample = "\
# Comment header
! AdGuard comment
0.0.0.0 ads.imported.example
127.0.0.1 localhost
127.0.0.1 tracker.imported.example # inline comment
||telemetry.imported.example^
plain-malware.imported.example
0.0.0.0 ads.imported.example
";
        let domains = parse_blocklist_text(sample);
        assert_eq!(
            domains,
            vec![
                "ads.imported.example",
                "tracker.imported.example",
                "telemetry.imported.example",
                "plain-malware.imported.example",
            ]
        );

        let mut engine = DnsBlocklistEngine::new();
        let before = engine.total_entries();
        let added = engine.import_domains(domains);
        assert_eq!(added, 4);
        assert_eq!(engine.total_entries(), before + 4);

        let settings = DnsFilterSettings::default();
        let res = engine.evaluate_domain("sub.telemetry.imported.example", &settings);
        assert!(res.blocked);
        assert_eq!(res.category.as_deref(), Some("imported"));
    }
}
