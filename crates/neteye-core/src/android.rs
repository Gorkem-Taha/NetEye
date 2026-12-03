use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::models::RiskLevel;

/// NetEye's own Android application package identifier, always excluded from VPN loops.
pub const NETEYE_ANDROID_PACKAGE: &str = "com.owog.neteye";

/// Default local tunnel IPv4 address for the rootless Android `VpnService` interface.
pub const DEFAULT_ANDROID_TUNNEL_IPV4: &str = "10.89.0.2/32";

/// Default local tunnel IPv6 address for the rootless Android `VpnService` interface.
pub const DEFAULT_ANDROID_TUNNEL_IPV6: &str = "fd89::2/128";

/// Default upstream DNS server configured for the Android VPN tunnel.
pub const DEFAULT_ANDROID_DNS_SERVER: &str = "9.9.9.9";

/// Default MTU applied to the local Android TUN interface.
pub const DEFAULT_ANDROID_VPN_MTU: u32 = 1400;

/// Threshold (in bytes) above which background TX traffic is flagged as high upload risk.
pub const HIGH_BACKGROUND_TX_BYTES: u64 = 5_000_000;

/// Known ad/tracker/telemetry package markers used for Android app risk scoring.
const TRACKER_PACKAGE_MARKERS: &[&str] = &[
    "adservice",
    "adsdk",
    "doubleclick",
    "tracker",
    "telemetry",
    "analytics",
    "musically",
    "tiktok",
    "appsflyer",
    "adjust.sdk",
    "facebook.katana",
    "facebook.services",
    "facebook.appmanager",
];

/// Operating mode for the NetEye Android firewall/VPN engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidVpnMode {
    #[default]
    RootlessVpn,
    RootAssisted,
}

/// Upstream exit route applied to Android tunnel traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidUpstreamExit {
    #[default]
    DirectFiltered,
    Wireguard,
    Tor,
}

/// Ownership category of an installed Android package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AndroidAppCategory {
    #[default]
    User,
    System,
}

/// Per-application firewall, routing, and telemetry policy for Android.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAppPolicy {
    pub package_name: String,
    pub app_name: String,
    pub uid: u32,
    pub category: AndroidAppCategory,
    pub has_internet_permission: bool,
    pub allow_wifi: bool,
    pub allow_cellular: bool,
    pub allow_background: bool,
    pub route_via_exit: AndroidUpstreamExit,
    pub blocked: bool,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub last_seen_rx_bytes: u64,
    pub last_seen_tx_bytes: u64,
}

/// Configuration for the local Android `VpnService` tunnel and enforcement toggles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidVpnTunnelConfig {
    pub enabled: bool,
    pub mode: AndroidVpnMode,
    pub upstream_exit: AndroidUpstreamExit,
    pub local_tunnel_ipv4: String,
    pub local_tunnel_ipv6: String,
    pub dns_server: String,
    pub block_ads_trackers: bool,
    pub block_background_by_default: bool,
    pub strict_lockdown: bool,
    pub notify_new_app_connections: bool,
    pub root_diagnostics_enabled: bool,
}

impl Default for AndroidVpnTunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AndroidVpnMode::RootlessVpn,
            upstream_exit: AndroidUpstreamExit::DirectFiltered,
            local_tunnel_ipv4: DEFAULT_ANDROID_TUNNEL_IPV4.to_string(),
            local_tunnel_ipv6: DEFAULT_ANDROID_TUNNEL_IPV6.to_string(),
            dns_server: DEFAULT_ANDROID_DNS_SERVER.to_string(),
            block_ads_trackers: true,
            block_background_by_default: true,
            strict_lockdown: false,
            notify_new_app_connections: true,
            root_diagnostics_enabled: false,
        }
    }
}

/// Deterministic `VpnService.Builder` execution plan shared between Rust core and Android Kotlin bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidVpnIntentPlan {
    pub tunnel_ipv4: String,
    pub tunnel_ipv6: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub upstream_exit: AndroidUpstreamExit,
    pub strict_lockdown: bool,
    pub block_ads_trackers: bool,
    pub blocked_packages: Vec<String>,
    pub allowed_packages: Vec<String>,
    pub disallowed_from_vpn_packages: Vec<String>,
    pub blocked_count: usize,
}

/// Opt-in root capability and kernel diagnostics snapshot for Android devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidRootDiagnostics {
    pub root_detected: bool,
    pub su_binary_path: Option<String>,
    pub root_mode_consented: bool,
    pub selinux_mode: Option<String>,
    pub kernel_version: Option<String>,
    pub iptables_available: bool,
    pub nft_available: bool,
    pub socket_count: Option<usize>,
    pub notes: Vec<String>,
}

/// Summary of an attached Android device discovered via `adb devices -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbDeviceInfo {
    pub serial: String,
    pub state: String,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
}

/// Complete Android Shield & APK policy snapshot returned to UI and daemon CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidStateSnapshot {
    pub runtime_platform: String,
    pub is_running_on_android: bool,
    pub adb_available: bool,
    pub adb_devices: Vec<AdbDeviceInfo>,
    pub vpn_config: AndroidVpnTunnelConfig,
    pub apps: Vec<AndroidAppPolicy>,
    pub vpn_intent_plan: AndroidVpnIntentPlan,
    pub vpn_plan_json_preview: String,
    pub root_diagnostics: AndroidRootDiagnostics,
    pub blocked_apps_count: usize,
    pub total_apps_count: usize,
    pub last_updated_unix_ms: u64,
}

/// Result returned by Android Shield mutation and probe commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidActionResult {
    pub success: bool,
    pub message: String,
    pub state: AndroidStateSnapshot,
}

/// Persisted Android Shield policy state stored on disk across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPolicyState {
    pub vpn_config: AndroidVpnTunnelConfig,
    pub apps: Vec<AndroidAppPolicy>,
    pub root_mode_consented: bool,
}

impl Default for AndroidPolicyState {
    fn default() -> Self {
        Self {
            vpn_config: AndroidVpnTunnelConfig::default(),
            apps: default_android_app_catalog(),
            root_mode_consented: false,
        }
    }
}

/// Validates and normalizes an Android/Java package name (e.g. `com.example.app`).
///
/// Requires at least two dot-separated segments, lowercase ASCII letters/digits/underscores,
/// each segment starting with a letter, and rejects whitespace or injection characters.
pub fn validate_android_package_name(pkg: &str) -> Result<String, String> {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return Err("Android package name cannot be empty.".to_string());
    }
    if trimmed.len() > 255 {
        return Err("Android package name exceeds 255 characters.".to_string());
    }
    if trimmed.contains(char::is_whitespace) || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "Android package name '{pkg}' contains invalid whitespace or control characters."
        ));
    }

    let normalized = trimmed.to_ascii_lowercase();
    if !normalized.contains('.') {
        return Err(format!(
            "Android package name '{pkg}' must contain at least one '.' segment separator."
        ));
    }

    let segments: Vec<&str> = normalized.split('.').collect();
    if segments.len() < 2 {
        return Err(format!(
            "Android package name '{pkg}' must contain at least two segments."
        ));
    }

    for segment in segments {
        let bytes = segment.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err(format!(
                "Android package name '{pkg}' contains an empty segment."
            ));
        };
        if !first.is_ascii_lowercase() {
            return Err(format!(
                "Each segment in Android package name '{pkg}' must start with an ASCII letter."
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(format!(
                "Android package name '{pkg}' contains disallowed characters."
            ));
        }
    }

    Ok(normalized)
}

/// Validates an Android VPN DNS server entry as either a literal IPv4/IPv6 address or an `https://` DoH URL.
pub fn validate_dns_server(dns: &str) -> Result<String, String> {
    let trimmed = dns.trim();
    if trimmed.is_empty() {
        return Err("DNS server cannot be empty.".to_string());
    }
    if trimmed.len() > 256
        || trimmed.contains(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err("DNS server contains invalid characters or exceeds 256 characters.".to_string());
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host_part = rest.split('/').next().unwrap_or("");
        if host_part.is_empty()
            || !host_part.bytes().any(|b| b.is_ascii_alphanumeric())
            || !host_part.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
            })
        {
            return Err(format!("DoH DNS server URL '{dns}' has an invalid host."));
        }
        return Ok(trimmed.to_string());
    }

    Err(format!(
        "DNS server '{dns}' must be a valid IP address (e.g. 9.9.9.9) or an https:// DoH URL."
    ))
}

fn is_tracker_sdk_package(package_name: &str) -> bool {
    let lower = package_name.to_ascii_lowercase();
    TRACKER_PACKAGE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Evaluates the security risk level and human/machine-readable reasons for an Android app policy.
pub fn assess_android_app_risk(app: &AndroidAppPolicy) -> (RiskLevel, Vec<String>) {
    if app.blocked {
        return (RiskLevel::Safe, vec!["blocked_by_policy".to_string()]);
    }

    if !app.has_internet_permission {
        return (RiskLevel::Safe, vec!["clean".to_string()]);
    }

    if !app.allow_wifi && !app.allow_cellular {
        return (RiskLevel::Safe, vec!["blocked_by_policy".to_string()]);
    }

    let mut danger_reasons = Vec::new();
    if app.last_seen_tx_bytes > HIGH_BACKGROUND_TX_BYTES && app.allow_background {
        danger_reasons.push("high_background_upload".to_string());
    }
    if is_tracker_sdk_package(&app.package_name) {
        danger_reasons.push("tracker_sdk_package".to_string());
    }
    if !danger_reasons.is_empty() {
        return (RiskLevel::Danger, danger_reasons);
    }

    if app.category == AndroidAppCategory::User
        && app.has_internet_permission
        && app.allow_background
        && !app.blocked
        && app.route_via_exit == AndroidUpstreamExit::DirectFiltered
    {
        return (
            RiskLevel::Suspicious,
            vec!["unrestricted_background_access".to_string()],
        );
    }

    if app.route_via_exit != AndroidUpstreamExit::DirectFiltered {
        return (RiskLevel::Safe, vec!["routed_via_tunnel".to_string()]);
    }

    (RiskLevel::Safe, vec!["clean".to_string()])
}

/// Compiles the current Android tunnel configuration and per-app policies into a deterministic
/// `VpnService.Builder` intent plan.
///
/// Always places NetEye's own package (`com.owog.neteye`) in `disallowed_from_vpn_packages`
/// to prevent VPN routing loops.
pub fn build_android_vpn_plan(
    config: &AndroidVpnTunnelConfig,
    apps: &[AndroidAppPolicy],
) -> AndroidVpnIntentPlan {
    let mut blocked_packages = Vec::new();
    let mut allowed_packages = Vec::new();
    let mut disallowed_from_vpn_packages = vec![NETEYE_ANDROID_PACKAGE.to_string()];

    for app in apps {
        let pkg = app.package_name.trim().to_ascii_lowercase();
        if pkg.is_empty() {
            continue;
        }
        if pkg == NETEYE_ANDROID_PACKAGE {
            continue;
        }

        if config.strict_lockdown {
            if app.category == AndroidAppCategory::User || app.blocked {
                blocked_packages.push(pkg);
            }
        } else if app.blocked || (!app.allow_wifi && !app.allow_cellular) {
            blocked_packages.push(pkg);
        } else {
            allowed_packages.push(pkg);
        }
    }

    blocked_packages.sort();
    blocked_packages.dedup();
    allowed_packages.sort();
    allowed_packages.dedup();
    disallowed_from_vpn_packages.sort();
    disallowed_from_vpn_packages.dedup();

    let dns_server = if config.dns_server.trim().is_empty() {
        DEFAULT_ANDROID_DNS_SERVER.to_string()
    } else {
        config.dns_server.trim().to_string()
    };

    let blocked_count = blocked_packages.len();

    AndroidVpnIntentPlan {
        tunnel_ipv4: config.local_tunnel_ipv4.clone(),
        tunnel_ipv6: config.local_tunnel_ipv6.clone(),
        mtu: DEFAULT_ANDROID_VPN_MTU,
        dns_servers: vec![dns_server],
        upstream_exit: config.upstream_exit,
        strict_lockdown: config.strict_lockdown,
        block_ads_trackers: config.block_ads_trackers,
        blocked_packages,
        allowed_packages,
        disallowed_from_vpn_packages,
        blocked_count,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_catalog_app(
    package_name: &str,
    app_name: &str,
    uid: u32,
    category: AndroidAppCategory,
    has_internet_permission: bool,
    allow_wifi: bool,
    allow_cellular: bool,
    allow_background: bool,
    route_via_exit: AndroidUpstreamExit,
    blocked: bool,
    last_seen_rx_bytes: u64,
    last_seen_tx_bytes: u64,
) -> AndroidAppPolicy {
    let mut app = AndroidAppPolicy {
        package_name: package_name.to_string(),
        app_name: app_name.to_string(),
        uid,
        category,
        has_internet_permission,
        allow_wifi,
        allow_cellular,
        allow_background,
        route_via_exit,
        blocked,
        risk_level: RiskLevel::Safe,
        risk_reasons: Vec::new(),
        last_seen_rx_bytes,
        last_seen_tx_bytes,
    };
    let (risk_level, risk_reasons) = assess_android_app_risk(&app);
    app.risk_level = risk_level;
    app.risk_reasons = risk_reasons;
    app
}

/// Returns a curated baseline catalog of representative Android applications for desktop
/// policy staging and VPN intent preview before syncing to an Android APK.
pub fn default_android_app_catalog() -> Vec<AndroidAppPolicy> {
    vec![
        make_catalog_app(
            NETEYE_ANDROID_PACKAGE,
            "NetEye Shield",
            10099,
            AndroidAppCategory::System,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            196_608,
            65_536,
        ),
        make_catalog_app(
            "org.mozilla.firefox",
            "Firefox",
            10201,
            AndroidAppCategory::User,
            true,
            true,
            true,
            false,
            AndroidUpstreamExit::Wireguard,
            false,
            42_500_000,
            3_200_000,
        ),
        make_catalog_app(
            "com.whatsapp",
            "WhatsApp",
            10202,
            AndroidAppCategory::User,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            18_400_000,
            2_150_000,
        ),
        make_catalog_app(
            "com.instagram.android",
            "Instagram",
            10203,
            AndroidAppCategory::User,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            64_200_000,
            8_450_000,
        ),
        make_catalog_app(
            "com.zhiliaoapp.musically",
            "TikTok",
            10204,
            AndroidAppCategory::User,
            true,
            true,
            false,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            91_000_000,
            11_300_000,
        ),
        make_catalog_app(
            "com.google.android.gms",
            "Google Play Services",
            10012,
            AndroidAppCategory::System,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            9_800_000,
            1_900_000,
        ),
        make_catalog_app(
            "com.android.systemui",
            "Android System UI",
            10001,
            AndroidAppCategory::System,
            false,
            true,
            true,
            false,
            AndroidUpstreamExit::DirectFiltered,
            false,
            0,
            0,
        ),
        make_catalog_app(
            "com.facebook.services",
            "Meta App Services",
            10205,
            AndroidAppCategory::User,
            true,
            false,
            false,
            false,
            AndroidUpstreamExit::DirectFiltered,
            true,
            0,
            0,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn validates_android_package_names() {
        assert_eq!(
            validate_android_package_name("  com.example.my_app2  ").unwrap(),
            "com.example.my_app2"
        );
        assert_eq!(
            validate_android_package_name("Org.Mozilla.Firefox").unwrap(),
            "org.mozilla.firefox"
        );
        assert!(validate_android_package_name("").is_err());
        assert!(validate_android_package_name("singlelabel").is_err());
        assert!(validate_android_package_name("com..double").is_err());
        assert!(validate_android_package_name("com.123bad.app").is_err());
        assert!(validate_android_package_name("com.example;rm -rf /").is_err());
        assert!(validate_android_package_name("com.example.bad app").is_err());
        assert!(validate_android_package_name("com.example.bad-dash").is_err());
    }

    #[test]
    fn validates_dns_servers() {
        assert_eq!(validate_dns_server("9.9.9.9").unwrap(), "9.9.9.9");
        assert_eq!(
            validate_dns_server("2620:fe::fe").unwrap(),
            "2620:fe::fe"
        );
        assert_eq!(
            validate_dns_server("https://dns.quad9.net/dns-query").unwrap(),
            "https://dns.quad9.net/dns-query"
        );
        assert!(validate_dns_server("").is_err());
        assert!(validate_dns_server("http://dns.quad9.net/dns-query").is_err());
        assert!(validate_dns_server("https://").is_err());
        assert!(validate_dns_server("not-an-ip").is_err());
        assert!(validate_dns_server("9.9.9.9; drop").is_err());
    }

    #[test]
    fn assesses_android_app_risk_across_all_levels() {
        let safe_tunnel = make_catalog_app(
            "org.mozilla.firefox",
            "Firefox",
            10201,
            AndroidAppCategory::User,
            true,
            true,
            true,
            false,
            AndroidUpstreamExit::Wireguard,
            false,
            1_000_000,
            200_000,
        );
        assert_eq!(safe_tunnel.risk_level, RiskLevel::Safe);
        assert_eq!(safe_tunnel.risk_reasons, vec!["routed_via_tunnel"]);

        let blocked_tracker = make_catalog_app(
            "com.zhiliaoapp.musically",
            "TikTok",
            10204,
            AndroidAppCategory::User,
            true,
            false,
            false,
            false,
            AndroidUpstreamExit::DirectFiltered,
            true,
            0,
            10_000_000,
        );
        assert_eq!(blocked_tracker.risk_level, RiskLevel::Safe);
        assert_eq!(blocked_tracker.risk_reasons, vec!["blocked_by_policy"]);

        let suspicious = make_catalog_app(
            "com.whatsapp",
            "WhatsApp",
            10202,
            AndroidAppCategory::User,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            5_000_000,
            1_000_000,
        );
        assert_eq!(suspicious.risk_level, RiskLevel::Suspicious);
        assert_eq!(suspicious.risk_reasons, vec!["unrestricted_background_access"]);

        let danger_upload = make_catalog_app(
            "com.instagram.android",
            "Instagram",
            10203,
            AndroidAppCategory::User,
            true,
            true,
            true,
            true,
            AndroidUpstreamExit::DirectFiltered,
            false,
            50_000_000,
            6_000_000,
        );
        assert_eq!(danger_upload.risk_level, RiskLevel::Danger);
        assert_eq!(danger_upload.risk_reasons, vec!["high_background_upload"]);

        let danger_tracker = make_catalog_app(
            "com.acme.tracker.sdk",
            "Tracker SDK",
            10209,
            AndroidAppCategory::User,
            true,
            true,
            true,
            false,
            AndroidUpstreamExit::DirectFiltered,
            false,
            50_000,
            10_000,
        );
        assert_eq!(danger_tracker.risk_level, RiskLevel::Danger);
        assert_eq!(danger_tracker.risk_reasons, vec!["tracker_sdk_package"]);
    }

    #[test]
    fn builds_vpn_plan_with_loop_protection_and_strict_lockdown() {
        let apps = default_android_app_catalog();
        let mut config = AndroidVpnTunnelConfig::default();

        let normal_plan = build_android_vpn_plan(&config, &apps);
        assert_eq!(normal_plan.mtu, 1400);
        assert_eq!(
            normal_plan.disallowed_from_vpn_packages,
            vec![NETEYE_ANDROID_PACKAGE]
        );
        assert!(!normal_plan.blocked_packages.contains(&NETEYE_ANDROID_PACKAGE.to_string()));
        assert!(!normal_plan.allowed_packages.contains(&NETEYE_ANDROID_PACKAGE.to_string()));
        assert!(
            normal_plan
                .blocked_packages
                .contains(&"com.facebook.services".to_string())
        );
        assert!(
            normal_plan
                .allowed_packages
                .contains(&"org.mozilla.firefox".to_string())
        );
        assert_eq!(normal_plan.blocked_count, normal_plan.blocked_packages.len());

        config.strict_lockdown = true;
        let strict_plan = build_android_vpn_plan(&config, &apps);
        assert!(strict_plan.strict_lockdown);
        assert!(strict_plan.allowed_packages.is_empty());
        assert_eq!(
            strict_plan.disallowed_from_vpn_packages,
            vec![NETEYE_ANDROID_PACKAGE]
        );
        assert!(
            strict_plan
                .blocked_packages
                .contains(&"org.mozilla.firefox".to_string())
        );
        assert!(
            strict_plan
                .blocked_packages
                .contains(&"com.whatsapp".to_string())
        );
        assert!(!strict_plan.blocked_packages.contains(&NETEYE_ANDROID_PACKAGE.to_string()));
        assert_eq!(strict_plan.blocked_count, strict_plan.blocked_packages.len());
    }

    #[test]
    fn enforces_exact_camel_case_and_snake_case_serde_contract() {
        assert_eq!(
            serde_json::to_value(AndroidVpnMode::RootlessVpn).unwrap(),
            Value::String("rootless_vpn".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidVpnMode::RootAssisted).unwrap(),
            Value::String("root_assisted".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidUpstreamExit::DirectFiltered).unwrap(),
            Value::String("direct_filtered".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidUpstreamExit::Wireguard).unwrap(),
            Value::String("wireguard".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidUpstreamExit::Tor).unwrap(),
            Value::String("tor".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidAppCategory::User).unwrap(),
            Value::String("user".to_string())
        );
        assert_eq!(
            serde_json::to_value(AndroidAppCategory::System).unwrap(),
            Value::String("system".to_string())
        );

        let config = AndroidVpnTunnelConfig::default();
        let apps = default_android_app_catalog();
        let plan = build_android_vpn_plan(&config, &apps);
        let plan_json = serde_json::to_string_pretty(&plan).unwrap();

        let snapshot = AndroidStateSnapshot {
            runtime_platform: "linux".to_string(),
            is_running_on_android: false,
            adb_available: true,
            adb_devices: vec![AdbDeviceInfo {
                serial: "emulator-5554".to_string(),
                state: "device".to_string(),
                model: Some("Pixel_8".to_string()),
                device: Some("emu64a".to_string()),
                transport_id: Some("1".to_string()),
            }],
            vpn_config: config,
            apps,
            vpn_intent_plan: plan,
            vpn_plan_json_preview: plan_json,
            root_diagnostics: AndroidRootDiagnostics {
                root_detected: false,
                su_binary_path: None,
                root_mode_consented: false,
                selinux_mode: None,
                kernel_version: Some("6.8.0".to_string()),
                iptables_available: false,
                nft_available: true,
                socket_count: None,
                notes: vec!["desktop staging".to_string()],
            },
            blocked_apps_count: 1,
            total_apps_count: 8,
            last_updated_unix_ms: 1_700_000_000_000,
        };

        let val = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(val["runtimePlatform"], "linux");
        assert_eq!(val["isRunningOnAndroid"], false);
        assert_eq!(val["adbAvailable"], true);
        assert_eq!(val["adbDevices"][0]["transportId"], "1");
        assert_eq!(val["vpnConfig"]["mode"], "rootless_vpn");
        assert_eq!(val["vpnConfig"]["upstreamExit"], "direct_filtered");
        assert_eq!(val["vpnConfig"]["localTunnelIpv4"], "10.89.0.2/32");
        assert_eq!(val["vpnConfig"]["localTunnelIpv6"], "fd89::2/128");
        assert_eq!(val["vpnConfig"]["dnsServer"], "9.9.9.9");
        assert_eq!(val["vpnConfig"]["blockAdsTrackers"], true);
        assert_eq!(val["vpnConfig"]["blockBackgroundByDefault"], true);
        assert_eq!(val["vpnConfig"]["strictLockdown"], false);
        assert_eq!(val["vpnConfig"]["notifyNewAppConnections"], true);
        assert_eq!(val["vpnConfig"]["rootDiagnosticsEnabled"], false);
        assert_eq!(val["vpnIntentPlan"]["mtu"], 1400);
        assert_eq!(val["vpnIntentPlan"]["blockedCount"], 1);
        assert_eq!(
            val["vpnIntentPlan"]["disallowedFromVpnPackages"][0],
            NETEYE_ANDROID_PACKAGE
        );
        assert_eq!(val["rootDiagnostics"]["rootModeConsented"], false);
        assert_eq!(val["blockedAppsCount"], 1);
        assert_eq!(val["totalAppsCount"], 8);
        assert_eq!(val["lastUpdatedUnixMs"], 1_700_000_000_000_u64);

        let app0 = &val["apps"][0];
        assert!(app0["packageName"].is_string());
        assert!(app0["appName"].is_string());
        assert!(app0["hasInternetPermission"].is_boolean());
        assert!(app0["allowWifi"].is_boolean());
        assert!(app0["allowCellular"].is_boolean());
        assert!(app0["allowBackground"].is_boolean());
        assert!(app0["routeViaExit"].is_string());
        assert!(app0["riskLevel"].is_string());
        assert!(app0["riskReasons"].is_array());
        assert!(app0["lastSeenRxBytes"].is_number());
        assert!(app0["lastSeenTxBytes"].is_number());

        let round_trip: AndroidStateSnapshot = serde_json::from_value(val).unwrap();
        assert_eq!(round_trip, snapshot);
    }
}
