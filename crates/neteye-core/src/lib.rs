pub mod android;
pub mod browser;
pub mod enrichment;
pub mod firewall;
pub mod history;
pub mod inventory;
pub mod ipc;
pub mod models;
pub mod privacy;
pub mod risk;
pub mod rules;
pub mod services_map;
pub mod telemetry;
pub mod threat_intel;
pub mod traffic;

pub use android::{
    AdbDeviceInfo, AndroidActionResult, AndroidAppCategory, AndroidAppPolicy, AndroidPolicyState,
    AndroidRootDiagnostics, AndroidStateSnapshot, AndroidUpstreamExit, AndroidVpnIntentPlan,
    AndroidVpnMode, AndroidVpnTunnelConfig, DEFAULT_ANDROID_DNS_SERVER,
    DEFAULT_ANDROID_TUNNEL_IPV4, DEFAULT_ANDROID_TUNNEL_IPV6, DEFAULT_ANDROID_VPN_MTU,
    HIGH_BACKGROUND_TX_BYTES, NETEYE_ANDROID_PACKAGE, assess_android_app_risk,
    build_android_vpn_plan, default_android_app_catalog, validate_android_package_name,
    validate_dns_server,
};
pub use browser::{
    BROWSER_EXTENSION_VERSION, BUILTIN_TRACKING_PARAM_COUNT, BrowserActionResult,
    BrowserCompanionPolicyState, BrowserCompanionStateSnapshot, BrowserShieldSettings,
    BrowserTelemetryCounters, FIREFOX_EXTENSION_ID, MAX_NATIVE_MESSAGE_BYTES, NATIVE_HOST_NAME,
    NativeHostBrowser, NativeHostTarget, NativeMessagingRequest, NativeMessagingResponse,
    decode_native_message, encode_native_message, generate_chrome_host_manifest,
    generate_firefox_host_manifest, validate_exempt_domain,
};
pub use enrichment::{
    EndpointEnrichment, enrich_endpoint, infer_org_from_domain, infer_org_from_ip,
};
pub use firewall::{
    DEFAULT_EXFILTRATION_THRESHOLD_KBPS, FirewallCapabilities, FirewallEnforcementMode,
    FirewallPolicyState, FirewallStateSnapshot, MAX_PENDING_PROMPTS, MAX_RECENT_EVENTS,
    ManagedFirewallRule, PendingPrompt, ProcessIntegrityRecord, PromptDecision, PromptTrigger,
    QuickActionResult, RuleEnforcementDetail, RuleTargetType, SecurityEvent, SecurityEventKind,
    evaluate_snapshot_for_prompts, prompt_dedup_key, validate_rule_target,
};
pub use history::{
    AppTrafficHistoryRecord, HourlyTrafficBucket, MAX_HISTORY_HOURS, MAX_TRACKED_APPS,
    MS_PER_HOUR, TrafficHistoryEngine, TrafficHistorySnapshot,
};
pub use inventory::{
    ArpNeighbor, DeepNetworkInventory, InterfaceDetailedStats, RouteEntry, WifiDetails,
};
pub use ipc::{
    DEFAULT_UNIX_SOCKET_PATH, DaemonIpcRequest, DaemonIpcResponse, DaemonIpcStatus,
    MAX_IPC_FRAME_BYTES, decode_ipc_line, encode_ipc_line,
};
pub use models::{
    DaemonStatus, InterfaceKind, NetworkInterfaceSummary, NetworkOverview, RiskLevel,
};
pub use privacy::{
    ActiveTunnelKind, BlocklistCategory, BlocklistFeedInfo, DEFAULT_DNS_PROXY_PORT,
    DEFAULT_TOR_SOCKS_PORT, DnsBlocklistEngine, DnsCheckResult, DnsFilterSettings, DnsProtocol,
    DnsProviderPreset, DnsQueryLogEntry, LeakAuditCheck, LeakAuditReport, LeakProtectionConfig,
    MAX_RECENT_DNS_QUERIES, ParsedWireGuardProfile, PrivacyActionResult, PrivacyPolicyState,
    PrivacyRuntimeStatus, PrivacyStateSnapshot, SplitTunnelMode, SystemDnsStatus, TorConfig,
    TorRoutingMode, WireGuardProfileSummary, build_dns_nxdomain_response, build_dns_query_packet,
    build_dns_servfail_response, domain_matches, evaluate_leak_audit, mask_wireguard_key,
    normalize_domain, parse_blocklist_text, parse_dns_answer_ips, parse_dns_query_name,
    parse_wireguard_config, resolve_upstream_endpoint, validate_custom_dns_endpoint,
    validate_dns_domain,
};
pub use risk::{
    ConnectionDirection, ConnectionRiskInput, RiskAssessment, evaluate_connection_risk,
    evaluate_overview_risk,
};
pub use rules::{FirewallRule, RuleAction, RuleEngine, RuleTarget};
pub use services_map::{
    AppUsageGroup, ServiceAppAtlas, ServiceAppConsumer, ServiceCategory, ServiceUsageGroup,
    build_service_app_atlas, classify_service, identify_known_process,
};
pub use telemetry::{
    AuditFirewallSummary, AuditHostSummary, AuditPrivacySummary, AuditTrafficSummary,
    AuditWireGuardTunnelSummary, ConnectionChangeEvent, ConnectionChangeKind,
    InterfaceTelemetryStats, LiveTelemetrySnapshot, MAX_RECENT_CONNECTION_CHANGES,
    MAX_TELEMETRY_HISTORY_POINTS, SECURITY_AUDIT_SCHEMA_VERSION, SecurityAuditReport,
    TelemetryAccumulator, ThroughputPoint, build_security_audit_json,
    build_security_audit_markdown,
};
pub use threat_intel::{
    ThreatCategory, ThreatIntelDb, ThreatMatch, assess_listening_port, assess_live_connection,
    assess_wifi_security, detect_arp_spoofing, is_cleartext_port, is_encrypted_standard_port,
    is_exposed_bind_address, is_local_or_private_ip, is_loopback_ip, service_hint_for_port,
};
pub use traffic::{
    ExternalIpInfo, LatencyProbe, ListeningPort, LiveConnection, LiveTrafficSnapshot,
    NetworkDiagnostics, TrafficDirection, TrafficRiskSummary, TransportProtocol,
};
