export type RiskLevel = "safe" | "suspicious" | "danger";
export type DaemonStatus = "standalone" | "connected" | "disconnected";
export type InterfaceKind =
  | "wifi"
  | "ethernet"
  | "loopback"
  | "vpn"
  | "virtual"
  | "unknown";

export type StandardRiskReason =
  | "offline"
  | "no_dns"
  | "plain_dns"
  | "multiple_active_uplinks"
  | "clean"
  | "blocklisted_ip"
  | "blocklisted_domain"
  | "suspicious_port"
  | "inbound_unknown"
  | "cleartext_protocol"
  | "unverified_process"
  | "unknown_destination"
  | "exposed_listening_port"
  | "local_only_port"
  | "encrypted_known_service"
  | "local_network_peer"
  | "new_outbound"
  | "inbound_connection"
  | "threat_match"
  | "exfiltration_spike"
  | "binary_hash_changed"
  | "arp_spoof"
  | "insecure_wifi"
  | "high_background_upload"
  | "tracker_sdk_package"
  | "unrestricted_background_access"
  | "blocked_by_policy"
  | "routed_via_tunnel";

export interface NetworkInterfaceSummary {
  name: string;
  kind: InterfaceKind;
  isUp: boolean;
  isLoopback: boolean;
  macAddress: string | null;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  mtu: number | null;
  rxBytes: number;
  txBytes: number;
}

export interface NetworkOverview {
  hostname: string;
  osName: string;
  osArch: string;
  online: boolean;
  defaultGateway: string | null;
  primaryInterface: string | null;
  dnsServers: string[];
  interfaces: NetworkInterfaceSummary[];
  overallRisk: RiskLevel;
  riskReasons: string[];
  daemonStatus: DaemonStatus;
  collectedAtUnixMs: number;
}

export interface InterfaceDetailedStats {
  name: string;
  kind: InterfaceKind;
  isUp: boolean;
  isLoopback: boolean;
  macAddress: string | null;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  mtu: number | null;
  speedMbps: number | null;
  rxBytes: number;
  txBytes: number;
  rxPackets: number;
  txPackets: number;
  rxErrors: number;
  txErrors: number;
  rxDropped: number;
  txDropped: number;
}

export interface RouteEntry {
  interface: string;
  destination: string;
  gateway: string;
  netmask: string;
  metric: number;
  isDefault: boolean;
}

export interface ArpNeighbor {
  ipAddress: string;
  macAddress: string;
  interface: string;
  state: string;
  isGateway: boolean;
  duplicateMacWarning: boolean;
}

export interface WifiDetails {
  interface: string;
  ssid: string | null;
  bssid: string | null;
  frequencyMhz: number | null;
  channel: number | null;
  signalDbm: number | null;
  linkQualityPercent: number | null;
  security: string;
  securityRisk: RiskLevel;
}

export interface DeepNetworkInventory {
  interfaces: InterfaceDetailedStats[];
  routes: RouteEntry[];
  arpNeighbors: ArpNeighbor[];
  wifi: WifiDetails | null;
  arpSpoofSuspected: boolean;
  collectedAtUnixMs: number;
}

export type TransportProtocol = "tcp" | "tcp6" | "udp" | "udp6";
export type TrafficDirection = "outbound" | "inbound" | "listening";

export interface LiveConnection {
  id: string;
  protocol: TransportProtocol;
  direction: TrafficDirection;
  state: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  remoteHost: string | null;
  remoteOrg?: string | null;
  remoteCategory?: string | null;
  domainSource?: string | null;
  pid: number | null;
  processName: string | null;
  processPath: string | null;
  processSha256: string | null;
  isEncryptedPort: boolean;
  riskLevel: RiskLevel;
  riskReasons: string[];
  threatCategory: string | null;
  promptRecommended: boolean;
}

export interface ListeningPort {
  protocol: TransportProtocol;
  address: string;
  port: number;
  isExposed: boolean;
  pid: number | null;
  processName: string | null;
  processPath: string | null;
  serviceHint: string | null;
  riskLevel: RiskLevel;
  riskReasons: string[];
}

export interface TrafficRiskSummary {
  totalConnections: number;
  outboundCount: number;
  inboundCount: number;
  listeningCount: number;
  safeCount: number;
  suspiciousCount: number;
  dangerCount: number;
}

export interface LiveTrafficSnapshot {
  connections: LiveConnection[];
  listeningPorts: ListeningPort[];
  summary: TrafficRiskSummary;
  threatDbEntries: number;
  collectedAtUnixMs: number;
}

export interface LatencyProbe {
  target: string;
  label: string;
  reachable: boolean;
  latencyMs: number | null;
  jitterMs: number | null;
  samples: number;
  packetLossPercent: number;
}

export interface ExternalIpInfo {
  publicIp: string;
  provider: string;
}

export interface NetworkDiagnostics {
  probes: LatencyProbe[];
  externalIp: ExternalIpInfo | null;
  externalIpError: string | null;
  dnsServersObserved: string[];
  ranAtUnixMs: number;
}

export type RuleAction = "allow" | "block" | "ask";
export type RuleTargetType = "app" | "domain" | "ip" | "port";

export interface ManagedFirewallRule {
  id: string;
  targetType: RuleTargetType;
  targetValue: string;
  action: RuleAction;
  enabled: boolean;
  note: string | null;
  createdAtUnixMs: number;
}

export interface ProcessIntegrityRecord {
  processName: string;
  executablePath: string;
  trustedSha256: string;
  approvedAtUnixMs: number;
}

export type PromptTrigger =
  | "new_outbound"
  | "inbound_connection"
  | "threat_match"
  | "exfiltration_spike"
  | "binary_hash_changed"
  | "arp_spoof"
  | "insecure_wifi"
  | "high_background_upload"
  | "tracker_sdk_package"
  | "unrestricted_background_access"
  | "blocked_by_policy"
  | "routed_via_tunnel";

export interface PendingPrompt {
  id: string;
  trigger: PromptTrigger;
  riskLevel: RiskLevel;
  processName: string | null;
  pid: number | null;
  processPath: string | null;
  processSha256: string | null;
  expectedSha256: string | null;
  remoteAddress: string;
  remotePort: number;
  remoteHost: string | null;
  direction: TrafficDirection;
  protocol: TransportProtocol;
  estimatedUploadKbps: number | null;
  reasons: string[];
  createdAtUnixMs: number;
}

export type PromptDecision =
  | "allow_once"
  | "allow_always"
  | "block_always"
  | "block_and_kill";

export type SecurityEventKind =
  | "rule_added"
  | "rule_removed"
  | "rule_toggled"
  | "prompt_allowed_once"
  | "prompt_allowed_always"
  | "prompt_blocked"
  | "process_terminated"
  | "kill_switch_enabled"
  | "kill_switch_disabled"
  | "hash_mismatch_detected"
  | "exfiltration_detected"
  | "arp_spoof_alert"
  | "insecure_wifi_alert";

export interface SecurityEvent {
  id: string;
  kind: SecurityEventKind;
  severity: RiskLevel;
  summary: string;
  detail: string | null;
  timestampUnixMs: number;
}

export type FirewallEnforcementMode = "enforced" | "dry_run" | "unsupported";

export interface FirewallCapabilities {
  backendName: string;
  hasPrivilege: boolean;
  backendToolAvailable: boolean;
  enforcementMode: FirewallEnforcementMode;
  elevationHint: string;
}

export interface RuleEnforcementDetail {
  ruleId: string;
  mechanism: string;
  resolvedTargets: string[];
}

export interface FirewallStateSnapshot {
  killSwitchActive: boolean;
  interactiveModeEnabled: boolean;
  exfiltrationThresholdKbps: number;
  rules: ManagedFirewallRule[];
  enforcementDetails?: RuleEnforcementDetail[];
  trustedProcesses: ProcessIntegrityRecord[];
  pendingPrompts: PendingPrompt[];
  recentEvents: SecurityEvent[];
  capabilities: FirewallCapabilities;
  nftablesPreview: string;
  lastSyncedAtUnixMs: number | null;
}

export interface QuickActionResult {
  success: boolean;
  message: string;
  enforcementMode: FirewallEnforcementMode;
  processKilled: boolean;
  state: FirewallStateSnapshot;
}

// ============================================================================
// Phase 3: Privacy & Anonymity Shield (Encrypted DNS, WireGuard, Tor & Leaks)
// ============================================================================

export type DnsProtocol = "doh" | "dot" | "system";
export type DnsProviderPreset =
  | "cloudflare"
  | "quad9"
  | "mullvad"
  | "adguard"
  | "custom";
export type BlocklistCategory =
  | "ads"
  | "trackers"
  | "telemetry"
  | "malware"
  | "phishing";

export interface DnsFilterSettings {
  enabled: boolean;
  protocol: DnsProtocol;
  provider: DnsProviderPreset;
  customEndpoint: string | null;
  listenPort: number;
  enabledCategories: BlocklistCategory[];
  customBlockedDomains: string[];
  customAllowedDomains: string[];
}

export interface DnsQueryLogEntry {
  domain: string;
  blocked: boolean;
  category: string | null;
  reason: string;
  timestampUnixMs: number;
}

export interface DnsCheckResult {
  domain: string;
  blocked: boolean;
  category: string | null;
  reason: string;
  upstreamEndpoint: string;
  protocol: DnsProtocol;
}

export type SplitTunnelMode = "all_traffic" | "exclude_apps" | "include_apps";

export interface WireGuardProfileSummary {
  id: string;
  name: string;
  interfaceAddresses: string[];
  dnsServers: string[];
  mtu: number | null;
  endpoint: string;
  peerPublicKeyPreview: string;
  allowedIps: string[];
  persistentKeepalive: number | null;
  hasPresharedKey: boolean;
  active: boolean;
  splitTunnelMode: SplitTunnelMode;
  splitTunnelApps: string[];
  importedAtUnixMs: number;
}

export type TorRoutingMode = "selected_apps" | "system_wide";

export interface TorConfig {
  enabled: boolean;
  routingMode: TorRoutingMode;
  socksPort: number;
  exitCountry: string | null;
  useBridges: boolean;
  routedApps: string[];
}

export interface LeakProtectionConfig {
  strictTunnelKillSwitch: boolean;
  blockPlainDns: boolean;
  blockIpv6Leaks: boolean;
  webrtcGuardPlanned: boolean;
}

export interface PrivacyRuntimeStatus {
  dnsProxyRunning: boolean;
  dnsProxyAddress: string | null;
  upstreamTransport?: string;
  dnsCacheEntries?: number;
  activeWireguardProfileId: string | null;
  wireguardBackend: string;
  wireguardToolAvailable: boolean;
  wireguardQuickAvailable?: boolean;
  wireguardCommandPreview?: string | null;
  torSocksReachable: boolean;
  torBackend: string;
  enforcementMode: FirewallEnforcementMode;
  elevationHint: string;
}

export interface LeakAuditCheck {
  id: string;
  passed: boolean;
  severity: RiskLevel;
  summary: string;
  detail: string;
}

export type ActiveTunnelKind = "wireguard" | "tor" | "none";

export interface LeakAuditReport {
  privacyScore: number;
  overallRisk: RiskLevel;
  dnsLeakRisk: RiskLevel;
  ipv6LeakRisk: RiskLevel;
  activeTunnelKind: ActiveTunnelKind;
  checks: LeakAuditCheck[];
  auditedAtUnixMs: number;
}

export interface SystemDnsStatus {
  backend: string;
  activeInterface: string | null;
  redirectedToNeteye: boolean;
  currentDnsServers: string[];
  backupDnsServers: string[];
  backupPresent: boolean;
  enforcementMode: FirewallEnforcementMode;
  commandPreview: string;
  hint: string;
}

export interface BlocklistFeedInfo {
  id: string;
  name: string;
  category: string;
  license: string;
  sourceUrl: string;
  description: string;
  cached: boolean;
  domainCount: number;
  sha256Preview: string | null;
  updatedAtUnixMs: number | null;
}

export interface PrivacyStateSnapshot {
  dns: DnsFilterSettings;
  blockedQueriesCount: number;
  allowedQueriesCount: number;
  totalBlocklistEntries: number;
  recentDnsQueries: DnsQueryLogEntry[];
  wireguardProfiles: WireGuardProfileSummary[];
  tor: TorConfig;
  leakProtection: LeakProtectionConfig;
  runtime: PrivacyRuntimeStatus;
  privacyNftablesPreview: string;
  lastLeakAudit: LeakAuditReport | null;
  systemDns?: SystemDnsStatus | null;
  blocklistFeeds?: BlocklistFeedInfo[];
}

export interface PrivacyActionResult {
  success: boolean;
  message: string;
  enforcementMode: FirewallEnforcementMode;
  state: PrivacyStateSnapshot;
}

// ============================================================================
// Phase 4: Android APK & Mobile Shield (Rootless VpnService & ADB Bridge)
// ============================================================================

export type AndroidVpnMode = "rootless_vpn" | "root_assisted";
export type AndroidUpstreamExit = "direct_filtered" | "wireguard" | "tor";
export type AndroidAppCategory = "user" | "system";

export interface AndroidAppPolicy {
  packageName: string;
  appName: string;
  uid: number;
  category: AndroidAppCategory;
  hasInternetPermission: boolean;
  allowWifi: boolean;
  allowCellular: boolean;
  allowBackground: boolean;
  routeViaExit: AndroidUpstreamExit;
  blocked: boolean;
  riskLevel: RiskLevel;
  riskReasons: string[];
  lastSeenRxBytes: number;
  lastSeenTxBytes: number;
}

export interface AndroidVpnTunnelConfig {
  enabled: boolean;
  mode: AndroidVpnMode;
  upstreamExit: AndroidUpstreamExit;
  localTunnelIpv4: string;
  localTunnelIpv6: string;
  dnsServer: string;
  blockAdsTrackers: boolean;
  blockBackgroundByDefault: boolean;
  strictLockdown: boolean;
  notifyNewAppConnections: boolean;
  rootDiagnosticsEnabled: boolean;
}

export interface AndroidVpnIntentPlan {
  tunnelIpv4: string;
  tunnelIpv6: string;
  mtu: number;
  dnsServers: string[];
  upstreamExit: AndroidUpstreamExit;
  strictLockdown: boolean;
  blockAdsTrackers: boolean;
  blockedPackages: string[];
  allowedPackages: string[];
  disallowedFromVpnPackages: string[];
  blockedCount: number;
}

export interface AndroidRootDiagnostics {
  rootDetected: boolean;
  suBinaryPath: string | null;
  rootModeConsented: boolean;
  selinuxMode: string | null;
  kernelVersion: string | null;
  iptablesAvailable: boolean;
  nftAvailable: boolean;
  socketCount: number | null;
  notes: string[];
}

export interface AdbDeviceInfo {
  serial: string;
  state: string;
  model: string | null;
  device: string | null;
  transportId: string | null;
}

export interface AndroidStateSnapshot {
  runtimePlatform: string;
  isRunningOnAndroid: boolean;
  adbAvailable: boolean;
  adbDevices: AdbDeviceInfo[];
  vpnConfig: AndroidVpnTunnelConfig;
  apps: AndroidAppPolicy[];
  vpnIntentPlan: AndroidVpnIntentPlan;
  vpnPlanJsonPreview: string;
  rootDiagnostics: AndroidRootDiagnostics;
  blockedAppsCount: number;
  totalAppsCount: number;
  lastUpdatedUnixMs: number;
}

export interface AndroidActionResult {
  success: boolean;
  message: string;
  state: AndroidStateSnapshot;
}

// ============================================================================
// Phase 5: Browser Companion Shield (Chrome/Firefox MV3 & Native Messaging)
// ============================================================================

export type NativeHostBrowser = "chrome" | "chromium" | "firefox";

export interface BrowserShieldSettings {
  webrtcLeakBlock: boolean;
  fingerprintHardening: boolean;
  canvasNoise: boolean;
  webglMasking: boolean;
  audioNoise: boolean;
  trackingParamStripping: boolean;
  globalPrivacyControl: boolean;
  syncWithDesktopKillSwitch: boolean;
  exemptDomains: string[];
}

export interface BrowserTelemetryCounters {
  trackingParamsStripped: number;
  fingerprintAttemptsMitigated: number;
  webrtcLeaksBlocked: number;
  blockedTrackersCount: number;
  activeProtectedTabs: number;
}

export interface NativeHostTarget {
  browser: NativeHostBrowser;
  manifestPath: string;
  installed: boolean;
}

export interface BrowserCompanionStateSnapshot {
  nativeHostName: string;
  extensionVersion: string;
  firefoxExtensionId: string;
  companionConnected: boolean;
  lastHeartbeatUnixMs: number | null;
  settings: BrowserShieldSettings;
  telemetry: BrowserTelemetryCounters;
  nativeHostTargets: NativeHostTarget[];
  chromeHostManifestJson: string;
  firefoxHostManifestJson: string;
  strippedParamsCount: number;
}

export interface BrowserActionResult {
  success: boolean;
  message: string;
  state: BrowserCompanionStateSnapshot;
}

// ============================================================================
// Service -> Apps & App -> Services Atlas
// ============================================================================

export type ServiceCategory =
  | "web"
  | "dns"
  | "remote"
  | "local_network"
  | "vpn_privacy"
  | "database"
  | "mail"
  | "system"
  | "danger"
  | "custom";

export interface ServiceAppConsumer {
  processName: string;
  knownAppKey: string | null;
  pids: number[];
  processPath: string | null;
  processSha256: string | null;
  connectionCount: number;
  outboundCount: number;
  inboundCount: number;
  listeningCount: number;
  remoteAddresses: string[];
  isBlockedByRule: boolean;
  riskLevel: RiskLevel;
}

export interface ServiceUsageGroup {
  id: string;
  serviceKey: string;
  serviceName: string;
  port: number;
  protocols: TransportProtocol[];
  category: ServiceCategory;
  isEncrypted: boolean;
  riskLevel: RiskLevel;
  riskReasons: string[];
  totalConnections: number;
  outboundCount: number;
  inboundCount: number;
  listeningCount: number;
  apps: ServiceAppConsumer[];
}

export interface AppUsageGroup {
  processName: string;
  knownAppKey: string | null;
  isSystemProcess: boolean;
  pids: number[];
  processPath: string | null;
  processSha256: string | null;
  totalConnections: number;
  outboundCount: number;
  inboundCount: number;
  listeningPorts: number[];
  servicesUsed: string[];
  serviceKeys: string[];
  remoteAddresses: string[];
  isBlockedByRule: boolean;
  riskLevel: RiskLevel;
  riskReasons: string[];
}

export interface ServiceAppAtlas {
  services: ServiceUsageGroup[];
  apps: AppUsageGroup[];
  totalServices: number;
  totalApps: number;
  totalConnections: number;
  collectedAtUnixMs: number;
}

// ============================================================================
// Live Throughput Telemetry & HWiNFO Sensor Statistics
// ============================================================================

export interface ThroughputPoint {
  timestampUnixMs: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  activeConnections: number;
  dangerConnections: number;
}

export interface InterfaceTelemetryStats {
  name: string;
  kind: InterfaceKind;
  isUp: boolean;
  currentRxBps: number;
  minRxBps: number;
  avgRxBps: number;
  peakRxBps: number;
  currentTxBps: number;
  minTxBps: number;
  avgTxBps: number;
  peakTxBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  sampleCount: number;
}

export type ConnectionChangeKind = "opened" | "closed" | "new_process";

export interface ConnectionChangeEvent {
  kind: ConnectionChangeKind;
  connectionId: string;
  processName: string | null;
  remoteAddress: string;
  remotePort: number;
  riskLevel: RiskLevel;
  timestampUnixMs: number;
}

export interface LiveTelemetrySnapshot {
  currentRxBps: number;
  currentTxBps: number;
  peakRxBps: number;
  peakTxBps: number;
  avgRxBps: number;
  avgTxBps: number;
  sessionRxBytes: number;
  sessionTxBytes: number;
  history: ThroughputPoint[];
  interfaces: InterfaceTelemetryStats[];
  recentChanges: ConnectionChangeEvent[];
  newConnectionIds: string[];
  sampledAtUnixMs: number;
}

export interface DaemonIpcStatus {
  connected: boolean;
  version: string;
  pid: number | null;
  isPrivileged: boolean;
  enforcementMode: FirewallEnforcementMode;
  socketPath: string;
  uptimeSecs: number;
  killSwitchActive: boolean;
  dnsProxyRunning: boolean;
  dnsProxyAddress: string | null;
  hint: string;
}

export interface DesktopPreferences {
  minimizeToTray: boolean;
  traySupported: boolean;
}

export interface HourlyTrafficBucket {
  hourStartUnixMs: number;
  rxBytes: number;
  txBytes: number;
  peakConnections: number;
  dangerEvents: number;
}

export interface AppTrafficHistoryRecord {
  processName: string;
  estimatedRxBytes: number;
  estimatedTxBytes: number;
  connectionSamples: number;
  uniqueEndpoints: number;
  firstSeenUnixMs: number;
  lastSeenUnixMs: number;
  highestRisk: RiskLevel;
}

export interface TrafficHistorySnapshot {
  totalRxBytes24h: number;
  totalTxBytes24h: number;
  totalRxBytes7d: number;
  totalTxBytes7d: number;
  totalRxBytes30d: number;
  totalTxBytes30d: number;
  hourlyBuckets: HourlyTrafficBucket[];
  topApps: AppTrafficHistoryRecord[];
  recordedBucketsCount: number;
  storageEnabled: boolean;
  updatedAtUnixMs: number;
}
