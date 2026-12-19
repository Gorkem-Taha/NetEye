import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type {
  AndroidActionResult,
  AndroidAppCategory,
  AndroidStateSnapshot,
  BrowserActionResult,
  BrowserCompanionStateSnapshot,
  DaemonIpcStatus,
  DeepNetworkInventory,
  DesktopPreferences,
  DnsCheckResult,
  FirewallStateSnapshot,
  LiveTelemetrySnapshot,
  LiveTrafficSnapshot,
  NativeHostBrowser,
  NetworkDiagnostics,
  NetworkOverview,
  PrivacyActionResult,
  PrivacyStateSnapshot,
  PromptDecision,
  QuickActionResult,
  RiskLevel,
  RuleAction,
  RuleTargetType,
  ServiceAppAtlas,
  SplitTunnelMode,
  TrafficHistorySnapshot,
} from "./types/network";
import type {
  SetAndroidAppPolicyArgs,
  SyncBrowserCompanionTelemetryArgs,
  UpdateAndroidVpnConfigArgs,
  UpdateBrowserShieldSettingsArgs,
  UpdateDnsSettingsArgs,
  UpdateLeakProtectionArgs,
  UpdateTorConfigArgs,
} from "./services/network";

const mockFetchNetworkOverview = vi.fn<() => Promise<NetworkOverview>>();
const mockFetchDeepNetworkInventory =
  vi.fn<() => Promise<DeepNetworkInventory>>();
const mockFetchLiveTrafficSnapshot =
  vi.fn<() => Promise<LiveTrafficSnapshot>>();
const mockFetchServiceAppAtlas = vi.fn<() => Promise<ServiceAppAtlas>>();
const mockRunNetworkDiagnostics =
  vi.fn<(includeExternalIp: boolean) => Promise<NetworkDiagnostics>>();
const mockFetchFirewallState = vi.fn<() => Promise<FirewallStateSnapshot>>();
const mockAddFirewallRule = vi.fn<
  (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note?: string | null,
  ) => Promise<QuickActionResult>
>();
const mockToggleFirewallRule =
  vi.fn<(ruleId: string, enabled: boolean) => Promise<QuickActionResult>>();
const mockRemoveFirewallRule =
  vi.fn<(ruleId: string) => Promise<QuickActionResult>>();
const mockSetKillSwitch = vi.fn<(active: boolean) => Promise<QuickActionResult>>();
const mockSetFirewallSettings = vi.fn<
  (
    interactiveModeEnabled: boolean,
    exfiltrationThresholdKbps: number,
  ) => Promise<FirewallStateSnapshot>
>();
const mockResolveSecurityPrompt = vi.fn<
  (promptId: string, decision: PromptDecision) => Promise<QuickActionResult>
>();
const mockScanAndEvaluatePrompts =
  vi.fn<() => Promise<FirewallStateSnapshot>>();
const mockRemoveTrustedProcess =
  vi.fn<(processName: string) => Promise<FirewallStateSnapshot>>();
const mockTerminateFlaggedProcess =
  vi.fn<(pid: number, processName: string) => Promise<QuickActionResult>>();

// Phase 3 Privacy Shield mocks
const mockFetchPrivacyState = vi.fn<() => Promise<PrivacyStateSnapshot>>();
const mockUpdateDnsSettings =
  vi.fn<(args: UpdateDnsSettingsArgs) => Promise<PrivacyActionResult>>();
const mockSetDnsProxyRunning =
  vi.fn<(running: boolean) => Promise<PrivacyActionResult>>();
const mockAddDnsCustomDomain =
  vi.fn<(domain: string, blocked: boolean) => Promise<PrivacyActionResult>>();
const mockRemoveDnsCustomDomain =
  vi.fn<(domain: string, blocked: boolean) => Promise<PrivacyActionResult>>();
const mockTestDnsDomain = vi.fn<(domain: string) => Promise<DnsCheckResult>>();
const mockImportWireguardProfile =
  vi.fn<(name: string, configText: string) => Promise<PrivacyActionResult>>();
const mockSetWireguardProfileActive =
  vi.fn<(profileId: string, active: boolean) => Promise<PrivacyActionResult>>();
const mockUpdateWireguardSplitTunnel = vi.fn<
  (
    profileId: string,
    mode: SplitTunnelMode,
    apps: string[],
  ) => Promise<PrivacyActionResult>
>();
const mockRemoveWireguardProfile =
  vi.fn<(profileId: string) => Promise<PrivacyActionResult>>();
const mockUpdateTorConfig =
  vi.fn<(args: UpdateTorConfigArgs) => Promise<PrivacyActionResult>>();
const mockUpdateLeakProtection =
  vi.fn<(args: UpdateLeakProtectionArgs) => Promise<PrivacyActionResult>>();
const mockRunPrivacyLeakAudit = vi.fn<() => Promise<PrivacyActionResult>>();

// Phase 4 Android APK & Mobile Shield mocks
const mockFetchAndroidState = vi.fn<() => Promise<AndroidStateSnapshot>>();
const mockUpdateAndroidVpnConfig =
  vi.fn<(args: UpdateAndroidVpnConfigArgs) => Promise<AndroidActionResult>>();
const mockSetAndroidAppPolicy =
  vi.fn<(args: SetAndroidAppPolicyArgs) => Promise<AndroidActionResult>>();
const mockAddAndroidAppEntry = vi.fn<
  (
    packageName: string,
    appName: string,
    category: AndroidAppCategory,
  ) => Promise<AndroidActionResult>
>();
const mockSetAndroidRootConsent =
  vi.fn<(consented: boolean) => Promise<AndroidActionResult>>();
const mockScanAdbDevices = vi.fn<() => Promise<AndroidActionResult>>();

// Phase 5 Browser Companion Shield mocks
const mockFetchBrowserCompanionState =
  vi.fn<() => Promise<BrowserCompanionStateSnapshot>>();
const mockUpdateBrowserShieldSettings =
  vi.fn<(args: UpdateBrowserShieldSettingsArgs) => Promise<BrowserActionResult>>();
const mockAddBrowserExemptDomain =
  vi.fn<(domain: string) => Promise<BrowserActionResult>>();
const mockRemoveBrowserExemptDomain =
  vi.fn<(domain: string) => Promise<BrowserActionResult>>();
const mockSyncBrowserCompanionTelemetry =
  vi.fn<
    (args: SyncBrowserCompanionTelemetryArgs) => Promise<BrowserActionResult>
  >();

// Live Telemetry & Security Report mocks
const mockSampleLiveTelemetry = vi.fn<() => Promise<LiveTelemetrySnapshot>>();
const mockResetTelemetryStats = vi.fn<() => Promise<LiveTelemetrySnapshot>>();
const mockExportSecurityReport =
  vi.fn<(format: "markdown" | "json") => Promise<string>>();
const mockFetchDaemonStatus = vi.fn<() => Promise<DaemonIpcStatus>>();
const mockFetchDesktopPreferences = vi.fn<() => Promise<DesktopPreferences>>();
const mockSetMinimizeToTray =
  vi.fn<(enabled: boolean) => Promise<DesktopPreferences>>();
const mockImportDnsBlocklist =
  vi.fn<(content: string) => Promise<PrivacyActionResult>>();
const mockApplySystemDnsRedirect = vi.fn<() => Promise<PrivacyActionResult>>();
const mockRestoreSystemDns = vi.fn<() => Promise<PrivacyActionResult>>();
const mockRefreshBlocklistFeed =
  vi.fn<(feedId: string) => Promise<PrivacyActionResult>>();
const mockFetchTrafficHistory = vi.fn<() => Promise<TrafficHistorySnapshot>>();
const mockClearTrafficHistory = vi.fn<() => Promise<TrafficHistorySnapshot>>();
const mockInstallBrowserNativeHost =
  vi.fn<
    (
      browser: NativeHostBrowser,
      chromeExtensionId?: string | null,
    ) => Promise<BrowserActionResult>
  >();
const mockUninstallBrowserNativeHost =
  vi.fn<(browser: NativeHostBrowser) => Promise<BrowserActionResult>>();

vi.mock("./services/network", () => ({
  fetchNetworkOverview: () => mockFetchNetworkOverview(),
  fetchDeepNetworkInventory: () => mockFetchDeepNetworkInventory(),
  fetchLiveTrafficSnapshot: () => mockFetchLiveTrafficSnapshot(),
  fetchServiceAppAtlas: () => mockFetchServiceAppAtlas(),
  runNetworkDiagnostics: (includeExternalIp: boolean) =>
    mockRunNetworkDiagnostics(includeExternalIp),
  fetchFirewallState: () => mockFetchFirewallState(),
  addFirewallRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note?: string | null,
  ) => mockAddFirewallRule(targetType, targetValue, action, note),
  toggleFirewallRule: (ruleId: string, enabled: boolean) =>
    mockToggleFirewallRule(ruleId, enabled),
  removeFirewallRule: (ruleId: string) => mockRemoveFirewallRule(ruleId),
  setKillSwitch: (active: boolean) => mockSetKillSwitch(active),
  setFirewallSettings: (
    interactiveModeEnabled: boolean,
    exfiltrationThresholdKbps: number,
  ) =>
    mockSetFirewallSettings(interactiveModeEnabled, exfiltrationThresholdKbps),
  resolveSecurityPrompt: (promptId: string, decision: PromptDecision) =>
    mockResolveSecurityPrompt(promptId, decision),
  scanAndEvaluatePrompts: () => mockScanAndEvaluatePrompts(),
  removeTrustedProcess: (processName: string) =>
    mockRemoveTrustedProcess(processName),
  terminateFlaggedProcess: (pid: number, processName: string) =>
    mockTerminateFlaggedProcess(pid, processName),
  fetchPrivacyState: () => mockFetchPrivacyState(),
  updateDnsSettings: (args: UpdateDnsSettingsArgs) =>
    mockUpdateDnsSettings(args),
  setDnsProxyRunning: (running: boolean) => mockSetDnsProxyRunning(running),
  addDnsCustomDomain: (domain: string, blocked: boolean) =>
    mockAddDnsCustomDomain(domain, blocked),
  removeDnsCustomDomain: (domain: string, blocked: boolean) =>
    mockRemoveDnsCustomDomain(domain, blocked),
  testDnsDomain: (domain: string) => mockTestDnsDomain(domain),
  importWireguardProfile: (name: string, configText: string) =>
    mockImportWireguardProfile(name, configText),
  setWireguardProfileActive: (profileId: string, active: boolean) =>
    mockSetWireguardProfileActive(profileId, active),
  updateWireguardSplitTunnel: (
    profileId: string,
    mode: SplitTunnelMode,
    apps: string[],
  ) => mockUpdateWireguardSplitTunnel(profileId, mode, apps),
  removeWireguardProfile: (profileId: string) =>
    mockRemoveWireguardProfile(profileId),
  updateTorConfig: (args: UpdateTorConfigArgs) => mockUpdateTorConfig(args),
  updateLeakProtection: (args: UpdateLeakProtectionArgs) =>
    mockUpdateLeakProtection(args),
  runPrivacyLeakAudit: () => mockRunPrivacyLeakAudit(),
  fetchAndroidState: () => mockFetchAndroidState(),
  updateAndroidVpnConfig: (args: UpdateAndroidVpnConfigArgs) =>
    mockUpdateAndroidVpnConfig(args),
  setAndroidAppPolicy: (args: SetAndroidAppPolicyArgs) =>
    mockSetAndroidAppPolicy(args),
  addAndroidAppEntry: (
    packageName: string,
    appName: string,
    category: AndroidAppCategory,
  ) => mockAddAndroidAppEntry(packageName, appName, category),
  setAndroidRootConsent: (consented: boolean) =>
    mockSetAndroidRootConsent(consented),
  scanAdbDevices: () => mockScanAdbDevices(),
  fetchBrowserCompanionState: () => mockFetchBrowserCompanionState(),
  updateBrowserShieldSettings: (args: UpdateBrowserShieldSettingsArgs) =>
    mockUpdateBrowserShieldSettings(args),
  addBrowserExemptDomain: (domain: string) =>
    mockAddBrowserExemptDomain(domain),
  removeBrowserExemptDomain: (domain: string) =>
    mockRemoveBrowserExemptDomain(domain),
  syncBrowserCompanionTelemetry: (args: SyncBrowserCompanionTelemetryArgs) =>
    mockSyncBrowserCompanionTelemetry(args),
  sampleLiveTelemetry: () => mockSampleLiveTelemetry(),
  resetTelemetryStats: () => mockResetTelemetryStats(),
  exportSecurityReport: (format: "markdown" | "json") =>
    mockExportSecurityReport(format),
  fetchDaemonStatus: () => mockFetchDaemonStatus(),
  fetchDesktopPreferences: () => mockFetchDesktopPreferences(),
  setMinimizeToTray: (enabled: boolean) => mockSetMinimizeToTray(enabled),
  importDnsBlocklist: (content: string) => mockImportDnsBlocklist(content),
  applySystemDnsRedirect: () => mockApplySystemDnsRedirect(),
  restoreSystemDns: () => mockRestoreSystemDns(),
  refreshBlocklistFeed: (feedId: string) => mockRefreshBlocklistFeed(feedId),
  fetchTrafficHistory: () => mockFetchTrafficHistory(),
  clearTrafficHistory: () => mockClearTrafficHistory(),
  installBrowserNativeHost: (
    browser: NativeHostBrowser,
    chromeExtensionId?: string | null,
  ) => mockInstallBrowserNativeHost(browser, chromeExtensionId),
  uninstallBrowserNativeHost: (browser: NativeHostBrowser) =>
    mockUninstallBrowserNativeHost(browser),
  isTauriRuntime: () => true,
}));

function makeOverview(
  overrides: Partial<NetworkOverview> = {},
): NetworkOverview {
  return {
    hostname: "workstation-01",
    osName: "linux",
    osArch: "x86_64",
    online: true,
    defaultGateway: "10.0.0.1",
    primaryInterface: "eth0",
    dnsServers: ["1.1.1.1", "8.8.8.8"],
    interfaces: [
      {
        name: "eth0",
        kind: "ethernet",
        isUp: true,
        isLoopback: false,
        macAddress: "de:ad:be:ef:00:01",
        ipv4Addresses: ["10.0.0.25"],
        ipv6Addresses: ["fe80::1"],
        mtu: 1500,
        rxBytes: 2_097_152,
        txBytes: 524_288,
      },
      {
        name: "lo",
        kind: "loopback",
        isUp: true,
        isLoopback: true,
        macAddress: "00:00:00:00:00:00",
        ipv4Addresses: ["127.0.0.1"],
        ipv6Addresses: ["::1"],
        mtu: 65536,
        rxBytes: 1024,
        txBytes: 1024,
      },
    ],
    overallRisk: "safe",
    riskReasons: ["clean"],
    daemonStatus: "standalone",
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeInventory(
  overrides: Partial<DeepNetworkInventory> = {},
): DeepNetworkInventory {
  return {
    interfaces: [
      {
        name: "eth0",
        kind: "ethernet",
        isUp: true,
        isLoopback: false,
        macAddress: "de:ad:be:ef:00:01",
        ipv4Addresses: ["10.0.0.25"],
        ipv6Addresses: ["fe80::1"],
        mtu: 1500,
        speedMbps: 1000,
        rxBytes: 2_097_152,
        txBytes: 524_288,
        rxPackets: 12_345,
        txPackets: 6_789,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 2,
        txDropped: 0,
      },
    ],
    routes: [
      {
        interface: "eth0",
        destination: "0.0.0.0",
        gateway: "10.0.0.1",
        netmask: "0.0.0.0",
        metric: 100,
        isDefault: true,
      },
      {
        interface: "eth0",
        destination: "10.0.0.0",
        gateway: "0.0.0.0",
        netmask: "255.255.255.0",
        metric: 100,
        isDefault: false,
      },
    ],
    arpNeighbors: [
      {
        ipAddress: "10.0.0.1",
        macAddress: "aa:bb:cc:dd:ee:01",
        interface: "eth0",
        state: "REACHABLE",
        isGateway: true,
        duplicateMacWarning: false,
      },
      {
        ipAddress: "10.0.0.50",
        macAddress: "aa:bb:cc:dd:ee:50",
        interface: "eth0",
        state: "STALE",
        isGateway: false,
        duplicateMacWarning: false,
      },
    ],
    wifi: {
      interface: "wlan0",
      ssid: "Office-Secure-5G",
      bssid: "11:22:33:44:55:66",
      frequencyMhz: 5240,
      channel: 48,
      signalDbm: -52,
      linkQualityPercent: 86,
      security: "WPA3-SAE",
      securityRisk: "safe",
    },
    arpSpoofSuspected: false,
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeTraffic(
  overrides: Partial<LiveTrafficSnapshot> = {},
): LiveTrafficSnapshot {
  return {
    connections: [
      {
        id: "conn-danger",
        protocol: "tcp",
        direction: "outbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 50123,
        remoteAddress: "198.51.100.77",
        remotePort: 4444,
        remoteHost: "evil-c2.example",
        pid: 7777,
        processName: "rogue-bin",
        processPath: "/tmp/rogue-bin",
        processSha256:
          "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        isEncryptedPort: false,
        riskLevel: "danger",
        riskReasons: ["blocklisted_ip", "suspicious_port"],
        threatCategory: "c2_beacon",
        promptRecommended: true,
      },
      {
        id: "conn-suspicious",
        protocol: "tcp",
        direction: "inbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 22,
        remoteAddress: "10.0.0.99",
        remotePort: 61234,
        remoteHost: null,
        pid: 1200,
        processName: "sshd",
        processPath: "/usr/sbin/sshd",
        processSha256:
          "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
        isEncryptedPort: true,
        riskLevel: "suspicious",
        riskReasons: ["inbound_unknown"],
        threatCategory: null,
        promptRecommended: false,
      },
      {
        id: "conn-safe",
        protocol: "tcp",
        direction: "outbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 41200,
        remoteAddress: "140.82.121.4",
        remotePort: 443,
        remoteHost: "github.com",
        pid: 3001,
        processName: "firefox",
        processPath: "/usr/lib/firefox/firefox",
        processSha256:
          "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
        isEncryptedPort: true,
        riskLevel: "safe",
        riskReasons: ["encrypted_known_service"],
        threatCategory: null,
        promptRecommended: false,
      },
    ],
    listeningPorts: [
      {
        protocol: "tcp",
        address: "0.0.0.0",
        port: 22,
        isExposed: true,
        pid: 1200,
        processName: "sshd",
        processPath: "/usr/sbin/sshd",
        serviceHint: "SSH",
        riskLevel: "suspicious",
        riskReasons: ["exposed_listening_port"],
      },
      {
        protocol: "tcp",
        address: "127.0.0.1",
        port: 5432,
        isExposed: false,
        pid: 2045,
        processName: "postgres",
        processPath: "/usr/lib/postgresql/bin/postgres",
        serviceHint: "PostgreSQL",
        riskLevel: "safe",
        riskReasons: ["local_only_port"],
      },
    ],
    summary: {
      totalConnections: 3,
      outboundCount: 2,
      inboundCount: 1,
      listeningCount: 2,
      safeCount: 1,
      suspiciousCount: 1,
      dangerCount: 1,
    },
    threatDbEntries: 3500,
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeDiagnostics(includeExternalIp: boolean): NetworkDiagnostics {
  return {
    probes: [
      {
        target: "10.0.0.1",
        label: "Default Gateway",
        reachable: true,
        latencyMs: 1.2,
        jitterMs: 0.2,
        samples: 4,
        packetLossPercent: 0,
      },
      {
        target: "1.1.1.1",
        label: "Cloudflare DNS",
        reachable: true,
        latencyMs: 12.5,
        jitterMs: 0.9,
        samples: 4,
        packetLossPercent: 0,
      },
    ],
    externalIp: includeExternalIp
      ? { publicIp: "198.51.100.10", provider: "ipify.org" }
      : null,
    externalIpError: null,
    dnsServersObserved: ["1.1.1.1", "8.8.8.8"],
    ranAtUnixMs: 1_733_220_005_000,
  };
}

function makeFirewallState(
  overrides: Partial<FirewallStateSnapshot> = {},
): FirewallStateSnapshot {
  return {
    killSwitchActive: false,
    interactiveModeEnabled: true,
    exfiltrationThresholdKbps: 1024,
    rules: [
      {
        id: "rule-1",
        targetType: "ip",
        targetValue: "203.0.113.99",
        action: "block",
        enabled: true,
        note: "Known scanner",
        createdAtUnixMs: 1_733_220_000_000,
      },
      {
        id: "rule-2",
        targetType: "app",
        targetValue: "firefox",
        action: "allow",
        enabled: true,
        note: "Trusted browser",
        createdAtUnixMs: 1_733_220_000_000,
      },
    ],
    trustedProcesses: [
      {
        processName: "firefox",
        executablePath: "/usr/lib/firefox/firefox",
        trustedSha256:
          "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
        approvedAtUnixMs: 1_733_220_000_000,
      },
    ],
    pendingPrompts: [
      {
        id: "prompt-1",
        trigger: "binary_hash_changed",
        riskLevel: "danger",
        processName: "rogue-bin",
        pid: 7777,
        processPath: "/tmp/rogue-bin",
        processSha256:
          "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        expectedSha256:
          "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff",
        remoteAddress: "198.51.100.66",
        remotePort: 4444,
        remoteHost: "exfil.example.invalid",
        direction: "outbound",
        protocol: "tcp",
        estimatedUploadKbps: 1850,
        reasons: ["binary_hash_changed", "exfiltration_spike"],
        createdAtUnixMs: 1_733_220_001_000,
      },
    ],
    recentEvents: [
      {
        id: "evt-1",
        kind: "exfiltration_detected",
        severity: "danger",
        summary: "Abnormal upload spike from rogue-bin",
        detail: "1850 KB/s exceeds 1024 KB/s threshold",
        timestampUnixMs: 1_733_220_001_000,
      },
    ],
    capabilities: {
      backendName: "nftables",
      hasPrivilege: false,
      backendToolAvailable: true,
      enforcementMode: "dry_run",
      elevationHint: "Run with neteye-daemon or CAP_NET_ADMIN for live enforcement.",
    },
    nftablesPreview: "table inet neteye {\n  chain output { policy accept; }\n}",
    lastSyncedAtUnixMs: 1_733_220_001_000,
    ...overrides,
  };
}

function makePrivacyState(
  overrides: Partial<PrivacyStateSnapshot> = {},
): PrivacyStateSnapshot {
  return {
    dns: {
      enabled: true,
      protocol: "doh",
      provider: "quad9",
      customEndpoint: null,
      listenPort: 5354,
      enabledCategories: [
        "ads",
        "trackers",
        "telemetry",
        "malware",
        "phishing",
      ],
      customBlockedDomains: ["beacon.evil.test"],
      customAllowedDomains: ["safe.example.org"],
    },
    blockedQueriesCount: 24,
    allowedQueriesCount: 410,
    totalBlocklistEntries: 64_820,
    recentDnsQueries: [
      {
        domain: "doubleclick.net",
        blocked: true,
        category: "ads",
        reason: "Matched offline ads blocklist",
        timestampUnixMs: 1_733_220_000_000,
      },
    ],
    wireguardProfiles: [
      {
        id: "wg-1",
        name: "Home-WG",
        interfaceAddresses: ["10.14.0.2/32"],
        dnsServers: ["9.9.9.9"],
        mtu: 1420,
        endpoint: "wg.example.net:51820",
        peerPublicKeyPreview: "xTIBA5rboU…kL9pQ2=",
        allowedIps: ["0.0.0.0/0"],
        persistentKeepalive: 25,
        hasPresharedKey: false,
        active: false,
        splitTunnelMode: "exclude_apps",
        splitTunnelApps: ["steam"],
        importedAtUnixMs: 1_733_220_000_000,
      },
    ],
    tor: {
      enabled: false,
      routingMode: "selected_apps",
      socksPort: 9050,
      exitCountry: null,
      useBridges: false,
      routedApps: ["firefox"],
    },
    leakProtection: {
      strictTunnelKillSwitch: false,
      blockPlainDns: true,
      blockIpv6Leaks: true,
      webrtcGuardPlanned: true,
    },
    runtime: {
      dnsProxyRunning: true,
      dnsProxyAddress: "127.0.0.1:5354",
      activeWireguardProfileId: null,
      wireguardBackend: "wg-quick",
      wireguardToolAvailable: true,
      torSocksReachable: false,
      torBackend: "tor-socks5",
      enforcementMode: "dry_run",
      elevationHint: "Run with CAP_NET_ADMIN for live privacy enforcement.",
    },
    privacyNftablesPreview:
      "table inet neteye_privacy {\n  chain output { udp dport 53 reject; }\n}",
    lastLeakAudit: null,
    ...overrides,
  };
}

function makeAndroidState(
  overrides: Partial<AndroidStateSnapshot> = {},
): AndroidStateSnapshot {
  const vpnIntentPlan = {
    tunnelIpv4: "10.215.0.1/32",
    tunnelIpv6: "fd00:215::1/128",
    mtu: 1500,
    dnsServers: ["9.9.9.9"],
    upstreamExit: "direct_filtered" as const,
    strictLockdown: false,
    blockAdsTrackers: true,
    blockedPackages: ["com.zhiliaoapp.musically"],
    allowedPackages: ["org.mozilla.firefox", "com.instagram.android"],
    disallowedFromVpnPackages: ["com.owog.neteye"],
    blockedCount: 1,
  };

  return {
    runtimePlatform: "linux/x86_64",
    isRunningOnAndroid: false,
    adbAvailable: true,
    adbDevices: [],
    vpnConfig: {
      enabled: true,
      mode: "rootless_vpn",
      upstreamExit: "direct_filtered",
      localTunnelIpv4: "10.215.0.1/32",
      localTunnelIpv6: "fd00:215::1/128",
      dnsServer: "9.9.9.9",
      blockAdsTrackers: true,
      blockBackgroundByDefault: true,
      strictLockdown: false,
      notifyNewAppConnections: true,
      rootDiagnosticsEnabled: false,
    },
    apps: [
      {
        packageName: "com.zhiliaoapp.musically",
        appName: "TikTok",
        uid: 10248,
        category: "user",
        hasInternetPermission: true,
        allowWifi: false,
        allowCellular: false,
        allowBackground: false,
        routeViaExit: "direct_filtered",
        blocked: true,
        riskLevel: "danger",
        riskReasons: ["high_background_upload", "blocked_by_policy"],
        lastSeenRxBytes: 104_857_600,
        lastSeenTxBytes: 20_971_520,
      },
      {
        packageName: "com.instagram.android",
        appName: "Instagram",
        uid: 10231,
        category: "user",
        hasInternetPermission: true,
        allowWifi: true,
        allowCellular: true,
        allowBackground: false,
        routeViaExit: "direct_filtered",
        blocked: false,
        riskLevel: "suspicious",
        riskReasons: ["tracker_sdk_package"],
        lastSeenRxBytes: 52_428_800,
        lastSeenTxBytes: 8_388_608,
      },
      {
        packageName: "org.mozilla.firefox",
        appName: "Firefox",
        uid: 10205,
        category: "user",
        hasInternetPermission: true,
        allowWifi: true,
        allowCellular: true,
        allowBackground: true,
        routeViaExit: "wireguard",
        blocked: false,
        riskLevel: "safe",
        riskReasons: ["encrypted_known_service", "routed_via_tunnel"],
        lastSeenRxBytes: 24_117_248,
        lastSeenTxBytes: 3_145_728,
      },
      {
        packageName: "com.owog.neteye",
        appName: "NetEye Shield",
        uid: 10299,
        category: "user",
        hasInternetPermission: true,
        allowWifi: true,
        allowCellular: true,
        allowBackground: true,
        routeViaExit: "direct_filtered",
        blocked: false,
        riskLevel: "safe",
        riskReasons: ["clean"],
        lastSeenRxBytes: 524_288,
        lastSeenTxBytes: 131_072,
      },
    ],
    vpnIntentPlan,
    vpnPlanJsonPreview: JSON.stringify(vpnIntentPlan, null, 2),
    rootDiagnostics: {
      rootDetected: false,
      suBinaryPath: null,
      rootModeConsented: false,
      selinuxMode: "Enforcing",
      kernelVersion: "6.1.75-android14",
      iptablesAvailable: true,
      nftAvailable: true,
      socketCount: null,
      notes: ["NetEye runs rootless by default via Android VpnService."],
    },
    blockedAppsCount: 1,
    totalAppsCount: 4,
    lastUpdatedUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeBrowserCompanionState(
  overrides: Partial<BrowserCompanionStateSnapshot> = {},
): BrowserCompanionStateSnapshot {
  return {
    nativeHostName: "com.owog.neteye.companion",
    extensionVersion: "0.1.0",
    firefoxExtensionId: "neteye-companion@owog.dev",
    companionConnected: true,
    lastHeartbeatUnixMs: 1_733_220_000_000,
    settings: {
      webrtcLeakBlock: true,
      fingerprintHardening: true,
      canvasNoise: true,
      webglMasking: true,
      audioNoise: true,
      trackingParamStripping: true,
      globalPrivacyControl: true,
      syncWithDesktopKillSwitch: true,
      exemptDomains: ["meet.jit.si"],
    },
    telemetry: {
      trackingParamsStripped: 148,
      fingerprintAttemptsMitigated: 37,
      webrtcLeaksBlocked: 9,
      blockedTrackersCount: 64,
      activeProtectedTabs: 12,
    },
    nativeHostTargets: [
      {
        browser: "chrome",
        manifestPath:
          "/home/user/.config/google-chrome/NativeMessagingHosts/com.owog.neteye.companion.json",
        installed: true,
      },
      {
        browser: "chromium",
        manifestPath:
          "/home/user/.config/chromium/NativeMessagingHosts/com.owog.neteye.companion.json",
        installed: false,
      },
      {
        browser: "firefox",
        manifestPath:
          "/home/user/.mozilla/native-messaging-hosts/com.owog.neteye.companion.json",
        installed: true,
      },
    ],
    chromeHostManifestJson: JSON.stringify(
      {
        name: "com.owog.neteye.companion",
        type: "stdio",
        allowed_origins: ["chrome-extension://testextensionid/"],
      },
      null,
      2,
    ),
    firefoxHostManifestJson: JSON.stringify(
      {
        name: "com.owog.neteye.companion",
        type: "stdio",
        allowed_extensions: ["neteye-companion@owog.dev"],
      },
      null,
      2,
    ),
    strippedParamsCount: 28,
    ...overrides,
  };
}

function makeServiceAppAtlas(
  overrides: Partial<ServiceAppAtlas> = {},
): ServiceAppAtlas {
  return {
    services: [
      {
        id: "svc-danger-4444",
        serviceKey: "suspicious_service",
        serviceName: "Reverse Shell / Suspicious (4444)",
        port: 4444,
        protocols: ["tcp"],
        category: "danger",
        isEncrypted: false,
        riskLevel: "danger",
        riskReasons: ["blocklisted_ip", "suspicious_port"],
        totalConnections: 1,
        outboundCount: 1,
        inboundCount: 0,
        listeningCount: 0,
        apps: [
          {
            processName: "rogue-bin",
            knownAppKey: null,
            pids: [7777],
            processPath: "/tmp/rogue-bin",
            processSha256:
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            connectionCount: 1,
            outboundCount: 1,
            inboundCount: 0,
            listeningCount: 0,
            remoteAddresses: ["198.51.100.77"],
            isBlockedByRule: false,
            riskLevel: "danger",
          },
        ],
      },
      {
        id: "svc-https-443",
        serviceKey: "https",
        serviceName: "HTTPS",
        port: 443,
        protocols: ["tcp"],
        category: "web",
        isEncrypted: true,
        riskLevel: "safe",
        riskReasons: ["encrypted_known_service"],
        totalConnections: 4,
        outboundCount: 4,
        inboundCount: 0,
        listeningCount: 0,
        apps: [
          {
            processName: "firefox",
            knownAppKey: "firefox",
            pids: [3001],
            processPath: "/usr/lib/firefox/firefox",
            processSha256:
              "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
            connectionCount: 3,
            outboundCount: 3,
            inboundCount: 0,
            listeningCount: 0,
            remoteAddresses: ["140.82.121.4"],
            isBlockedByRule: false,
            riskLevel: "safe",
          },
          {
            processName: "code",
            knownAppKey: "code",
            pids: [5190],
            processPath: "/usr/share/code/code",
            processSha256: null,
            connectionCount: 1,
            outboundCount: 1,
            inboundCount: 0,
            listeningCount: 0,
            remoteAddresses: ["20.190.159.2"],
            isBlockedByRule: false,
            riskLevel: "safe",
          },
        ],
      },
      {
        id: "svc-dns-53",
        serviceKey: "dns",
        serviceName: "DNS",
        port: 53,
        protocols: ["udp"],
        category: "dns",
        isEncrypted: false,
        riskLevel: "suspicious",
        riskReasons: ["plain_dns"],
        totalConnections: 1,
        outboundCount: 1,
        inboundCount: 0,
        listeningCount: 0,
        apps: [
          {
            processName: "systemd-resolved",
            knownAppKey: "systemd-resolved",
            pids: [612],
            processPath: "/usr/lib/systemd/systemd-resolved",
            processSha256: null,
            connectionCount: 1,
            outboundCount: 1,
            inboundCount: 0,
            listeningCount: 0,
            remoteAddresses: ["1.1.1.1"],
            isBlockedByRule: false,
            riskLevel: "suspicious",
          },
        ],
      },
    ],
    apps: [
      {
        processName: "rogue-bin",
        knownAppKey: null,
        isSystemProcess: false,
        pids: [7777],
        processPath: "/tmp/rogue-bin",
        processSha256:
          "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        totalConnections: 1,
        outboundCount: 1,
        inboundCount: 0,
        listeningPorts: [],
        servicesUsed: ["Reverse Shell / Suspicious (4444)"],
        serviceKeys: ["suspicious_service"],
        remoteAddresses: ["198.51.100.77"],
        isBlockedByRule: false,
        riskLevel: "danger",
        riskReasons: ["blocklisted_ip", "suspicious_port"],
      },
      {
        processName: "firefox",
        knownAppKey: "firefox",
        isSystemProcess: false,
        pids: [3001],
        processPath: "/usr/lib/firefox/firefox",
        processSha256:
          "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
        totalConnections: 3,
        outboundCount: 3,
        inboundCount: 0,
        listeningPorts: [],
        servicesUsed: ["HTTPS (443)"],
        serviceKeys: ["https"],
        remoteAddresses: ["140.82.121.4"],
        isBlockedByRule: false,
        riskLevel: "safe",
        riskReasons: ["encrypted_known_service"],
      },
      {
        processName: "systemd-resolved",
        knownAppKey: "systemd-resolved",
        isSystemProcess: true,
        pids: [612],
        processPath: "/usr/lib/systemd/systemd-resolved",
        processSha256: null,
        totalConnections: 1,
        outboundCount: 1,
        inboundCount: 0,
        listeningPorts: [53],
        servicesUsed: ["DNS (53)"],
        serviceKeys: ["dns"],
        remoteAddresses: ["1.1.1.1"],
        isBlockedByRule: false,
        riskLevel: "suspicious",
        riskReasons: ["plain_dns"],
      },
    ],
    totalServices: 3,
    totalApps: 3,
    totalConnections: 6,
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeTelemetry(
  overrides: Partial<LiveTelemetrySnapshot> = {},
): LiveTelemetrySnapshot {
  const now = 1_733_220_010_000;
  return {
    currentRxBps: 524_288,
    currentTxBps: 131_072,
    peakRxBps: 1_572_864,
    peakTxBps: 262_144,
    avgRxBps: 409_600,
    avgTxBps: 98_304,
    sessionRxBytes: 4_194_304,
    sessionTxBytes: 1_048_576,
    history: [
      {
        timestampUnixMs: now - 6_000,
        rxBytesPerSec: 300_000,
        txBytesPerSec: 80_000,
        activeConnections: 3,
        dangerConnections: 1,
      },
      {
        timestampUnixMs: now - 3_000,
        rxBytesPerSec: 450_000,
        txBytesPerSec: 110_000,
        activeConnections: 3,
        dangerConnections: 1,
      },
      {
        timestampUnixMs: now,
        rxBytesPerSec: 524_288,
        txBytesPerSec: 131_072,
        activeConnections: 3,
        dangerConnections: 1,
      },
    ],
    interfaces: [
      {
        name: "eth0",
        kind: "ethernet",
        isUp: true,
        currentRxBps: 524_288,
        minRxBps: 102_400,
        avgRxBps: 409_600,
        peakRxBps: 1_572_864,
        currentTxBps: 131_072,
        minTxBps: 32_768,
        avgTxBps: 98_304,
        peakTxBps: 262_144,
        totalRxBytes: 4_194_304,
        totalTxBytes: 1_048_576,
        sampleCount: 12,
      },
    ],
    recentChanges: [
      {
        kind: "new_process",
        connectionId: "conn-danger",
        processName: "rogue-bin",
        remoteAddress: "198.51.100.77",
        remotePort: 4444,
        riskLevel: "danger",
        timestampUnixMs: now - 2_000,
      },
    ],
    newConnectionIds: ["conn-danger"],
    sampledAtUnixMs: now,
    ...overrides,
  };
}

describe("App", () => {
  beforeEach(() => {
    mockFetchNetworkOverview.mockReset();
    mockFetchDeepNetworkInventory.mockReset();
    mockFetchLiveTrafficSnapshot.mockReset();
    mockFetchServiceAppAtlas.mockReset();
    mockRunNetworkDiagnostics.mockReset();
    mockFetchFirewallState.mockReset();
    mockAddFirewallRule.mockReset();
    mockToggleFirewallRule.mockReset();
    mockRemoveFirewallRule.mockReset();
    mockSetKillSwitch.mockReset();
    mockSetFirewallSettings.mockReset();
    mockResolveSecurityPrompt.mockReset();
    mockScanAndEvaluatePrompts.mockReset();
    mockRemoveTrustedProcess.mockReset();
    mockTerminateFlaggedProcess.mockReset();
    mockFetchPrivacyState.mockReset();
    mockUpdateDnsSettings.mockReset();
    mockSetDnsProxyRunning.mockReset();
    mockAddDnsCustomDomain.mockReset();
    mockRemoveDnsCustomDomain.mockReset();
    mockTestDnsDomain.mockReset();
    mockImportWireguardProfile.mockReset();
    mockSetWireguardProfileActive.mockReset();
    mockUpdateWireguardSplitTunnel.mockReset();
    mockRemoveWireguardProfile.mockReset();
    mockUpdateTorConfig.mockReset();
    mockUpdateLeakProtection.mockReset();
    mockRunPrivacyLeakAudit.mockReset();
    mockFetchAndroidState.mockReset();
    mockUpdateAndroidVpnConfig.mockReset();
    mockSetAndroidAppPolicy.mockReset();
    mockAddAndroidAppEntry.mockReset();
    mockSetAndroidRootConsent.mockReset();
    mockScanAdbDevices.mockReset();
    mockFetchBrowserCompanionState.mockReset();
    mockUpdateBrowserShieldSettings.mockReset();
    mockAddBrowserExemptDomain.mockReset();
    mockRemoveBrowserExemptDomain.mockReset();
    mockSyncBrowserCompanionTelemetry.mockReset();
    mockSampleLiveTelemetry.mockReset();
    mockResetTelemetryStats.mockReset();
    mockExportSecurityReport.mockReset();
    mockFetchDaemonStatus.mockReset();
    mockFetchDesktopPreferences.mockReset();
    mockSetMinimizeToTray.mockReset();
    mockImportDnsBlocklist.mockReset();
    mockApplySystemDnsRedirect.mockReset();
    mockRestoreSystemDns.mockReset();
    mockRefreshBlocklistFeed.mockReset();
    mockFetchTrafficHistory.mockReset();
    mockClearTrafficHistory.mockReset();
    mockInstallBrowserNativeHost.mockReset();
    mockUninstallBrowserNativeHost.mockReset();

    window.localStorage.clear();

    mockFetchDaemonStatus.mockResolvedValue({
      connected: true,
      version: "0.3.0-dev",
      pid: 4242,
      isPrivileged: true,
      enforcementMode: "enforced",
      socketPath: "/run/neteye/neteye.sock",
      uptimeSecs: 120,
      killSwitchActive: false,
      dnsProxyRunning: true,
      dnsProxyAddress: "127.0.0.1:5354",
      hint: "Kernel nftables enforcement is active.",
    });
    mockFetchDesktopPreferences.mockResolvedValue({
      minimizeToTray: true,
      traySupported: true,
    });
    mockSetMinimizeToTray.mockImplementation(async (enabled) => ({
      minimizeToTray: enabled,
      traySupported: true,
    }));
    mockImportDnsBlocklist.mockResolvedValue({
      success: true,
      message: "Imported 2 new blocklist domains (total active rules: 62).",
      enforcementMode: "enforced",
      state: makePrivacyState({ totalBlocklistEntries: 62 }),
    });
    const sampleFeed = {
      id: "hagezi-light",
      name: "HaGeZi Light (Ads & Trackers)",
      category: "ads_trackers",
      license: "MIT / Permissive",
      sourceUrl: "https://example.invalid/light.txt",
      description: "Everyday tracker protection",
      cached: false,
      domainCount: 0,
      sha256Preview: null,
      updatedAtUnixMs: null,
    };
    mockApplySystemDnsRedirect.mockResolvedValue({
      success: true,
      message: "System DNS redirected on 'wlan0' to 127.0.0.1:5354.",
      enforcementMode: "enforced",
      state: makePrivacyState({
        systemDns: {
          backend: "systemd-resolved",
          activeInterface: "wlan0",
          redirectedToNeteye: true,
          currentDnsServers: ["127.0.0.1"],
          backupDnsServers: ["1.1.1.1"],
          backupPresent: true,
          enforcementMode: "enforced",
          commandPreview: "resolvectl dns wlan0 127.0.0.1:5354 && resolvectl domain wlan0 '~.'",
          hint: "Active",
        },
        blocklistFeeds: [sampleFeed],
      }),
    });
    mockRestoreSystemDns.mockResolvedValue({
      success: true,
      message: "Original system DNS configuration restored.",
      enforcementMode: "enforced",
      state: makePrivacyState({
        systemDns: {
          backend: "systemd-resolved",
          activeInterface: "wlan0",
          redirectedToNeteye: false,
          currentDnsServers: ["1.1.1.1"],
          backupDnsServers: [],
          backupPresent: false,
          enforcementMode: "enforced",
          commandPreview: "resolvectl dns wlan0 127.0.0.1:5354 && resolvectl domain wlan0 '~.'",
          hint: "Ready",
        },
        blocklistFeeds: [sampleFeed],
      }),
    });
    mockRefreshBlocklistFeed.mockResolvedValue({
      success: true,
      message: "Updated 'HaGeZi Light (Ads & Trackers)' (45000 domains).",
      enforcementMode: "enforced",
      state: makePrivacyState({ totalBlocklistEntries: 45060 }),
    });
    const baseHour = 1_700_000_000_000;
    const sampleHistory: TrafficHistorySnapshot = {
      totalRxBytes24h: 120_000_000,
      totalTxBytes24h: 24_000_000,
      totalRxBytes7d: 500_000_000,
      totalTxBytes7d: 80_000_000,
      totalRxBytes30d: 1_500_000_000,
      totalTxBytes30d: 250_000_000,
      hourlyBuckets: Array.from({ length: 24 }, (_, idx) => ({
        hourStartUnixMs: baseHour - (23 - idx) * 3_600_000,
        rxBytes: idx === 23 ? 120_000_000 : 0,
        txBytes: idx === 23 ? 24_000_000 : 0,
        peakConnections: 5,
        dangerEvents: 0,
      })),
      topApps: [
        {
          processName: "firefox",
          estimatedRxBytes: 90_000_000,
          estimatedTxBytes: 18_000_000,
          connectionSamples: 120,
          uniqueEndpoints: 9,
          firstSeenUnixMs: baseHour - 3_600_000,
          lastSeenUnixMs: baseHour,
          highestRisk: "safe",
        },
      ],
      recordedBucketsCount: 1,
      storageEnabled: true,
      updatedAtUnixMs: baseHour,
    };
    mockFetchTrafficHistory.mockResolvedValue(sampleHistory);
    mockClearTrafficHistory.mockResolvedValue({
      ...sampleHistory,
      totalRxBytes24h: 0,
      totalTxBytes24h: 0,
      totalRxBytes7d: 0,
      totalTxBytes7d: 0,
      totalRxBytes30d: 0,
      totalTxBytes30d: 0,
      topApps: [],
      recordedBucketsCount: 0,
    });
    mockInstallBrowserNativeHost.mockResolvedValue({
      success: true,
      message: "Installed Native Messaging host manifest for firefox.",
      state: makeBrowserCompanionState(),
    });
    mockUninstallBrowserNativeHost.mockResolvedValue({
      success: true,
      message: "Removed Native Messaging host manifest for chrome.",
      state: makeBrowserCompanionState(),
    });

    mockFetchDeepNetworkInventory.mockResolvedValue(makeInventory());
    mockFetchLiveTrafficSnapshot.mockResolvedValue(makeTraffic());
    mockFetchServiceAppAtlas.mockResolvedValue(makeServiceAppAtlas());
    mockFetchFirewallState.mockResolvedValue(makeFirewallState());
    mockFetchPrivacyState.mockResolvedValue(makePrivacyState());
    mockFetchAndroidState.mockResolvedValue(makeAndroidState());
    mockFetchBrowserCompanionState.mockResolvedValue(
      makeBrowserCompanionState(),
    );
    mockSampleLiveTelemetry.mockResolvedValue(makeTelemetry());
    mockResetTelemetryStats.mockResolvedValue(
      makeTelemetry({
        currentRxBps: 0,
        currentTxBps: 0,
        peakRxBps: 0,
        peakTxBps: 0,
        avgRxBps: 0,
        avgTxBps: 0,
        sessionRxBytes: 0,
        sessionTxBytes: 0,
        recentChanges: [],
      }),
    );
    mockExportSecurityReport.mockImplementation(async (format) =>
      format === "json"
        ? JSON.stringify({ host: "workstation-01", format: "json" })
        : "# NetEye Security Report\nHost: workstation-01",
    );
    mockRunNetworkDiagnostics.mockImplementation(async (includeExternalIp) =>
      makeDiagnostics(includeExternalIp),
    );
  });

  it("renders network overview KPIs, DNS, gateway, and interface details", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    expect(screen.getByText("linux/x86_64")).toBeInTheDocument();
    expect(screen.getByText("10.0.0.1")).toBeInTheDocument();
    expect(screen.getByText("1.1.1.1")).toBeInTheDocument();
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();

    const table = screen.getByRole("table");
    expect(within(table).getByText("eth0")).toBeInTheDocument();
    expect(within(table).getByText("10.0.0.25")).toBeInTheDocument();
    expect(within(table).getByText("de:ad:be:ef:00:01")).toBeInTheDocument();
    expect(within(table).getByText("1500")).toBeInTheDocument();
    expect(within(table).getByText("2.0 MB")).toBeInTheDocument();
    expect(within(table).getByText("512 KB")).toBeInTheDocument();
    expect(within(table).getByText("lo")).toBeInTheDocument();
  });

  it("switches immediately between EN and TR languages", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("Network Interfaces")).toBeInTheDocument();
    expect(screen.getByText("Default Gateway")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "TR" }));

    expect(await screen.findByText("Ağ Arayüzleri")).toBeInTheDocument();
    expect(screen.getByText("Varsayılan Ağ Geçidi")).toBeInTheDocument();
    expect(
      screen.getByText("Güvenlik ve Risk Değerlendirmesi"),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "EN" }));

    expect(await screen.findByText("Network Interfaces")).toBeInTheDocument();
    expect(screen.getByText("Default Gateway")).toBeInTheDocument();
  });

  it("triggers another fetch when clicking Refresh and updates displayed data", async () => {
    mockFetchNetworkOverview
      .mockResolvedValueOnce(makeOverview({ defaultGateway: "10.0.0.1" }))
      .mockResolvedValueOnce(makeOverview({ defaultGateway: "192.168.50.1" }));

    render(<App />);

    expect(await screen.findByText("10.0.0.1")).toBeInTheDocument();
    expect(mockFetchNetworkOverview).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByText("192.168.50.1")).toBeInTheDocument();
    expect(mockFetchNetworkOverview).toHaveBeenCalledTimes(2);
  });

  it.each<{
    level: RiskLevel;
    expectedBadgeText: string;
    reasonCode: string;
    expectedReasonSnippet: string;
  }>([
    {
      level: "safe",
      expectedBadgeText: "Safe",
      reasonCode: "clean",
      expectedReasonSnippet: "Network configuration is clean",
    },
    {
      level: "suspicious",
      expectedBadgeText: "Suspicious",
      reasonCode: "plain_dns",
      expectedReasonSnippet: "Standard unencrypted DNS servers detected",
    },
    {
      level: "danger",
      expectedBadgeText: "Danger",
      reasonCode: "offline",
      expectedReasonSnippet: "No active external network uplink detected",
    },
  ])(
    "renders $level risk badge and translated reason",
    async ({ level, expectedBadgeText, reasonCode, expectedReasonSnippet }) => {
      mockFetchNetworkOverview.mockResolvedValueOnce(
        makeOverview({
          online: level !== "danger",
          overallRisk: level,
          riskReasons: [reasonCode],
        }),
      );

      render(<App />);

      const badge = await screen.findByTestId("overall-risk-badge");
      expect(badge).toHaveAttribute("data-risk", level);
      expect(badge).toHaveTextContent(expectedBadgeText);

      const banner = screen.getByTestId("risk-banner");
      expect(banner).toHaveTextContent(expectedReasonSnippet);
    },
  );

  it("toggles visibility of loopback and virtual interfaces", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    const table = await screen.findByRole("table");
    expect(within(table).getByText("lo")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Hide loopback & virtual/i }),
    );

    expect(within(table).queryByText("lo")).not.toBeInTheDocument();
    expect(within(table).getByText("eth0")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Show loopback & virtual/i }),
    );
    expect(within(table).getByText("lo")).toBeInTheDocument();
  });

  it("renders error state and recovers when clicking Try Again", async () => {
    mockFetchNetworkOverview
      .mockRejectedValueOnce(new Error("IPC bridge failed"))
      .mockResolvedValueOnce(makeOverview({ hostname: "recovered-host" }));

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "IPC bridge failed",
    );

    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));

    await waitFor(() => {
      expect(screen.getByText("recovered-host")).toBeInTheDocument();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("switches between Overview, Live Traffic, Listening Ports, and Deep Inventory tabs", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    expect(screen.getByTestId("tab-overview")).toHaveAttribute(
      "aria-selected",
      "true",
    );

    // Switch to Live Traffic
    fireEvent.click(screen.getByTestId("tab-traffic"));
    expect(screen.getByTestId("tab-traffic")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByTestId("live-traffic-table")).toBeInTheDocument();
    expect(screen.getByTestId("threat-db-badge")).toHaveTextContent("3,500");

    // Switch to Listening Ports
    fireEvent.click(screen.getByTestId("tab-ports"));
    expect(screen.getByTestId("tab-ports")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByTestId("listening-ports-table")).toBeInTheDocument();

    // Switch to System -> Network Hardware (Deep Inventory)
    fireEvent.click(screen.getByTestId("tab-system"));
    expect(screen.getByTestId("tab-system")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(await screen.findByTestId("routing-table")).toBeInTheDocument();
    expect(screen.getByTestId("arp-table")).toBeInTheDocument();

    // Switch back to Overview
    fireEvent.click(screen.getByTestId("tab-overview"));
    expect(screen.getByTestId("live-traffic-strip")).toBeInTheDocument();
  });

  it("filters Live Traffic by risk level, direction, and search query", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-traffic"));

    const table = screen.getByTestId("live-traffic-table");
    expect(within(table).getByText("rogue-bin")).toBeInTheDocument();
    expect(within(table).getByText("sshd")).toBeInTheDocument();
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).getByTestId("prompt-trigger-badge")).toHaveTextContent(
      "Prompt Trigger",
    );

    // Filter by Danger (Red)
    fireEvent.click(screen.getByRole("button", { name: /Danger \(Red\)/i }));
    expect(within(table).getByText("rogue-bin")).toBeInTheDocument();
    expect(within(table).queryByText("sshd")).not.toBeInTheDocument();
    expect(within(table).queryByText("firefox")).not.toBeInTheDocument();

    // Filter by Safe (Green)
    fireEvent.click(screen.getByRole("button", { name: /Safe \(Green\)/i }));
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();

    // Reset to All risks, then filter by Inbound direction
    fireEvent.click(screen.getByRole("button", { name: /^All\s+3$/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Inbound$/i }));
    expect(within(table).getByText("sshd")).toBeInTheDocument();
    expect(within(table).queryByText("firefox")).not.toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();

    // Reset direction to All Directions and filter by search query
    fireEvent.click(screen.getByRole("button", { name: /All Directions/i }));
    fireEvent.change(screen.getByLabelText("Filter live connections"), {
      target: { value: "github.com" },
    });
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();
    expect(within(table).queryByText("sshd")).not.toBeInTheDocument();
  });

  it("renders Listening Ports exposed and local-only badges with counts", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-ports"));

    expect(screen.getByTestId("ports-total-count")).toHaveTextContent("2");
    expect(screen.getByTestId("ports-exposed-count")).toHaveTextContent("1");
    expect(screen.getByTestId("ports-local-count")).toHaveTextContent("1");

    const portsTable = screen.getByTestId("listening-ports-table");
    expect(within(portsTable).getByText("0.0.0.0")).toBeInTheDocument();
    expect(within(portsTable).getByText("127.0.0.1")).toBeInTheDocument();
    expect(within(portsTable).getByText("Exposed")).toBeInTheDocument();
    expect(within(portsTable).getByText("Local-only")).toBeInTheDocument();
    expect(within(portsTable).getByText("PostgreSQL")).toBeInTheDocument();
    expect(within(portsTable).getByText("SSH")).toBeInTheDocument();
  });

  it("renders Deep Inventory routes, ARP neighbors, spoof alert banner, and Wi-Fi details", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockFetchDeepNetworkInventory.mockResolvedValueOnce(
      makeInventory({
        arpSpoofSuspected: true,
        arpNeighbors: [
          {
            ipAddress: "10.0.0.1",
            macAddress: "aa:bb:cc:dd:ee:01",
            interface: "eth0",
            state: "REACHABLE",
            isGateway: true,
            duplicateMacWarning: true,
          },
          {
            ipAddress: "10.0.0.77",
            macAddress: "aa:bb:cc:dd:ee:01",
            interface: "eth0",
            state: "REACHABLE",
            isGateway: false,
            duplicateMacWarning: true,
          },
        ],
      }),
    );

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));

    // ARP Spoof banner
    const spoofBanner = await screen.findByTestId("arp-spoof-banner");
    expect(spoofBanner).toHaveTextContent("Potential ARP Spoofing Detected");

    // Wi-Fi panel
    const wifiCard = screen.getByTestId("wifi-card");
    expect(within(wifiCard).getByText("Office-Secure-5G")).toBeInTheDocument();
    expect(within(wifiCard).getByText("WPA3-SAE")).toBeInTheDocument();
    expect(within(wifiCard).getByText("-52 dBm")).toBeInTheDocument();

    // Extended interfaces table
    const extTable = screen.getByTestId("extended-interfaces-table");
    expect(within(extTable).getByText("1,000 Mbps")).toBeInTheDocument();
    expect(within(extTable).getByText("12,345")).toBeInTheDocument();

    // Routing table
    const routeTable = screen.getByTestId("routing-table");
    expect(within(routeTable).getByText("10.0.0.1")).toBeInTheDocument();
    expect(within(routeTable).getByText("Default")).toBeInTheDocument();

    // ARP neighbor table
    const arpTable = screen.getByTestId("arp-table");
    expect(within(arpTable).getByText("10.0.0.77")).toBeInTheDocument();
    expect(within(arpTable).getByText("Gateway")).toBeInTheDocument();
    expect(within(arpTable).getAllByText("Duplicate MAC")).toHaveLength(2);
  });

  it("keeps Network Diagnostics strictly on-demand and invokes it only on button click", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Must NEVER be called automatically on mount
    expect(mockRunNetworkDiagnostics).not.toHaveBeenCalled();

    // Click Run Diagnostics with checkbox unchecked (default offline-first)
    fireEvent.click(screen.getByRole("button", { name: "Run Diagnostics" }));

    await waitFor(() => {
      expect(mockRunNetworkDiagnostics).toHaveBeenCalledTimes(1);
    });
    expect(mockRunNetworkDiagnostics).toHaveBeenLastCalledWith(false);
    expect(await screen.findByText("Cloudflare DNS")).toBeInTheDocument();
    expect(screen.queryByText("198.51.100.10")).not.toBeInTheDocument();

    // Check "Include External IP Check" and run again
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Include External IP Check/i }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Run Diagnostics" }));

    await waitFor(() => {
      expect(mockRunNetworkDiagnostics).toHaveBeenCalledTimes(2);
    });
    expect(mockRunNetworkDiagnostics).toHaveBeenLastCalledWith(true);
    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument();
  });

  // ==========================================================================
  // Phase 2: Interactive Firewall, Exfiltration Shield & One-Click Blocking
  // ==========================================================================

  it("toggles Emergency Kill-Switch via header button and Ctrl+Shift+K shortcut", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockSetKillSwitch.mockImplementation(async (active) => ({
      success: true,
      message: active
        ? "Emergency Kill-Switch activated"
        : "Network restored",
      enforcementMode: "dry_run",
      processKilled: false,
      state: makeFirewallState({ killSwitchActive: active }),
    }));

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    const killBtn = screen.getByTestId("kill-switch-button");
    expect(killBtn).toHaveAttribute("aria-pressed", "false");
    expect(screen.queryByTestId("kill-switch-banner")).not.toBeInTheDocument();

    // Activate via header button
    fireEvent.click(killBtn);

    await waitFor(() => {
      expect(mockSetKillSwitch).toHaveBeenCalledWith(true);
    });
    expect(await screen.findByTestId("kill-switch-banner")).toBeInTheDocument();
    expect(killBtn).toHaveAttribute("aria-pressed", "true");

    // Deactivate via Ctrl+Shift+K keyboard shortcut
    fireEvent.keyDown(window, {
      key: "K",
      ctrlKey: true,
      shiftKey: true,
    });

    await waitFor(() => {
      expect(mockSetKillSwitch).toHaveBeenCalledWith(false);
    });
    await waitFor(() => {
      expect(
        screen.queryByTestId("kill-switch-banner"),
      ).not.toBeInTheDocument();
    });
    expect(killBtn).toHaveAttribute("aria-pressed", "false");

    // Activate again via Ctrl+Shift+K
    fireEvent.keyDown(window, {
      key: "k",
      ctrlKey: true,
      shiftKey: true,
    });

    await waitFor(() => {
      expect(mockSetKillSwitch).toHaveBeenCalledTimes(3);
    });
    expect(mockSetKillSwitch).toHaveBeenLastCalledWith(true);
    expect(await screen.findByTestId("kill-switch-banner")).toBeInTheDocument();
  });

  it("opens Was That You modal, displays process/SHA-256 mismatch details, and resolves with Block Always", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockResolveSecurityPrompt.mockResolvedValueOnce({
      success: true,
      message: "Blocked rogue-bin permanently",
      enforcementMode: "dry_run",
      processKilled: false,
      state: makeFirewallState({ pendingPrompts: [] }),
    });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Click pending prompt badge in header
    const pendingBtn = await screen.findByTestId("pending-prompts-button");
    expect(pendingBtn).toHaveTextContent("1 Prompt Pending");
    fireEvent.click(pendingBtn);

    const modal = await screen.findByTestId("security-prompt-modal");
    expect(modal).toHaveTextContent("Was This Action Initiated By You?");
    expect(within(modal).getByTestId("prompt-process-name")).toHaveTextContent(
      "rogue-bin",
    );
    expect(
      within(modal).getByTestId("prompt-remote-endpoint"),
    ).toHaveTextContent("198.51.100.66:4444");
    expect(within(modal).getByTestId("prompt-upload-rate")).toHaveTextContent(
      "1,850 KB/s",
    );

    // Verify expected vs observed SHA-256 mismatch panel
    const mismatchPanel = within(modal).getByTestId("hash-mismatch-panel");
    expect(mismatchPanel).toHaveTextContent(
      "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff",
    );
    expect(mismatchPanel).toHaveTextContent(
      "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    );

    // Click "Not Me — Block Always"
    fireEvent.click(
      within(modal).getByTestId("prompt-decision-block-always"),
    );

    await waitFor(() => {
      expect(mockResolveSecurityPrompt).toHaveBeenCalledWith(
        "prompt-1",
        "block_always",
      );
    });
    await waitFor(() => {
      expect(
        screen.queryByTestId("security-prompt-modal"),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByTestId("action-feedback-toast")).toHaveTextContent(
      "Blocked rogue-bin permanently",
    );
  });

  it("manages firewall rules in the Firewall tab (add, toggle, delete) and previews nftables plan", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const initialState = makeFirewallState();
    const addedRule = {
      id: "rule-3",
      targetType: "domain" as const,
      targetValue: "tracker.example.com",
      action: "block" as const,
      enabled: true,
      note: "Telemetry blocker",
      createdAtUnixMs: 1_733_220_010_000,
    };

    mockAddFirewallRule.mockResolvedValueOnce({
      success: true,
      message: "Added block rule for tracker.example.com",
      enforcementMode: "dry_run",
      processKilled: false,
      state: makeFirewallState({
        rules: [addedRule, ...initialState.rules],
      }),
    });

    mockToggleFirewallRule.mockResolvedValueOnce({
      success: true,
      message: "Paused rule rule-3",
      enforcementMode: "dry_run",
      processKilled: false,
      state: makeFirewallState({
        rules: [{ ...addedRule, enabled: false }, ...initialState.rules],
      }),
    });

    mockRemoveFirewallRule.mockResolvedValueOnce({
      success: true,
      message: "Removed rule rule-3",
      enforcementMode: "dry_run",
      processKilled: false,
      state: initialState,
    });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Navigate to Firewall tab (lazy-loaded)
    fireEvent.click(screen.getByTestId("tab-firewall"));
    expect(await screen.findByTestId("firewall-tab")).toBeInTheDocument();

    // Add a new domain block rule
    fireEvent.change(screen.getByLabelText("Target Type"), {
      target: { value: "domain" },
    });
    fireEvent.change(screen.getByLabelText("Target Value"), {
      target: { value: "tracker.example.com" },
    });
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "block" },
    });
    fireEvent.change(screen.getByLabelText("Note (Optional)"), {
      target: { value: "Telemetry blocker" },
    });
    fireEvent.click(screen.getByTestId("add-rule-submit"));

    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "domain",
        "tracker.example.com",
        "block",
        "Telemetry blocker",
      );
    });

    const rulesTable = screen.getByTestId("firewall-rules-table");
    expect(
      within(rulesTable).getByText("tracker.example.com"),
    ).toBeInTheDocument();

    // Toggle the newly added rule off
    fireEvent.click(screen.getByTestId("toggle-rule-rule-3"));
    await waitFor(() => {
      expect(mockToggleFirewallRule).toHaveBeenCalledWith("rule-3", false);
    });

    // Delete the rule
    fireEvent.click(screen.getByTestId("delete-rule-rule-3"));
    await waitFor(() => {
      expect(mockRemoveFirewallRule).toHaveBeenCalledWith("rule-3");
    });

    // Expand nftables preview
    fireEvent.click(screen.getByTestId("toggle-nftables-preview"));
    expect(screen.getByTestId("nftables-preview-code")).toHaveTextContent(
      "table inet neteye",
    );
  });

  it("supports one-click Cut App, Block IP in Live Traffic and Block Port in Listening Ports", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockAddFirewallRule.mockImplementation(
      async (targetType, targetValue, action, note) => ({
        success: true,
        message: `Applied ${action} for ${targetType} ${targetValue}`,
        enforcementMode: "dry_run",
        processKilled: false,
        state: makeFirewallState({
          rules: [
            {
              id: `rule-${targetType}-${targetValue}`,
              targetType,
              targetValue,
              action,
              enabled: true,
              note: note ?? null,
              createdAtUnixMs: 1_733_220_020_000,
            },
            ...makeFirewallState().rules,
          ],
        }),
      }),
    );

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Live Traffic tab -> Cut App & Block IP on conn-danger (rogue-bin -> 198.51.100.77)
    fireEvent.click(screen.getByTestId("tab-traffic"));

    fireEvent.click(screen.getByTestId("cut-app-conn-danger"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "app",
        "rogue-bin",
        "block",
        null,
      );
    });

    fireEvent.click(screen.getByTestId("block-ip-conn-danger"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "ip",
        "198.51.100.77",
        "block",
        null,
      );
    });

    // Listening Ports tab -> Block Port 22
    fireEvent.click(screen.getByTestId("tab-ports"));
    fireEvent.click(screen.getByTestId("block-port-22"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "port",
        "22",
        "block",
        null,
      );
    });
  });

  // ==========================================================================
  // Phase 3: Privacy & Anonymity Shield (DNS, WireGuard, Tor & Leak Protection)
  // ==========================================================================

  it("switches to Privacy Shield tab and runs a Leak Audit displaying score and check results", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const auditedState = makePrivacyState({
      lastLeakAudit: {
        privacyScore: 85,
        overallRisk: "safe",
        dnsLeakRisk: "safe",
        ipv6LeakRisk: "safe",
        activeTunnelKind: "wireguard",
        checks: [
          {
            id: "encrypted_dns",
            passed: true,
            severity: "safe",
            summary: "Encrypted DNS active (DoH · quad9)",
            detail: "Upstream endpoint: https://dns.quad9.net/dns-query",
          },
          {
            id: "block_plain_dns",
            passed: true,
            severity: "safe",
            summary: "Port 53 plaintext DNS egress blocked",
            detail: "Direct UDP/TCP port 53 rejected.",
          },
        ],
        auditedAtUnixMs: 1_733_220_050_000,
      },
    });
    mockRunPrivacyLeakAudit.mockResolvedValueOnce({
      success: true,
      message: "Leak audit completed — Privacy Score 85/100",
      enforcementMode: "dry_run",
      state: auditedState,
    });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Open Privacy Shield tab (lazy-loaded)
    fireEvent.click(screen.getByTestId("tab-privacy"));
    expect(await screen.findByTestId("privacy-tab")).toBeInTheDocument();
    expect(await screen.findByTestId("privacy-score-value")).toHaveTextContent(
      "—",
    );

    // Run Leak Audit
    fireEvent.click(screen.getByTestId("run-leak-audit-button"));

    await waitFor(() => {
      expect(mockRunPrivacyLeakAudit).toHaveBeenCalledTimes(1);
    });

    expect(screen.getByTestId("privacy-score-value")).toHaveTextContent("85");
    expect(screen.getByTestId("active-tunnel-badge")).toHaveTextContent(
      "WireGuard",
    );
    const checksList = screen.getByTestId("leak-audit-checks");
    expect(checksList).toHaveTextContent("Encrypted DNS active (DoH · quad9)");
    expect(checksList).toHaveTextContent("Port 53 plaintext DNS egress blocked");
  });

  it("tests a domain in the Live Domain Test box and renders blocked and allowed results", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockTestDnsDomain
      .mockResolvedValueOnce({
        domain: "doubleclick.net",
        blocked: true,
        category: "ads",
        reason: "Matched offline ads blocklist",
        upstreamEndpoint: "https://dns.quad9.net/dns-query",
        protocol: "doh",
      })
      .mockResolvedValueOnce({
        domain: "github.com",
        blocked: false,
        category: null,
        reason: "Clean domain — forwarded via DoH (quad9)",
        upstreamEndpoint: "https://dns.quad9.net/dns-query",
        protocol: "doh",
      });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-privacy"));

    // Test a blocked ad domain
    fireEvent.change(await screen.findByTestId("dns-test-input"), {
      target: { value: "doubleclick.net" },
    });
    fireEvent.click(screen.getByTestId("dns-test-submit"));

    await waitFor(() => {
      expect(mockTestDnsDomain).toHaveBeenCalledWith("doubleclick.net");
    });
    const blockedResult = await screen.findByTestId("dns-test-result");
    expect(blockedResult).toHaveTextContent("Blocked — ads");
    expect(blockedResult).toHaveTextContent("https://dns.quad9.net/dns-query");

    // Test an allowed domain
    fireEvent.change(screen.getByTestId("dns-test-input"), {
      target: { value: "github.com" },
    });
    fireEvent.click(screen.getByTestId("dns-test-submit"));

    await waitFor(() => {
      expect(mockTestDnsDomain).toHaveBeenCalledWith("github.com");
    });
    expect(screen.getByTestId("dns-test-result")).toHaveTextContent("Allowed");
  });

  it("imports a WireGuard .conf profile and toggles Leak Protection switches", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makePrivacyState();
    const sampleConf =
      "[Interface]\nPrivateKey = SUPERSECRETKEY\nAddress = 10.20.0.2/32\n\n[Peer]\nPublicKey = AbCdEf1234567890ZyXwVu\nEndpoint = ch-wg.example.net:51820\nAllowedIPs = 0.0.0.0/0";

    const afterImport = makePrivacyState({
      wireguardProfiles: [
        {
          id: "wg-new",
          name: "Zurich-WG",
          interfaceAddresses: ["10.20.0.2/32"],
          dnsServers: [],
          mtu: null,
          endpoint: "ch-wg.example.net:51820",
          peerPublicKeyPreview: "AbCdEf1234…ZyXwVu",
          allowedIps: ["0.0.0.0/0"],
          persistentKeepalive: null,
          hasPresharedKey: false,
          active: false,
          splitTunnelMode: "all_traffic",
          splitTunnelApps: [],
          importedAtUnixMs: 1_733_220_060_000,
        },
        ...baseState.wireguardProfiles,
      ],
    });

    mockImportWireguardProfile.mockResolvedValueOnce({
      success: true,
      message: 'Imported WireGuard profile "Zurich-WG"',
      enforcementMode: "dry_run",
      state: afterImport,
    });

    mockUpdateLeakProtection.mockResolvedValueOnce({
      success: true,
      message: "Leak protection updated",
      enforcementMode: "dry_run",
      state: {
        ...afterImport,
        leakProtection: {
          ...afterImport.leakProtection,
          strictTunnelKillSwitch: true,
        },
      },
    });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-privacy"));

    // Import WireGuard .conf profile
    fireEvent.change(await screen.findByTestId("wg-profile-name-input"), {
      target: { value: "Zurich-WG" },
    });
    fireEvent.change(screen.getByTestId("wg-config-textarea"), {
      target: { value: sampleConf },
    });
    fireEvent.click(screen.getByTestId("wg-import-submit"));

    await waitFor(() => {
      expect(mockImportWireguardProfile).toHaveBeenCalledWith(
        "Zurich-WG",
        sampleConf,
      );
    });
    expect(screen.getByTestId("wg-profile-wg-new")).toHaveTextContent(
      "Zurich-WG",
    );
    expect(screen.getByTestId("wg-profile-wg-new")).toHaveTextContent(
      "ch-wg.example.net:51820",
    );

    // Toggle Strict Tunnel Kill-Switch leak protection switch
    fireEvent.click(screen.getByTestId("leak-toggle-kill-switch"));
    await waitFor(() => {
      expect(mockUpdateLeakProtection).toHaveBeenCalledWith({
        strictTunnelKillSwitch: true,
        blockPlainDns: true,
        blockIpv6Leaks: true,
      });
    });

    // Expand privacy nftables preview
    fireEvent.click(screen.getByTestId("toggle-privacy-nftables"));
    expect(screen.getByTestId("privacy-nftables-code")).toHaveTextContent(
      "table inet neteye_privacy",
    );
  });

  it("toggles Tor Mode and Local DNS Proxy in Privacy Shield tab", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makePrivacyState();

    mockUpdateTorConfig.mockResolvedValueOnce({
      success: true,
      message: "Tor routing enabled",
      enforcementMode: "dry_run",
      state: {
        ...baseState,
        tor: {
          ...baseState.tor,
          enabled: true,
        },
      },
    });

    mockSetDnsProxyRunning.mockResolvedValueOnce({
      success: true,
      message: "Local DNS proxy stopped",
      enforcementMode: "dry_run",
      state: {
        ...baseState,
        tor: {
          ...baseState.tor,
          enabled: true,
        },
        runtime: {
          ...baseState.runtime,
          dnsProxyRunning: false,
          dnsProxyAddress: null,
        },
      },
    });

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-privacy"));

    // Toggle Tor Mode ON
    const torToggle = await screen.findByTestId("tor-mode-toggle");
    expect(torToggle).toHaveAttribute("aria-checked", "false");
    fireEvent.click(torToggle);

    await waitFor(() => {
      expect(mockUpdateTorConfig).toHaveBeenCalledWith({
        enabled: true,
        routingMode: "selected_apps",
        socksPort: 9050,
        exitCountry: null,
        useBridges: false,
        routedApps: ["firefox"],
      });
    });
    expect(torToggle).toHaveAttribute("aria-checked", "true");

    // Toggle Local DNS Proxy OFF
    const proxyToggle = screen.getByTestId("dns-proxy-toggle");
    expect(proxyToggle).toHaveAttribute("aria-checked", "true");
    fireEvent.click(proxyToggle);

    await waitFor(() => {
      expect(mockSetDnsProxyRunning).toHaveBeenCalledWith(false);
    });
    expect(proxyToggle).toHaveAttribute("aria-checked", "false");
  });

  // ==========================================================================
  // Phase 4: Android APK & Mobile Shield (VpnService, Per-App Firewall & ADB)
  // ==========================================================================

  it("switches to Android APK tab and renders VpnService status, apps list, and NetEyeVpnService JSON plan preview", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Navigate to System -> Android APK sub-tab
    fireEvent.click(screen.getByTestId("tab-system"));
    const androidSubTab = await screen.findByTestId("system-subtab-android");
    expect(androidSubTab).toHaveTextContent("Android APK");

    fireEvent.click(androidSubTab);
    expect(await screen.findByTestId("android-tab")).toBeInTheDocument();
    expect(
      await screen.findByTestId("android-platform-pill"),
    ).toHaveTextContent("Desktop Staging / ADB Bridge");
    expect(screen.getByTestId("android-vpn-enabled-toggle")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(screen.getByTestId("android-total-apps-count")).toHaveTextContent(
      "4",
    );
    expect(screen.getByTestId("android-blocked-apps-count")).toHaveTextContent(
      "1",
    );

    // Apps list renders expected packages and protects com.owog.neteye
    const appsList = screen.getByTestId("android-apps-list");
    expect(within(appsList).getByText("TikTok")).toBeInTheDocument();
    expect(within(appsList).getByText("Instagram")).toBeInTheDocument();
    expect(within(appsList).getByText("Firefox")).toBeInTheDocument();
    expect(
      screen.getByTestId("android-app-block-com.owog.neteye"),
    ).toBeDisabled();
    expect(
      screen.getByTestId("android-app-block-com.owog.neteye"),
    ).toHaveTextContent("Self-Protected");

    // Expand NetEyeVpnService JSON plan preview
    fireEvent.click(screen.getByTestId("android-toggle-vpn-plan-json"));
    const jsonPreview = screen.getByTestId("android-vpn-plan-json");
    expect(jsonPreview).toHaveTextContent("com.zhiliaoapp.musically");
    expect(jsonPreview).toHaveTextContent("com.owog.neteye");
    expect(jsonPreview).toHaveTextContent("direct_filtered");
  });

  it("toggles an Android app internet block button and invokes setAndroidAppPolicy", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makeAndroidState();

    const afterBlock = makeAndroidState({
      apps: baseState.apps.map((app) =>
        app.packageName === "com.instagram.android"
          ? { ...app, blocked: true }
          : app,
      ),
      blockedAppsCount: 2,
    });

    const afterUnblock = makeAndroidState({
      apps: baseState.apps.map((app) =>
        app.packageName === "com.instagram.android"
          ? { ...app, blocked: false }
          : app,
      ),
      blockedAppsCount: 1,
    });

    mockSetAndroidAppPolicy
      .mockResolvedValueOnce({
        success: true,
        message: "Blocked Instagram (com.instagram.android)",
        state: afterBlock,
      })
      .mockResolvedValueOnce({
        success: true,
        message: "Allowed Instagram (com.instagram.android)",
        state: afterUnblock,
      });

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-android"));

    const instagramBtn = await screen.findByTestId(
      "android-app-block-com.instagram.android",
    );
    expect(instagramBtn).toHaveTextContent("Block Internet");

    // Block Instagram
    fireEvent.click(instagramBtn);
    await waitFor(() => {
      expect(mockSetAndroidAppPolicy).toHaveBeenCalledWith({
        packageName: "com.instagram.android",
        blocked: true,
        allowWifi: true,
        allowCellular: true,
        allowBackground: false,
        routeViaExit: "direct_filtered",
      });
    });
    expect(instagramBtn).toHaveTextContent("Allow Internet");
    expect(screen.getByTestId("android-blocked-apps-count")).toHaveTextContent(
      "2",
    );

    // Unblock Instagram
    fireEvent.click(instagramBtn);
    await waitFor(() => {
      expect(mockSetAndroidAppPolicy).toHaveBeenLastCalledWith({
        packageName: "com.instagram.android",
        blocked: false,
        allowWifi: true,
        allowCellular: true,
        allowBackground: false,
        routeViaExit: "direct_filtered",
      });
    });
    expect(instagramBtn).toHaveTextContent("Block Internet");
  });

  it("updates VpnService upstream exit to wireguard and saves configuration", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makeAndroidState();

    const updatedState = makeAndroidState({
      vpnConfig: {
        ...baseState.vpnConfig,
        upstreamExit: "wireguard",
        dnsServer: "https://dns.quad9.net/dns-query",
        strictLockdown: true,
      },
      vpnIntentPlan: {
        ...baseState.vpnIntentPlan,
        mtu: 1280,
        upstreamExit: "wireguard",
        strictLockdown: true,
      },
    });

    mockUpdateAndroidVpnConfig.mockResolvedValueOnce({
      success: true,
      message: "Android VpnService configuration updated (wireguard)",
      state: updatedState,
    });

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-android"));

    // Select WireGuard Tunnel exit, update DNS, enable Strict Lockdown, and save
    fireEvent.click(await screen.findByTestId("android-exit-wireguard"));
    fireEvent.change(screen.getByTestId("android-dns-input"), {
      target: { value: "https://dns.quad9.net/dns-query" },
    });
    fireEvent.click(screen.getByTestId("android-toggle-lockdown"));
    fireEvent.click(screen.getByTestId("android-vpn-save-button"));

    await waitFor(() => {
      expect(mockUpdateAndroidVpnConfig).toHaveBeenCalledWith({
        enabled: true,
        mode: "rootless_vpn",
        upstreamExit: "wireguard",
        dnsServer: "https://dns.quad9.net/dns-query",
        blockAdsTrackers: true,
        blockBackgroundByDefault: true,
        strictLockdown: true,
        notifyNewAppConnections: true,
      });
    });
    expect(screen.getByTestId("android-tunnel-mtu")).toHaveTextContent("1280");
    expect(screen.getByTestId("action-feedback-toast")).toHaveTextContent(
      "Android VpnService configuration updated (wireguard)",
    );
  });

  it("adds a custom Android package, toggles opt-in Root Diagnostics consent, and scans ADB devices", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makeAndroidState();

    const stateAfterAdd = makeAndroidState({
      apps: [
        {
          packageName: "com.example.tracker",
          appName: "Tracker Demo",
          uid: 10311,
          category: "user",
          hasInternetPermission: true,
          allowWifi: true,
          allowCellular: true,
          allowBackground: false,
          routeViaExit: "direct_filtered",
          blocked: false,
          riskLevel: "safe",
          riskReasons: ["clean"],
          lastSeenRxBytes: 0,
          lastSeenTxBytes: 0,
        },
        ...baseState.apps,
      ],
      totalAppsCount: 5,
    });

    const stateAfterRoot = {
      ...stateAfterAdd,
      vpnConfig: {
        ...stateAfterAdd.vpnConfig,
        rootDiagnosticsEnabled: true,
      },
      rootDiagnostics: {
        ...stateAfterAdd.rootDiagnostics,
        rootModeConsented: true,
        socketCount: 38,
      },
    };

    const stateAfterAdb = {
      ...stateAfterRoot,
      adbDevices: [
        {
          serial: "R58M1234ABC",
          state: "device",
          model: "Pixel_8_Pro",
          device: "husky",
          transportId: "2",
        },
      ],
    };

    mockAddAndroidAppEntry.mockResolvedValueOnce({
      success: true,
      message: "Added Tracker Demo (com.example.tracker)",
      state: stateAfterAdd,
    });
    mockSetAndroidRootConsent.mockResolvedValueOnce({
      success: true,
      message: "Opt-in read-only root diagnostics enabled",
      state: stateAfterRoot,
    });
    mockScanAdbDevices.mockResolvedValueOnce({
      success: true,
      message: "ADB scan found 1 connected Android device",
      state: stateAfterAdb,
    });

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-android"));

    // 1. Add custom package entry
    fireEvent.change(await screen.findByTestId("android-add-package-input"), {
      target: { value: "com.example.tracker" },
    });
    fireEvent.change(screen.getByTestId("android-add-name-input"), {
      target: { value: "Tracker Demo" },
    });
    fireEvent.change(screen.getByTestId("android-add-category-select"), {
      target: { value: "user" },
    });
    fireEvent.click(screen.getByTestId("android-add-app-submit"));

    await waitFor(() => {
      expect(mockAddAndroidAppEntry).toHaveBeenCalledWith(
        "com.example.tracker",
        "Tracker Demo",
        "user",
      );
    });
    expect(
      screen.getByTestId("android-app-com.example.tracker"),
    ).toHaveTextContent("Tracker Demo");

    // 2. Toggle opt-in Root Diagnostics consent ON
    const rootToggle = screen.getByTestId("android-root-consent-toggle");
    expect(rootToggle).toHaveAttribute("aria-checked", "false");
    fireEvent.click(rootToggle);

    await waitFor(() => {
      expect(mockSetAndroidRootConsent).toHaveBeenCalledWith(true);
    });
    expect(rootToggle).toHaveAttribute("aria-checked", "true");

    // 3. Scan ADB devices
    fireEvent.click(screen.getByTestId("android-scan-adb-button"));

    await waitFor(() => {
      expect(mockScanAdbDevices).toHaveBeenCalledTimes(1);
    });
    expect(
      screen.getByTestId("android-adb-device-R58M1234ABC"),
    ).toHaveTextContent("Pixel_8_Pro");
    expect(
      screen.getByTestId("android-adb-device-R58M1234ABC"),
    ).toHaveTextContent("R58M1234ABC");
  });

  // ==========================================================================
  // Phase 5: Browser Companion Shield (Chrome/Firefox MV3 & Native Messaging)
  // ==========================================================================

  it("switches to Browser Shield tab and renders telemetry counters, native host targets, and manifest JSON previews", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Navigate to System -> Browser Extension sub-tab
    fireEvent.click(screen.getByTestId("tab-system"));
    const browserSubTab = await screen.findByTestId("system-subtab-browser");
    expect(browserSubTab).toHaveTextContent("Browser Extension");

    fireEvent.click(browserSubTab);
    expect(await screen.findByTestId("browser-tab")).toBeInTheDocument();
    expect(
      await screen.findByTestId("browser-connection-badge"),
    ).toHaveTextContent("Connected");
    expect(screen.getByTestId("browser-kpi-tracking-params")).toHaveTextContent(
      "148",
    );
    expect(screen.getByTestId("browser-kpi-fingerprint")).toHaveTextContent(
      "37",
    );
    expect(screen.getByTestId("browser-kpi-webrtc")).toHaveTextContent("9");
    expect(screen.getByTestId("browser-kpi-tabs")).toHaveTextContent("12");

    // Verify Chrome, Chromium, and Firefox native host targets
    expect(screen.getByTestId("browser-target-chrome")).toHaveTextContent(
      "Installed",
    );
    expect(screen.getByTestId("browser-target-chromium")).toHaveTextContent(
      "Not Installed",
    );
    expect(screen.getByTestId("browser-target-firefox")).toHaveTextContent(
      "Installed",
    );

    // Expand Chrome & Firefox Native Host Manifest JSON previews
    fireEvent.click(screen.getByTestId("browser-toggle-chrome-manifest"));
    expect(screen.getByTestId("browser-chrome-manifest-json")).toHaveTextContent(
      "allowed_origins",
    );

    fireEvent.click(screen.getByTestId("browser-toggle-firefox-manifest"));
    expect(
      screen.getByTestId("browser-firefox-manifest-json"),
    ).toHaveTextContent("neteye-companion@owog.dev");
  });

  it("toggles WebRTC Leak Block and Fingerprint Hardening settings and saves via updateBrowserShieldSettings", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makeBrowserCompanionState();

    const updatedState = makeBrowserCompanionState({
      settings: {
        ...baseState.settings,
        webrtcLeakBlock: false,
        fingerprintHardening: false,
        globalPrivacyControl: false,
      },
    });

    mockUpdateBrowserShieldSettings.mockResolvedValueOnce({
      success: true,
      message: "Browser shield hardening settings saved",
      state: updatedState,
    });

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-browser"));

    const webrtcToggle = await screen.findByTestId("browser-toggle-webrtc");
    const fingerprintToggle = screen.getByTestId("browser-toggle-fingerprint");
    const gpcToggle = screen.getByTestId("browser-toggle-gpc");

    expect(webrtcToggle).toHaveAttribute("aria-checked", "true");
    expect(fingerprintToggle).toHaveAttribute("aria-checked", "true");

    fireEvent.click(webrtcToggle);
    fireEvent.click(fingerprintToggle);
    fireEvent.click(gpcToggle);
    fireEvent.click(screen.getByTestId("browser-save-settings-button"));

    await waitFor(() => {
      expect(mockUpdateBrowserShieldSettings).toHaveBeenCalledWith({
        webrtcLeakBlock: false,
        fingerprintHardening: false,
        canvasNoise: true,
        webglMasking: true,
        audioNoise: true,
        trackingParamStripping: true,
        globalPrivacyControl: false,
        syncWithDesktopKillSwitch: true,
      });
    });

    expect(webrtcToggle).toHaveAttribute("aria-checked", "false");
    expect(fingerprintToggle).toHaveAttribute("aria-checked", "false");
    expect(screen.getByTestId("action-feedback-toast")).toHaveTextContent(
      "Browser shield hardening settings saved",
    );
  });

  it("adds and removes an exempt domain and syncs companion heartbeat telemetry", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const baseState = makeBrowserCompanionState();

    const stateAfterAdd = makeBrowserCompanionState({
      settings: {
        ...baseState.settings,
        exemptDomains: ["meet.jit.si", "figma.com"],
      },
    });

    const stateAfterRemove = makeBrowserCompanionState({
      settings: {
        ...baseState.settings,
        exemptDomains: ["meet.jit.si"],
      },
    });

    const stateAfterSync = makeBrowserCompanionState({
      telemetry: {
        ...baseState.telemetry,
        trackingParamsStripped: 155,
      },
    });

    mockAddBrowserExemptDomain.mockResolvedValueOnce({
      success: true,
      message: "Added figma.com to browser exemptions",
      state: stateAfterAdd,
    });
    mockRemoveBrowserExemptDomain.mockResolvedValueOnce({
      success: true,
      message: "Removed figma.com from browser exemptions",
      state: stateAfterRemove,
    });
    mockSyncBrowserCompanionTelemetry.mockResolvedValueOnce({
      success: true,
      message: "Browser companion heartbeat synchronized",
      state: stateAfterSync,
    });

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-browser"));

    // Add exempt domain
    fireEvent.change(await screen.findByTestId("browser-exempt-domain-input"), {
      target: { value: "figma.com" },
    });
    fireEvent.click(screen.getByTestId("browser-add-exempt-submit"));

    await waitFor(() => {
      expect(mockAddBrowserExemptDomain).toHaveBeenCalledWith("figma.com");
    });
    expect(
      screen.getByTestId("browser-exempt-pill-figma.com"),
    ).toBeInTheDocument();

    // Remove exempt domain
    fireEvent.click(screen.getByTestId("browser-remove-exempt-figma.com"));

    await waitFor(() => {
      expect(mockRemoveBrowserExemptDomain).toHaveBeenCalledWith("figma.com");
    });
    expect(
      screen.queryByTestId("browser-exempt-pill-figma.com"),
    ).not.toBeInTheDocument();

    // Sync heartbeat telemetry
    fireEvent.click(screen.getByTestId("browser-sync-heartbeat-button"));

    await waitFor(() => {
      expect(mockSyncBrowserCompanionTelemetry).toHaveBeenCalledWith({
        trackingParamsStripped: 148,
        fingerprintAttemptsMitigated: 37,
        webrtcLeaksBlocked: 9,
        blockedTrackersCount: 64,
        activeProtectedTabs: 12,
      });
    });
    expect(screen.getByTestId("browser-kpi-tracking-params")).toHaveTextContent(
      "155",
    );
  });

  // ==========================================================================
  // Pro UI, Lazy Loading, Service-App Atlas & Plain-Language Beginner Guide
  // ==========================================================================

  it("loads secondary telemetry lazily on demand rather than on initial mount", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Core data fetched on mount (including telemetry & lightweight inventory for Wi-Fi card)
    expect(mockFetchNetworkOverview).toHaveBeenCalledTimes(1);
    expect(mockFetchLiveTrafficSnapshot).toHaveBeenCalledTimes(1);
    expect(mockFetchFirewallState).toHaveBeenCalledTimes(1);
    expect(mockSampleLiveTelemetry).toHaveBeenCalledTimes(1);
    expect(mockFetchDeepNetworkInventory).toHaveBeenCalledTimes(1);

    // Secondary heavy sections are NOT fetched until visited
    expect(mockFetchServiceAppAtlas).not.toHaveBeenCalled();
    expect(mockFetchPrivacyState).not.toHaveBeenCalled();
    expect(mockFetchAndroidState).not.toHaveBeenCalled();
    expect(mockFetchBrowserCompanionState).not.toHaveBeenCalled();

    // Visit Apps & Services -> triggers lazy atlas fetch once
    fireEvent.click(screen.getByTestId("tab-services"));
    await waitFor(() => {
      expect(mockFetchServiceAppAtlas).toHaveBeenCalledTimes(1);
    });
  });

  it("renders Apps & Services Atlas in By Service and By Application modes with one-click blocking", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockAddFirewallRule.mockImplementation(
      async (targetType, targetValue, action, note) => ({
        success: true,
        message: `Applied ${action} for ${targetType} ${targetValue}`,
        enforcementMode: "dry_run",
        processKilled: false,
        state: makeFirewallState({
          rules: [
            {
              id: `rule-${targetType}-${targetValue}`,
              targetType,
              targetValue,
              action,
              enabled: true,
              note: note ?? null,
              createdAtUnixMs: 1_733_220_090_000,
            },
            ...makeFirewallState().rules,
          ],
        }),
      }),
    );

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("tab-services"));
    expect(await screen.findByTestId("atlas-services-list")).toBeInTheDocument();
    expect(screen.getByTestId("atlas-total-services")).toHaveTextContent("3");
    expect(screen.getByTestId("atlas-total-apps")).toHaveTextContent("3");

    // Select HTTPS service and verify plain-language guide + consumers list
    fireEvent.click(screen.getByTestId("atlas-service-row-svc-https-443"));
    const inspector = screen.getByTestId("atlas-detail-inspector");
    expect(inspector).toHaveTextContent("What is this service?");
    expect(inspector).toHaveTextContent("HTTPS encrypts communication");
    expect(within(inspector).getByTestId("atlas-consumer-firefox")).toBeInTheDocument();
    expect(within(inspector).getByTestId("atlas-consumer-code")).toBeInTheDocument();

    // One-click Cut App on code from By Service inspector
    fireEvent.click(within(inspector).getByTestId("atlas-cut-app-code"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "app",
        "code",
        "block",
        "Blocked from HTTPS atlas",
      );
    });

    // One-click Block Port 443
    fireEvent.click(within(inspector).getByTestId("atlas-block-port-443"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "port",
        "443",
        "block",
        "Blocked HTTPS (port 443)",
      );
    });

    // Switch to By Application mode
    fireEvent.click(screen.getByTestId("atlas-mode-apps"));
    expect(screen.getByTestId("atlas-apps-list")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("atlas-app-row-rogue-bin"));
    expect(inspector).toHaveTextContent("What is this app?");
    expect(inspector).toHaveTextContent("/tmp/rogue-bin");

    // Cut rogue-bin internet from By Application inspector
    fireEvent.click(within(inspector).getByTestId("atlas-app-cut-rogue-bin"));
    await waitFor(() => {
      expect(mockAddFirewallRule).toHaveBeenCalledWith(
        "app",
        "rogue-bin",
        "block",
        "Blocked via Apps & Services Atlas",
      );
    });
  });

  it("opens plain-language Live Traffic Connection Inspector on row click and paginates >50 rows", async () => {
    const manyConnections = Array.from({ length: 65 }, (_, index) => ({
      id: `conn-bulk-${index}`,
      protocol: "tcp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "10.0.0.25",
      localPort: 40000 + index,
      remoteAddress: "140.82.121.4",
      remotePort: 443,
      remoteHost: `host-${index}.example.org`,
      pid: 3001,
      processName: "firefox",
      processPath: "/usr/lib/firefox/firefox",
      processSha256: null,
      isEncryptedPort: true,
      riskLevel: "safe" as const,
      riskReasons: ["encrypted_known_service"],
      threatCategory: null,
      promptRecommended: false,
    }));

    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockFetchLiveTrafficSnapshot.mockResolvedValueOnce(
      makeTraffic({
        connections: manyConnections,
        summary: {
          totalConnections: 65,
          outboundCount: 65,
          inboundCount: 0,
          listeningCount: 0,
          safeCount: 65,
          suspiciousCount: 0,
          dangerCount: 0,
        },
      }),
    );

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("tab-traffic"));
    const table = screen.getByTestId("live-traffic-table");

    // Only 50 rows mounted initially for low-resource DOM
    expect(within(table).getAllByRole("row")).toHaveLength(51); // 1 header + 50 rows

    // Click row to open plain-language Connection Inspector
    fireEvent.click(screen.getByTestId("traffic-row-conn-bulk-0"));
    expect(screen.getByTestId("connection-inspector")).toBeInTheDocument();
    expect(
      screen.getByTestId("connection-inspector-summary"),
    ).toHaveTextContent("Mozilla Firefox (PID 3001)");

    // Click Show more (+15) to render remaining rows
    fireEvent.click(screen.getByTestId("traffic-show-more"));
    expect(within(table).getAllByRole("row")).toHaveLength(66); // 1 header + 65 rows
  });

  it("opens Beginner Glossary Drawer and contextual InfoTip popovers in EN and TR", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Open contextual InfoTip on Default Gateway
    fireEvent.click(screen.getByTestId("infotip-gateway"));
    const popover = screen.getByTestId("infotip-popover-gateway");
    expect(popover).toHaveTextContent("Default Gateway (Your Router)");

    // Open Glossary Drawer from sidebar footer
    fireEvent.click(screen.getByTestId("open-glossary-button"));
    const drawer = screen.getByTestId("glossary-drawer");
    expect(drawer).toHaveTextContent("Network & Security Guide");

    // Filter glossary by search query
    fireEvent.change(screen.getByTestId("glossary-search-input"), {
      target: { value: "ESTABLISHED" },
    });
    expect(
      within(drawer).getByTestId("glossary-entry-state-established"),
    ).toBeInTheDocument();
    expect(
      within(drawer).queryByTestId("glossary-entry-ip-address"),
    ).not.toBeInTheDocument();

    // Close drawer
    fireEvent.click(screen.getByTestId("glossary-close-button"));
    expect(screen.queryByTestId("glossary-drawer")).not.toBeInTheDocument();
  });

  // ==========================================================================
  // Flagship Telemetry, HWiNFO Sensors, Command Palette & Ergonomics Tests
  // ==========================================================================

  it("renders Bandwidth Chart, HWiNFO Current/Min/Avg/Peak sensors, and resets stats via Reset button", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Bandwidth SVG chart and live RX/TX readouts
    expect(screen.getByTestId("bandwidth-svg-chart")).toBeInTheDocument();
    expect(screen.getByTestId("telemetry-current-rx")).toHaveTextContent(
      "512 KB/s",
    );
    expect(screen.getByTestId("telemetry-current-tx")).toHaveTextContent(
      "128 KB/s",
    );
    expect(screen.getByTestId("telemetry-peak-rx")).toHaveTextContent(
      "1.5 MB/s",
    );

    // HWiNFO-style per-interface sensor matrix
    const sensors = screen.getByTestId("hwinfo-sensors-table");
    const eth0Row = within(sensors).getByTestId("sensor-row-eth0");
    expect(eth0Row).toHaveTextContent("512 KB/s");
    expect(eth0Row).toHaveTextContent("100 KB/s");
    expect(eth0Row).toHaveTextContent("400 KB/s");
    expect(eth0Row).toHaveTextContent("1.5 MB/s");

    // Wi-Fi card is visible immediately on Overview launch
    expect(screen.getByTestId("wifi-card")).toHaveTextContent(
      "Office-Secure-5G",
    );

    // Activity timeline renders new process event
    expect(screen.getByTestId("activity-timeline")).toHaveTextContent(
      "rogue-bin",
    );

    // Reset Min/Max/Avg stats
    fireEvent.click(screen.getByTestId("reset-telemetry-stats-button"));
    await waitFor(() => {
      expect(mockResetTelemetryStats).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByTestId("telemetry-peak-rx")).toHaveTextContent("0 B/s");
  });

  it("exports Markdown and JSON security reports from Overview", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    const origCreateObjectUrl = URL.createObjectURL;
    const origRevokeObjectUrl = URL.revokeObjectURL;
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => "blob:neteye-test");
    URL.revokeObjectURL = vi.fn();

    try {
      render(<App />);
      expect(await screen.findByText("workstation-01")).toBeInTheDocument();

      fireEvent.click(screen.getByTestId("export-report-md"));
      await waitFor(() => {
        expect(mockExportSecurityReport).toHaveBeenCalledWith("markdown");
      });
      expect(screen.getByTestId("action-feedback-toast")).toHaveTextContent(
        "MARKDOWN",
      );

      fireEvent.click(screen.getByTestId("export-report-json"));
      await waitFor(() => {
        expect(mockExportSecurityReport).toHaveBeenCalledWith("json");
      });
      expect(clickSpy).toHaveBeenCalledTimes(2);
    } finally {
      clickSpy.mockRestore();
      URL.createObjectURL = origCreateObjectUrl;
      URL.revokeObjectURL = origRevokeObjectUrl;
    }
  });

  it("opens Ctrl+K Command Palette, filters commands, and navigates cleanly", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Open via Ctrl+K
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const palette = await screen.findByTestId("command-palette");
    const input = within(palette).getByTestId("command-palette-input");

    // Filter for Open Ports
    fireEvent.change(input, { target: { value: "Open Ports" } });
    expect(
      within(palette).getByTestId("command-item-nav-ports"),
    ).toBeInTheDocument();
    expect(
      within(palette).queryByTestId("command-item-nav-privacy"),
    ).not.toBeInTheDocument();

    // Select Open Ports command
    fireEvent.click(within(palette).getByTestId("command-item-nav-ports"));
    expect(screen.queryByTestId("command-palette")).not.toBeInTheDocument();
    expect(screen.getByTestId("listening-ports-table")).toBeInTheDocument();
  });

  it("toggles collapsible sidebar rail and HWiNFO compact density mode", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    const sidebar = screen.getByTestId("desktop-sidebar");
    expect(sidebar).toHaveAttribute("data-collapsed", "false");

    fireEvent.click(screen.getByTestId("sidebar-collapse-toggle"));
    expect(sidebar).toHaveAttribute("data-collapsed", "true");

    const appRoot = screen.getByTestId("app-root");
    expect(appRoot).toHaveAttribute("data-density", "comfortable");

    fireEvent.click(screen.getByTestId("density-toggle"));
    expect(appRoot).toHaveAttribute("data-density", "compact");
  });

  it("filters Listening Ports, sorts Live Traffic columns, and supports cross-tab jump from Services Atlas", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);
    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Listening Ports search & filter pills
    fireEvent.click(screen.getByTestId("tab-ports"));
    const portsTable = screen.getByTestId("listening-ports-table");
    expect(within(portsTable).getByText("sshd")).toBeInTheDocument();
    expect(within(portsTable).getByText("postgres")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("ports-filter-exposed"));
    expect(within(portsTable).getByText("sshd")).toBeInTheDocument();
    expect(within(portsTable).queryByText("postgres")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("ports-filter-local"));
    expect(within(portsTable).getByText("postgres")).toBeInTheDocument();
    expect(within(portsTable).queryByText("sshd")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("ports-filter-all"));
    fireEvent.change(screen.getByTestId("ports-search-input"), {
      target: { value: "5432" },
    });
    expect(within(portsTable).getByText("postgres")).toBeInTheDocument();
    expect(within(portsTable).queryByText("sshd")).not.toBeInTheDocument();

    // Live Traffic column sorting + NEW badge
    fireEvent.click(screen.getByTestId("tab-traffic"));
    const trafficTable = screen.getByTestId("live-traffic-table");
    expect(
      within(trafficTable).getByTestId("new-conn-badge-conn-danger"),
    ).toHaveTextContent("NEW");

    // Sort by process name ascending -> firefox comes before rogue-bin and sshd
    fireEvent.click(screen.getByTestId("traffic-sort-process"));
    const rowsAsc = within(trafficTable).getAllByRole("row").slice(1);
    expect(rowsAsc[0]).toHaveTextContent("firefox");
    expect(rowsAsc[2]).toHaveTextContent("sshd");

    // Cross-tab jump from Services Atlas -> Live Traffic filtered to firefox
    fireEvent.click(screen.getByTestId("tab-services"));
    expect(
      await screen.findByTestId("atlas-services-list"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("atlas-service-row-svc-https-443"));
    fireEvent.click(screen.getByTestId("atlas-jump-app-firefox"));

    // Landed in Live Traffic filtered to firefox
    expect(screen.getByTestId("traffic-search-input")).toHaveValue("firefox");
    const jumpedTable = screen.getByTestId("live-traffic-table");
    expect(within(jumpedTable).getByText("firefox")).toBeInTheDocument();
    expect(
      within(jumpedTable).queryByText("rogue-bin"),
    ).not.toBeInTheDocument();
  });

  it("displays daemon IPC status, toggles tray minimization, renders provider enrichment, and imports community blocklists", async () => {
    mockFetchNetworkOverview.mockResolvedValue(makeOverview());
    const baseTraffic = makeTraffic();
    mockFetchLiveTrafficSnapshot.mockResolvedValue({
      ...baseTraffic,
      connections: baseTraffic.connections.map((c) =>
        c.id === "conn-safe"
          ? {
              ...c,
              remoteOrg: "Cloudflare DNS",
              remoteCategory: "DNS / Privacy",
              domainSource: "dns_cache",
            }
          : c,
      ),
    });

    render(<App />);

    expect(await screen.findByTestId("daemon-ipc-status")).toHaveTextContent(
      "Daemon: Enforced",
    );

    const trayToggle = screen.getByTestId("tray-minimize-toggle");
    expect(trayToggle).toHaveTextContent("Tray: ON");
    fireEvent.click(trayToggle);
    await waitFor(() => {
      expect(mockSetMinimizeToTray).toHaveBeenCalledWith(false);
    });
    expect(screen.getByTestId("tray-minimize-toggle")).toHaveTextContent(
      "Tray: OFF",
    );

    // Live Traffic displays offline provider badge and filters by provider name
    fireEvent.click(screen.getByTestId("tab-traffic"));
    const trafficTable = await screen.findByTestId("live-traffic-table");
    expect(
      within(trafficTable).getByTestId("conn-org-conn-safe"),
    ).toHaveTextContent("Cloudflare DNS");

    fireEvent.change(screen.getByTestId("traffic-search-input"), {
      target: { value: "Cloudflare" },
    });
    expect(within(trafficTable).getByText("firefox")).toBeInTheDocument();
    expect(
      within(trafficTable).queryByText("rogue-bin"),
    ).not.toBeInTheDocument();

    // Privacy tab supports bulk hosts/AdGuard blocklist import
    fireEvent.click(screen.getByTestId("tab-privacy"));
    const textarea = await screen.findByTestId("dns-bulk-import-textarea");
    fireEvent.change(textarea, {
      target: { value: "0.0.0.0 tracker.test\n||ads.test^" },
    });
    fireEvent.click(screen.getByTestId("dns-bulk-import-submit"));

    await waitFor(() => {
      expect(mockImportDnsBlocklist).toHaveBeenCalledWith(
        "0.0.0.0 tracker.test\n||ads.test^",
      );
    });
  });

  it("renders kernel enforcement badges in Firewall and supports System DNS redirect/restore and curated blocklist feeds in Privacy", async () => {
    mockFetchNetworkOverview.mockResolvedValue(makeOverview());
    const baseFw = makeFirewallState();
    mockFetchFirewallState.mockResolvedValue({
      ...baseFw,
      enforcementDetails: [
        {
          ruleId: baseFw.rules[0].id,
          mechanism: "nftables_cgroup_v2",
          resolvedTargets: [
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-rogue.scope",
          ],
        },
      ],
    });
    mockFetchPrivacyState.mockResolvedValue(
      makePrivacyState({
        systemDns: {
          backend: "systemd-resolved",
          activeInterface: "wlan0",
          redirectedToNeteye: false,
          currentDnsServers: ["1.1.1.1"],
          backupDnsServers: [],
          backupPresent: false,
          enforcementMode: "enforced",
          commandPreview:
            "resolvectl dns wlan0 127.0.0.1:5354 && resolvectl domain wlan0 '~.'",
          hint: "Ready",
        },
        blocklistFeeds: [
          {
            id: "hagezi-light",
            name: "HaGeZi Light (Ads & Trackers)",
            category: "ads_trackers",
            license: "MIT / Permissive",
            sourceUrl: "https://example.invalid/light.txt",
            description: "Everyday tracker protection",
            cached: false,
            domainCount: 0,
            sha256Preview: null,
            updatedAtUnixMs: null,
          },
        ],
      }),
    );

    render(<App />);
    await screen.findByTestId("daemon-ipc-status");

    // Verify kernel cgroup v2 badge renders on Firewall rule
    fireEvent.click(screen.getByTestId("tab-firewall"));
    expect(
      await screen.findByTestId(`rule-enforcement-${baseFw.rules[0].id}`),
    ).toHaveTextContent("Kernel cgroup v2");

    // Verify System DNS redirect & restore + curated feed update in Privacy
    fireEvent.click(screen.getByTestId("tab-privacy"));
    expect(await screen.findByTestId("system-dns-panel")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("system-dns-apply-button"));
    await waitFor(() => {
      expect(mockApplySystemDnsRedirect).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByTestId("system-dns-state-badge")).toHaveTextContent(
      "Redirected to NetEye",
    );

    fireEvent.click(screen.getByTestId("system-dns-restore-button"));
    await waitFor(() => {
      expect(mockRestoreSystemDns).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByTestId("refresh-feed-hagezi-light"));
    await waitFor(() => {
      expect(mockRefreshBlocklistFeed).toHaveBeenCalledWith("hagezi-light");
    });
  });

  it("supports Simple Mode, 3-step Onboarding wizard, 30-day Traffic History, and one-click Browser Native Host install", async () => {
    mockFetchNetworkOverview.mockResolvedValue(makeOverview());
    render(<App />);

    // Overview renders Traffic History card with firefox usage and clear button
    expect(await screen.findByTestId("traffic-history-card")).toBeInTheDocument();
    expect(screen.getByTestId("history-app-row-firefox")).toBeInTheDocument();

    // Switch to Simple Mode via header button
    fireEvent.click(screen.getByTestId("ui-mode-toggle"));
    expect(screen.getByTestId("simple-mode-view")).toBeInTheDocument();

    // Open 3-step Onboarding Wizard from Simple Mode and walk through steps
    fireEvent.click(screen.getByTestId("simple-open-onboarding"));
    expect(screen.getByTestId("onboarding-modal")).toBeInTheDocument();
    expect(screen.getByTestId("onboarding-step-1")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("onboarding-next-button"));
    expect(screen.getByTestId("onboarding-step-2")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("onboarding-next-button"));
    expect(screen.getByTestId("onboarding-step-3")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("onboarding-finish-button"));
    expect(screen.queryByTestId("onboarding-modal")).not.toBeInTheDocument();

    // Switch back to Expert Mode
    fireEvent.click(screen.getByTestId("simple-switch-expert"));
    expect(screen.queryByTestId("simple-mode-view")).not.toBeInTheDocument();

    // Clear Traffic History
    fireEvent.click(screen.getByTestId("clear-traffic-history-button"));
    await waitFor(() => {
      expect(mockClearTrafficHistory).toHaveBeenCalledTimes(1);
    });

    // Navigate to System -> Browser tab and trigger one-click Native Messaging host install
    fireEvent.click(screen.getByTestId("tab-system"));
    fireEvent.click(await screen.findByTestId("system-subtab-browser"));
    const installBtn = await screen.findByTestId("install-host-chromium");
    fireEvent.click(installBtn);
    await waitFor(() => {
      expect(mockInstallBrowserNativeHost).toHaveBeenCalledWith(
        "chromium",
        null,
      );
    });
  });

  it("displays WireGuard 0600 key vault status, command preview, and transparent Tor Labs badge", async () => {
    mockFetchNetworkOverview.mockResolvedValue(makeOverview());
    mockFetchPrivacyState.mockResolvedValue(
      makePrivacyState({
        runtime: {
          dnsProxyRunning: true,
          dnsProxyAddress: "127.0.0.1:5354",
          upstreamTransport: "DoH (HTTPS / TLS 1.3)",
          dnsCacheEntries: 4,
          activeWireguardProfileId: null,
          wireguardBackend: "linux-wireguard",
          wireguardToolAvailable: true,
          wireguardQuickAvailable: true,
          wireguardCommandPreview: "wg-quick up /home/user/.local/share/neteye/wireguard/ne-wg1.conf",
          torSocksReachable: false,
          torBackend: "tor-socks5",
          enforcementMode: "enforced",
          elevationHint: "Active",
        },
      }),
    );

    render(<App />);
    await screen.findByTestId("daemon-ipc-status");

    fireEvent.click(screen.getByTestId("tab-privacy"));
    expect(await screen.findByTestId("wg-vault-badge")).toHaveTextContent(
      "0600 Key Vault",
    );
    expect(screen.getByTestId("wg-command-preview")).toHaveTextContent(
      "wg-quick up",
    );
    expect(screen.getByTestId("tor-labs-badge")).toHaveTextContent(
      "Labs / External Bridge",
    );
  });
});
