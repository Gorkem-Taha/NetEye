import { invoke } from "@tauri-apps/api/core";
import type {
  ActiveTunnelKind,
  AdbDeviceInfo,
  AndroidActionResult,
  AndroidAppCategory,
  AndroidAppPolicy,
  AndroidStateSnapshot,
  AndroidUpstreamExit,
  AndroidVpnIntentPlan,
  AndroidVpnMode,
  AndroidVpnTunnelConfig,
  BlocklistCategory,
  BrowserActionResult,
  BrowserCompanionStateSnapshot,
  ConnectionChangeEvent,
  DaemonIpcStatus,
  DeepNetworkInventory,
  DesktopPreferences,
  DnsCheckResult,
  DnsProtocol,
  DnsProviderPreset,
  FirewallStateSnapshot,
  InterfaceTelemetryStats,
  LeakAuditCheck,
  LeakAuditReport,
  LiveTelemetrySnapshot,
  LiveTrafficSnapshot,
  ManagedFirewallRule,
  NativeHostBrowser,
  NetworkDiagnostics,
  NetworkOverview,
  PendingPrompt,
  PrivacyActionResult,
  PrivacyStateSnapshot,
  PromptDecision,
  QuickActionResult,
  RiskLevel,
  RuleAction,
  RuleTargetType,
  SecurityEvent,
  SecurityEventKind,
  ServiceAppAtlas,
  SplitTunnelMode,
  ThroughputPoint,
  TorRoutingMode,
  TrafficHistorySnapshot,
  WireGuardProfileSummary,
} from "../types/network";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function createPreviewNetworkOverview(): NetworkOverview {
  return {
    hostname: "neteye-preview",
    osName: "linux",
    osArch: "x86_64",
    online: true,
    defaultGateway: "192.168.1.1",
    primaryInterface: "wlan0",
    dnsServers: ["1.1.1.1", "9.9.9.9"],
    interfaces: [
      {
        name: "wlan0",
        kind: "wifi",
        isUp: true,
        isLoopback: false,
        macAddress: "a4:5e:60:c8:91:2b",
        ipv4Addresses: ["192.168.1.42"],
        ipv6Addresses: ["fe80::a65e:60ff:fec8:912b"],
        mtu: 1500,
        rxBytes: 1_842_931_200,
        txBytes: 312_489_984,
      },
      {
        name: "enp3s0",
        kind: "ethernet",
        isUp: false,
        isLoopback: false,
        macAddress: "3c:7c:3f:19:44:a0",
        ipv4Addresses: [],
        ipv6Addresses: [],
        mtu: 1500,
        rxBytes: 0,
        txBytes: 0,
      },
      {
        name: "wg0",
        kind: "vpn",
        isUp: false,
        isLoopback: false,
        macAddress: null,
        ipv4Addresses: ["10.8.0.2"],
        ipv6Addresses: [],
        mtu: 1420,
        rxBytes: 54_210_944,
        txBytes: 18_743_296,
      },
      {
        name: "docker0",
        kind: "virtual",
        isUp: true,
        isLoopback: false,
        macAddress: "02:42:9d:11:7c:08",
        ipv4Addresses: ["172.17.0.1"],
        ipv6Addresses: [],
        mtu: 1500,
        rxBytes: 4_194_304,
        txBytes: 2_621_440,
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
        rxBytes: 12_845_056,
        txBytes: 12_845_056,
      },
    ],
    overallRisk: "suspicious",
    riskReasons: ["plain_dns"],
    daemonStatus: "standalone",
    collectedAtUnixMs: Date.now(),
  };
}

function createPreviewDeepNetworkInventory(): DeepNetworkInventory {
  return {
    interfaces: [
      {
        name: "wlan0",
        kind: "wifi",
        isUp: true,
        isLoopback: false,
        macAddress: "a4:5e:60:c8:91:2b",
        ipv4Addresses: ["192.168.1.42"],
        ipv6Addresses: ["fe80::a65e:60ff:fec8:912b"],
        mtu: 1500,
        speedMbps: 866,
        rxBytes: 1_842_931_200,
        txBytes: 312_489_984,
        rxPackets: 1_428_510,
        txPackets: 612_304,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 12,
        txDropped: 0,
      },
      {
        name: "enp3s0",
        kind: "ethernet",
        isUp: false,
        isLoopback: false,
        macAddress: "3c:7c:3f:19:44:a0",
        ipv4Addresses: [],
        ipv6Addresses: [],
        mtu: 1500,
        speedMbps: 1000,
        rxBytes: 0,
        txBytes: 0,
        rxPackets: 0,
        txPackets: 0,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 0,
        txDropped: 0,
      },
      {
        name: "wg0",
        kind: "vpn",
        isUp: false,
        isLoopback: false,
        macAddress: null,
        ipv4Addresses: ["10.8.0.2"],
        ipv6Addresses: [],
        mtu: 1420,
        speedMbps: null,
        rxBytes: 54_210_944,
        txBytes: 18_743_296,
        rxPackets: 48_920,
        txPackets: 24_118,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 0,
        txDropped: 0,
      },
      {
        name: "docker0",
        kind: "virtual",
        isUp: true,
        isLoopback: false,
        macAddress: "02:42:9d:11:7c:08",
        ipv4Addresses: ["172.17.0.1"],
        ipv6Addresses: [],
        mtu: 1500,
        speedMbps: 10000,
        rxBytes: 4_194_304,
        txBytes: 2_621_440,
        rxPackets: 9_840,
        txPackets: 6_512,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 0,
        txDropped: 0,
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
        speedMbps: null,
        rxBytes: 12_845_056,
        txBytes: 12_845_056,
        rxPackets: 32_140,
        txPackets: 32_140,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 0,
        txDropped: 0,
      },
    ],
    routes: [
      {
        interface: "wlan0",
        destination: "0.0.0.0",
        gateway: "192.168.1.1",
        netmask: "0.0.0.0",
        metric: 600,
        isDefault: true,
      },
      {
        interface: "wlan0",
        destination: "192.168.1.0",
        gateway: "0.0.0.0",
        netmask: "255.255.255.0",
        metric: 600,
        isDefault: false,
      },
      {
        interface: "docker0",
        destination: "172.17.0.0",
        gateway: "0.0.0.0",
        netmask: "255.255.0.0",
        metric: 0,
        isDefault: false,
      },
    ],
    arpNeighbors: [
      {
        ipAddress: "192.168.1.1",
        macAddress: "c8:3a:35:0a:41:f0",
        interface: "wlan0",
        state: "REACHABLE",
        isGateway: true,
        duplicateMacWarning: false,
      },
      {
        ipAddress: "192.168.1.10",
        macAddress: "b8:27:eb:44:12:9e",
        interface: "wlan0",
        state: "STALE",
        isGateway: false,
        duplicateMacWarning: false,
      },
      {
        ipAddress: "192.168.1.24",
        macAddress: "dc:a6:32:77:8b:1c",
        interface: "wlan0",
        state: "REACHABLE",
        isGateway: false,
        duplicateMacWarning: false,
      },
    ],
    wifi: {
      interface: "wlan0",
      ssid: "NetEye-Lab-5G",
      bssid: "c8:3a:35:0a:41:f1",
      frequencyMhz: 5180,
      channel: 36,
      signalDbm: -54,
      linkQualityPercent: 84,
      security: "WPA3-SAE",
      securityRisk: "safe",
    },
    arpSpoofSuspected: false,
    collectedAtUnixMs: Date.now(),
  };
}

function createPreviewLiveTrafficSnapshot(): LiveTrafficSnapshot {
  const connections = [
    {
      id: "tcp-192.168.1.42:51842-185.220.101.42:4444",
      protocol: "tcp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 51842,
      remoteAddress: "185.220.101.42",
      remotePort: 4444,
      remoteHost: "c2-node.example.invalid",
      pid: 9412,
      processName: "unknown-helper",
      processPath: "/tmp/.cache/unknown-helper",
      processSha256:
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      isEncryptedPort: false,
      riskLevel: "danger" as const,
      riskReasons: ["blocklisted_ip", "suspicious_port", "unverified_process"],
      threatCategory: "c2_beacon",
      promptRecommended: true,
    },
    {
      id: "tcp-192.168.1.42:44318-93.184.216.34:80",
      protocol: "tcp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 44318,
      remoteAddress: "93.184.216.34",
      remotePort: 80,
      remoteHost: "legacy-update.example.org",
      pid: 5218,
      processName: "curl",
      processPath: "/usr/bin/curl",
      processSha256:
        "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
      isEncryptedPort: false,
      riskLevel: "suspicious" as const,
      riskReasons: ["cleartext_protocol", "unknown_destination"],
      threatCategory: null,
      promptRecommended: false,
    },
    {
      id: "tcp-192.168.1.42:22-192.168.1.99:55120",
      protocol: "tcp" as const,
      direction: "inbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 22,
      remoteAddress: "192.168.1.99",
      remotePort: 55120,
      remoteHost: null,
      pid: 1120,
      processName: "sshd",
      processPath: "/usr/sbin/sshd",
      processSha256:
        "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
      isEncryptedPort: true,
      riskLevel: "suspicious" as const,
      riskReasons: ["inbound_unknown", "local_network_peer"],
      threatCategory: null,
      promptRecommended: true,
    },
    {
      id: "tcp-192.168.1.42:49210-140.82.121.4:443",
      protocol: "tcp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 49210,
      remoteAddress: "140.82.121.4",
      remotePort: 443,
      remoteHost: "github.com",
      remoteOrg: "GitHub",
      remoteCategory: "Developer",
      domainSource: "dns_cache",
      pid: 3104,
      processName: "firefox",
      processPath: "/usr/lib/firefox/firefox",
      processSha256:
        "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
      isEncryptedPort: true,
      riskLevel: "safe" as const,
      riskReasons: ["encrypted_known_service"],
      threatCategory: null,
      promptRecommended: false,
    },
    {
      id: "udp-192.168.1.42:53012-1.1.1.1:443",
      protocol: "udp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 53012,
      remoteAddress: "1.1.1.1",
      remotePort: 443,
      remoteHost: "one.one.one.one",
      remoteOrg: "Cloudflare DNS",
      remoteCategory: "DNS / Privacy",
      domainSource: "dns_cache",
      pid: 3104,
      processName: "firefox",
      processPath: "/usr/lib/firefox/firefox",
      processSha256:
        "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
      isEncryptedPort: true,
      riskLevel: "safe" as const,
      riskReasons: ["encrypted_known_service"],
      threatCategory: null,
      promptRecommended: false,
    },
    {
      id: "tcp-192.168.1.42:38114-192.168.1.10:22",
      protocol: "tcp" as const,
      direction: "outbound" as const,
      state: "ESTABLISHED",
      localAddress: "192.168.1.42",
      localPort: 38114,
      remoteAddress: "192.168.1.10",
      remotePort: 22,
      remoteHost: "nas.local",
      pid: 4480,
      processName: "ssh",
      processPath: "/usr/bin/ssh",
      processSha256:
        "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
      isEncryptedPort: true,
      riskLevel: "safe" as const,
      riskReasons: ["local_network_peer", "encrypted_known_service"],
      threatCategory: null,
      promptRecommended: false,
    },
  ];

  const listeningPorts = [
    {
      protocol: "tcp" as const,
      address: "0.0.0.0",
      port: 4444,
      isExposed: true,
      pid: 9412,
      processName: "unknown-helper",
      processPath: "/tmp/.cache/unknown-helper",
      serviceHint: "Metasploit / Reverse Shell",
      riskLevel: "danger" as const,
      riskReasons: ["exposed_listening_port", "suspicious_port", "unverified_process"],
    },
    {
      protocol: "tcp" as const,
      address: "0.0.0.0",
      port: 22,
      isExposed: true,
      pid: 1120,
      processName: "sshd",
      processPath: "/usr/sbin/sshd",
      serviceHint: "SSH",
      riskLevel: "suspicious" as const,
      riskReasons: ["exposed_listening_port"],
    },
    {
      protocol: "tcp" as const,
      address: "127.0.0.1",
      port: 5432,
      isExposed: false,
      pid: 2045,
      processName: "postgres",
      processPath: "/usr/lib/postgresql/bin/postgres",
      serviceHint: "PostgreSQL",
      riskLevel: "safe" as const,
      riskReasons: ["local_only_port"],
    },
    {
      protocol: "tcp6" as const,
      address: "::1",
      port: 631,
      isExposed: false,
      pid: 980,
      processName: "cupsd",
      processPath: "/usr/sbin/cupsd",
      serviceHint: "CUPS Printing",
      riskLevel: "safe" as const,
      riskReasons: ["local_only_port"],
    },
  ];

  return {
    connections,
    listeningPorts,
    summary: {
      totalConnections: connections.length,
      outboundCount: connections.filter((c) => c.direction === "outbound").length,
      inboundCount: connections.filter((c) => c.direction === "inbound").length,
      listeningCount: listeningPorts.length,
      safeCount: connections.filter((c) => c.riskLevel === "safe").length,
      suspiciousCount: connections.filter((c) => c.riskLevel === "suspicious").length,
      dangerCount: connections.filter((c) => c.riskLevel === "danger").length,
    },
    threatDbEntries: 4_280,
    collectedAtUnixMs: Date.now(),
  };
}

function createPreviewNetworkDiagnostics(
  includeExternalIp: boolean,
): NetworkDiagnostics {
  return {
    probes: [
      {
        target: "192.168.1.1",
        label: "Default Gateway",
        reachable: true,
        latencyMs: 1.4,
        jitterMs: 0.3,
        samples: 4,
        packetLossPercent: 0,
      },
      {
        target: "1.1.1.1",
        label: "Cloudflare DNS",
        reachable: true,
        latencyMs: 14.2,
        jitterMs: 1.1,
        samples: 4,
        packetLossPercent: 0,
      },
      {
        target: "9.9.9.9",
        label: "Quad9 DNS",
        reachable: true,
        latencyMs: 19.8,
        jitterMs: 1.6,
        samples: 4,
        packetLossPercent: 0,
      },
    ],
    externalIp: includeExternalIp
      ? {
          publicIp: "203.0.113.42",
          provider: "ipify.org (preview)",
        }
      : null,
    externalIpError: null,
    dnsServersObserved: ["1.1.1.1", "9.9.9.9"],
    ranAtUnixMs: Date.now(),
  };
}

export async function fetchNetworkOverview(): Promise<NetworkOverview> {
  if (isTauriRuntime()) {
    return invoke<NetworkOverview>("get_network_overview");
  }

  return createPreviewNetworkOverview();
}

export async function fetchDeepNetworkInventory(): Promise<DeepNetworkInventory> {
  if (isTauriRuntime()) {
    return invoke<DeepNetworkInventory>("get_deep_network_inventory");
  }

  return createPreviewDeepNetworkInventory();
}

export async function fetchLiveTrafficSnapshot(): Promise<LiveTrafficSnapshot> {
  if (isTauriRuntime()) {
    return invoke<LiveTrafficSnapshot>("get_live_traffic_snapshot");
  }

  return createPreviewLiveTrafficSnapshot();
}

export async function runNetworkDiagnostics(
  includeExternalIp: boolean,
): Promise<NetworkDiagnostics> {
  if (isTauriRuntime()) {
    return invoke<NetworkDiagnostics>("run_network_diagnostics", {
      includeExternalIp,
    });
  }

  return createPreviewNetworkDiagnostics(includeExternalIp);
}

// ============================================================================
// Phase 2: Interactive Firewall, Exfiltration Shield & One-Click Blocking
// ============================================================================

let previewFirewallCounter = 100;

function nextPreviewId(prefix: string): string {
  previewFirewallCounter += 1;
  return `${prefix}-${previewFirewallCounter}`;
}

function buildPreviewNftablesScript(
  killSwitchActive: boolean,
  rules: ManagedFirewallRule[],
): string {
  const lines: string[] = [
    "#!/usr/sbin/nft -f",
    "# NetEye Phase 2 — Atomic Kernel Rule Plan (preview)",
    "table inet neteye {",
    "  chain input {",
    "    type filter hook input priority 0; policy accept;",
    "    iifname \"lo\" accept",
  ];

  if (killSwitchActive) {
    lines.push("    # EMERGENCY KILL-SWITCH ACTIVE — DROP ALL NON-LOOPBACK");
    lines.push("    drop");
  } else {
    for (const rule of rules) {
      if (!rule.enabled || rule.action === "ask") continue;
      const verdict = rule.action === "block" ? "drop" : "accept";
      if (rule.targetType === "port") {
        lines.push(
          `    tcp dport ${rule.targetValue} ${verdict} comment "neteye:${rule.id}"`,
        );
        lines.push(
          `    udp dport ${rule.targetValue} ${verdict} comment "neteye:${rule.id}"`,
        );
      } else if (rule.targetType === "ip") {
        lines.push(
          `    ip saddr ${rule.targetValue} ${verdict} comment "neteye:${rule.id}"`,
        );
      }
    }
  }

  lines.push("  }");
  lines.push("  chain output {");
  lines.push("    type filter hook output priority 0; policy accept;");
  lines.push("    oifname \"lo\" accept");

  if (killSwitchActive) {
    lines.push("    # EMERGENCY KILL-SWITCH ACTIVE — DROP ALL OUTBOUND");
    lines.push("    drop");
  } else {
    for (const rule of rules) {
      if (!rule.enabled || rule.action === "ask") continue;
      const verdict = rule.action === "block" ? "drop" : "accept";
      if (rule.targetType === "ip") {
        lines.push(
          `    ip daddr ${rule.targetValue} ${verdict} comment "neteye:${rule.id}"`,
        );
      } else if (rule.targetType === "port") {
        lines.push(
          `    tcp dport ${rule.targetValue} ${verdict} comment "neteye:${rule.id}"`,
        );
      } else if (rule.targetType === "app" || rule.targetType === "domain") {
        lines.push(
          `    # policy(${rule.targetType}=${rule.targetValue}) -> ${verdict} [neteye:${rule.id}]`,
        );
      }
    }
  }

  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function createInitialPreviewFirewallState(): FirewallStateSnapshot {
  const now = Date.now();
  const initialRules: ManagedFirewallRule[] = [
    {
      id: "rule-preview-1",
      targetType: "ip",
      targetValue: "185.220.101.42",
      action: "block",
      enabled: true,
      note: "Offline threat DB C2 match",
      createdAtUnixMs: now - 180_000,
    },
    {
      id: "rule-preview-2",
      targetType: "app",
      targetValue: "firefox",
      action: "allow",
      enabled: true,
      note: "Verified desktop browser",
      createdAtUnixMs: now - 360_000,
    },
  ];

  const initialPrompt: PendingPrompt = {
    id: "prompt-preview-1",
    trigger: "exfiltration_spike",
    riskLevel: "danger",
    processName: "unknown-helper",
    pid: 9412,
    processPath: "/tmp/.cache/unknown-helper",
    processSha256:
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    expectedSha256: null,
    remoteAddress: "198.51.100.66",
    remotePort: 4444,
    remoteHost: "exfil-drop.example.invalid",
    direction: "outbound",
    protocol: "tcp",
    estimatedUploadKbps: 1480,
    reasons: [
      "exfiltration_spike",
      "suspicious_port",
      "unverified_process",
    ],
    createdAtUnixMs: now - 12_000,
  };

  return {
    killSwitchActive: false,
    interactiveModeEnabled: true,
    exfiltrationThresholdKbps: 1024,
    rules: initialRules,
    trustedProcesses: [
      {
        processName: "firefox",
        executablePath: "/usr/lib/firefox/firefox",
        trustedSha256:
          "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
        approvedAtUnixMs: now - 360_000,
      },
    ],
    pendingPrompts: [initialPrompt],
    recentEvents: [
      {
        id: "evt-preview-1",
        kind: "exfiltration_detected",
        severity: "danger",
        summary: "Abnormal upload spike from unknown-helper -> 198.51.100.66:4444",
        detail: "1480 KB/s exceeds 1024 KB/s threshold",
        timestampUnixMs: now - 12_000,
      },
      {
        id: "evt-preview-2",
        kind: "rule_added",
        severity: "suspicious",
        summary: "Blocked IP 185.220.101.42",
        detail: "Offline threat DB C2 match",
        timestampUnixMs: now - 180_000,
      },
    ],
    capabilities: {
      backendName: "nftables (preview)",
      hasPrivilege: false,
      backendToolAvailable: true,
      enforcementMode: "dry_run",
      elevationHint:
        "Browser preview mode — run via Tauri desktop app with neteye-daemon / CAP_NET_ADMIN for live kernel enforcement.",
    },
    nftablesPreview: buildPreviewNftablesScript(false, initialRules),
    lastSyncedAtUnixMs: now,
  };
}

const previewFirewallState: FirewallStateSnapshot =
  createInitialPreviewFirewallState();

function clonePreviewFirewallState(): FirewallStateSnapshot {
  return {
    ...previewFirewallState,
    rules: previewFirewallState.rules.map((r) => ({ ...r })),
    trustedProcesses: previewFirewallState.trustedProcesses.map((p) => ({ ...p })),
    pendingPrompts: previewFirewallState.pendingPrompts.map((p) => ({
      ...p,
      reasons: [...p.reasons],
    })),
    recentEvents: previewFirewallState.recentEvents.map((e) => ({ ...e })),
    capabilities: { ...previewFirewallState.capabilities },
  };
}

function pushPreviewEvent(
  kind: SecurityEventKind,
  severity: SecurityEvent["severity"],
  summary: string,
  detail: string | null = null,
): void {
  previewFirewallState.recentEvents = [
    {
      id: nextPreviewId("evt"),
      kind,
      severity,
      summary,
      detail,
      timestampUnixMs: Date.now(),
    },
    ...previewFirewallState.recentEvents,
  ].slice(0, 50);
}

function syncPreviewNftables(): void {
  previewFirewallState.nftablesPreview = buildPreviewNftablesScript(
    previewFirewallState.killSwitchActive,
    previewFirewallState.rules,
  );
  previewFirewallState.lastSyncedAtUnixMs = Date.now();
}

export async function fetchFirewallState(): Promise<FirewallStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<FirewallStateSnapshot>("get_firewall_state");
  }

  return clonePreviewFirewallState();
}

export async function addFirewallRule(
  targetType: RuleTargetType,
  targetValue: string,
  action: RuleAction,
  note: string | null = null,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("add_firewall_rule", {
      targetType,
      targetValue,
      action,
      note,
    });
  }

  const trimmed = targetValue.trim();
  if (!trimmed) {
    throw new Error("Target value cannot be empty.");
  }

  const existingIdx = previewFirewallState.rules.findIndex(
    (r) =>
      r.targetType === targetType &&
      r.targetValue.toLowerCase() === trimmed.toLowerCase(),
  );

  const rule: ManagedFirewallRule = {
    id:
      existingIdx >= 0
        ? previewFirewallState.rules[existingIdx].id
        : nextPreviewId("rule"),
    targetType,
    targetValue: trimmed,
    action,
    enabled: true,
    note: note && note.trim().length > 0 ? note.trim() : null,
    createdAtUnixMs: Date.now(),
  };

  if (existingIdx >= 0) {
    previewFirewallState.rules[existingIdx] = rule;
  } else {
    previewFirewallState.rules = [rule, ...previewFirewallState.rules];
  }

  pushPreviewEvent(
    "rule_added",
    action === "block" ? "suspicious" : "safe",
    `${action.toUpperCase()} ${targetType}: ${trimmed}`,
    rule.note,
  );
  syncPreviewNftables();

  return {
    success: true,
    message: `Rule applied (${action}) for ${targetType} ${trimmed} (preview dry-run)`,
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled: false,
    state: clonePreviewFirewallState(),
  };
}

export async function toggleFirewallRule(
  ruleId: string,
  enabled: boolean,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("toggle_firewall_rule", {
      ruleId,
      enabled,
    });
  }

  const target = previewFirewallState.rules.find((r) => r.id === ruleId);
  if (target) {
    target.enabled = enabled;
    pushPreviewEvent(
      "rule_toggled",
      "safe",
      `${enabled ? "Enabled" : "Disabled"} rule for ${target.targetType} ${target.targetValue}`,
      null,
    );
    syncPreviewNftables();
  }

  return {
    success: Boolean(target),
    message: target
      ? `Rule ${target.targetValue} ${enabled ? "enabled" : "disabled"} (preview dry-run)`
      : "Rule not found",
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled: false,
    state: clonePreviewFirewallState(),
  };
}

export async function removeFirewallRule(
  ruleId: string,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("remove_firewall_rule", { ruleId });
  }

  const existing = previewFirewallState.rules.find((r) => r.id === ruleId);
  previewFirewallState.rules = previewFirewallState.rules.filter(
    (r) => r.id !== ruleId,
  );

  if (existing) {
    pushPreviewEvent(
      "rule_removed",
      "safe",
      `Removed rule for ${existing.targetType} ${existing.targetValue}`,
      null,
    );
    syncPreviewNftables();
  }

  return {
    success: Boolean(existing),
    message: existing
      ? `Removed rule for ${existing.targetValue} (preview dry-run)`
      : "Rule not found",
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled: false,
    state: clonePreviewFirewallState(),
  };
}

export async function setKillSwitch(
  active: boolean,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("set_kill_switch", { active });
  }

  previewFirewallState.killSwitchActive = active;
  pushPreviewEvent(
    active ? "kill_switch_enabled" : "kill_switch_disabled",
    active ? "danger" : "safe",
    active
      ? "Emergency Kill-Switch activated — all non-loopback traffic blocked"
      : "Emergency Kill-Switch deactivated — normal policy restored",
    null,
  );
  syncPreviewNftables();

  return {
    success: true,
    message: active
      ? "Emergency Kill-Switch activated (preview dry-run)"
      : "Network access restored (preview dry-run)",
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled: false,
    state: clonePreviewFirewallState(),
  };
}

export async function setFirewallSettings(
  interactiveModeEnabled: boolean,
  exfiltrationThresholdKbps: number,
): Promise<FirewallStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<FirewallStateSnapshot>("set_firewall_settings", {
      interactiveModeEnabled,
      exfiltrationThresholdKbps,
    });
  }

  previewFirewallState.interactiveModeEnabled = interactiveModeEnabled;
  previewFirewallState.exfiltrationThresholdKbps = Math.max(
    1,
    Math.round(exfiltrationThresholdKbps),
  );
  previewFirewallState.lastSyncedAtUnixMs = Date.now();
  return clonePreviewFirewallState();
}

export async function resolveSecurityPrompt(
  promptId: string,
  decision: PromptDecision,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("resolve_security_prompt", {
      promptId,
      decision,
    });
  }

  const prompt = previewFirewallState.pendingPrompts.find(
    (p) => p.id === promptId,
  );
  previewFirewallState.pendingPrompts =
    previewFirewallState.pendingPrompts.filter((p) => p.id !== promptId);

  let processKilled = false;

  if (prompt) {
    const label = prompt.processName ?? prompt.remoteAddress;
    if (decision === "allow_once") {
      pushPreviewEvent(
        "prompt_allowed_once",
        "safe",
        `Allowed once: ${label} -> ${prompt.remoteAddress}:${prompt.remotePort}`,
        null,
      );
    } else if (decision === "allow_always") {
      if (prompt.processName) {
        previewFirewallState.rules = [
          {
            id: nextPreviewId("rule"),
            targetType: "app",
            targetValue: prompt.processName,
            action: "allow",
            enabled: true,
            note: "Trusted via interactive prompt",
            createdAtUnixMs: Date.now(),
          },
          ...previewFirewallState.rules,
        ];
        if (prompt.processPath && prompt.processSha256) {
          previewFirewallState.trustedProcesses = [
            {
              processName: prompt.processName,
              executablePath: prompt.processPath,
              trustedSha256: prompt.processSha256,
              approvedAtUnixMs: Date.now(),
            },
            ...previewFirewallState.trustedProcesses.filter(
              (t) => t.processName !== prompt.processName,
            ),
          ];
        }
      }
      pushPreviewEvent(
        "prompt_allowed_always",
        "safe",
        `Trusted & allowed: ${label}`,
        prompt.processSha256,
      );
    } else {
      const targetType: RuleTargetType = prompt.processName ? "app" : "ip";
      const targetValue = prompt.processName ?? prompt.remoteAddress;
      previewFirewallState.rules = [
        {
          id: nextPreviewId("rule"),
          targetType,
          targetValue,
          action: "block",
          enabled: true,
          note: "Blocked via \"Was That You?\" alert",
          createdAtUnixMs: Date.now(),
        },
        ...previewFirewallState.rules,
      ];
      pushPreviewEvent(
        "prompt_blocked",
        "danger",
        `Blocked ${targetValue} -> ${prompt.remoteAddress}:${prompt.remotePort}`,
        null,
      );
      if (decision === "block_and_kill" && prompt.pid !== null) {
        processKilled = true;
        pushPreviewEvent(
          "process_terminated",
          "danger",
          `Terminated process ${label} (PID ${prompt.pid})`,
          prompt.processPath,
        );
      }
    }
    syncPreviewNftables();
  }

  return {
    success: Boolean(prompt),
    message: prompt
      ? `Prompt resolved with "${decision}" (preview dry-run)`
      : "Prompt no longer pending",
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled,
    state: clonePreviewFirewallState(),
  };
}

export async function scanAndEvaluatePrompts(): Promise<FirewallStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<FirewallStateSnapshot>("scan_and_evaluate_prompts");
  }

  if (
    previewFirewallState.interactiveModeEnabled &&
    previewFirewallState.pendingPrompts.length === 0
  ) {
    previewFirewallState.pendingPrompts = [
      {
        id: nextPreviewId("prompt"),
        trigger: "binary_hash_changed",
        riskLevel: "danger",
        processName: "curl",
        pid: 5218,
        processPath: "/usr/bin/curl",
        processSha256:
          "deadbeef99887766554433221100aabbccddeeff00112233445566778899aabb",
        expectedSha256:
          "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
        remoteAddress: "93.184.216.34",
        remotePort: 80,
        remoteHost: "legacy-update.example.org",
        direction: "outbound",
        protocol: "tcp",
        estimatedUploadKbps: 240,
        reasons: ["binary_hash_changed", "cleartext_protocol"],
        createdAtUnixMs: Date.now(),
      },
    ];
    pushPreviewEvent(
      "hash_mismatch_detected",
      "danger",
      "Binary SHA-256 mismatch detected for curl (/usr/bin/curl)",
      "Executable hash changed since last trusted approval",
    );
  }
  previewFirewallState.lastSyncedAtUnixMs = Date.now();
  return clonePreviewFirewallState();
}

export async function removeTrustedProcess(
  processName: string,
): Promise<FirewallStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<FirewallStateSnapshot>("remove_trusted_process", {
      processName,
    });
  }

  previewFirewallState.trustedProcesses =
    previewFirewallState.trustedProcesses.filter(
      (p) => p.processName !== processName,
    );
  previewFirewallState.lastSyncedAtUnixMs = Date.now();
  return clonePreviewFirewallState();
}

export async function terminateFlaggedProcess(
  pid: number,
  processName: string,
): Promise<QuickActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuickActionResult>("terminate_flagged_process", {
      pid,
      processName,
    });
  }

  pushPreviewEvent(
    "process_terminated",
    "danger",
    `Terminated flagged process ${processName} (PID ${pid})`,
    null,
  );
  previewFirewallState.pendingPrompts =
    previewFirewallState.pendingPrompts.filter((p) => p.pid !== pid);
  previewFirewallState.lastSyncedAtUnixMs = Date.now();

  return {
    success: true,
    message: `Process ${processName} (PID ${pid}) terminated (preview dry-run)`,
    enforcementMode: previewFirewallState.capabilities.enforcementMode,
    processKilled: true,
    state: clonePreviewFirewallState(),
  };
}

// ============================================================================
// Phase 3: Privacy & Anonymity Shield (Encrypted DNS, WireGuard, Tor & Leaks)
// ============================================================================

export interface UpdateDnsSettingsArgs {
  enabled: boolean;
  protocol: DnsProtocol;
  provider: DnsProviderPreset;
  customEndpoint: string | null;
  listenPort: number;
  enabledCategories: BlocklistCategory[];
}

export interface UpdateTorConfigArgs {
  enabled: boolean;
  routingMode: TorRoutingMode;
  socksPort: number;
  exitCountry: string | null;
  useBridges: boolean;
  routedApps: string[];
}

export interface UpdateLeakProtectionArgs {
  strictTunnelKillSwitch: boolean;
  blockPlainDns: boolean;
  blockIpv6Leaks: boolean;
}

const PREVIEW_BLOCKLIST: Record<BlocklistCategory, string[]> = {
  ads: [
    "doubleclick.net",
    "googlesyndication.com",
    "adservice.google.com",
    "ads.twitter.com",
    "pagead2.googlesyndication.com",
  ],
  trackers: [
    "google-analytics.com",
    "connect.facebook.net",
    "pixel.facebook.com",
    "mixpanel.com",
    "segment.io",
  ],
  telemetry: [
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "metrics.icloud.com",
    "incoming.telemetry.mozilla.org",
    "diagnostics.ubuntu.com",
  ],
  malware: [
    "malware-drop.example.invalid",
    "c2-node.example.invalid",
    "evil-payload.test",
  ],
  phishing: [
    "login-verify-bank.example.invalid",
    "secure-account-reset.test",
  ],
};

function resolvePreviewUpstreamEndpoint(
  protocol: DnsProtocol,
  provider: DnsProviderPreset,
  customEndpoint: string | null,
): string {
  if (protocol === "system") {
    return "system-resolver";
  }
  if (provider === "custom") {
    return customEndpoint?.trim() || "https://dns.quad9.net/dns-query";
  }
  const dohMap: Record<Exclude<DnsProviderPreset, "custom">, string> = {
    cloudflare: "https://cloudflare-dns.com/dns-query",
    quad9: "https://dns.quad9.net/dns-query",
    mullvad: "https://dns.mullvad.net/dns-query",
    adguard: "https://dns.adguard-dns.com/dns-query",
  };
  const dotMap: Record<Exclude<DnsProviderPreset, "custom">, string> = {
    cloudflare: "tls://1.1.1.1:853",
    quad9: "tls://9.9.9.9:853",
    mullvad: "tls://dns.mullvad.net:853",
    adguard: "tls://dns.adguard-dns.com:853",
  };
  return protocol === "dot" ? dotMap[provider] : dohMap[provider];
}

function normalizePreviewDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
}

function matchesDomainOrSubdomain(candidate: string, rule: string): boolean {
  return candidate === rule || candidate.endsWith(`.${rule}`);
}

function buildPreviewPrivacyNftables(state: PrivacyStateSnapshot): string {
  const activeWg = state.wireguardProfiles.find((p) => p.active);
  const lines: string[] = [
    "#!/usr/sbin/nft -f",
    "# NetEye Phase 3 — Privacy & Leak Protection Plan (preview)",
    "table inet neteye_privacy {",
    "  chain output {",
    "    type filter hook output priority -10; policy accept;",
    "    oifname \"lo\" accept",
  ];

  if (state.leakProtection.blockPlainDns) {
    lines.push(
      `    # Block unencrypted port 53 DNS leaks (local proxy: 127.0.0.1:${state.dns.listenPort})`,
    );
    lines.push("    udp dport 53 reject comment \"neteye_privacy:block_plain_dns\"");
    lines.push("    tcp dport 53 reject comment \"neteye_privacy:block_plain_dns\"");
  }

  if (state.leakProtection.blockIpv6Leaks) {
    lines.push("    # Block IPv6 leak vectors outside loopback");
    lines.push(
      "    meta nfproto ipv6 oifname != \"lo\" drop comment \"neteye_privacy:block_ipv6\"",
    );
  }

  if (state.leakProtection.strictTunnelKillSwitch) {
    if (activeWg) {
      lines.push(
        `    # Strict Tunnel Kill-Switch bound to WireGuard profile: ${activeWg.name}`,
      );
      lines.push("    oifname \"wg*\" accept");
      lines.push(
        "    drop comment \"neteye_privacy:strict_tunnel_kill_switch\"",
      );
    } else if (state.tor.enabled) {
      lines.push(
        `    # Strict Tunnel Kill-Switch bound to Tor SOCKS5 127.0.0.1:${state.tor.socksPort}`,
      );
      lines.push(`    tcp dport ${state.tor.socksPort} ip daddr 127.0.0.1 accept`);
      lines.push(
        "    drop comment \"neteye_privacy:strict_tor_kill_switch\"",
      );
    } else {
      lines.push(
        "    # Strict Tunnel Kill-Switch armed (waiting for active WireGuard/Tor tunnel)",
      );
    }
  }

  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function computePreviewLeakAudit(state: PrivacyStateSnapshot): LeakAuditReport {
  const encryptedDnsOk = state.dns.enabled && state.dns.protocol !== "system";
  const dnsProxyOk = state.runtime.dnsProxyRunning;
  const plainDnsBlocked = state.leakProtection.blockPlainDns;
  const ipv6Guarded = state.leakProtection.blockIpv6Leaks;
  const activeWg = state.wireguardProfiles.find((p) => p.active);
  const activeTunnelKind: ActiveTunnelKind = activeWg
    ? "wireguard"
    : state.tor.enabled
      ? "tor"
      : "none";
  const tunnelActive = activeTunnelKind !== "none";
  const strictKillSwitchOk =
    state.leakProtection.strictTunnelKillSwitch && tunnelActive;

  const checks: LeakAuditCheck[] = [
    {
      id: "encrypted_dns",
      passed: encryptedDnsOk,
      severity: encryptedDnsOk ? "safe" : "suspicious",
      summary: encryptedDnsOk
        ? `Encrypted DNS active (${state.dns.protocol.toUpperCase()} · ${state.dns.provider})`
        : "System plaintext DNS in use",
      detail: encryptedDnsOk
        ? `Upstream endpoint: ${resolvePreviewUpstreamEndpoint(state.dns.protocol, state.dns.provider, state.dns.customEndpoint)}`
        : "Switch DNS protocol to DoH or DoT to prevent ISP/LAN query observation.",
    },
    {
      id: "dns_proxy_running",
      passed: dnsProxyOk,
      severity: dnsProxyOk ? "safe" : "suspicious",
      summary: dnsProxyOk
        ? `Local DNS filter proxy listening on ${state.runtime.dnsProxyAddress ?? `127.0.0.1:${state.dns.listenPort}`}`
        : "Local DNS filter proxy is stopped",
      detail: dnsProxyOk
        ? `${state.dns.enabledCategories.length} blocklist categories active (${state.totalBlocklistEntries} domains).`
        : "Start the local DNS proxy to actively filter ads, trackers, and malware domains.",
    },
    {
      id: "block_plain_dns",
      passed: plainDnsBlocked,
      severity: plainDnsBlocked ? "safe" : "danger",
      summary: plainDnsBlocked
        ? "Port 53 plaintext DNS egress blocked"
        : "Port 53 plaintext DNS is still permitted",
      detail: plainDnsBlocked
        ? "Applications cannot bypass encrypted DNS via direct UDP/TCP port 53 queries."
        : "Enable Block Plain DNS to stop apps from bypassing your encrypted resolver.",
    },
    {
      id: "ipv6_leak_guard",
      passed: ipv6Guarded,
      severity: ipv6Guarded ? "safe" : "suspicious",
      summary: ipv6Guarded
        ? "IPv6 leak protection rules active"
        : "IPv6 egress is unguarded",
      detail: ipv6Guarded
        ? "Non-loopback IPv6 packets are dropped when tunneling IPv4-only profiles."
        : "Enable Block IPv6 Leaks to prevent dual-stack identity exposure.",
    },
    {
      id: "active_tunnel",
      passed: tunnelActive,
      severity: tunnelActive ? "safe" : "suspicious",
      summary:
        activeTunnelKind === "wireguard"
          ? `WireGuard tunnel active (${activeWg?.name ?? "profile"})`
          : activeTunnelKind === "tor"
            ? `Tor anonymity routing active (SOCKS5 :${state.tor.socksPort})`
            : "No active WireGuard or Tor tunnel",
      detail: tunnelActive
        ? "External traffic is routed through an encrypted privacy tunnel."
        : "Activate a WireGuard profile or enable Tor Mode to shield your public IP.",
    },
    {
      id: "strict_kill_switch",
      passed: strictKillSwitchOk,
      severity: strictKillSwitchOk
        ? "safe"
        : state.leakProtection.strictTunnelKillSwitch
          ? "suspicious"
          : "danger",
      summary: strictKillSwitchOk
        ? "Strict tunnel kill-switch protecting active tunnel"
        : "Strict tunnel kill-switch not enforcing an active tunnel",
      detail: strictKillSwitchOk
        ? "Direct egress outside the tunnel is blocked at nftables level."
        : "Enable Strict Tunnel Kill-Switch alongside WireGuard or Tor to prevent drop leaks.",
    },
  ];

  const weights = [20, 15, 20, 15, 15, 15];
  const privacyScore = checks.reduce(
    (sum, check, idx) => sum + (check.passed ? weights[idx] : 0),
    0,
  );

  const dnsLeakRisk: RiskLevel =
    encryptedDnsOk && plainDnsBlocked
      ? "safe"
      : encryptedDnsOk || plainDnsBlocked
        ? "suspicious"
        : "danger";
  const ipv6LeakRisk: RiskLevel = ipv6Guarded ? "safe" : "suspicious";
  const overallRisk: RiskLevel =
    privacyScore >= 75
      ? "safe"
      : privacyScore >= 40
        ? "suspicious"
        : "danger";

  return {
    privacyScore,
    overallRisk,
    dnsLeakRisk,
    ipv6LeakRisk,
    activeTunnelKind,
    checks,
    auditedAtUnixMs: Date.now(),
  };
}

function createInitialPreviewPrivacyState(): PrivacyStateSnapshot {
  const now = Date.now();
  const state: PrivacyStateSnapshot = {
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
      customBlockedDomains: ["beacon.evil-tracker.test"],
      customAllowedDomains: ["updates.trusted-vendor.example"],
    },
    blockedQueriesCount: 142,
    allowedQueriesCount: 1894,
    totalBlocklistEntries: 64_820,
    recentDnsQueries: [
      {
        domain: "telemetry.microsoft.com",
        blocked: true,
        category: "telemetry",
        reason: "Matched offline telemetry blocklist",
        timestampUnixMs: now - 14_000,
      },
      {
        domain: "doubleclick.net",
        blocked: true,
        category: "ads",
        reason: "Matched offline ads blocklist",
        timestampUnixMs: now - 42_000,
      },
      {
        domain: "github.com",
        blocked: false,
        category: null,
        reason: "Clean domain — forwarded via DoH (quad9)",
        timestampUnixMs: now - 65_000,
      },
    ],
    wireguardProfiles: [
      {
        id: "wg-preview-1",
        name: "Home-WireGuard-EU",
        interfaceAddresses: ["10.14.0.2/32"],
        dnsServers: ["9.9.9.9"],
        mtu: 1420,
        endpoint: "wg-eu.example.net:51820",
        peerPublicKeyPreview: "xTIBA5rboUvn…kL9pQ2=",
        allowedIps: ["0.0.0.0/0", "::/0"],
        persistentKeepalive: 25,
        hasPresharedKey: true,
        active: false,
        splitTunnelMode: "exclude_apps",
        splitTunnelApps: ["steam"],
        importedAtUnixMs: now - 600_000,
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
      upstreamTransport: "DoH (HTTPS / TLS 1.3)",
      dnsCacheEntries: 2,
      activeWireguardProfileId: null,
      wireguardBackend: "wg-quick (preview)",
      wireguardToolAvailable: true,
      torSocksReachable: false,
      torBackend: "tor-socks5 (preview)",
      enforcementMode: "dry_run",
      elevationHint:
        "Browser preview mode — run via Tauri desktop app with neteye-daemon / CAP_NET_ADMIN for live nftables & WireGuard enforcement.",
    },
    privacyNftablesPreview: "",
    lastLeakAudit: null,
    systemDns: {
      backend: "systemd-resolved",
      activeInterface: "wlan0",
      redirectedToNeteye: false,
      currentDnsServers: ["1.1.1.1", "9.9.9.9"],
      backupDnsServers: [],
      backupPresent: false,
      enforcementMode: "dry_run",
      commandPreview:
        "resolvectl dns wlan0 127.0.0.1:5354 && resolvectl domain wlan0 '~.'",
      hint: "Detected systemd-resolved. Start privileged neteye-daemon (--serve) to redirect OS DNS automatically.",
    },
    blocklistFeeds: [
      {
        id: "hagezi-light",
        name: "HaGeZi Light (Ads & Trackers)",
        category: "ads_trackers",
        license: "MIT / Permissive",
        sourceUrl:
          "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
        description:
          "Low false-positive everyday ad, telemetry, and tracking protection list.",
        cached: false,
        domainCount: 0,
        sha256Preview: null,
        updatedAtUnixMs: null,
      },
      {
        id: "stevenblack-hosts",
        name: "StevenBlack Unified Hosts",
        category: "adware_malware",
        license: "MIT",
        sourceUrl:
          "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        description:
          "Widely trusted unified adware and malware hosts blocklist.",
        cached: false,
        domainCount: 0,
        sha256Preview: null,
        updatedAtUnixMs: null,
      },
      {
        id: "urlhaus-malware",
        name: "Abuse.ch URLhaus Malware",
        category: "malware",
        license: "CC0-1.0",
        sourceUrl: "https://urlhaus.abuse.ch/downloads/hostfile/",
        description: "Active malware distribution domains curated by Abuse.ch.",
        cached: false,
        domainCount: 0,
        sha256Preview: null,
        updatedAtUnixMs: null,
      },
    ],
  };

  state.privacyNftablesPreview = buildPreviewPrivacyNftables(state);
  state.lastLeakAudit = computePreviewLeakAudit(state);
  return state;
}

const previewPrivacyState: PrivacyStateSnapshot =
  createInitialPreviewPrivacyState();

function clonePreviewPrivacyState(): PrivacyStateSnapshot {
  return {
    ...previewPrivacyState,
    dns: {
      ...previewPrivacyState.dns,
      enabledCategories: [...previewPrivacyState.dns.enabledCategories],
      customBlockedDomains: [...previewPrivacyState.dns.customBlockedDomains],
      customAllowedDomains: [...previewPrivacyState.dns.customAllowedDomains],
    },
    recentDnsQueries: previewPrivacyState.recentDnsQueries.map((q) => ({ ...q })),
    wireguardProfiles: previewPrivacyState.wireguardProfiles.map((p) => ({
      ...p,
      interfaceAddresses: [...p.interfaceAddresses],
      dnsServers: [...p.dnsServers],
      allowedIps: [...p.allowedIps],
      splitTunnelApps: [...p.splitTunnelApps],
    })),
    tor: {
      ...previewPrivacyState.tor,
      routedApps: [...previewPrivacyState.tor.routedApps],
    },
    leakProtection: { ...previewPrivacyState.leakProtection },
    runtime: { ...previewPrivacyState.runtime },
    lastLeakAudit: previewPrivacyState.lastLeakAudit
      ? {
          ...previewPrivacyState.lastLeakAudit,
          checks: previewPrivacyState.lastLeakAudit.checks.map((c) => ({ ...c })),
        }
      : null,
  };
}

function syncPreviewPrivacyNftables(): void {
  previewPrivacyState.privacyNftablesPreview =
    buildPreviewPrivacyNftables(previewPrivacyState);
}

function parsePreviewWireGuardConf(
  name: string,
  configText: string,
): WireGuardProfileSummary {
  const trimmedName = name.trim();
  if (!trimmedName) {
    throw new Error("Profile name cannot be empty.");
  }
  const lines = configText.split(/\r?\n/);
  let section: "interface" | "peer" | null = null;
  const interfaceAddresses: string[] = [];
  const dnsServers: string[] = [];
  let mtu: number | null = null;
  let hasPrivateKey = false;
  let endpoint = "";
  let peerPublicKey = "";
  const allowedIps: string[] = [];
  let persistentKeepalive: number | null = null;
  let hasPresharedKey = false;

  for (const rawLine of lines) {
    const clean = rawLine.split("#")[0].trim();
    if (!clean) continue;
    const lower = clean.toLowerCase();
    if (lower === "[interface]") {
      section = "interface";
      continue;
    }
    if (lower === "[peer]") {
      section = "peer";
      continue;
    }
    const eqIndex = clean.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = clean.slice(0, eqIndex).trim().toLowerCase();
    const val = clean.slice(eqIndex + 1).trim();
    if (!val) continue;

    if (section === "interface") {
      if (key === "privatekey") {
        hasPrivateKey = true;
      } else if (key === "address") {
        interfaceAddresses.push(
          ...val
            .split(",")
            .map((v) => v.trim())
            .filter(Boolean),
        );
      } else if (key === "dns") {
        dnsServers.push(
          ...val
            .split(",")
            .map((v) => v.trim())
            .filter(Boolean),
        );
      } else if (key === "mtu") {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed > 0) {
          mtu = parsed;
        }
      }
    } else if (section === "peer") {
      if (key === "publickey") {
        peerPublicKey = val;
      } else if (key === "endpoint") {
        endpoint = val;
      } else if (key === "allowedips") {
        allowedIps.push(
          ...val
            .split(",")
            .map((v) => v.trim())
            .filter(Boolean),
        );
      } else if (key === "persistentkeepalive") {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed >= 0) {
          persistentKeepalive = parsed;
        }
      } else if (key === "presharedkey") {
        hasPresharedKey = true;
      }
    }
  }

  if (!hasPrivateKey || !peerPublicKey || !endpoint) {
    throw new Error(
      "WireGuard .conf must contain [Interface] PrivateKey and [Peer] PublicKey & Endpoint.",
    );
  }

  const peerPublicKeyPreview =
    peerPublicKey.length > 16
      ? `${peerPublicKey.slice(0, 10)}…${peerPublicKey.slice(-6)}`
      : `${peerPublicKey.slice(0, 6)}…`;

  return {
    id: nextPreviewId("wg"),
    name: trimmedName,
    interfaceAddresses:
      interfaceAddresses.length > 0 ? interfaceAddresses : ["10.0.0.2/32"],
    dnsServers,
    mtu,
    endpoint,
    peerPublicKeyPreview,
    allowedIps: allowedIps.length > 0 ? allowedIps : ["0.0.0.0/0"],
    persistentKeepalive,
    hasPresharedKey,
    active: false,
    splitTunnelMode: "all_traffic",
    splitTunnelApps: [],
    importedAtUnixMs: Date.now(),
  };
}

export async function fetchPrivacyState(): Promise<PrivacyStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<PrivacyStateSnapshot>("get_privacy_state");
  }

  return clonePreviewPrivacyState();
}

export async function updateDnsSettings(
  args: UpdateDnsSettingsArgs,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("update_dns_settings", {
      enabled: args.enabled,
      protocol: args.protocol,
      provider: args.provider,
      customEndpoint: args.customEndpoint,
      listenPort: args.listenPort,
      enabledCategories: args.enabledCategories,
    });
  }

  previewPrivacyState.dns = {
    ...previewPrivacyState.dns,
    enabled: args.enabled,
    protocol: args.protocol,
    provider: args.provider,
    customEndpoint:
      args.customEndpoint && args.customEndpoint.trim().length > 0
        ? args.customEndpoint.trim()
        : null,
    listenPort: Math.min(65535, Math.max(1024, Math.round(args.listenPort))),
    enabledCategories: [...args.enabledCategories],
  };

  if (previewPrivacyState.runtime.dnsProxyRunning) {
    previewPrivacyState.runtime.dnsProxyAddress = `127.0.0.1:${previewPrivacyState.dns.listenPort}`;
  }
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: `DNS settings updated (${args.protocol.toUpperCase()} · ${args.provider})`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function setDnsProxyRunning(
  running: boolean,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("set_dns_proxy_running", { running });
  }

  previewPrivacyState.runtime.dnsProxyRunning = running;
  previewPrivacyState.runtime.dnsProxyAddress = running
    ? `127.0.0.1:${previewPrivacyState.dns.listenPort}`
    : null;
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: running
      ? `Local DNS proxy started on 127.0.0.1:${previewPrivacyState.dns.listenPort}`
      : "Local DNS proxy stopped",
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function addDnsCustomDomain(
  domain: string,
  blocked: boolean,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("add_dns_custom_domain", {
      domain,
      blocked,
    });
  }

  const normalized = normalizePreviewDomain(domain);
  if (!normalized || /\s/.test(normalized)) {
    throw new Error("Please enter a valid domain name.");
  }

  if (blocked) {
    if (!previewPrivacyState.dns.customBlockedDomains.includes(normalized)) {
      previewPrivacyState.dns.customBlockedDomains = [
        normalized,
        ...previewPrivacyState.dns.customBlockedDomains,
      ];
    }
    previewPrivacyState.dns.customAllowedDomains =
      previewPrivacyState.dns.customAllowedDomains.filter(
        (d) => d !== normalized,
      );
  } else {
    if (!previewPrivacyState.dns.customAllowedDomains.includes(normalized)) {
      previewPrivacyState.dns.customAllowedDomains = [
        normalized,
        ...previewPrivacyState.dns.customAllowedDomains,
      ];
    }
    previewPrivacyState.dns.customBlockedDomains =
      previewPrivacyState.dns.customBlockedDomains.filter(
        (d) => d !== normalized,
      );
  }

  return {
    success: true,
    message: blocked
      ? `Added ${normalized} to custom blocklist`
      : `Added ${normalized} to custom allowlist`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function removeDnsCustomDomain(
  domain: string,
  blocked: boolean,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("remove_dns_custom_domain", {
      domain,
      blocked,
    });
  }

  const normalized = normalizePreviewDomain(domain);
  if (blocked) {
    previewPrivacyState.dns.customBlockedDomains =
      previewPrivacyState.dns.customBlockedDomains.filter(
        (d) => d !== normalized,
      );
  } else {
    previewPrivacyState.dns.customAllowedDomains =
      previewPrivacyState.dns.customAllowedDomains.filter(
        (d) => d !== normalized,
      );
  }

  return {
    success: true,
    message: `Removed ${normalized} from custom ${blocked ? "blocklist" : "allowlist"}`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function testDnsDomain(domain: string): Promise<DnsCheckResult> {
  if (isTauriRuntime()) {
    return invoke<DnsCheckResult>("test_dns_domain", { domain });
  }

  const normalized = normalizePreviewDomain(domain);
  if (!normalized || /\s/.test(normalized)) {
    throw new Error("Please enter a valid domain name.");
  }

  const { dns } = previewPrivacyState;
  const upstreamEndpoint = resolvePreviewUpstreamEndpoint(
    dns.protocol,
    dns.provider,
    dns.customEndpoint,
  );

  let blocked = false;
  let category: string | null = null;
  let reason = `Clean domain — forwarded via ${dns.protocol.toUpperCase()} (${dns.provider})`;

  if (!dns.enabled) {
    reason = "DNS filtering disabled — forwarded directly";
  } else if (
    dns.customAllowedDomains.some((rule) =>
      matchesDomainOrSubdomain(normalized, rule),
    )
  ) {
    blocked = false;
    reason = "Explicitly permitted by custom allowlist";
  } else if (
    dns.customBlockedDomains.some((rule) =>
      matchesDomainOrSubdomain(normalized, rule),
    )
  ) {
    blocked = true;
    category = "custom";
    reason = "Blocked by custom domain rule";
  } else {
    for (const cat of dns.enabledCategories) {
      const entries = PREVIEW_BLOCKLIST[cat];
      if (entries.some((rule) => matchesDomainOrSubdomain(normalized, rule))) {
        blocked = true;
        category = cat;
        reason = `Matched offline ${cat} blocklist`;
        break;
      }
    }
  }

  if (blocked) {
    previewPrivacyState.blockedQueriesCount += 1;
  } else {
    previewPrivacyState.allowedQueriesCount += 1;
  }
  previewPrivacyState.recentDnsQueries = [
    {
      domain: normalized,
      blocked,
      category,
      reason,
      timestampUnixMs: Date.now(),
    },
    ...previewPrivacyState.recentDnsQueries,
  ].slice(0, 30);

  return {
    domain: normalized,
    blocked,
    category,
    reason,
    upstreamEndpoint,
    protocol: dns.protocol,
  };
}

export async function importWireguardProfile(
  name: string,
  configText: string,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("import_wireguard_profile", {
      name,
      configText,
    });
  }

  const profile = parsePreviewWireGuardConf(name, configText);
  previewPrivacyState.wireguardProfiles = [
    profile,
    ...previewPrivacyState.wireguardProfiles,
  ];
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: `Imported WireGuard profile "${profile.name}" (private key stripped from UI)`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function setWireguardProfileActive(
  profileId: string,
  active: boolean,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("set_wireguard_profile_active", {
      profileId,
      active,
    });
  }

  const target = previewPrivacyState.wireguardProfiles.find(
    (p) => p.id === profileId,
  );
  if (!target) {
    throw new Error("WireGuard profile not found.");
  }

  for (const profile of previewPrivacyState.wireguardProfiles) {
    profile.active = active && profile.id === profileId;
  }
  previewPrivacyState.runtime.activeWireguardProfileId = active
    ? profileId
    : null;
  if (active && previewPrivacyState.tor.enabled) {
    previewPrivacyState.tor.enabled = false;
  }
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: active
      ? `WireGuard profile "${target.name}" activated (preview dry-run)`
      : `WireGuard profile "${target.name}" disconnected (preview dry-run)`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function updateWireguardSplitTunnel(
  profileId: string,
  mode: SplitTunnelMode,
  apps: string[],
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("update_wireguard_split_tunnel", {
      profileId,
      mode,
      apps,
    });
  }

  const target = previewPrivacyState.wireguardProfiles.find(
    (p) => p.id === profileId,
  );
  if (!target) {
    throw new Error("WireGuard profile not found.");
  }

  target.splitTunnelMode = mode;
  target.splitTunnelApps = apps.map((a) => a.trim()).filter(Boolean);
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: `Updated split tunneling for "${target.name}"`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function removeWireguardProfile(
  profileId: string,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("remove_wireguard_profile", {
      profileId,
    });
  }

  const target = previewPrivacyState.wireguardProfiles.find(
    (p) => p.id === profileId,
  );
  previewPrivacyState.wireguardProfiles =
    previewPrivacyState.wireguardProfiles.filter((p) => p.id !== profileId);
  if (previewPrivacyState.runtime.activeWireguardProfileId === profileId) {
    previewPrivacyState.runtime.activeWireguardProfileId = null;
  }
  syncPreviewPrivacyNftables();

  return {
    success: Boolean(target),
    message: target
      ? `Removed WireGuard profile "${target.name}"`
      : "Profile not found",
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function updateTorConfig(
  args: UpdateTorConfigArgs,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("update_tor_config", {
      enabled: args.enabled,
      routingMode: args.routingMode,
      socksPort: args.socksPort,
      exitCountry: args.exitCountry,
      useBridges: args.useBridges,
      routedApps: args.routedApps,
    });
  }

  previewPrivacyState.tor = {
    enabled: args.enabled,
    routingMode: args.routingMode,
    socksPort: Math.min(65535, Math.max(1024, Math.round(args.socksPort))),
    exitCountry:
      args.exitCountry && args.exitCountry.trim().length > 0
        ? args.exitCountry.trim().toUpperCase()
        : null,
    useBridges: args.useBridges,
    routedApps: args.routedApps.map((a) => a.trim()).filter(Boolean),
  };

  if (args.enabled) {
    for (const profile of previewPrivacyState.wireguardProfiles) {
      profile.active = false;
    }
    previewPrivacyState.runtime.activeWireguardProfileId = null;
  }
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: args.enabled
      ? `Tor routing enabled (${args.routingMode}) on SOCKS5 :${previewPrivacyState.tor.socksPort}`
      : "Tor routing disabled",
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function updateLeakProtection(
  args: UpdateLeakProtectionArgs,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("update_leak_protection", {
      strictTunnelKillSwitch: args.strictTunnelKillSwitch,
      blockPlainDns: args.blockPlainDns,
      blockIpv6Leaks: args.blockIpv6Leaks,
    });
  }

  previewPrivacyState.leakProtection = {
    ...previewPrivacyState.leakProtection,
    strictTunnelKillSwitch: args.strictTunnelKillSwitch,
    blockPlainDns: args.blockPlainDns,
    blockIpv6Leaks: args.blockIpv6Leaks,
  };
  syncPreviewPrivacyNftables();

  return {
    success: true,
    message: "Leak protection policies updated (preview dry-run)",
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function runPrivacyLeakAudit(): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("run_privacy_leak_audit");
  }

  previewPrivacyState.lastLeakAudit =
    computePreviewLeakAudit(previewPrivacyState);

  return {
    success: true,
    message: `Leak audit completed — Privacy Score ${previewPrivacyState.lastLeakAudit.privacyScore}/100`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

// ============================================================================
// Phase 4: Android APK & Mobile Shield (Rootless VpnService & ADB Bridge)
// ============================================================================

export interface UpdateAndroidVpnConfigArgs {
  enabled: boolean;
  mode: AndroidVpnMode;
  upstreamExit: AndroidUpstreamExit;
  dnsServer: string;
  blockAdsTrackers: boolean;
  blockBackgroundByDefault: boolean;
  strictLockdown: boolean;
  notifyNewAppConnections: boolean;
}

export interface SetAndroidAppPolicyArgs {
  packageName: string;
  blocked: boolean;
  allowWifi: boolean;
  allowCellular: boolean;
  allowBackground: boolean;
  routeViaExit: AndroidUpstreamExit;
}

const NETEYE_ANDROID_PACKAGE = "com.owog.neteye";

function computePreviewAndroidVpnPlan(
  vpnConfig: AndroidVpnTunnelConfig,
  apps: AndroidAppPolicy[],
): AndroidVpnIntentPlan {
  const blockedPackages = apps
    .filter((app) => app.blocked && app.packageName !== NETEYE_ANDROID_PACKAGE)
    .map((app) => app.packageName);
  const allowedPackages = apps
    .filter((app) => !app.blocked && app.packageName !== NETEYE_ANDROID_PACKAGE)
    .map((app) => app.packageName);
  const disallowedFromVpnPackages = [NETEYE_ANDROID_PACKAGE];
  const dnsServers = vpnConfig.dnsServer
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);

  return {
    tunnelIpv4: vpnConfig.localTunnelIpv4,
    tunnelIpv6: vpnConfig.localTunnelIpv6,
    mtu: vpnConfig.upstreamExit === "wireguard" ? 1280 : 1500,
    dnsServers: dnsServers.length > 0 ? dnsServers : ["9.9.9.9"],
    upstreamExit: vpnConfig.upstreamExit,
    strictLockdown: vpnConfig.strictLockdown,
    blockAdsTrackers: vpnConfig.blockAdsTrackers,
    blockedPackages,
    allowedPackages,
    disallowedFromVpnPackages,
    blockedCount: blockedPackages.length,
  };
}

function createInitialPreviewAndroidState(): AndroidStateSnapshot {
  const vpnConfig: AndroidVpnTunnelConfig = {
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
  };

  const apps: AndroidAppPolicy[] = [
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
      riskReasons: [
        "high_background_upload",
        "tracker_sdk_package",
        "blocked_by_policy",
      ],
      lastSeenRxBytes: 428_910_080,
      lastSeenTxBytes: 94_371_840,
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
      riskReasons: ["tracker_sdk_package", "unrestricted_background_access"],
      lastSeenRxBytes: 312_489_984,
      lastSeenTxBytes: 41_943_040,
    },
    {
      packageName: "com.google.android.gms",
      appName: "Google Play Services",
      uid: 10112,
      category: "system",
      hasInternetPermission: true,
      allowWifi: true,
      allowCellular: true,
      allowBackground: true,
      routeViaExit: "direct_filtered",
      blocked: false,
      riskLevel: "suspicious",
      riskReasons: ["unrestricted_background_access", "tracker_sdk_package"],
      lastSeenRxBytes: 86_507_520,
      lastSeenTxBytes: 18_874_368,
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
      lastSeenRxBytes: 198_180_864,
      lastSeenTxBytes: 14_680_064,
    },
    {
      packageName: "com.whatsapp",
      appName: "WhatsApp",
      uid: 10219,
      category: "user",
      hasInternetPermission: true,
      allowWifi: true,
      allowCellular: true,
      allowBackground: true,
      routeViaExit: "direct_filtered",
      blocked: false,
      riskLevel: "safe",
      riskReasons: ["encrypted_known_service"],
      lastSeenRxBytes: 124_780_544,
      lastSeenTxBytes: 22_020_096,
    },
    {
      packageName: NETEYE_ANDROID_PACKAGE,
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
      lastSeenRxBytes: 1_048_576,
      lastSeenTxBytes: 262_144,
    },
  ];

  const vpnIntentPlan = computePreviewAndroidVpnPlan(vpnConfig, apps);

  return {
    runtimePlatform: "linux/x86_64 (preview)",
    isRunningOnAndroid: false,
    adbAvailable: true,
    adbDevices: [],
    vpnConfig,
    apps,
    vpnIntentPlan,
    vpnPlanJsonPreview: JSON.stringify(vpnIntentPlan, null, 2),
    rootDiagnostics: {
      rootDetected: false,
      suBinaryPath: null,
      rootModeConsented: false,
      selinuxMode: "Enforcing",
      kernelVersion: "6.1.75-android14-preview",
      iptablesAvailable: true,
      nftAvailable: true,
      socketCount: null,
      notes: [
        "NetEye operates 100% rootless by default via Android VpnService.",
        "Opt-in root diagnostics remain disabled until explicitly consented.",
      ],
    },
    blockedAppsCount: vpnIntentPlan.blockedCount,
    totalAppsCount: apps.length,
    lastUpdatedUnixMs: Date.now(),
  };
}

const previewAndroidState: AndroidStateSnapshot =
  createInitialPreviewAndroidState();
let previewAndroidUidCounter = 10310;
let previewAdbScanToggle = false;

function syncPreviewAndroidPlan(): void {
  const plan = computePreviewAndroidVpnPlan(
    previewAndroidState.vpnConfig,
    previewAndroidState.apps,
  );
  previewAndroidState.vpnIntentPlan = plan;
  previewAndroidState.vpnPlanJsonPreview = JSON.stringify(plan, null, 2);
  previewAndroidState.blockedAppsCount = plan.blockedCount;
  previewAndroidState.totalAppsCount = previewAndroidState.apps.length;
  previewAndroidState.lastUpdatedUnixMs = Date.now();
}

function clonePreviewAndroidState(): AndroidStateSnapshot {
  return {
    ...previewAndroidState,
    adbDevices: previewAndroidState.adbDevices.map((d) => ({ ...d })),
    vpnConfig: { ...previewAndroidState.vpnConfig },
    apps: previewAndroidState.apps.map((app) => ({
      ...app,
      riskReasons: [...app.riskReasons],
    })),
    vpnIntentPlan: {
      ...previewAndroidState.vpnIntentPlan,
      dnsServers: [...previewAndroidState.vpnIntentPlan.dnsServers],
      blockedPackages: [...previewAndroidState.vpnIntentPlan.blockedPackages],
      allowedPackages: [...previewAndroidState.vpnIntentPlan.allowedPackages],
      disallowedFromVpnPackages: [
        ...previewAndroidState.vpnIntentPlan.disallowedFromVpnPackages,
      ],
    },
    rootDiagnostics: {
      ...previewAndroidState.rootDiagnostics,
      notes: [...previewAndroidState.rootDiagnostics.notes],
    },
  };
}

export async function fetchAndroidState(): Promise<AndroidStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<AndroidStateSnapshot>("get_android_state");
  }

  return clonePreviewAndroidState();
}

export async function updateAndroidVpnConfig(
  args: UpdateAndroidVpnConfigArgs,
): Promise<AndroidActionResult> {
  if (isTauriRuntime()) {
    return invoke<AndroidActionResult>("update_android_vpn_config", {
      enabled: args.enabled,
      mode: args.mode,
      upstreamExit: args.upstreamExit,
      dnsServer: args.dnsServer,
      blockAdsTrackers: args.blockAdsTrackers,
      blockBackgroundByDefault: args.blockBackgroundByDefault,
      strictLockdown: args.strictLockdown,
      notifyNewAppConnections: args.notifyNewAppConnections,
    });
  }

  const trimmedDns = args.dnsServer.trim();
  if (!trimmedDns) {
    throw new Error("DNS server cannot be empty.");
  }

  previewAndroidState.vpnConfig = {
    ...previewAndroidState.vpnConfig,
    enabled: args.enabled,
    mode: args.mode,
    upstreamExit: args.upstreamExit,
    dnsServer: trimmedDns,
    blockAdsTrackers: args.blockAdsTrackers,
    blockBackgroundByDefault: args.blockBackgroundByDefault,
    strictLockdown: args.strictLockdown,
    notifyNewAppConnections: args.notifyNewAppConnections,
  };
  syncPreviewAndroidPlan();

  return {
    success: true,
    message: `Android VpnService configuration updated (${args.upstreamExit})`,
    state: clonePreviewAndroidState(),
  };
}

export async function setAndroidAppPolicy(
  args: SetAndroidAppPolicyArgs,
): Promise<AndroidActionResult> {
  if (isTauriRuntime()) {
    return invoke<AndroidActionResult>("set_android_app_policy", {
      packageName: args.packageName,
      blocked: args.blocked,
      allowWifi: args.allowWifi,
      allowCellular: args.allowCellular,
      allowBackground: args.allowBackground,
      routeViaExit: args.routeViaExit,
    });
  }

  if (args.packageName === NETEYE_ANDROID_PACKAGE && args.blocked) {
    throw new Error("NetEye Shield is self-protected and cannot be blocked.");
  }

  const target = previewAndroidState.apps.find(
    (app) => app.packageName === args.packageName,
  );
  if (!target) {
    throw new Error(`Android package not found: ${args.packageName}`);
  }

  target.blocked = args.blocked;
  target.allowWifi = args.allowWifi;
  target.allowCellular = args.allowCellular;
  target.allowBackground = args.allowBackground;
  target.routeViaExit = args.routeViaExit;

  const baseReasons = target.riskReasons.filter(
    (r) => r !== "blocked_by_policy" && r !== "routed_via_tunnel",
  );
  if (args.blocked) {
    baseReasons.push("blocked_by_policy");
  }
  if (args.routeViaExit !== "direct_filtered") {
    baseReasons.push("routed_via_tunnel");
  }
  target.riskReasons = baseReasons.length > 0 ? baseReasons : ["clean"];

  syncPreviewAndroidPlan();

  return {
    success: true,
    message: args.blocked
      ? `Blocked internet access for ${target.appName} (${target.packageName})`
      : `Updated policy for ${target.appName} (${target.packageName})`,
    state: clonePreviewAndroidState(),
  };
}

export async function addAndroidAppEntry(
  packageName: string,
  appName: string,
  category: AndroidAppCategory,
): Promise<AndroidActionResult> {
  if (isTauriRuntime()) {
    return invoke<AndroidActionResult>("add_android_app_entry", {
      packageName,
      appName,
      category,
    });
  }

  const trimmedPkg = packageName.trim().toLowerCase();
  const trimmedName = appName.trim();
  if (!trimmedPkg || !trimmedName) {
    throw new Error("Package name and app name are required.");
  }
  if (!/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/.test(trimmedPkg)) {
    throw new Error(
      "Invalid Android package name (expected format like com.example.app).",
    );
  }
  if (previewAndroidState.apps.some((app) => app.packageName === trimmedPkg)) {
    throw new Error(`Package ${trimmedPkg} is already managed.`);
  }

  previewAndroidUidCounter += 1;
  const newApp: AndroidAppPolicy = {
    packageName: trimmedPkg,
    appName: trimmedName,
    uid: previewAndroidUidCounter,
    category,
    hasInternetPermission: true,
    allowWifi: true,
    allowCellular: true,
    allowBackground: !previewAndroidState.vpnConfig.blockBackgroundByDefault,
    routeViaExit: previewAndroidState.vpnConfig.upstreamExit,
    blocked: false,
    riskLevel: category === "system" ? "suspicious" : "safe",
    riskReasons:
      category === "system" ? ["unrestricted_background_access"] : ["clean"],
    lastSeenRxBytes: 0,
    lastSeenTxBytes: 0,
  };

  previewAndroidState.apps = [newApp, ...previewAndroidState.apps];
  syncPreviewAndroidPlan();

  return {
    success: true,
    message: `Added Android policy entry for ${trimmedName} (${trimmedPkg})`,
    state: clonePreviewAndroidState(),
  };
}

export async function setAndroidRootConsent(
  consented: boolean,
): Promise<AndroidActionResult> {
  if (isTauriRuntime()) {
    return invoke<AndroidActionResult>("set_android_root_consent", {
      consented,
    });
  }

  previewAndroidState.rootDiagnostics.rootModeConsented = consented;
  previewAndroidState.vpnConfig.rootDiagnosticsEnabled = consented;
  previewAndroidState.rootDiagnostics.socketCount = consented ? 42 : null;
  previewAndroidState.rootDiagnostics.notes = consented
    ? [
        "Opt-in read-only root diagnostics enabled (preview mode).",
        "No root binary modifications are performed; VpnService remains primary firewall.",
      ]
    : [
        "NetEye operates 100% rootless by default via Android VpnService.",
        "Opt-in root diagnostics remain disabled until explicitly consented.",
      ];
  previewAndroidState.lastUpdatedUnixMs = Date.now();

  return {
    success: true,
    message: consented
      ? "Opt-in read-only root diagnostics enabled"
      : "Opt-in root diagnostics disabled (rootless VpnService only)",
    state: clonePreviewAndroidState(),
  };
}

export async function scanAdbDevices(): Promise<AndroidActionResult> {
  if (isTauriRuntime()) {
    return invoke<AndroidActionResult>("scan_adb_devices");
  }

  previewAdbScanToggle = !previewAdbScanToggle;
  const simulatedDevices: AdbDeviceInfo[] = previewAdbScanToggle
    ? [
        {
          serial: "emulator-5554",
          state: "device",
          model: "Pixel_8_API_34",
          device: "emu64x",
          transportId: "1",
        },
      ]
    : [];

  previewAndroidState.adbDevices = simulatedDevices;
  previewAndroidState.lastUpdatedUnixMs = Date.now();

  return {
    success: true,
    message:
      simulatedDevices.length > 0
        ? `ADB scan found ${simulatedDevices.length} connected Android device`
        : "ADB scan completed — no USB/ADB devices connected",
    state: clonePreviewAndroidState(),
  };
}

// ============================================================================
// Phase 5: Browser Companion Shield (Chrome/Firefox MV3 & Native Messaging)
// ============================================================================

export interface UpdateBrowserShieldSettingsArgs {
  webrtcLeakBlock: boolean;
  fingerprintHardening: boolean;
  canvasNoise: boolean;
  webglMasking: boolean;
  audioNoise: boolean;
  trackingParamStripping: boolean;
  globalPrivacyControl: boolean;
  syncWithDesktopKillSwitch: boolean;
}

export interface SyncBrowserCompanionTelemetryArgs {
  trackingParamsStripped: number;
  fingerprintAttemptsMitigated: number;
  webrtcLeaksBlocked: number;
  blockedTrackersCount: number;
  activeProtectedTabs: number;
}

const PREVIEW_NATIVE_HOST_NAME = "com.owog.neteye.companion";
const PREVIEW_FIREFOX_EXTENSION_ID = "neteye-companion@owog.dev";

function createPreviewChromeHostManifest(): string {
  return JSON.stringify(
    {
      name: PREVIEW_NATIVE_HOST_NAME,
      description: "NetEye Desktop Native Messaging Bridge for Chromium/Chrome",
      path: "/usr/local/bin/neteye-native-host",
      type: "stdio",
      allowed_origins: ["chrome-extension://neteyecompanionpreviewextensionid/"],
    },
    null,
    2,
  );
}

function createPreviewFirefoxHostManifest(): string {
  return JSON.stringify(
    {
      name: PREVIEW_NATIVE_HOST_NAME,
      description: "NetEye Desktop Native Messaging Bridge for Firefox",
      path: "/usr/local/bin/neteye-native-host",
      type: "stdio",
      allowed_extensions: [PREVIEW_FIREFOX_EXTENSION_ID],
    },
    null,
    2,
  );
}

function createInitialPreviewBrowserCompanionState(): BrowserCompanionStateSnapshot {
  return {
    nativeHostName: PREVIEW_NATIVE_HOST_NAME,
    extensionVersion: "0.1.0",
    firefoxExtensionId: PREVIEW_FIREFOX_EXTENSION_ID,
    companionConnected: true,
    lastHeartbeatUnixMs: Date.now() - 8_000,
    settings: {
      webrtcLeakBlock: true,
      fingerprintHardening: true,
      canvasNoise: true,
      webglMasking: true,
      audioNoise: true,
      trackingParamStripping: true,
      globalPrivacyControl: true,
      syncWithDesktopKillSwitch: true,
      exemptDomains: ["meet.jit.si", "figma.com"],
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
          "~/.config/google-chrome/NativeMessagingHosts/com.owog.neteye.companion.json",
        installed: true,
      },
      {
        browser: "chromium",
        manifestPath:
          "~/.config/chromium/NativeMessagingHosts/com.owog.neteye.companion.json",
        installed: false,
      },
      {
        browser: "firefox",
        manifestPath:
          "~/.mozilla/native-messaging-hosts/com.owog.neteye.companion.json",
        installed: true,
      },
    ],
    chromeHostManifestJson: createPreviewChromeHostManifest(),
    firefoxHostManifestJson: createPreviewFirefoxHostManifest(),
    strippedParamsCount: 26,
  };
}

const previewBrowserCompanionState: BrowserCompanionStateSnapshot =
  createInitialPreviewBrowserCompanionState();

function clonePreviewBrowserCompanionState(): BrowserCompanionStateSnapshot {
  return {
    ...previewBrowserCompanionState,
    settings: {
      ...previewBrowserCompanionState.settings,
      exemptDomains: [...previewBrowserCompanionState.settings.exemptDomains],
    },
    telemetry: { ...previewBrowserCompanionState.telemetry },
    nativeHostTargets: previewBrowserCompanionState.nativeHostTargets.map(
      (target) => ({ ...target }),
    ),
  };
}

function normalizeExemptDomain(raw: string): string {
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, "");
  cleaned = cleaned.split("/")[0] ?? "";
  cleaned = cleaned.split(":")[0] ?? "";
  cleaned = cleaned.replace(/^\*\./, "").replace(/\.+$/, "");
  return cleaned;
}

export async function fetchBrowserCompanionState(): Promise<BrowserCompanionStateSnapshot> {
  if (isTauriRuntime()) {
    return invoke<BrowserCompanionStateSnapshot>("get_browser_companion_state");
  }

  return clonePreviewBrowserCompanionState();
}

export async function updateBrowserShieldSettings(
  args: UpdateBrowserShieldSettingsArgs,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("update_browser_shield_settings", {
      webrtcLeakBlock: args.webrtcLeakBlock,
      fingerprintHardening: args.fingerprintHardening,
      canvasNoise: args.canvasNoise,
      webglMasking: args.webglMasking,
      audioNoise: args.audioNoise,
      trackingParamStripping: args.trackingParamStripping,
      globalPrivacyControl: args.globalPrivacyControl,
      syncWithDesktopKillSwitch: args.syncWithDesktopKillSwitch,
    });
  }

  previewBrowserCompanionState.settings = {
    ...previewBrowserCompanionState.settings,
    webrtcLeakBlock: args.webrtcLeakBlock,
    fingerprintHardening: args.fingerprintHardening,
    canvasNoise: args.canvasNoise,
    webglMasking: args.webglMasking,
    audioNoise: args.audioNoise,
    trackingParamStripping: args.trackingParamStripping,
    globalPrivacyControl: args.globalPrivacyControl,
    syncWithDesktopKillSwitch: args.syncWithDesktopKillSwitch,
  };
  previewBrowserCompanionState.lastHeartbeatUnixMs = Date.now();

  return {
    success: true,
    message: "Browser shield hardening settings saved and synced",
    state: clonePreviewBrowserCompanionState(),
  };
}

export async function addBrowserExemptDomain(
  domain: string,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("add_browser_exempt_domain", {
      domain,
    });
  }

  const normalized = normalizeExemptDomain(domain);
  if (
    !normalized ||
    !normalized.includes(".") ||
    !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(normalized)
  ) {
    throw new Error(
      "Invalid domain format (expected a hostname like example.com).",
    );
  }
  if (
    previewBrowserCompanionState.settings.exemptDomains.includes(normalized)
  ) {
    throw new Error(`Domain ${normalized} is already in the exemption list.`);
  }

  previewBrowserCompanionState.settings.exemptDomains = [
    ...previewBrowserCompanionState.settings.exemptDomains,
    normalized,
  ];
  previewBrowserCompanionState.lastHeartbeatUnixMs = Date.now();

  return {
    success: true,
    message: `Added ${normalized} to browser fingerprint exemptions`,
    state: clonePreviewBrowserCompanionState(),
  };
}

export async function removeBrowserExemptDomain(
  domain: string,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("remove_browser_exempt_domain", {
      domain,
    });
  }

  const normalized = normalizeExemptDomain(domain);
  previewBrowserCompanionState.settings.exemptDomains =
    previewBrowserCompanionState.settings.exemptDomains.filter(
      (entry) => entry !== normalized,
    );
  previewBrowserCompanionState.lastHeartbeatUnixMs = Date.now();

  return {
    success: true,
    message: `Removed ${normalized} from browser exemptions`,
    state: clonePreviewBrowserCompanionState(),
  };
}

export async function syncBrowserCompanionTelemetry(
  args: SyncBrowserCompanionTelemetryArgs,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("sync_browser_companion_telemetry", {
      telemetry: {
        trackingParamsStripped: args.trackingParamsStripped,
        fingerprintAttemptsMitigated: args.fingerprintAttemptsMitigated,
        webrtcLeaksBlocked: args.webrtcLeaksBlocked,
        blockedTrackersCount: args.blockedTrackersCount,
        activeProtectedTabs: args.activeProtectedTabs,
      },
    });
  }

  previewBrowserCompanionState.telemetry = {
    trackingParamsStripped: Math.max(0, Math.floor(args.trackingParamsStripped)),
    fingerprintAttemptsMitigated: Math.max(
      0,
      Math.floor(args.fingerprintAttemptsMitigated),
    ),
    webrtcLeaksBlocked: Math.max(0, Math.floor(args.webrtcLeaksBlocked)),
    blockedTrackersCount: Math.max(0, Math.floor(args.blockedTrackersCount)),
    activeProtectedTabs: Math.max(0, Math.floor(args.activeProtectedTabs)),
  };
  previewBrowserCompanionState.companionConnected = true;
  previewBrowserCompanionState.lastHeartbeatUnixMs = Date.now();

  return {
    success: true,
    message: "Browser companion heartbeat and telemetry synchronized",
    state: clonePreviewBrowserCompanionState(),
  };
}

// ============================================================================
// Service -> Apps & App -> Services Atlas
// ============================================================================

function createPreviewServiceAppAtlas(): ServiceAppAtlas {
  const blockedApps = new Set(
    previewFirewallState.rules
      .filter((r) => r.enabled && r.targetType === "app" && r.action === "block")
      .map((r) => r.targetValue.toLowerCase()),
  );

  const isAppBlocked = (name: string) => blockedApps.has(name.toLowerCase());

  const services: ServiceAppAtlas["services"] = [
    {
      id: "svc-suspicious-4444",
      serviceKey: "suspicious_service",
      serviceName: "Reverse Shell / Suspicious (4444)",
      port: 4444,
      protocols: ["tcp"],
      category: "danger",
      isEncrypted: false,
      riskLevel: "danger",
      riskReasons: ["blocklisted_ip", "suspicious_port", "unverified_process"],
      totalConnections: 2,
      outboundCount: 1,
      inboundCount: 0,
      listeningCount: 1,
      apps: [
        {
          processName: "unknown-helper",
          knownAppKey: null,
          pids: [9412],
          processPath: "/tmp/.cache/unknown-helper",
          processSha256:
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
          connectionCount: 2,
          outboundCount: 1,
          inboundCount: 0,
          listeningCount: 1,
          remoteAddresses: ["185.220.101.42"],
          isBlockedByRule: isAppBlocked("unknown-helper"),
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
      totalConnections: 9,
      outboundCount: 9,
      inboundCount: 0,
      listeningCount: 0,
      apps: [
        {
          processName: "firefox",
          knownAppKey: "firefox",
          pids: [3104],
          processPath: "/usr/lib/firefox/firefox",
          processSha256:
            "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
          connectionCount: 5,
          outboundCount: 5,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["140.82.121.4", "104.18.26.120"],
          isBlockedByRule: isAppBlocked("firefox"),
          riskLevel: "safe",
        },
        {
          processName: "discord",
          knownAppKey: "discord",
          pids: [4812],
          processPath: "/usr/share/discord/Discord",
          processSha256:
            "7c4a8d09ca3762af61e59520943dc26494f8941b4e11f48e0c93e5d7a10d0011",
          connectionCount: 2,
          outboundCount: 2,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["162.159.135.232"],
          isBlockedByRule: isAppBlocked("discord"),
          riskLevel: "safe",
        },
        {
          processName: "code",
          knownAppKey: "code",
          pids: [5190],
          processPath: "/usr/share/code/code",
          processSha256:
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          connectionCount: 2,
          outboundCount: 2,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["20.190.159.2"],
          isBlockedByRule: isAppBlocked("code"),
          riskLevel: "safe",
        },
      ],
    },
    {
      id: "svc-quic-443",
      serviceKey: "quic",
      serviceName: "QUIC (HTTP/3)",
      port: 443,
      protocols: ["udp"],
      category: "web",
      isEncrypted: true,
      riskLevel: "safe",
      riskReasons: ["encrypted_known_service"],
      totalConnections: 2,
      outboundCount: 2,
      inboundCount: 0,
      listeningCount: 0,
      apps: [
        {
          processName: "firefox",
          knownAppKey: "firefox",
          pids: [3104],
          processPath: "/usr/lib/firefox/firefox",
          processSha256:
            "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
          connectionCount: 2,
          outboundCount: 2,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["1.1.1.1"],
          isBlockedByRule: isAppBlocked("firefox"),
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
      totalConnections: 2,
      outboundCount: 1,
      inboundCount: 0,
      listeningCount: 1,
      apps: [
        {
          processName: "systemd-resolved",
          knownAppKey: "systemd-resolved",
          pids: [612],
          processPath: "/usr/lib/systemd/systemd-resolved",
          processSha256:
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
          connectionCount: 2,
          outboundCount: 1,
          inboundCount: 0,
          listeningCount: 1,
          remoteAddresses: ["1.1.1.1", "9.9.9.9"],
          isBlockedByRule: isAppBlocked("systemd-resolved"),
          riskLevel: "suspicious",
        },
      ],
    },
    {
      id: "svc-http-80",
      serviceKey: "http",
      serviceName: "HTTP (Unencrypted)",
      port: 80,
      protocols: ["tcp"],
      category: "web",
      isEncrypted: false,
      riskLevel: "suspicious",
      riskReasons: ["cleartext_protocol", "unknown_destination"],
      totalConnections: 1,
      outboundCount: 1,
      inboundCount: 0,
      listeningCount: 0,
      apps: [
        {
          processName: "curl",
          knownAppKey: "curl",
          pids: [5218],
          processPath: "/usr/bin/curl",
          processSha256:
            "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
          connectionCount: 1,
          outboundCount: 1,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["93.184.216.34"],
          isBlockedByRule: isAppBlocked("curl"),
          riskLevel: "suspicious",
        },
      ],
    },
    {
      id: "svc-ssh-22",
      serviceKey: "ssh",
      serviceName: "SSH",
      port: 22,
      protocols: ["tcp"],
      category: "remote",
      isEncrypted: true,
      riskLevel: "suspicious",
      riskReasons: ["exposed_listening_port", "inbound_unknown"],
      totalConnections: 3,
      outboundCount: 1,
      inboundCount: 1,
      listeningCount: 1,
      apps: [
        {
          processName: "sshd",
          knownAppKey: "sshd",
          pids: [1120],
          processPath: "/usr/sbin/sshd",
          processSha256:
            "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
          connectionCount: 2,
          outboundCount: 0,
          inboundCount: 1,
          listeningCount: 1,
          remoteAddresses: ["192.168.1.99"],
          isBlockedByRule: isAppBlocked("sshd"),
          riskLevel: "suspicious",
        },
        {
          processName: "ssh",
          knownAppKey: "ssh",
          pids: [4480],
          processPath: "/usr/bin/ssh",
          processSha256:
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
          connectionCount: 1,
          outboundCount: 1,
          inboundCount: 0,
          listeningCount: 0,
          remoteAddresses: ["192.168.1.10"],
          isBlockedByRule: isAppBlocked("ssh"),
          riskLevel: "safe",
        },
      ],
    },
    {
      id: "svc-mdns-5353",
      serviceKey: "mdns",
      serviceName: "mDNS / Bonjour",
      port: 5353,
      protocols: ["udp"],
      category: "local_network",
      isEncrypted: false,
      riskLevel: "safe",
      riskReasons: ["local_network_peer"],
      totalConnections: 1,
      outboundCount: 0,
      inboundCount: 0,
      listeningCount: 1,
      apps: [
        {
          processName: "avahi-daemon",
          knownAppKey: "avahi-daemon",
          pids: [744],
          processPath: "/usr/sbin/avahi-daemon",
          processSha256: null,
          connectionCount: 1,
          outboundCount: 0,
          inboundCount: 0,
          listeningCount: 1,
          remoteAddresses: [],
          isBlockedByRule: isAppBlocked("avahi-daemon"),
          riskLevel: "safe",
        },
      ],
    },
  ];

  const apps: ServiceAppAtlas["apps"] = [
    {
      processName: "unknown-helper",
      knownAppKey: null,
      isSystemProcess: false,
      pids: [9412],
      processPath: "/tmp/.cache/unknown-helper",
      processSha256:
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      totalConnections: 2,
      outboundCount: 1,
      inboundCount: 0,
      listeningPorts: [4444],
      servicesUsed: ["Reverse Shell / Suspicious (4444)"],
      serviceKeys: ["suspicious_service"],
      remoteAddresses: ["185.220.101.42"],
      isBlockedByRule: isAppBlocked("unknown-helper"),
      riskLevel: "danger",
      riskReasons: ["blocklisted_ip", "suspicious_port", "unverified_process"],
    },
    {
      processName: "curl",
      knownAppKey: "curl",
      isSystemProcess: false,
      pids: [5218],
      processPath: "/usr/bin/curl",
      processSha256:
        "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
      totalConnections: 1,
      outboundCount: 1,
      inboundCount: 0,
      listeningPorts: [],
      servicesUsed: ["HTTP (80)"],
      serviceKeys: ["http"],
      remoteAddresses: ["93.184.216.34"],
      isBlockedByRule: isAppBlocked("curl"),
      riskLevel: "suspicious",
      riskReasons: ["cleartext_protocol", "unknown_destination"],
    },
    {
      processName: "sshd",
      knownAppKey: "sshd",
      isSystemProcess: true,
      pids: [1120],
      processPath: "/usr/sbin/sshd",
      processSha256:
        "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
      totalConnections: 2,
      outboundCount: 0,
      inboundCount: 1,
      listeningPorts: [22],
      servicesUsed: ["SSH (22)"],
      serviceKeys: ["ssh"],
      remoteAddresses: ["192.168.1.99"],
      isBlockedByRule: isAppBlocked("sshd"),
      riskLevel: "suspicious",
      riskReasons: ["exposed_listening_port", "inbound_unknown"],
    },
    {
      processName: "systemd-resolved",
      knownAppKey: "systemd-resolved",
      isSystemProcess: true,
      pids: [612],
      processPath: "/usr/lib/systemd/systemd-resolved",
      processSha256:
        "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      totalConnections: 2,
      outboundCount: 1,
      inboundCount: 0,
      listeningPorts: [53],
      servicesUsed: ["DNS (53)"],
      serviceKeys: ["dns"],
      remoteAddresses: ["1.1.1.1", "9.9.9.9"],
      isBlockedByRule: isAppBlocked("systemd-resolved"),
      riskLevel: "suspicious",
      riskReasons: ["plain_dns"],
    },
    {
      processName: "firefox",
      knownAppKey: "firefox",
      isSystemProcess: false,
      pids: [3104],
      processPath: "/usr/lib/firefox/firefox",
      processSha256:
        "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
      totalConnections: 7,
      outboundCount: 7,
      inboundCount: 0,
      listeningPorts: [],
      servicesUsed: ["HTTPS (443)", "QUIC (443)"],
      serviceKeys: ["https", "quic"],
      remoteAddresses: ["140.82.121.4", "104.18.26.120", "1.1.1.1"],
      isBlockedByRule: isAppBlocked("firefox"),
      riskLevel: "safe",
      riskReasons: ["encrypted_known_service"],
    },
    {
      processName: "discord",
      knownAppKey: "discord",
      isSystemProcess: false,
      pids: [4812],
      processPath: "/usr/share/discord/Discord",
      processSha256:
        "7c4a8d09ca3762af61e59520943dc26494f8941b4e11f48e0c93e5d7a10d0011",
      totalConnections: 2,
      outboundCount: 2,
      inboundCount: 0,
      listeningPorts: [],
      servicesUsed: ["HTTPS (443)"],
      serviceKeys: ["https"],
      remoteAddresses: ["162.159.135.232"],
      isBlockedByRule: isAppBlocked("discord"),
      riskLevel: "safe",
      riskReasons: ["encrypted_known_service"],
    },
    {
      processName: "code",
      knownAppKey: "code",
      isSystemProcess: false,
      pids: [5190],
      processPath: "/usr/share/code/code",
      processSha256:
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      totalConnections: 2,
      outboundCount: 2,
      inboundCount: 0,
      listeningPorts: [],
      servicesUsed: ["HTTPS (443)"],
      serviceKeys: ["https"],
      remoteAddresses: ["20.190.159.2"],
      isBlockedByRule: isAppBlocked("code"),
      riskLevel: "safe",
      riskReasons: ["encrypted_known_service"],
    },
    {
      processName: "ssh",
      knownAppKey: "ssh",
      isSystemProcess: false,
      pids: [4480],
      processPath: "/usr/bin/ssh",
      processSha256:
        "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
      totalConnections: 1,
      outboundCount: 1,
      inboundCount: 0,
      listeningPorts: [],
      servicesUsed: ["SSH (22)"],
      serviceKeys: ["ssh"],
      remoteAddresses: ["192.168.1.10"],
      isBlockedByRule: isAppBlocked("ssh"),
      riskLevel: "safe",
      riskReasons: ["local_network_peer", "encrypted_known_service"],
    },
    {
      processName: "avahi-daemon",
      knownAppKey: "avahi-daemon",
      isSystemProcess: true,
      pids: [744],
      processPath: "/usr/sbin/avahi-daemon",
      processSha256: null,
      totalConnections: 1,
      outboundCount: 0,
      inboundCount: 0,
      listeningPorts: [5353],
      servicesUsed: ["mDNS (5353)"],
      serviceKeys: ["mdns"],
      remoteAddresses: [],
      isBlockedByRule: isAppBlocked("avahi-daemon"),
      riskLevel: "safe",
      riskReasons: ["local_network_peer"],
    },
  ];

  const totalConnections = services.reduce(
    (sum, svc) => sum + svc.totalConnections,
    0,
  );

  return {
    services,
    apps,
    totalServices: services.length,
    totalApps: apps.length,
    totalConnections,
    collectedAtUnixMs: Date.now(),
  };
}

export async function fetchServiceAppAtlas(): Promise<ServiceAppAtlas> {
  if (isTauriRuntime()) {
    return invoke<ServiceAppAtlas>("get_service_app_atlas");
  }

  return createPreviewServiceAppAtlas();
}

// ============================================================================
// Live Throughput Telemetry, HWiNFO Sensors & Security Report Export
// ============================================================================

interface PreviewTelemetryState {
  tick: number;
  history: ThroughputPoint[];
  interfaces: InterfaceTelemetryStats[];
  recentChanges: ConnectionChangeEvent[];
  sessionRxBytes: number;
  sessionTxBytes: number;
}

function createInitialPreviewTelemetryState(): PreviewTelemetryState {
  const now = Date.now();
  const history: ThroughputPoint[] = [];
  let sessionRxBytes = 0;
  let sessionTxBytes = 0;

  for (let i = 19; i >= 0; i -= 1) {
    const phase = (20 - i) * 0.45;
    const rx = Math.round(
      480_000 + Math.sin(phase) * 320_000 + Math.cos(phase * 0.5) * 140_000,
    );
    const tx = Math.round(
      95_000 + Math.cos(phase * 0.8) * 52_000 + Math.sin(phase * 1.3) * 28_000,
    );
    const clampedRx = Math.max(48_000, rx);
    const clampedTx = Math.max(12_000, tx);
    sessionRxBytes += clampedRx * 3;
    sessionTxBytes += clampedTx * 3;
    history.push({
      timestampUnixMs: now - i * 3_000,
      rxBytesPerSec: clampedRx,
      txBytesPerSec: clampedTx,
      activeConnections: 6 + (i % 3),
      dangerConnections: 1,
    });
  }

  const last = history[history.length - 1];
  const rxRates = history.map((p) => p.rxBytesPerSec);
  const txRates = history.map((p) => p.txBytesPerSec);
  const minRx = Math.min(...rxRates);
  const peakRx = Math.max(...rxRates);
  const avgRx = Math.round(
    rxRates.reduce((sum, v) => sum + v, 0) / rxRates.length,
  );
  const minTx = Math.min(...txRates);
  const peakTx = Math.max(...txRates);
  const avgTx = Math.round(
    txRates.reduce((sum, v) => sum + v, 0) / txRates.length,
  );

  const interfaces: InterfaceTelemetryStats[] = [
    {
      name: "wlan0",
      kind: "wifi",
      isUp: true,
      currentRxBps: last.rxBytesPerSec,
      minRxBps: minRx,
      avgRxBps: avgRx,
      peakRxBps: peakRx,
      currentTxBps: last.txBytesPerSec,
      minTxBps: minTx,
      avgTxBps: avgTx,
      peakTxBps: peakTx,
      totalRxBytes: 1_842_931_200 + sessionRxBytes,
      totalTxBytes: 312_489_984 + sessionTxBytes,
      sampleCount: history.length,
    },
    {
      name: "docker0",
      kind: "virtual",
      isUp: true,
      currentRxBps: 18_400,
      minRxBps: 4_200,
      avgRxBps: 14_800,
      peakRxBps: 42_600,
      currentTxBps: 11_200,
      minTxBps: 2_100,
      avgTxBps: 9_400,
      peakTxBps: 28_900,
      totalRxBytes: 4_194_304,
      totalTxBytes: 2_621_440,
      sampleCount: history.length,
    },
    {
      name: "lo",
      kind: "loopback",
      isUp: true,
      currentRxBps: 6_400,
      minRxBps: 1_200,
      avgRxBps: 5_100,
      peakRxBps: 16_800,
      currentTxBps: 6_400,
      minTxBps: 1_200,
      avgTxBps: 5_100,
      peakTxBps: 16_800,
      totalRxBytes: 12_845_056,
      totalTxBytes: 12_845_056,
      sampleCount: history.length,
    },
    {
      name: "enp3s0",
      kind: "ethernet",
      isUp: false,
      currentRxBps: 0,
      minRxBps: 0,
      avgRxBps: 0,
      peakRxBps: 0,
      currentTxBps: 0,
      minTxBps: 0,
      avgTxBps: 0,
      peakTxBps: 0,
      totalRxBytes: 0,
      totalTxBytes: 0,
      sampleCount: history.length,
    },
  ];

  const recentChanges: ConnectionChangeEvent[] = [
    {
      kind: "new_process",
      connectionId: "tcp-192.168.1.42:51842-185.220.101.42:4444",
      processName: "unknown-helper",
      remoteAddress: "185.220.101.42",
      remotePort: 4444,
      riskLevel: "danger",
      timestampUnixMs: now - 9_000,
    },
    {
      kind: "opened",
      connectionId: "tcp-192.168.1.42:49210-140.82.121.4:443",
      processName: "firefox",
      remoteAddress: "140.82.121.4",
      remotePort: 443,
      riskLevel: "safe",
      timestampUnixMs: now - 18_000,
    },
    {
      kind: "opened",
      connectionId: "tcp-192.168.1.42:44318-93.184.216.34:80",
      processName: "curl",
      remoteAddress: "93.184.216.34",
      remotePort: 80,
      riskLevel: "suspicious",
      timestampUnixMs: now - 31_000,
    },
    {
      kind: "closed",
      connectionId: "tcp-192.168.1.42:41102-104.18.26.120:443",
      processName: "code",
      remoteAddress: "104.18.26.120",
      remotePort: 443,
      riskLevel: "safe",
      timestampUnixMs: now - 54_000,
    },
  ];

  return {
    tick: 20,
    history,
    interfaces,
    recentChanges,
    sessionRxBytes,
    sessionTxBytes,
  };
}

let previewTelemetryState: PreviewTelemetryState =
  createInitialPreviewTelemetryState();

function buildPreviewTelemetrySnapshot(): LiveTelemetrySnapshot {
  const history = previewTelemetryState.history;
  const last = history[history.length - 1] ?? {
    timestampUnixMs: Date.now(),
    rxBytesPerSec: 0,
    txBytesPerSec: 0,
    activeConnections: 0,
    dangerConnections: 0,
  };

  const rxRates = history.map((p) => p.rxBytesPerSec);
  const txRates = history.map((p) => p.txBytesPerSec);

  const peakRxBps = rxRates.length > 0 ? Math.max(...rxRates) : 0;
  const peakTxBps = txRates.length > 0 ? Math.max(...txRates) : 0;
  const avgRxBps =
    rxRates.length > 0
      ? Math.round(rxRates.reduce((sum, v) => sum + v, 0) / rxRates.length)
      : 0;
  const avgTxBps =
    txRates.length > 0
      ? Math.round(txRates.reduce((sum, v) => sum + v, 0) / txRates.length)
      : 0;

  return {
    currentRxBps: last.rxBytesPerSec,
    currentTxBps: last.txBytesPerSec,
    peakRxBps,
    peakTxBps,
    avgRxBps,
    avgTxBps,
    sessionRxBytes: previewTelemetryState.sessionRxBytes,
    sessionTxBytes: previewTelemetryState.sessionTxBytes,
    history: history.map((p) => ({ ...p })),
    interfaces: previewTelemetryState.interfaces.map((iface) => ({ ...iface })),
    recentChanges: previewTelemetryState.recentChanges.map((evt) => ({
      ...evt,
    })),
    newConnectionIds: ["tcp-192.168.1.42:51842-185.220.101.42:4444"],
    sampledAtUnixMs: last.timestampUnixMs,
  };
}

export async function sampleLiveTelemetry(): Promise<LiveTelemetrySnapshot> {
  if (isTauriRuntime()) {
    return invoke<LiveTelemetrySnapshot>("sample_live_telemetry");
  }

  previewTelemetryState.tick += 1;
  const tick = previewTelemetryState.tick;
  const now = Date.now();
  const phase = tick * 0.48;
  const burst = tick % 7 === 0 ? 520_000 : 0;
  const rx = Math.max(
    42_000,
    Math.round(
      520_000 + Math.sin(phase) * 340_000 + Math.cos(phase * 0.6) * 150_000 + burst,
    ),
  );
  const tx = Math.max(
    14_000,
    Math.round(
      110_000 + Math.cos(phase * 0.7) * 58_000 + Math.sin(phase * 1.4) * 32_000,
    ),
  );

  previewTelemetryState.sessionRxBytes += rx * 3;
  previewTelemetryState.sessionTxBytes += tx * 3;

  previewTelemetryState.history = [
    ...previewTelemetryState.history,
    {
      timestampUnixMs: now,
      rxBytesPerSec: rx,
      txBytesPerSec: tx,
      activeConnections: 6 + (tick % 3),
      dangerConnections: 1,
    },
  ].slice(-40);

  previewTelemetryState.interfaces = previewTelemetryState.interfaces.map(
    (iface) => {
      if (!iface.isUp) return iface;
      const scale =
        iface.name === "wlan0" ? 1 : iface.name === "docker0" ? 0.04 : 0.015;
      const nextRx = Math.round(rx * scale);
      const nextTx = Math.round(tx * scale);
      const nextCount = iface.sampleCount + 1;
      return {
        ...iface,
        currentRxBps: nextRx,
        minRxBps:
          iface.sampleCount === 0 ? nextRx : Math.min(iface.minRxBps, nextRx),
        peakRxBps: Math.max(iface.peakRxBps, nextRx),
        avgRxBps: Math.round(
          (iface.avgRxBps * iface.sampleCount + nextRx) / nextCount,
        ),
        currentTxBps: nextTx,
        minTxBps:
          iface.sampleCount === 0 ? nextTx : Math.min(iface.minTxBps, nextTx),
        peakTxBps: Math.max(iface.peakTxBps, nextTx),
        avgTxBps: Math.round(
          (iface.avgTxBps * iface.sampleCount + nextTx) / nextCount,
        ),
        totalRxBytes: iface.totalRxBytes + nextRx * 3,
        totalTxBytes: iface.totalTxBytes + nextTx * 3,
        sampleCount: nextCount,
      };
    },
  );

  return buildPreviewTelemetrySnapshot();
}

export async function resetTelemetryStats(): Promise<LiveTelemetrySnapshot> {
  if (isTauriRuntime()) {
    return invoke<LiveTelemetrySnapshot>("reset_telemetry_stats");
  }

  const now = Date.now();
  const baseRx = 148_000;
  const baseTx = 36_000;

  previewTelemetryState = {
    tick: 1,
    history: [
      {
        timestampUnixMs: now,
        rxBytesPerSec: baseRx,
        txBytesPerSec: baseTx,
        activeConnections: 6,
        dangerConnections: 1,
      },
    ],
    interfaces: previewTelemetryState.interfaces.map((iface) => {
      const nextRx = iface.isUp && iface.name === "wlan0" ? baseRx : 0;
      const nextTx = iface.isUp && iface.name === "wlan0" ? baseTx : 0;
      return {
        ...iface,
        currentRxBps: nextRx,
        minRxBps: nextRx,
        avgRxBps: nextRx,
        peakRxBps: nextRx,
        currentTxBps: nextTx,
        minTxBps: nextTx,
        avgTxBps: nextTx,
        peakTxBps: nextTx,
        sampleCount: 1,
      };
    }),
    recentChanges: [],
    sessionRxBytes: 0,
    sessionTxBytes: 0,
  };

  return buildPreviewTelemetrySnapshot();
}

export async function exportSecurityReport(
  format: "markdown" | "json",
): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("export_security_report", { format });
  }

  const overview = createPreviewNetworkOverview();
  const traffic = createPreviewLiveTrafficSnapshot();
  const telemetry = buildPreviewTelemetrySnapshot();
  const fw = clonePreviewFirewallState();

  if (format === "json") {
    return JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        host: {
          hostname: overview.hostname,
          os: `${overview.osName}/${overview.osArch}`,
          primaryInterface: overview.primaryInterface,
          defaultGateway: overview.defaultGateway,
          dnsServers: overview.dnsServers,
          overallRisk: overview.overallRisk,
          riskReasons: overview.riskReasons,
        },
        telemetry: {
          currentRxBps: telemetry.currentRxBps,
          currentTxBps: telemetry.currentTxBps,
          peakRxBps: telemetry.peakRxBps,
          peakTxBps: telemetry.peakTxBps,
          sessionRxBytes: telemetry.sessionRxBytes,
          sessionTxBytes: telemetry.sessionTxBytes,
        },
        trafficSummary: traffic.summary,
        listeningPortsCount: traffic.listeningPorts.length,
        firewallRulesCount: fw.rules.length,
        killSwitchActive: fw.killSwitchActive,
      },
      null,
      2,
    );
  }

  return [
    `# NetEye Security & Telemetry Report`,
    ``,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Host:** ${overview.hostname} (${overview.osName}/${overview.osArch})`,
    `- **Primary Interface:** ${overview.primaryInterface ?? "—"}`,
    `- **Default Gateway:** ${overview.defaultGateway ?? "—"}`,
    `- **DNS Servers:** ${overview.dnsServers.join(", ") || "None"}`,
    `- **Overall Risk:** ${overview.overallRisk.toUpperCase()} (${overview.riskReasons.join(", ")})`,
    ``,
    `## Live Traffic Summary`,
    `- Active Connections: ${traffic.summary.totalConnections} (Danger: ${traffic.summary.dangerCount}, Suspicious: ${traffic.summary.suspiciousCount}, Safe: ${traffic.summary.safeCount})`,
    `- Listening Ports: ${traffic.listeningPorts.length}`,
    `- Active Firewall Rules: ${fw.rules.length} | Kill-Switch: ${fw.killSwitchActive ? "ACTIVE" : "OFF"}`,
    ``,
    `## Live Throughput`,
    `- Current RX / TX: ${telemetry.currentRxBps} B/s / ${telemetry.currentTxBps} B/s`,
    `- Peak RX / TX: ${telemetry.peakRxBps} B/s / ${telemetry.peakTxBps} B/s`,
  ].join("\n");
}

let previewMinimizeToTray = true;

export async function fetchDaemonStatus(): Promise<DaemonIpcStatus> {
  if (isTauriRuntime()) {
    return invoke<DaemonIpcStatus>("get_daemon_status");
  }
  return {
    connected: false,
    version: "1.0.0-rc.1",
    pid: null,
    isPrivileged: false,
    enforcementMode: "dry_run",
    socketPath: "/run/neteye/neteye.sock",
    uptimeSecs: 0,
    killSwitchActive: previewFirewallState.killSwitchActive,
    dnsProxyRunning: previewPrivacyState.runtime.dnsProxyRunning,
    dnsProxyAddress: previewPrivacyState.runtime.dnsProxyAddress,
    hint: "Browser preview mode — start neteye-daemon --serve on Linux for live kernel enforcement.",
  };
}

export async function fetchDesktopPreferences(): Promise<DesktopPreferences> {
  if (isTauriRuntime()) {
    return invoke<DesktopPreferences>("get_desktop_preferences");
  }
  return {
    minimizeToTray: previewMinimizeToTray,
    traySupported: false,
  };
}

export async function setMinimizeToTray(
  enabled: boolean,
): Promise<DesktopPreferences> {
  if (isTauriRuntime()) {
    return invoke<DesktopPreferences>("set_minimize_to_tray", { enabled });
  }
  previewMinimizeToTray = enabled;
  return {
    minimizeToTray: previewMinimizeToTray,
    traySupported: false,
  };
}

export async function importDnsBlocklist(
  content: string,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("import_dns_blocklist", { content });
  }
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.split(/[#|!]/)[0]?.trim() ?? "")
    .filter((line) => line.includes("."));
  const unique = Array.from(new Set(lines));
  if (unique.length === 0) {
    throw new Error("No valid domain entries found in the provided blocklist text.");
  }
  previewPrivacyState.totalBlocklistEntries += unique.length;
  return {
    success: true,
    message: `Imported ${unique.length} new blocklist domains (total active rules: ${previewPrivacyState.totalBlocklistEntries}).`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

export async function applySystemDnsRedirect(): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("apply_system_dns_redirect");
  }
  if (previewPrivacyState.systemDns) {
    previewPrivacyState.systemDns.backupPresent = true;
    previewPrivacyState.systemDns.backupDnsServers = [
      ...previewPrivacyState.systemDns.currentDnsServers,
    ];
    previewPrivacyState.systemDns.redirectedToNeteye = true;
  }
  return {
    success: true,
    message: "System DNS backup saved and redirected to 127.0.0.1:5354 (preview).",
    enforcementMode: "dry_run",
    state: clonePreviewPrivacyState(),
  };
}

export async function restoreSystemDns(): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("restore_system_dns");
  }
  if (previewPrivacyState.systemDns) {
    previewPrivacyState.systemDns.redirectedToNeteye = false;
    previewPrivacyState.systemDns.backupPresent = false;
    previewPrivacyState.systemDns.backupDnsServers = [];
  }
  return {
    success: true,
    message: "Original system DNS configuration restored.",
    enforcementMode: "dry_run",
    state: clonePreviewPrivacyState(),
  };
}

export async function refreshBlocklistFeed(
  feedId: string,
): Promise<PrivacyActionResult> {
  if (isTauriRuntime()) {
    return invoke<PrivacyActionResult>("refresh_blocklist_feed", { feedId });
  }
  const feed = previewPrivacyState.blocklistFeeds?.find((f) => f.id === feedId);
  if (!feed) {
    throw new Error(`Unknown curated blocklist feed '${feedId}'.`);
  }
  feed.cached = true;
  feed.domainCount = 45_000;
  feed.sha256Preview = "a1b2c3d4e5f6";
  feed.updatedAtUnixMs = Date.now();
  previewPrivacyState.totalBlocklistEntries += 45_000;
  return {
    success: true,
    message: `Updated '${feed.name}' (45000 domains cached offline).`,
    enforcementMode: previewPrivacyState.runtime.enforcementMode,
    state: clonePreviewPrivacyState(),
  };
}

let previewHistoryCleared = false;

export async function fetchTrafficHistory(): Promise<TrafficHistorySnapshot> {
  if (isTauriRuntime()) {
    return invoke<TrafficHistorySnapshot>("get_traffic_history");
  }
  const now = Date.now();
  const hourMs = 3_600_000;
  const currentHour = now - (now % hourMs);
  if (previewHistoryCleared) {
    return {
      totalRxBytes24h: 0,
      totalTxBytes24h: 0,
      totalRxBytes7d: 0,
      totalTxBytes7d: 0,
      totalRxBytes30d: 0,
      totalTxBytes30d: 0,
      hourlyBuckets: Array.from({ length: 24 }, (_, idx) => ({
        hourStartUnixMs: currentHour - (23 - idx) * hourMs,
        rxBytes: 0,
        txBytes: 0,
        peakConnections: 0,
        dangerEvents: 0,
      })),
      topApps: [],
      recordedBucketsCount: 0,
      storageEnabled: true,
      updatedAtUnixMs: now,
    };
  }
  const hourlyBuckets = Array.from({ length: 24 }, (_, idx) => ({
    hourStartUnixMs: currentHour - (23 - idx) * hourMs,
    rxBytes: idx >= 18 ? (idx - 16) * 48_000_000 : 12_000_000,
    txBytes: idx >= 18 ? (idx - 16) * 8_000_000 : 2_000_000,
    peakConnections: 8 + (idx % 6),
    dangerEvents: idx === 22 ? 1 : 0,
  }));
  const rx24 = hourlyBuckets.reduce((s, b) => s + b.rxBytes, 0);
  const tx24 = hourlyBuckets.reduce((s, b) => s + b.txBytes, 0);
  return {
    totalRxBytes24h: rx24,
    totalTxBytes24h: tx24,
    totalRxBytes7d: rx24 * 4,
    totalTxBytes7d: tx24 * 4,
    totalRxBytes30d: rx24 * 14,
    totalTxBytes30d: tx24 * 14,
    hourlyBuckets,
    topApps: [
      {
        processName: "firefox",
        estimatedRxBytes: Math.round(rx24 * 0.62),
        estimatedTxBytes: Math.round(tx24 * 0.48),
        connectionSamples: 420,
        uniqueEndpoints: 18,
        firstSeenUnixMs: now - 20 * hourMs,
        lastSeenUnixMs: now,
        highestRisk: "safe",
      },
      {
        processName: "code",
        estimatedRxBytes: Math.round(rx24 * 0.24),
        estimatedTxBytes: Math.round(tx24 * 0.31),
        connectionSamples: 190,
        uniqueEndpoints: 7,
        firstSeenUnixMs: now - 16 * hourMs,
        lastSeenUnixMs: now,
        highestRisk: "safe",
      },
      {
        processName: "curl",
        estimatedRxBytes: Math.round(rx24 * 0.14),
        estimatedTxBytes: Math.round(tx24 * 0.21),
        connectionSamples: 35,
        uniqueEndpoints: 4,
        firstSeenUnixMs: now - 3 * hourMs,
        lastSeenUnixMs: now,
        highestRisk: "suspicious",
      },
    ],
    recordedBucketsCount: 24,
    storageEnabled: true,
    updatedAtUnixMs: now,
  };
}

export async function clearTrafficHistory(): Promise<TrafficHistorySnapshot> {
  if (isTauriRuntime()) {
    return invoke<TrafficHistorySnapshot>("clear_traffic_history");
  }
  previewHistoryCleared = true;
  return fetchTrafficHistory();
}

export async function installBrowserNativeHost(
  browser: NativeHostBrowser,
  chromeExtensionId?: string | null,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("install_browser_native_host", {
      browser,
      chromeExtensionId: chromeExtensionId ?? null,
    });
  }
  const target = previewBrowserCompanionState.nativeHostTargets.find(
    (item) => item.browser === browser,
  );
  if (target) {
    target.installed = true;
  }
  return {
    success: true,
    message: `Installed Native Messaging host manifest for ${browser}.`,
    state: clonePreviewBrowserCompanionState(),
  };
}

export async function uninstallBrowserNativeHost(
  browser: NativeHostBrowser,
): Promise<BrowserActionResult> {
  if (isTauriRuntime()) {
    return invoke<BrowserActionResult>("uninstall_browser_native_host", {
      browser,
    });
  }
  const target = previewBrowserCompanionState.nativeHostTargets.find(
    (item) => item.browser === browser,
  );
  if (target) {
    target.installed = false;
  }
  return {
    success: true,
    message: `Removed Native Messaging host manifest for ${browser}.`,
    state: clonePreviewBrowserCompanionState(),
  };
}
