import { invoke } from "@tauri-apps/api/core";
import type {
  DeepNetworkInventory,
  FirewallStateSnapshot,
  LiveTrafficSnapshot,
  ManagedFirewallRule,
  NetworkDiagnostics,
  NetworkOverview,
  PendingPrompt,
  PromptDecision,
  QuickActionResult,
  RuleAction,
  RuleTargetType,
  SecurityEvent,
  SecurityEventKind,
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
