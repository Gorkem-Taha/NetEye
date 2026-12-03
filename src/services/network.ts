import { invoke } from "@tauri-apps/api/core";
import type {
  DeepNetworkInventory,
  LiveTrafficSnapshot,
  NetworkDiagnostics,
  NetworkOverview,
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
