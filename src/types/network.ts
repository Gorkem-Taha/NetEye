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
  | "local_network_peer";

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
