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
  | "clean";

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
