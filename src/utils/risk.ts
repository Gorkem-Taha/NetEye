import type { TFunction } from "i18next";
import type {
  DaemonStatus,
  InterfaceKind,
  RiskLevel,
  StandardRiskReason,
} from "../types/network";

export const STANDARD_RISK_REASONS = new Set<string>([
  "clean",
  "offline",
  "no_dns",
  "plain_dns",
  "multiple_active_uplinks",
  "blocklisted_ip",
  "blocklisted_domain",
  "suspicious_port",
  "inbound_unknown",
  "cleartext_protocol",
  "unverified_process",
  "unknown_destination",
  "exposed_listening_port",
  "local_only_port",
  "encrypted_known_service",
  "local_network_peer",
  "new_outbound",
  "inbound_connection",
  "threat_match",
  "exfiltration_spike",
  "binary_hash_changed",
  "arp_spoof",
  "insecure_wifi",
  "high_background_upload",
  "tracker_sdk_package",
  "unrestricted_background_access",
  "blocked_by_policy",
  "routed_via_tunnel",
] satisfies StandardRiskReason[]);

export const RISK_STYLES: Record<
  RiskLevel,
  {
    badge: string;
    banner: string;
    iconColor: string;
    dot: string;
    chip: string;
    rowAccent: string;
    pillActive: string;
  }
> = {
  safe: {
    badge:
      "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 shadow-[0_0_20px_-8px_rgba(16,185,129,0.7)]",
    banner: "border-emerald-500/30 bg-emerald-950/35",
    iconColor: "text-emerald-400",
    dot: "bg-emerald-400",
    chip: "border-emerald-500/30 bg-emerald-500/10 text-emerald-200",
    rowAccent: "border-l-2 border-l-emerald-500/70 hover:bg-emerald-950/20",
    pillActive: "border-emerald-500/50 bg-emerald-500/20 text-emerald-200",
  },
  suspicious: {
    badge:
      "border-amber-500/40 bg-amber-500/15 text-amber-300 shadow-[0_0_20px_-8px_rgba(245,158,11,0.7)]",
    banner: "border-amber-500/30 bg-amber-950/30",
    iconColor: "text-amber-400",
    dot: "bg-amber-400",
    chip: "border-amber-500/30 bg-amber-500/10 text-amber-200",
    rowAccent: "border-l-2 border-l-amber-500/80 bg-amber-950/10 hover:bg-amber-950/25",
    pillActive: "border-amber-500/50 bg-amber-500/20 text-amber-200",
  },
  danger: {
    badge:
      "border-rose-500/45 bg-rose-500/15 text-rose-300 shadow-[0_0_20px_-8px_rgba(244,63,94,0.75)]",
    banner: "border-rose-500/35 bg-rose-950/35",
    iconColor: "text-rose-400",
    dot: "bg-rose-400",
    chip: "border-rose-500/30 bg-rose-500/10 text-rose-200",
    rowAccent: "border-l-2 border-l-rose-500 bg-rose-950/20 hover:bg-rose-950/35",
    pillActive: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  },
};

export const DAEMON_STYLES: Record<DaemonStatus, { dot: string; text: string }> = {
  standalone: { dot: "bg-cyan-400", text: "text-cyan-300" },
  connected: { dot: "bg-emerald-400", text: "text-emerald-300" },
  disconnected: { dot: "bg-rose-400", text: "text-rose-300" },
};

export function getInterfaceKindStyle(kind: InterfaceKind): string {
  switch (kind) {
    case "wifi":
      return "border-sky-500/30 bg-sky-500/10 text-sky-300";
    case "ethernet":
      return "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
    case "vpn":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
    case "virtual":
      return "border-violet-500/30 bg-violet-500/10 text-violet-300";
    case "loopback":
      return "border-slate-700 bg-slate-800/80 text-slate-300";
    default:
      return "border-slate-700 bg-slate-800/80 text-slate-400";
  }
}

export function translateRiskReason(t: TFunction, reason: string): string {
  if (STANDARD_RISK_REASONS.has(reason)) {
    return t(`risk.reasons.${reason}`);
  }
  return t("risk.unknownReason", { code: reason });
}
