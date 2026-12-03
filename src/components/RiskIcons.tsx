import {
  AlertOctagon,
  AlertTriangle,
  Cable,
  Cpu,
  Lock,
  Network,
  RefreshCw,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import type { InterfaceKind, RiskLevel } from "../types/network";

export function RiskIcon({
  level,
  className,
}: {
  level: RiskLevel;
  className?: string;
}) {
  if (level === "safe") {
    return <ShieldCheck className={className} aria-hidden="true" />;
  }
  if (level === "suspicious") {
    return <AlertTriangle className={className} aria-hidden="true" />;
  }
  return <AlertOctagon className={className} aria-hidden="true" />;
}

export function InterfaceKindIcon({
  kind,
  className,
}: {
  kind: InterfaceKind;
  className?: string;
}) {
  switch (kind) {
    case "wifi":
      return <Wifi className={className} aria-hidden="true" />;
    case "ethernet":
      return <Cable className={className} aria-hidden="true" />;
    case "vpn":
      return <Lock className={className} aria-hidden="true" />;
    case "loopback":
      return <RefreshCw className={className} aria-hidden="true" />;
    case "virtual":
      return <Cpu className={className} aria-hidden="true" />;
    default:
      return <Network className={className} aria-hidden="true" />;
  }
}
