import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  Lock,
  Puzzle,
  Radar,
  Router,
  Server,
  ShieldAlert,
  Smartphone,
} from "lucide-react";
import type {
  DeepNetworkInventory,
  LiveTrafficSnapshot,
  NetworkDiagnostics,
  NetworkInterfaceSummary,
  NetworkOverview,
} from "../types/network";
import { formatBytes, formatNumber } from "../utils/format";
import {
  DAEMON_STYLES,
  getInterfaceKindStyle,
  RISK_STYLES,
  translateRiskReason,
} from "../utils/risk";
import { DiagnosticsCard } from "./DiagnosticsCard";
import { InterfaceKindIcon, RiskIcon } from "./RiskIcons";
import { WifiCard } from "./WifiCard";

interface OverviewTabProps {
  overview: NetworkOverview;
  inventory: DeepNetworkInventory | null;
  traffic: LiveTrafficSnapshot | null;
  diagnostics: NetworkDiagnostics | null;
  diagnosticsRunning: boolean;
  diagnosticsError: string | null;
  includeExternalIp: boolean;
  locale: string;
  onToggleIncludeExternalIp: (checked: boolean) => void;
  onRunDiagnostics: () => void;
  onJumpToTraffic: () => void;
}

function isVirtualOrLoopback(iface: NetworkInterfaceSummary): boolean {
  return iface.isLoopback || iface.kind === "loopback" || iface.kind === "virtual";
}

export function OverviewTab({
  overview,
  inventory,
  traffic,
  diagnostics,
  diagnosticsRunning,
  diagnosticsError,
  includeExternalIp,
  locale,
  onToggleIncludeExternalIp,
  onRunDiagnostics,
  onJumpToTraffic,
}: OverviewTabProps) {
  const { t } = useTranslation();
  const [showVirtual, setShowVirtual] = useState<boolean>(true);

  const primaryAdapter = useMemo(() => {
    if (!overview.primaryInterface) {
      return null;
    }
    return (
      overview.interfaces.find((item) => item.name === overview.primaryInterface) ??
      null
    );
  }, [overview]);

  const virtualCount = useMemo(
    () => overview.interfaces.filter(isVirtualOrLoopback).length,
    [overview],
  );

  const visibleInterfaces = useMemo(() => {
    const list = showVirtual
      ? overview.interfaces
      : overview.interfaces.filter((iface) => !isVirtualOrLoopback(iface));

    return [...list].sort((a, b) => {
      if (a.name === overview.primaryInterface) return -1;
      if (b.name === overview.primaryInterface) return 1;
      if (a.isUp !== b.isUp) return a.isUp ? -1 : 1;
      if (a.isLoopback !== b.isLoopback) return a.isLoopback ? 1 : -1;
      return a.name.localeCompare(b.name);
    });
  }, [overview, showVirtual]);

  const riskStyle = RISK_STYLES[overview.overallRisk];
  const daemonStyle = DAEMON_STYLES[overview.daemonStatus];

  const roadmapShields = [
    {
      key: "firewall",
      icon: ShieldAlert,
      active: true,
      accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/15",
    },
    {
      key: "privacy",
      icon: Lock,
      active: true,
      accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/15",
    },
    {
      key: "android",
      icon: Smartphone,
      active: true,
      accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/15",
    },
    {
      key: "browser",
      icon: Puzzle,
      active: true,
      accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/15",
    },
  ] as const;

  const wifi = inventory?.wifi ?? null;

  return (
    <div className="flex flex-col gap-6">
      {/* Risk Assessment Banner */}
      <section
        aria-label={t("risk.bannerTitle")}
        data-testid="risk-banner"
        className={`rounded-2xl border p-4 sm:p-5 ${riskStyle.banner}`}
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-lg border border-white/10 bg-slate-950/50 p-2">
              <RiskIcon
                level={overview.overallRisk}
                className={`h-5 w-5 ${riskStyle.iconColor}`}
              />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-white sm:text-base">
                  {t("risk.bannerTitle")}
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${riskStyle.chip}`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${riskStyle.dot}`}
                    aria-hidden="true"
                  />
                  {t(`risk.levels.${overview.overallRisk}.label`)} ·{" "}
                  {t(`risk.levels.${overview.overallRisk}.color`)}
                </span>
              </div>
              <p className="mt-1 text-sm text-slate-300">
                {t(`risk.levels.${overview.overallRisk}.summary`)}
              </p>
            </div>
          </div>
        </div>

        {overview.riskReasons.length > 0 && (
          <ul className="mt-4 grid gap-2 border-t border-white/10 pt-3.5 sm:grid-cols-2">
            {overview.riskReasons.map((reason) => (
              <li
                key={reason}
                className="flex items-start gap-2 rounded-lg bg-slate-950/45 px-3 py-2 text-xs text-slate-200"
              >
                <span
                  className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${riskStyle.dot}`}
                  aria-hidden="true"
                />
                <span>{translateRiskReason(t, reason)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* 4 Summary KPI Cards */}
      <section
        aria-label="Network KPIs"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
      >
        {/* KPI 1: Primary Interface & Local IP */}
        <article className="flex flex-col justify-between rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.primaryInterface.title")}
            </span>
            <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 p-1.5 text-cyan-400">
              <HardDrive className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <div className="mt-3">
            <p className="font-mono text-lg font-bold text-white">
              {overview.primaryInterface ?? t("kpi.primaryInterface.noPrimary")}
            </p>
            {primaryAdapter && primaryAdapter.ipv4Addresses.length > 0 && (
              <p className="mt-0.5 font-mono text-sm text-cyan-300">
                {primaryAdapter.ipv4Addresses[0]}
              </p>
            )}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-slate-800/80 pt-2.5 text-xs text-slate-400">
            <span className="font-medium text-slate-300">
              {overview.hostname}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">
              {overview.osName}/{overview.osArch}
            </span>
          </div>
        </article>

        {/* KPI 2: Default Gateway */}
        <article className="flex flex-col justify-between rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.gateway.title")}
            </span>
            <div className="rounded-lg border border-sky-500/20 bg-sky-500/10 p-1.5 text-sky-400">
              <Router className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <div className="mt-3">
            <p className="font-mono text-lg font-bold text-white">
              {overview.defaultGateway ?? t("kpi.gateway.noGateway")}
            </p>
          </div>
          <div className="mt-3 border-t border-slate-800/80 pt-2.5 text-xs text-slate-400">
            {t("kpi.gateway.subtitle")}
          </div>
        </article>

        {/* KPI 3: Active DNS Servers */}
        <article className="flex flex-col justify-between rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.dns.title")}
            </span>
            <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 p-1.5 text-cyan-400">
              <Globe className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {overview.dnsServers.length > 0 ? (
              overview.dnsServers.map((dns) => (
                <span
                  key={dns}
                  className="rounded-md border border-slate-700 bg-slate-950/80 px-2 py-1 font-mono text-xs font-medium text-cyan-200"
                >
                  {dns}
                </span>
              ))
            ) : (
              <span className="text-sm font-medium text-amber-300">
                {t("kpi.dns.noDns")}
              </span>
            )}
          </div>
          <div className="mt-3 border-t border-slate-800/80 pt-2.5 text-xs text-slate-400">
            {t("kpi.dns.count", { count: overview.dnsServers.length })}
          </div>
        </article>

        {/* KPI 4: Protection Mode / Daemon Status */}
        <article className="flex flex-col justify-between rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.protection.title")}
            </span>
            <div className="rounded-lg border border-slate-700 bg-slate-800/80 p-1.5 text-slate-300">
              <Server className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <div className="mt-3 flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 rounded-full ${daemonStyle.dot}`}
              aria-hidden="true"
            />
            <p className={`text-lg font-bold ${daemonStyle.text}`}>
              {t(`kpi.protection.daemon.${overview.daemonStatus}.label`)}
            </p>
          </div>
          <div className="mt-3 border-t border-slate-800/80 pt-2.5 text-xs text-slate-400">
            {t(`kpi.protection.daemon.${overview.daemonStatus}.description`)}
          </div>
        </article>
      </section>

      {/* Live Traffic Risk Strip */}
      <section
        aria-label={t("trafficStrip.title")}
        data-testid="live-traffic-strip"
        className="rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4 sm:p-5"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/10 p-2 text-cyan-400">
              <Radar className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-white sm:text-base">
                  {t("trafficStrip.title")}
                </h2>
                {traffic && (
                  <span className="rounded-full border border-slate-700 bg-slate-950/80 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                    {t("trafficStrip.threatDb", {
                      count: formatNumber(traffic.threatDbEntries, locale),
                    })}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("trafficStrip.subtitle")}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onJumpToTraffic}
            className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20 sm:self-auto"
          >
            {t("actions.openLiveTraffic")}
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        {traffic ? (
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/25 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
                {t("trafficStrip.safe")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-emerald-200">
                {traffic.summary.safeCount}
              </p>
            </div>

            <div className="rounded-xl border border-amber-500/25 bg-amber-950/25 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                <span className="h-2 w-2 rounded-full bg-amber-400" aria-hidden="true" />
                {t("trafficStrip.suspicious")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-amber-200">
                {traffic.summary.suspiciousCount}
              </p>
            </div>

            <div className="rounded-xl border border-rose-500/30 bg-rose-950/30 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-rose-300">
                <span className="h-2 w-2 rounded-full bg-rose-400" aria-hidden="true" />
                {t("trafficStrip.danger")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-rose-200">
                {traffic.summary.dangerCount}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <ArrowUpRight className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("trafficStrip.outbound")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-white">
                {traffic.summary.outboundCount}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <ArrowDownLeft className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                {t("trafficStrip.inbound")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-white">
                {traffic.summary.inboundCount}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <Server className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                {t("trafficStrip.listening")}
              </div>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-white">
                {traffic.summary.listeningCount}
              </p>
            </div>
          </div>
        ) : (
          <p className="mt-3 text-xs text-slate-400">
            {t("trafficStrip.unavailable")}
          </p>
        )}
      </section>

      {/* Wi-Fi Card (if present) + On-Demand Network Diagnostics Card */}
      <div
        className={`grid grid-cols-1 gap-4 ${
          wifi ? "xl:grid-cols-2" : ""
        }`}
      >
        {wifi && <WifiCard wifi={wifi} compact />}
        <DiagnosticsCard
          diagnostics={diagnostics}
          running={diagnosticsRunning}
          error={diagnosticsError}
          includeExternalIp={includeExternalIp}
          locale={locale}
          onToggleIncludeExternalIp={onToggleIncludeExternalIp}
          onRunDiagnostics={onRunDiagnostics}
        />
      </div>

      {/* Network Interfaces Summary Table */}
      <section
        aria-labelledby="interfaces-heading"
        className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
      >
        <div className="flex flex-col gap-3 border-b border-slate-800/80 p-4 sm:flex-row sm:items-center sm:justify-between sm:px-5">
          <div>
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2
                id="interfaces-heading"
                className="text-base font-semibold text-white"
              >
                {t("interfaces.title")}
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("interfaces.showingCount", {
                visible: visibleInterfaces.length,
                total: overview.interfaces.length,
              })}
            </p>
          </div>

          {virtualCount > 0 && (
            <button
              type="button"
              onClick={() => setShowVirtual((prev) => !prev)}
              aria-pressed={showVirtual}
              className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-200 sm:self-auto"
            >
              {showVirtual ? (
                <EyeOff className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              ) : (
                <Eye className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              )}
              {showVirtual
                ? t("actions.hideVirtual", { count: virtualCount })
                : t("actions.showVirtual", { count: virtualCount })}
            </button>
          )}
        </div>

        {visibleInterfaces.length === 0 ? (
          <div className="px-5 py-10 text-center text-sm text-slate-400">
            {t("interfaces.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-950/60 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-5 py-3">{t("interfaces.columns.interface")}</th>
                  <th className="px-4 py-3">{t("interfaces.columns.type")}</th>
                  <th className="px-4 py-3">{t("interfaces.columns.status")}</th>
                  <th className="px-4 py-3">{t("interfaces.columns.addresses")}</th>
                  <th className="px-4 py-3">{t("interfaces.columns.mac")}</th>
                  <th className="px-4 py-3 text-right">
                    {t("interfaces.columns.mtu")}
                  </th>
                  <th className="px-5 py-3 text-right">
                    {t("interfaces.columns.traffic")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {visibleInterfaces.map((iface) => {
                  const isPrimary = iface.name === overview.primaryInterface;
                  return (
                    <tr
                      key={iface.name}
                      className="transition hover:bg-slate-800/35"
                    >
                      <td className="px-5 py-3.5 align-top">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-white">
                            {iface.name}
                          </span>
                          {isPrimary && (
                            <span className="rounded-full border border-cyan-500/35 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-cyan-300">
                              {t("status.primary")}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${getInterfaceKindStyle(iface.kind)}`}
                        >
                          <InterfaceKindIcon
                            kind={iface.kind}
                            className="h-3.5 w-3.5"
                          />
                          {t(`interfaces.kinds.${iface.kind}`)}
                        </span>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                            iface.isUp
                              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                              : "border-slate-700 bg-slate-800/80 text-slate-400"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              iface.isUp ? "bg-emerald-400" : "bg-slate-500"
                            }`}
                            aria-hidden="true"
                          />
                          {iface.isUp ? t("status.up") : t("status.down")}
                        </span>
                      </td>

                      <td className="px-4 py-3.5 align-top font-mono text-xs">
                        {iface.ipv4Addresses.length === 0 &&
                        iface.ipv6Addresses.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          <div className="flex flex-col gap-1">
                            {iface.ipv4Addresses.map((ip) => (
                              <span key={ip} className="text-slate-100">
                                {ip}
                              </span>
                            ))}
                            {iface.ipv6Addresses.map((ip) => (
                              <span
                                key={ip}
                                className="break-all text-[11px] text-slate-400"
                              >
                                {ip}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>

                      <td className="px-4 py-3.5 align-top font-mono text-xs text-slate-300">
                        {iface.macAddress ?? (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                        {iface.mtu !== null ? (
                          iface.mtu
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-5 py-3.5 text-right align-top font-mono text-xs tabular-nums">
                        <div className="inline-flex flex-col items-end gap-1">
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ArrowDownLeft
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            <span className="text-[10px] uppercase text-slate-400">
                              {t("interfaces.rx")}
                            </span>
                            <span>{formatBytes(iface.rxBytes)}</span>
                          </span>
                          <span className="inline-flex items-center gap-1 text-sky-300">
                            <ArrowUpRight
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            <span className="text-[10px] uppercase text-slate-400">
                              {t("interfaces.tx")}
                            </span>
                            <span>{formatBytes(iface.txBytes)}</span>
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Upcoming Phase 2-5 Shields Strip */}
      <section aria-labelledby="shields-heading" className="flex flex-col gap-3">
        <div>
          <h2
            id="shields-heading"
            className="text-sm font-semibold uppercase tracking-wider text-slate-300"
          >
            {t("shields.title")}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {t("shields.subtitle")}
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
          {roadmapShields.map(({ key, icon: Icon, active, accent }) => (
            <article
              key={key}
              data-shield={key}
              data-status={active ? "active" : "planned"}
              className={`flex flex-col justify-between rounded-xl border p-4 ${
                active
                  ? "border-emerald-500/35 bg-emerald-950/20"
                  : "border-slate-800/80 bg-slate-900/50"
              }`}
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className={`rounded-lg border p-2 ${accent}`}>
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                      active
                        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                        : "border-slate-700/90 bg-slate-950/80 text-slate-400"
                    }`}
                  >
                    {t(`shields.items.${key}.phase`)} ·{" "}
                    {active
                      ? t("shields.statusActive")
                      : t("shields.statusPlanned")}
                  </span>
                </div>
                <h3 className="mt-3 text-sm font-semibold text-slate-100">
                  {t(`shields.items.${key}.title`)}
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  {t(`shields.items.${key}.description`)}
                </p>
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}
