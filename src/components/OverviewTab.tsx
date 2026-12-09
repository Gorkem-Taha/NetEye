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
  Layers,
  Radar,
  Router,
  Server,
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
import { InfoTip } from "./InfoTip";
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
  onJumpToServices?: () => void;
}

function isVirtualOrLoopback(iface: NetworkInterfaceSummary): boolean {
  return (
    iface.isLoopback || iface.kind === "loopback" || iface.kind === "virtual"
  );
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
  onJumpToServices,
}: OverviewTabProps) {
  const { t } = useTranslation();
  const [showVirtual, setShowVirtual] = useState<boolean>(true);

  const primaryAdapter = useMemo(() => {
    if (!overview.primaryInterface) {
      return null;
    }
    return (
      overview.interfaces.find(
        (item) => item.name === overview.primaryInterface,
      ) ?? null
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
  const wifi = inventory?.wifi ?? null;

  const riskLeftBorder =
    overview.overallRisk === "danger"
      ? "border-l-[#ef4444]"
      : overview.overallRisk === "suspicious"
        ? "border-l-[#eab308]"
        : "border-l-[#22c55e]";

  return (
    <div className="flex flex-col gap-4">
      {/* Risk Assessment Strip */}
      <section
        aria-label={t("risk.bannerTitle")}
        data-testid="risk-banner"
        className={`rounded-md border border-[#222938] border-l-2 bg-[#12161f] p-4 ${riskLeftBorder}`}
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2">
              <RiskIcon
                level={overview.overallRisk}
                className={`h-4 w-4 ${riskStyle.iconColor}`}
              />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  {t("risk.bannerTitle")}
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold ${riskStyle.chip}`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${riskStyle.dot}`}
                    aria-hidden="true"
                  />
                  {t(`risk.levels.${overview.overallRisk}.label`)} ·{" "}
                  {t(`risk.levels.${overview.overallRisk}.color`)}
                </span>
                <InfoTip topic="riskLevels" />
              </div>
              <p className="mt-1 text-xs text-slate-300">
                {t(`risk.levels.${overview.overallRisk}.summary`)}
              </p>
            </div>
          </div>
        </div>

        {overview.riskReasons.length > 0 && (
          <ul className="mt-3 grid gap-2 border-t border-[#222938] pt-3 sm:grid-cols-2">
            {overview.riskReasons.map((reason) => (
              <li
                key={reason}
                className="flex items-start gap-2 rounded border border-[#222938] bg-[#0b0d11] px-3 py-2 text-xs text-slate-200"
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

      {/* 4 Summary KPI Panels */}
      <section
        aria-label="Network KPIs"
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4"
      >
        {/* KPI 1: Primary Interface & Local IP */}
        <article className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.primaryInterface.title")}
              <InfoTip topic="primaryInterface" />
            </span>
            <HardDrive className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <div className="mt-2.5">
            <p className="font-mono text-base font-semibold text-slate-100">
              {overview.primaryInterface ?? t("kpi.primaryInterface.noPrimary")}
            </p>
            {primaryAdapter && primaryAdapter.ipv4Addresses.length > 0 && (
              <p className="mt-0.5 font-mono text-xs text-sky-300">
                {primaryAdapter.ipv4Addresses[0]}
              </p>
            )}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-[#222938] pt-2 text-[11px] text-slate-400">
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
        <article className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.gateway.title")}
              <InfoTip topic="gateway" />
            </span>
            <Router className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <div className="mt-2.5">
            <p className="font-mono text-base font-semibold text-slate-100">
              {overview.defaultGateway ?? t("kpi.gateway.noGateway")}
            </p>
          </div>
          <div className="mt-3 border-t border-[#222938] pt-2 text-[11px] text-slate-400">
            {t("kpi.gateway.subtitle")}
          </div>
        </article>

        {/* KPI 3: Active DNS Servers */}
        <article className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.dns.title")}
              <InfoTip topic="dns" />
            </span>
            <Globe className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {overview.dnsServers.length > 0 ? (
              overview.dnsServers.map((dns) => (
                <span
                  key={dns}
                  className="rounded border border-[#222938] bg-[#0b0d11] px-2 py-0.5 font-mono text-xs font-medium text-sky-300"
                >
                  {dns}
                </span>
              ))
            ) : (
              <span className="text-xs font-medium text-amber-300">
                {t("kpi.dns.noDns")}
              </span>
            )}
          </div>
          <div className="mt-3 border-t border-[#222938] pt-2 text-[11px] text-slate-400">
            {t("kpi.dns.count", { count: overview.dnsServers.length })}
          </div>
        </article>

        {/* KPI 4: Protection Mode / Daemon Status */}
        <article className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.protection.title")}
              <InfoTip topic="protectionMode" align="right" />
            </span>
            <Server className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <div className="mt-2.5 flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${daemonStyle.dot}`}
              aria-hidden="true"
            />
            <p className={`text-base font-semibold ${daemonStyle.text}`}>
              {t(`kpi.protection.daemon.${overview.daemonStatus}.label`)}
            </p>
          </div>
          <div className="mt-3 border-t border-[#222938] pt-2 text-[11px] text-slate-400">
            {t(`kpi.protection.daemon.${overview.daemonStatus}.description`)}
          </div>
        </article>
      </section>

      {/* Live Traffic Risk Strip */}
      <section
        aria-label={t("trafficStrip.title")}
        data-testid="live-traffic-strip"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            <Radar className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  {t("trafficStrip.title")}
                </h2>
                {traffic && (
                  <span className="rounded border border-[#222938] bg-[#0b0d11] px-2 py-0.5 font-mono text-[11px] text-slate-300">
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

          <div className="flex flex-wrap items-center gap-2">
            {onJumpToServices && (
              <button
                type="button"
                onClick={onJumpToServices}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-[#1c2230]"
              >
                <Layers className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("actions.openServicesAtlas")}
              </button>
            )}
            <button
              type="button"
              onClick={onJumpToTraffic}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20"
            >
              {t("actions.openLiveTraffic")}
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        {traffic ? (
          <div className="mt-3.5 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-md border border-[#222938] border-l-2 border-l-[#22c55e] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <span
                  className="h-1.5 w-1.5 rounded-full bg-[#22c55e]"
                  aria-hidden="true"
                />
                {t("trafficStrip.safe")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-300">
                {traffic.summary.safeCount}
              </p>
            </div>

            <div className="rounded-md border border-[#222938] border-l-2 border-l-[#eab308] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <span
                  className="h-1.5 w-1.5 rounded-full bg-[#eab308]"
                  aria-hidden="true"
                />
                {t("trafficStrip.suspicious")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-amber-300">
                {traffic.summary.suspiciousCount}
              </p>
            </div>

            <div className="rounded-md border border-[#222938] border-l-2 border-l-[#ef4444] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <span
                  className="h-1.5 w-1.5 rounded-full bg-[#ef4444]"
                  aria-hidden="true"
                />
                {t("trafficStrip.danger")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-rose-300">
                {traffic.summary.dangerCount}
              </p>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <ArrowUpRight
                  className="h-3.5 w-3.5 text-sky-400"
                  aria-hidden="true"
                />
                {t("trafficStrip.outbound")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {traffic.summary.outboundCount}
              </p>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <ArrowDownLeft
                  className="h-3.5 w-3.5 text-amber-400"
                  aria-hidden="true"
                />
                {t("trafficStrip.inbound")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {traffic.summary.inboundCount}
              </p>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0b0d11] px-3 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                <Server
                  className="h-3.5 w-3.5 text-slate-400"
                  aria-hidden="true"
                />
                {t("trafficStrip.listening")}
              </div>
              <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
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
        className={`grid grid-cols-1 gap-4 ${wifi ? "xl:grid-cols-2" : ""}`}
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

      {/* Network Interfaces Table */}
      <section
        aria-labelledby="interfaces-heading"
        className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
      >
        <div className="flex flex-col gap-3 border-b border-[#222938] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <h2
                id="interfaces-heading"
                className="text-sm font-semibold text-slate-100"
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
              className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-md border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] hover:text-slate-100 sm:self-auto"
            >
              {showVirtual ? (
                <EyeOff
                  className="h-3.5 w-3.5 text-slate-400"
                  aria-hidden="true"
                />
              ) : (
                <Eye className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              )}
              {showVirtual
                ? t("actions.hideVirtual", { count: virtualCount })
                : t("actions.showVirtual", { count: virtualCount })}
            </button>
          )}
        </div>

        {visibleInterfaces.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-slate-400">
            {t("interfaces.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#222938] bg-[#171c26] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-2.5">
                    {t("interfaces.columns.interface")}
                  </th>
                  <th className="px-4 py-2.5">
                    {t("interfaces.columns.type")}
                  </th>
                  <th className="px-4 py-2.5">
                    {t("interfaces.columns.status")}
                  </th>
                  <th className="px-4 py-2.5">
                    {t("interfaces.columns.addresses")}
                  </th>
                  <th className="px-4 py-2.5">{t("interfaces.columns.mac")}</th>
                  <th className="px-4 py-2.5 text-right">
                    <span className="inline-flex items-center gap-1">
                      {t("interfaces.columns.mtu")}
                      <InfoTip topic="mtu" align="right" />
                    </span>
                  </th>
                  <th className="px-4 py-2.5 text-right">
                    {t("interfaces.columns.traffic")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#222938]">
                {visibleInterfaces.map((iface) => {
                  const isPrimary = iface.name === overview.primaryInterface;
                  return (
                    <tr
                      key={iface.name}
                      className="transition hover:bg-[#1c2230]"
                    >
                      <td className="px-4 py-3 align-top">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-slate-100">
                            {iface.name}
                          </span>
                          {isPrimary && (
                            <span className="rounded border border-sky-500/35 bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-sky-300">
                              {t("status.primary")}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium ${getInterfaceKindStyle(iface.kind)}`}
                        >
                          <InterfaceKindIcon
                            kind={iface.kind}
                            className="h-3 w-3"
                          />
                          {t(`interfaces.kinds.${iface.kind}`)}
                        </span>
                      </td>

                      <td className="px-4 py-3 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold ${
                            iface.isUp
                              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                              : "border-[#222938] bg-[#171c26] text-slate-400"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              iface.isUp ? "bg-[#22c55e]" : "bg-slate-500"
                            }`}
                            aria-hidden="true"
                          />
                          {iface.isUp ? t("status.up") : t("status.down")}
                        </span>
                      </td>

                      <td className="px-4 py-3 align-top font-mono">
                        {iface.ipv4Addresses.length === 0 &&
                        iface.ipv6Addresses.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          <div className="flex flex-col gap-0.5">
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

                      <td className="px-4 py-3 align-top font-mono text-slate-300">
                        {iface.macAddress ?? (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-3 text-right align-top font-mono tabular-nums text-slate-300">
                        {iface.mtu !== null ? (
                          iface.mtu
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-3 text-right align-top font-mono tabular-nums">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ArrowDownLeft
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            <span className="text-[10px] uppercase text-slate-500">
                              {t("interfaces.rx")}
                            </span>
                            <span>{formatBytes(iface.rxBytes)}</span>
                          </span>
                          <span className="inline-flex items-center gap-1 text-sky-300">
                            <ArrowUpRight
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            <span className="text-[10px] uppercase text-slate-500">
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
    </div>
  );
}
