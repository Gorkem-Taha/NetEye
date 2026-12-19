import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileJson,
  FileText,
  Gauge,
  Globe,
  HardDrive,
  Layers,
  Radar,
  RotateCcw,
  Router,
  Server,
  Sparkles,
} from "lucide-react";
import type {
  ConnectionChangeKind,
  DeepNetworkInventory,
  LiveTelemetrySnapshot,
  LiveTrafficSnapshot,
  ManagedFirewallRule,
  NetworkDiagnostics,
  NetworkInterfaceSummary,
  NetworkOverview,
  RuleAction,
  RuleTargetType,
  TrafficHistorySnapshot,
} from "../types/network";
import {
  formatBytes,
  formatNumber,
  formatRate,
  formatTimestamp,
} from "../utils/format";
import {
  DAEMON_STYLES,
  getInterfaceKindStyle,
  RISK_STYLES,
  translateRiskReason,
} from "../utils/risk";
import { BandwidthChart, type TelemetryIntervalMs } from "./BandwidthChart";
import { CopyButton } from "./CopyButton";
import { DiagnosticsCard } from "./DiagnosticsCard";
import { InfoTip } from "./InfoTip";
import { InterfaceKindIcon, RiskIcon } from "./RiskIcons";
import { TrafficHistoryCard } from "./TrafficHistoryCard";
import { WifiCard } from "./WifiCard";

interface OverviewTabProps {
  overview: NetworkOverview;
  inventory: DeepNetworkInventory | null;
  traffic: LiveTrafficSnapshot | null;
  telemetry: LiveTelemetrySnapshot | null;
  trafficHistory?: TrafficHistorySnapshot | null;
  firewallRules?: ManagedFirewallRule[];
  firewallBusy?: boolean;
  telemetryIntervalMs: TelemetryIntervalMs;
  telemetryResetting?: boolean;
  exportingReport?: boolean;
  diagnostics: NetworkDiagnostics | null;
  diagnosticsRunning: boolean;
  diagnosticsError: string | null;
  includeExternalIp: boolean;
  locale: string;
  onChangeTelemetryInterval: (ms: TelemetryIntervalMs) => void;
  onResetTelemetryStats: () => void;
  onClearTrafficHistory?: () => Promise<void>;
  onQuickRule?: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
  onExportReport: (format: "markdown" | "json") => void;
  onToggleIncludeExternalIp: (checked: boolean) => void;
  onRunDiagnostics: () => void;
  onJumpToTraffic: (filterQuery?: string) => void;
  onJumpToServices?: () => void;
}

function isVirtualOrLoopback(iface: NetworkInterfaceSummary): boolean {
  return (
    iface.isLoopback || iface.kind === "loopback" || iface.kind === "virtual"
  );
}

function getChangeBadgeStyle(kind: ConnectionChangeKind): string {
  switch (kind) {
    case "new_process":
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
    case "opened":
      return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
    default:
      return "border-[#222938] bg-[#171c26] text-slate-400";
  }
}

export function OverviewTab({
  overview,
  inventory,
  traffic,
  telemetry,
  trafficHistory = null,
  firewallRules = [],
  firewallBusy = false,
  telemetryIntervalMs,
  telemetryResetting = false,
  exportingReport = false,
  diagnostics,
  diagnosticsRunning,
  diagnosticsError,
  includeExternalIp,
  locale,
  onChangeTelemetryInterval,
  onResetTelemetryStats,
  onClearTrafficHistory,
  onQuickRule,
  onExportReport,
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

  const sortedSensors = useMemo(() => {
    const list = telemetry?.interfaces ?? [];
    return [...list].sort((a, b) => {
      if (a.name === overview.primaryInterface) return -1;
      if (b.name === overview.primaryInterface) return 1;
      if (a.isUp !== b.isUp) return a.isUp ? -1 : 1;
      return b.peakRxBps + b.peakTxBps - (a.peakRxBps + a.peakTxBps);
    });
  }, [telemetry, overview.primaryInterface]);

  const riskStyle = RISK_STYLES[overview.overallRisk];
  const daemonStyle = DAEMON_STYLES[overview.daemonStatus];
  const wifi = inventory?.wifi ?? null;
  const recentChanges = telemetry?.recentChanges ?? [];

  const riskLeftBorder =
    overview.overallRisk === "danger"
      ? "border-l-[#ef4444]"
      : overview.overallRisk === "suspicious"
        ? "border-l-[#eab308]"
        : "border-l-[#22c55e]";

  return (
    <div className="flex flex-col gap-3.5">
      {/* Compact Single-Fold Posture + Host/Gateway/DNS/Daemon + Export Strip */}
      <section
        aria-label={t("risk.bannerTitle")}
        data-testid="risk-banner"
        className={`rounded-md border border-[#222938] border-l-2 bg-[#12161f] p-3 ${riskLeftBorder}`}
      >
        <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="rounded-md border border-[#222938] bg-[#171c26] p-1.5">
              <RiskIcon
                level={overview.overallRisk}
                className={`h-4 w-4 ${riskStyle.iconColor}`}
              />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-xs font-semibold text-slate-100">
                  {t("risk.bannerTitle")}
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px] font-semibold ${riskStyle.chip}`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${riskStyle.dot}`}
                    aria-hidden="true"
                  />
                  {t(`risk.levels.${overview.overallRisk}.label`)} ·{" "}
                  {t(`risk.levels.${overview.overallRisk}.color`)}
                </span>
                <InfoTip topic="riskLevels" />
                {overview.riskReasons.length > 0 && (
                  <span className="truncate text-[11px] text-slate-400">
                    {overview.riskReasons
                      .map((r) => translateRiskReason(t, r))
                      .join(" · ")}
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Quick Security Report Export Buttons */}
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={exportingReport}
              data-testid="export-report-md"
              onClick={() => onExportReport("markdown")}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FileText className="h-3 w-3 text-sky-400" aria-hidden="true" />
              {t("report.exportMd")}
            </button>
            <button
              type="button"
              disabled={exportingReport}
              data-testid="export-report-json"
              onClick={() => onExportReport("json")}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FileJson className="h-3 w-3 text-sky-400" aria-hidden="true" />
              {t("report.exportJson")}
            </button>
          </div>
        </div>

        {/* Compact 4-Column Telemetry Strip (Host, Gateway, DNS, Protection) */}
        <div className="mt-2.5 grid grid-cols-1 gap-2 border-t border-[#222938] pt-2.5 sm:grid-cols-2 xl:grid-cols-4">
          {/* Primary Interface & Host */}
          <div className="flex items-center justify-between gap-2 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5">
            <div className="min-w-0">
              <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                <HardDrive className="h-3 w-3" aria-hidden="true" />
                <span>{t("kpi.primaryInterface.title")}</span>
                <InfoTip topic="primaryInterface" />
              </div>
              <div className="mt-0.5 flex flex-wrap items-baseline gap-1.5 font-mono text-xs">
                <span className="font-semibold text-slate-100">
                  {overview.primaryInterface ??
                    t("kpi.primaryInterface.noPrimary")}
                </span>
                {primaryAdapter && primaryAdapter.ipv4Addresses.length > 0 && (
                  <span className="text-sky-300">
                    {primaryAdapter.ipv4Addresses[0]}
                  </span>
                )}
              </div>
              <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-400">
                <span className="font-medium text-slate-300">
                  {overview.hostname}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">
                  {overview.osName}/{overview.osArch}
                </span>
              </div>
            </div>
            {primaryAdapter?.ipv4Addresses[0] && (
              <CopyButton
                value={primaryAdapter.ipv4Addresses[0]}
                label={primaryAdapter.ipv4Addresses[0]}
              />
            )}
          </div>

          {/* Default Gateway */}
          <div className="flex items-center justify-between gap-2 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5">
            <div className="min-w-0">
              <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                <Router className="h-3 w-3" aria-hidden="true" />
                <span>{t("kpi.gateway.title")}</span>
                <InfoTip topic="gateway" />
              </div>
              <p className="mt-0.5 font-mono text-xs font-semibold text-slate-100">
                {overview.defaultGateway ?? t("kpi.gateway.noGateway")}
              </p>
              <p className="mt-0.5 text-[10px] text-slate-500">
                {t("kpi.gateway.subtitle")}
              </p>
            </div>
            {overview.defaultGateway && (
              <CopyButton
                value={overview.defaultGateway}
                label={overview.defaultGateway}
              />
            )}
          </div>

          {/* Active DNS Servers */}
          <div className="flex items-center justify-between gap-2 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5">
            <div className="min-w-0">
              <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                <Globe className="h-3 w-3" aria-hidden="true" />
                <span>{t("kpi.dns.title")}</span>
                <InfoTip topic="dns" />
              </div>
              <div className="mt-0.5 flex flex-wrap gap-1">
                {overview.dnsServers.length > 0 ? (
                  overview.dnsServers.map((dns) => (
                    <span
                      key={dns}
                      className="rounded border border-[#222938] bg-[#12161f] px-1.5 py-0.25 font-mono text-[11px] font-medium text-sky-300"
                    >
                      {dns}
                    </span>
                  ))
                ) : (
                  <span className="text-[11px] font-medium text-amber-300">
                    {t("kpi.dns.noDns")}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[10px] text-slate-500">
                {t("kpi.dns.count", { count: overview.dnsServers.length })}
              </p>
            </div>
          </div>

          {/* Protection Mode / Daemon */}
          <div className="flex items-center justify-between gap-2 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5">
            <div className="min-w-0">
              <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                <Server className="h-3 w-3" aria-hidden="true" />
                <span>{t("kpi.protection.title")}</span>
                <InfoTip topic="protectionMode" align="right" />
              </div>
              <div className="mt-0.5 flex items-center gap-1.5">
                <span
                  className={`h-2 w-2 rounded-full ${daemonStyle.dot}`}
                  aria-hidden="true"
                />
                <span className={`text-xs font-semibold ${daemonStyle.text}`}>
                  {t(`kpi.protection.daemon.${overview.daemonStatus}.label`)}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[10px] text-slate-500">
                {t(`kpi.protection.daemon.${overview.daemonStatus}.description`)}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Live Bandwidth SVG Graph (Top Fold Hero) */}
      <BandwidthChart
        telemetry={telemetry}
        intervalMs={telemetryIntervalMs}
        resetting={telemetryResetting}
        onChangeInterval={onChangeTelemetryInterval}
        onResetStats={onResetTelemetryStats}
      />

      {/* HWiNFO-Style Per-Interface Sensors Matrix (Current | Min | Avg | Peak) */}
      {sortedSensors.length > 0 && (
        <section
          aria-label={t("telemetry.sensorsTitle")}
          data-testid="hwinfo-sensors-table"
          className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222938] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Gauge className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  {t("telemetry.sensorsTitle")}
                </h2>
                <p className="text-[11px] text-slate-400">
                  {t("telemetry.sensorsSubtitle")}
                </p>
              </div>
            </div>

            <button
              type="button"
              disabled={telemetryResetting}
              onClick={onResetTelemetryStats}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1 text-[11px] font-medium text-slate-300 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-white disabled:opacity-50"
            >
              <RotateCcw className="h-3 w-3 text-sky-400" aria-hidden="true" />
              {t("telemetry.resetMinMaxAvg")}
            </button>
          </div>

          <div className="overflow-x-auto">
            <div className="min-w-[820px] text-xs">
              {/* Sensor Grid Header */}
              <div className="grid grid-cols-[150px_64px_repeat(4,minmax(0,1fr))_repeat(4,minmax(0,1fr))] items-center border-b border-[#222938] bg-[#171c26] px-4 py-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <span>{t("telemetry.sensorColumns.interface")}</span>
                <span>{t("telemetry.sensorColumns.status")}</span>
                <span className="text-right text-emerald-400/90">
                  {t("telemetry.sensorColumns.curRx")}
                </span>
                <span className="text-right text-emerald-400/75">
                  {t("telemetry.sensorColumns.minRx")}
                </span>
                <span className="text-right text-emerald-400/75">
                  {t("telemetry.sensorColumns.avgRx")}
                </span>
                <span className="text-right text-emerald-300">
                  {t("telemetry.sensorColumns.peakRx")}
                </span>
                <span className="text-right text-sky-400/90">
                  {t("telemetry.sensorColumns.curTx")}
                </span>
                <span className="text-right text-sky-400/75">
                  {t("telemetry.sensorColumns.minTx")}
                </span>
                <span className="text-right text-sky-400/75">
                  {t("telemetry.sensorColumns.avgTx")}
                </span>
                <span className="text-right text-sky-300">
                  {t("telemetry.sensorColumns.peakTx")}
                </span>
              </div>

              {/* Sensor Rows */}
              <div className="divide-y divide-[#222938]">
                {sortedSensors.map((sensor) => (
                  <div
                    key={sensor.name}
                    data-testid={`sensor-row-${sensor.name}`}
                    className="density-row grid grid-cols-[150px_64px_repeat(4,minmax(0,1fr))_repeat(4,minmax(0,1fr))] items-center px-4 py-2 font-mono text-[11px] tabular-nums transition hover:bg-[#1c2230]"
                  >
                    <div className="flex min-w-0 items-center gap-2 font-sans">
                      <InterfaceKindIcon
                        kind={sensor.kind}
                        className="h-3.5 w-3.5 shrink-0 text-slate-400"
                      />
                      <span className="truncate font-mono font-semibold text-slate-100">
                        {sensor.name}
                      </span>
                    </div>

                    <div>
                      <span
                        className={`inline-flex items-center gap-1 text-[10px] font-semibold ${
                          sensor.isUp ? "text-emerald-400" : "text-slate-500"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            sensor.isUp ? "bg-[#22c55e]" : "bg-slate-600"
                          }`}
                          aria-hidden="true"
                        />
                        {sensor.isUp ? t("status.up") : t("status.down")}
                      </span>
                    </div>

                    <span className="text-right font-semibold text-emerald-300">
                      {formatRate(sensor.currentRxBps)}
                    </span>
                    <span className="text-right text-slate-400">
                      {formatRate(sensor.minRxBps)}
                    </span>
                    <span className="text-right text-slate-300">
                      {formatRate(sensor.avgRxBps)}
                    </span>
                    <span className="text-right font-semibold text-emerald-200">
                      {formatRate(sensor.peakRxBps)}
                    </span>

                    <span className="text-right font-semibold text-sky-300">
                      {formatRate(sensor.currentTxBps)}
                    </span>
                    <span className="text-right text-slate-400">
                      {formatRate(sensor.minTxBps)}
                    </span>
                    <span className="text-right text-slate-300">
                      {formatRate(sensor.avgTxBps)}
                    </span>
                    <span className="text-right font-semibold text-sky-200">
                      {formatRate(sensor.peakTxBps)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Live Traffic Risk Strip */}
      <section
        aria-label={t("trafficStrip.title")}
        data-testid="live-traffic-strip"
        className="rounded-md border border-[#222938] bg-[#12161f] p-3.5"
      >
        <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-sky-400" aria-hidden="true" />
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
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onJumpToServices && (
              <button
                type="button"
                onClick={onJumpToServices}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-[#1c2230]"
              >
                <Layers className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("actions.openServicesAtlas")}
              </button>
            )}
            <button
              type="button"
              onClick={() => onJumpToTraffic()}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20"
            >
              {t("actions.openLiveTraffic")}
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        {traffic ? (
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded border border-[#222938] border-l-2 border-l-[#22c55e] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <span className="h-1.5 w-1.5 rounded-full bg-[#22c55e]" aria-hidden="true" />
                {t("trafficStrip.safe")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-emerald-300">
                {traffic.summary.safeCount}
              </p>
            </div>

            <div className="rounded border border-[#222938] border-l-2 border-l-[#eab308] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <span className="h-1.5 w-1.5 rounded-full bg-[#eab308]" aria-hidden="true" />
                {t("trafficStrip.suspicious")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-amber-300">
                {traffic.summary.suspiciousCount}
              </p>
            </div>

            <div className="rounded border border-[#222938] border-l-2 border-l-[#ef4444] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <span className="h-1.5 w-1.5 rounded-full bg-[#ef4444]" aria-hidden="true" />
                {t("trafficStrip.danger")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-rose-300">
                {traffic.summary.dangerCount}
              </p>
            </div>

            <div className="rounded border border-[#222938] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <ArrowUpRight className="h-3 w-3 text-sky-400" aria-hidden="true" />
                {t("trafficStrip.outbound")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-slate-100">
                {traffic.summary.outboundCount}
              </p>
            </div>

            <div className="rounded border border-[#222938] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <ArrowDownLeft className="h-3 w-3 text-amber-400" aria-hidden="true" />
                {t("trafficStrip.inbound")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-slate-100">
                {traffic.summary.inboundCount}
              </p>
            </div>

            <div className="rounded border border-[#222938] bg-[#0b0d11] px-3 py-2">
              <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                <Server className="h-3 w-3 text-slate-400" aria-hidden="true" />
                {t("trafficStrip.listening")}
              </div>
              <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-slate-100">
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

      {/* GlassWire Live Activity Timeline + Wi-Fi Card + On-Demand Diagnostics */}
      <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-2">
        {/* Live Activity Timeline */}
        <section
          aria-label={t("telemetry.timelineTitle")}
          data-testid="activity-timeline"
          className="flex flex-col rounded-md border border-[#222938] bg-[#12161f]"
        >
          <div className="flex items-center justify-between gap-2 border-b border-[#222938] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  {t("telemetry.timelineTitle")}
                </h2>
                <p className="text-[11px] text-slate-400">
                  {t("telemetry.timelineSubtitle")}
                </p>
              </div>
            </div>
            <span className="rounded border border-[#222938] bg-[#0b0d11] px-2 py-0.5 font-mono text-[10px] text-slate-400">
              {recentChanges.length}
            </span>
          </div>

          {recentChanges.length === 0 ? (
            <div className="flex flex-1 items-center justify-center px-4 py-8 text-center text-xs text-slate-500">
              {t("telemetry.timelineEmpty")}
            </div>
          ) : (
            <ul className="max-h-72 divide-y divide-[#222938] overflow-y-auto">
              {recentChanges.slice(0, 12).map((evt, idx) => {
                const evtRisk = RISK_STYLES[evt.riskLevel];
                const filterTarget = evt.processName ?? evt.remoteAddress;
                return (
                  <li key={`${evt.connectionId}-${evt.timestampUnixMs}-${idx}`}>
                    <button
                      type="button"
                      onClick={() => onJumpToTraffic(filterTarget)}
                      className="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2 text-left text-xs transition hover:bg-[#1c2230]"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className={`h-1.5 w-1.5 shrink-0 rounded-full ${evtRisk.dot}`}
                          aria-hidden="true"
                        />
                        <span
                          className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${getChangeBadgeStyle(evt.kind)}`}
                        >
                          {t(`telemetry.changeKinds.${evt.kind}`)}
                        </span>
                        <span className="truncate font-mono font-semibold text-slate-100">
                          {evt.processName ?? t("traffic.unknownProcess")}
                        </span>
                        <span className="truncate font-mono text-[11px] text-slate-400">
                          → {evt.remoteAddress}:{evt.remotePort}
                        </span>
                      </div>
                      <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[10px] tabular-nums text-slate-500">
                        <Clock className="h-3 w-3" aria-hidden="true" />
                        {formatTimestamp(evt.timestampUnixMs, locale)}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Wi-Fi Card (immediately visible when loaded) + Diagnostics */}
        <div className="flex flex-col gap-3.5">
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
      </div>

      {/* Network Interfaces Table (Single <table> on Overview) */}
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
                      <td className="px-4 py-2.5 align-top">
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

                      <td className="px-4 py-2.5 align-top">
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

                      <td className="px-4 py-2.5 align-top">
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

                      <td className="px-4 py-2.5 align-top font-mono">
                        {iface.ipv4Addresses.length === 0 &&
                        iface.ipv6Addresses.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          <div className="flex flex-col gap-0.5">
                            {iface.ipv4Addresses.map((ip) => (
                              <span
                                key={ip}
                                className="inline-flex items-center gap-1 text-slate-100"
                              >
                                {ip}
                                <CopyButton value={ip} label={ip} />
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

                      <td className="px-4 py-2.5 align-top font-mono text-slate-300">
                        {iface.macAddress ? (
                          <span className="inline-flex items-center gap-1">
                            {iface.macAddress}
                            <CopyButton
                              value={iface.macAddress}
                              label={iface.macAddress}
                            />
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-2.5 text-right align-top font-mono tabular-nums text-slate-300">
                        {iface.mtu !== null ? (
                          iface.mtu
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-2.5 text-right align-top font-mono tabular-nums">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <Download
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

      {trafficHistory && onClearTrafficHistory && onQuickRule && (
        <TrafficHistoryCard
          history={trafficHistory}
          rules={firewallRules}
          busy={firewallBusy}
          onClearHistory={onClearTrafficHistory}
          onQuickRule={onQuickRule}
          onJumpToTraffic={onJumpToTraffic}
        />
      )}
    </div>
  );
}
