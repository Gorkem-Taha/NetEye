import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Cable,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  Lock,
  Network,
  Radar,
  RefreshCw,
  Router,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Wifi,
  WifiOff,
} from "lucide-react";
import { setAppLanguage, type SupportedLanguage } from "./i18n";
import { fetchNetworkOverview, isTauriRuntime } from "./services/network";
import type {
  DaemonStatus,
  InterfaceKind,
  NetworkInterfaceSummary,
  NetworkOverview,
  RiskLevel,
} from "./types/network";
import { formatBytes, formatTimestamp } from "./utils/format";

const STANDARD_RISK_REASONS = new Set([
  "offline",
  "no_dns",
  "plain_dns",
  "multiple_active_uplinks",
  "clean",
]);

const RISK_STYLES: Record<
  RiskLevel,
  {
    badge: string;
    banner: string;
    iconColor: string;
    dot: string;
    chip: string;
  }
> = {
  safe: {
    badge:
      "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 shadow-[0_0_20px_-8px_rgba(16,185,129,0.7)]",
    banner: "border-emerald-500/30 bg-emerald-950/35",
    iconColor: "text-emerald-400",
    dot: "bg-emerald-400",
    chip: "border-emerald-500/30 bg-emerald-500/10 text-emerald-200",
  },
  suspicious: {
    badge:
      "border-amber-500/40 bg-amber-500/15 text-amber-300 shadow-[0_0_20px_-8px_rgba(245,158,11,0.7)]",
    banner: "border-amber-500/30 bg-amber-950/30",
    iconColor: "text-amber-400",
    dot: "bg-amber-400",
    chip: "border-amber-500/30 bg-amber-500/10 text-amber-200",
  },
  danger: {
    badge:
      "border-rose-500/45 bg-rose-500/15 text-rose-300 shadow-[0_0_20px_-8px_rgba(244,63,94,0.75)]",
    banner: "border-rose-500/35 bg-rose-950/35",
    iconColor: "text-rose-400",
    dot: "bg-rose-400",
    chip: "border-rose-500/30 bg-rose-500/10 text-rose-200",
  },
};

const DAEMON_STYLES: Record<DaemonStatus, { dot: string; text: string }> = {
  standalone: { dot: "bg-cyan-400", text: "text-cyan-300" },
  connected: { dot: "bg-emerald-400", text: "text-emerald-300" },
  disconnected: { dot: "bg-rose-400", text: "text-rose-300" },
};

function RiskIcon({ level, className }: { level: RiskLevel; className?: string }) {
  if (level === "safe") {
    return <ShieldCheck className={className} aria-hidden="true" />;
  }
  if (level === "suspicious") {
    return <AlertTriangle className={className} aria-hidden="true" />;
  }
  return <AlertOctagon className={className} aria-hidden="true" />;
}

function InterfaceKindIcon({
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

function isVirtualOrLoopback(iface: NetworkInterfaceSummary): boolean {
  return iface.isLoopback || iface.kind === "loopback" || iface.kind === "virtual";
}

function getInterfaceKindStyle(kind: InterfaceKind): string {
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

export function App() {
  const { t, i18n } = useTranslation();
  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [showVirtual, setShowVirtual] = useState<boolean>(true);

  const currentLang: SupportedLanguage = i18n.language.startsWith("tr") ? "tr" : "en";
  const inTauri = isTauriRuntime();

  useEffect(() => {
    let active = true;

    fetchNetworkOverview()
      .then((data) => {
        if (!active) return;
        setOverview(data);
        setError(null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      const data = await fetchNetworkOverview();
      setOverview(data);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setError(message);
    } finally {
      setRefreshing(false);
      setLoading(false);
    }
  }, []);

  const handleLanguageChange = useCallback((lang: SupportedLanguage) => {
    void setAppLanguage(lang);
  }, []);

  const primaryAdapter = useMemo(() => {
    if (!overview || !overview.primaryInterface) {
      return null;
    }
    return (
      overview.interfaces.find((item) => item.name === overview.primaryInterface) ??
      null
    );
  }, [overview]);

  const virtualCount = useMemo(() => {
    if (!overview) return 0;
    return overview.interfaces.filter(isVirtualOrLoopback).length;
  }, [overview]);

  const visibleInterfaces = useMemo(() => {
    if (!overview) return [];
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

  const riskStyle = overview ? RISK_STYLES[overview.overallRisk] : RISK_STYLES.safe;
  const daemonStyle = overview
    ? DAEMON_STYLES[overview.daemonStatus]
    : DAEMON_STYLES.standalone;

  const upcomingShields = [
    {
      key: "traffic",
      icon: Radar,
      accent: "text-cyan-400 border-cyan-500/20 bg-cyan-500/10",
    },
    {
      key: "firewall",
      icon: ShieldAlert,
      accent: "text-amber-400 border-amber-500/20 bg-amber-500/10",
    },
    {
      key: "privacy",
      icon: Lock,
      accent: "text-emerald-400 border-emerald-500/20 bg-emerald-500/10",
    },
    {
      key: "android",
      icon: Smartphone,
      accent: "text-sky-400 border-sky-500/20 bg-sky-500/10",
    },
  ] as const;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Subtle top glow */}
      <div
        className="pointer-events-none fixed inset-x-0 top-0 h-64 bg-gradient-to-b from-cyan-500/10 via-slate-950/0 to-transparent"
        aria-hidden="true"
      />

      <div className="relative mx-auto flex max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="flex flex-col gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 backdrop-blur-md lg:flex-row lg:items-center lg:justify-between lg:p-5">
          <div className="flex items-center gap-3.5">
            <div className="relative flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-cyan-500/35 bg-gradient-to-br from-cyan-500/20 to-slate-900 shadow-[0_0_24px_-6px_rgba(6,182,212,0.6)]">
              <Shield className="h-6 w-6 text-cyan-400" aria-hidden="true" />
              <Eye
                className="absolute h-3 w-3 text-slate-950 fill-cyan-300"
                aria-hidden="true"
              />
            </div>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold tracking-tight text-white sm:text-2xl">
                  {t("app.name")}
                </h1>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
                  {t("app.phaseBadge")}
                </span>
                {!inTauri && (
                  <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs font-medium text-slate-300">
                    {t("app.previewMode")}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-sm text-slate-400">{t("app.subtitle")}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {overview && (
              <>
                {/* Online / Offline badge */}
                <span
                  data-testid="connectivity-badge"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold ${
                    overview.online
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/35 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  {overview.online ? (
                    <Wifi className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {overview.online ? t("status.online") : t("status.offline")}
                </span>

                {/* Overall Risk badge */}
                <span
                  data-testid="overall-risk-badge"
                  data-risk={overview.overallRisk}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold ${riskStyle.badge}`}
                >
                  <RiskIcon level={overview.overallRisk} className="h-3.5 w-3.5" />
                  <span>
                    {t(`risk.levels.${overview.overallRisk}.label`)}
                  </span>
                  <span className="opacity-75">
                    ({t(`risk.levels.${overview.overallRisk}.color`)})
                  </span>
                </span>
              </>
            )}

            {/* Refresh Button */}
            <button
              type="button"
              onClick={handleRefresh}
              disabled={loading || refreshing}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/90 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:border-cyan-500/50 hover:bg-slate-800 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`}
                aria-hidden="true"
              />
              {refreshing ? t("actions.refreshing") : t("actions.refresh")}
            </button>

            {/* TR / EN Language Switcher */}
            <div
              role="group"
              aria-label={t("actions.switchLanguage")}
              className="inline-flex items-center rounded-lg border border-slate-700/90 bg-slate-950/90 p-0.5"
            >
              <button
                type="button"
                onClick={() => handleLanguageChange("tr")}
                aria-pressed={currentLang === "tr"}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                  currentLang === "tr"
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => handleLanguageChange("en")}
                aria-pressed={currentLang === "en"}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                  currentLang === "en"
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                EN
              </button>
            </div>
          </div>
        </header>

        {/* Loading State */}
        {loading && !overview && (
          <section
            aria-live="polite"
            className="flex flex-col items-center justify-center gap-3 rounded-2xl border border-slate-800/80 bg-slate-900/60 px-6 py-16 text-center"
          >
            <RefreshCw
              className="h-8 w-8 animate-spin text-cyan-400"
              aria-hidden="true"
            />
            <p className="text-sm font-medium text-slate-300">
              {t("states.loading")}
            </p>
          </section>
        )}

        {/* Error State */}
        {error && !loading && (
          <section
            role="alert"
            className="flex flex-col items-start justify-between gap-4 rounded-2xl border border-rose-500/40 bg-rose-950/35 p-5 sm:flex-row sm:items-center"
          >
            <div className="flex items-start gap-3">
              <AlertOctagon
                className="mt-0.5 h-5 w-5 shrink-0 text-rose-400"
                aria-hidden="true"
              />
              <div>
                <h2 className="text-sm font-semibold text-rose-200">
                  {t("states.errorTitle")}
                </h2>
                <p className="mt-1 text-xs text-rose-200/80">
                  {error || t("states.errorFallback")}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleRefresh}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3.5 py-2 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/30"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              {t("actions.retry")}
            </button>
          </section>
        )}

        {/* Main Dashboard Content */}
        {overview && (
          <main className="flex flex-col gap-6">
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
                  {overview.riskReasons.map((reason) => {
                    const text = STANDARD_RISK_REASONS.has(reason)
                      ? t(`risk.reasons.${reason}`)
                      : t("risk.unknownReason", { code: reason });
                    return (
                      <li
                        key={reason}
                        className="flex items-start gap-2 rounded-lg bg-slate-950/45 px-3 py-2 text-xs text-slate-200"
                      >
                        <span
                          className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${riskStyle.dot}`}
                          aria-hidden="true"
                        />
                        <span>{text}</span>
                      </li>
                    );
                  })}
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

            {/* Network Interfaces Table */}
            <section
              aria-labelledby="interfaces-heading"
              className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
            >
              <div className="flex flex-col gap-3 border-b border-slate-800/80 p-4 sm:flex-row sm:items-center sm:justify-between sm:px-5">
                <div>
                  <div className="flex items-center gap-2">
                    <Activity
                      className="h-4 w-4 text-cyan-400"
                      aria-hidden="true"
                    />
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
                            {/* Name */}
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

                            {/* Kind */}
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

                            {/* UP / DOWN */}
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

                            {/* IPv4 & IPv6 */}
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

                            {/* MAC */}
                            <td className="px-4 py-3.5 align-top font-mono text-xs text-slate-300">
                              {iface.macAddress ?? (
                                <span className="text-slate-500">—</span>
                              )}
                            </td>

                            {/* MTU */}
                            <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                              {iface.mtu !== null ? (
                                iface.mtu
                              ) : (
                                <span className="text-slate-500">—</span>
                              )}
                            </td>

                            {/* RX / TX */}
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

            {/* Upcoming Shields Strip */}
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
                {upcomingShields.map(({ key, icon: Icon, accent }) => (
                  <article
                    key={key}
                    className="flex flex-col justify-between rounded-xl border border-slate-800/80 bg-slate-900/50 p-4"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <div className={`rounded-lg border p-2 ${accent}`}>
                          <Icon className="h-4 w-4" aria-hidden="true" />
                        </div>
                        <span className="rounded-full border border-slate-700/90 bg-slate-950/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                          {t(`shields.items.${key}.phase`)} ·{" "}
                          {t("shields.statusPlanned")}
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
          </main>
        )}

        {/* Footer */}
        <footer className="flex flex-col items-start justify-between gap-2 border-t border-slate-800/80 pt-4 text-xs text-slate-500 sm:flex-row sm:items-center">
          <span>{t("app.offlineFirstNote")}</span>
          {overview && (
            <span className="font-mono tabular-nums text-slate-400">
              {t("app.lastUpdated", {
                time: formatTimestamp(
                  overview.collectedAtUnixMs,
                  currentLang === "tr" ? "tr-TR" : "en-US",
                ),
              })}
            </span>
          )}
        </footer>
      </div>
    </div>
  );
}

export default App;
