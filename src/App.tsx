import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  Eye,
  LayoutDashboard,
  Network,
  Radar,
  RefreshCw,
  Server,
  Shield,
  Wifi,
  WifiOff,
} from "lucide-react";
import { DeepInventoryTab } from "./components/DeepInventoryTab";
import { ListeningPortsTab } from "./components/ListeningPortsTab";
import { LiveTrafficTab } from "./components/LiveTrafficTab";
import { OverviewTab } from "./components/OverviewTab";
import { RiskIcon } from "./components/RiskIcons";
import { setAppLanguage, type SupportedLanguage } from "./i18n";
import {
  fetchDeepNetworkInventory,
  fetchLiveTrafficSnapshot,
  fetchNetworkOverview,
  isTauriRuntime,
  runNetworkDiagnostics,
} from "./services/network";
import type {
  DeepNetworkInventory,
  LiveTrafficSnapshot,
  NetworkDiagnostics,
  NetworkOverview,
} from "./types/network";
import { formatTimestamp } from "./utils/format";
import { RISK_STYLES } from "./utils/risk";

type ActiveTab = "overview" | "traffic" | "ports" | "inventory";

export function App() {
  const { t, i18n } = useTranslation();
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [inventory, setInventory] = useState<DeepNetworkInventory | null>(null);
  const [traffic, setTraffic] = useState<LiveTrafficSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Live traffic auto-refresh (2s polling while on traffic tab)
  const [autoRefreshTraffic, setAutoRefreshTraffic] = useState<boolean>(true);
  const trafficPollInFlight = useRef<boolean>(false);

  // On-demand network diagnostics (offline-first, never runs automatically)
  const [diagnostics, setDiagnostics] = useState<NetworkDiagnostics | null>(
    null,
  );
  const [diagnosticsRunning, setDiagnosticsRunning] = useState<boolean>(false);
  const [diagnosticsError, setDiagnosticsError] = useState<string | null>(null);
  const [includeExternalIp, setIncludeExternalIp] = useState<boolean>(false);

  const currentLang: SupportedLanguage = i18n.language.startsWith("tr")
    ? "tr"
    : "en";
  const locale = currentLang === "tr" ? "tr-TR" : "en-US";
  const inTauri = isTauriRuntime();

  const loadAllTelemetry = useCallback(async () => {
    const [overviewResult, inventoryResult, trafficResult] =
      await Promise.allSettled([
        fetchNetworkOverview(),
        fetchDeepNetworkInventory(),
        fetchLiveTrafficSnapshot(),
      ]);

    if (overviewResult.status === "fulfilled") {
      setOverview(overviewResult.value);
      setError(null);
    } else {
      const reason = overviewResult.reason;
      const message = reason instanceof Error ? reason.message : String(reason);
      setError(message);
    }

    if (inventoryResult.status === "fulfilled") {
      setInventory(inventoryResult.value);
    }

    if (trafficResult.status === "fulfilled") {
      setTraffic(trafficResult.value);
    }
  }, []);

  useEffect(() => {
    let active = true;

    const runInitialLoad = async () => {
      try {
        const [overviewResult, inventoryResult, trafficResult] =
          await Promise.allSettled([
            fetchNetworkOverview(),
            fetchDeepNetworkInventory(),
            fetchLiveTrafficSnapshot(),
          ]);

        if (!active) return;

        if (overviewResult.status === "fulfilled") {
          setOverview(overviewResult.value);
          setError(null);
        } else {
          const reason = overviewResult.reason;
          const message =
            reason instanceof Error ? reason.message : String(reason);
          setError(message);
        }

        if (inventoryResult.status === "fulfilled") {
          setInventory(inventoryResult.value);
        }

        if (trafficResult.status === "fulfilled") {
          setTraffic(trafficResult.value);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void runInitialLoad();

    return () => {
      active = false;
    };
  }, []);

  // Poll live traffic every 2s when on Live Traffic tab and auto-refresh is active
  useEffect(() => {
    if (activeTab !== "traffic" || !autoRefreshTraffic || !overview) {
      return;
    }

    let cancelled = false;

    const timer = window.setInterval(() => {
      if (trafficPollInFlight.current) {
        return;
      }
      trafficPollInFlight.current = true;
      fetchLiveTrafficSnapshot()
        .then((snapshot) => {
          if (!cancelled) {
            setTraffic(snapshot);
          }
        })
        .catch(() => {
          // Keep existing snapshot on transient polling errors
        })
        .finally(() => {
          trafficPollInFlight.current = false;
        });
    }, 2000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, autoRefreshTraffic, overview]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      await loadAllTelemetry();
    } finally {
      setRefreshing(false);
      setLoading(false);
    }
  }, [loadAllTelemetry]);

  const handleLanguageChange = useCallback((lang: SupportedLanguage) => {
    void setAppLanguage(lang);
  }, []);

  const handleRunDiagnostics = useCallback(async () => {
    setDiagnosticsRunning(true);
    setDiagnosticsError(null);
    try {
      const result = await runNetworkDiagnostics(includeExternalIp);
      setDiagnostics(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setDiagnosticsError(message);
    } finally {
      setDiagnosticsRunning(false);
    }
  }, [includeExternalIp]);

  const riskStyle = overview ? RISK_STYLES[overview.overallRisk] : RISK_STYLES.safe;

  const tabs: {
    id: ActiveTab;
    label: string;
    icon: typeof LayoutDashboard;
    count: number | null;
    alertDot?: "danger" | "suspicious" | null;
  }[] = [
    {
      id: "overview",
      label: t("tabs.overview"),
      icon: LayoutDashboard,
      count: overview ? overview.interfaces.length : null,
      alertDot: null,
    },
    {
      id: "traffic",
      label: t("tabs.traffic"),
      icon: Radar,
      count: traffic ? traffic.summary.totalConnections : null,
      alertDot:
        traffic && traffic.summary.dangerCount > 0
          ? "danger"
          : traffic && traffic.summary.suspiciousCount > 0
            ? "suspicious"
            : null,
    },
    {
      id: "ports",
      label: t("tabs.ports"),
      icon: Server,
      count: traffic ? traffic.listeningPorts.length : null,
      alertDot:
        traffic && traffic.listeningPorts.some((p) => p.riskLevel === "danger")
          ? "danger"
          : traffic && traffic.listeningPorts.some((p) => p.isExposed)
            ? "suspicious"
            : null,
    },
    {
      id: "inventory",
      label: t("tabs.inventory"),
      icon: Network,
      count: inventory
        ? inventory.routes.length + inventory.arpNeighbors.length
        : null,
      alertDot: inventory?.arpSpoofSuspected ? "danger" : null,
    },
  ];

  const lastUpdatedMs = Math.max(
    overview?.collectedAtUnixMs ?? 0,
    traffic?.collectedAtUnixMs ?? 0,
    inventory?.collectedAtUnixMs ?? 0,
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Subtle top glow */}
      <div
        className="pointer-events-none fixed inset-x-0 top-0 h-64 bg-gradient-to-b from-cyan-500/10 via-slate-950/0 to-transparent"
        aria-hidden="true"
      />

      <div className="relative mx-auto flex max-w-7xl flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="flex flex-col gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 backdrop-blur-md lg:flex-row lg:items-center lg:justify-between lg:p-5">
          <div className="flex items-center gap-3.5">
            <div className="relative flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-cyan-500/35 bg-gradient-to-br from-cyan-500/20 to-slate-900 shadow-[0_0_24px_-6px_rgba(6,182,212,0.6)]">
              <Shield className="h-6 w-6 text-cyan-400" aria-hidden="true" />
              <Eye
                className="absolute h-3 w-3 fill-cyan-300 text-slate-950"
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
              <p className="mt-0.5 text-sm text-slate-400">
                {t("app.subtitle")}
              </p>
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
                  <RiskIcon
                    level={overview.overallRisk}
                    className="h-3.5 w-3.5"
                  />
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

        {/* Tab Navigation Bar */}
        {overview && (
          <nav
            role="tablist"
            aria-label={t("tabs.label")}
            className="flex flex-wrap items-center gap-2 rounded-2xl border border-slate-800/80 bg-slate-900/75 p-2"
          >
            {tabs.map(({ id, label, icon: Icon, count, alertDot }) => {
              const selected = activeTab === id;
              return (
                <button
                  key={id}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  data-testid={`tab-${id}`}
                  onClick={() => setActiveTab(id)}
                  className={`inline-flex cursor-pointer items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                    selected
                      ? "border border-cyan-500/40 bg-cyan-500/15 text-cyan-200 shadow-[0_0_18px_-8px_rgba(6,182,212,0.8)]"
                      : "border border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  <span>{label}</span>
                  {count !== null && (
                    <>
                      {" "}
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                          selected
                            ? "bg-cyan-500/20 text-cyan-100"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {alertDot && (
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              alertDot === "danger"
                                ? "bg-rose-400"
                                : "bg-amber-400"
                            }`}
                            aria-hidden="true"
                          />
                        )}
                        {count}
                      </span>
                    </>
                  )}
                </button>
              );
            })}
          </nav>
        )}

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

        {/* Active Tab Content */}
        {overview && (
          <main>
            {activeTab === "overview" && (
              <OverviewTab
                overview={overview}
                inventory={inventory}
                traffic={traffic}
                diagnostics={diagnostics}
                diagnosticsRunning={diagnosticsRunning}
                diagnosticsError={diagnosticsError}
                includeExternalIp={includeExternalIp}
                locale={locale}
                onToggleIncludeExternalIp={setIncludeExternalIp}
                onRunDiagnostics={() => void handleRunDiagnostics()}
                onJumpToTraffic={() => setActiveTab("traffic")}
              />
            )}

            {activeTab === "traffic" && (
              <LiveTrafficTab
                snapshot={traffic}
                autoRefresh={autoRefreshTraffic}
                locale={locale}
                onToggleAutoRefresh={() =>
                  setAutoRefreshTraffic((prev) => !prev)
                }
              />
            )}

            {activeTab === "ports" && (
              <ListeningPortsTab ports={traffic?.listeningPorts ?? []} />
            )}

            {activeTab === "inventory" && (
              <DeepInventoryTab inventory={inventory} locale={locale} />
            )}
          </main>
        )}

        {/* Footer */}
        <footer className="flex flex-col items-start justify-between gap-2 border-t border-slate-800/80 pt-4 text-xs text-slate-500 sm:flex-row sm:items-center">
          <span>{t("app.offlineFirstNote")}</span>
          {overview && lastUpdatedMs > 0 && (
            <span className="font-mono tabular-nums text-slate-400">
              {t("app.lastUpdated", {
                time: formatTimestamp(lastUpdatedMs, locale),
              })}
            </span>
          )}
        </footer>
      </div>
    </div>
  );
}

export default App;
