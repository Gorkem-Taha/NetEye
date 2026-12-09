import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AppWindow,
  ArrowUpRight,
  Ban,
  Cpu,
  Globe,
  Layers,
  Lock,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import type {
  AppUsageGroup,
  ManagedFirewallRule,
  RiskLevel,
  RuleAction,
  RuleTargetType,
  ServiceAppAtlas,
  ServiceCategory,
  ServiceUsageGroup,
} from "../types/network";
import {
  explainKnownApp,
  explainServiceByKey,
  resolveLang,
} from "../utils/explainer";
import { truncateHash } from "../utils/format";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { CopyButton } from "./CopyButton";
import { InfoTip } from "./InfoTip";
import { RiskIcon } from "./RiskIcons";

export type PollIntervalSec = 0 | 3 | 5 | 10;
type AtlasViewMode = "by_service" | "by_app";
type RiskFilter = "all" | RiskLevel;
type CategoryFilter = "all" | ServiceCategory;
type AppKindFilter = "all" | "user" | "system" | "unrecognized";

interface ServicesAppsTabProps {
  atlas: ServiceAppAtlas | null;
  loading?: boolean;
  rules: ManagedFirewallRule[];
  actionBusy?: boolean;
  pollIntervalSec: PollIntervalSec;
  onChangePollInterval: (seconds: PollIntervalSec) => void;
  onQuickRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
  onInspectInTraffic?: (query: string) => void;
}

const RISK_PRIORITY: Record<RiskLevel, number> = {
  danger: 0,
  suspicious: 1,
  safe: 2,
};

const POLL_OPTIONS: PollIntervalSec[] = [0, 3, 5, 10];

const SERVICE_CATEGORIES: CategoryFilter[] = [
  "all",
  "web",
  "dns",
  "remote",
  "local_network",
  "vpn_privacy",
  "database",
  "mail",
  "system",
  "danger",
  "custom",
];

function getRiskBorderAccent(level: RiskLevel): string {
  switch (level) {
    case "danger":
      return "border-l-2 border-l-[#ef4444]";
    case "suspicious":
      return "border-l-2 border-l-[#eab308]";
    default:
      return "border-l-2 border-l-[#22c55e]";
  }
}

function getRiskBarFill(level: RiskLevel): string {
  switch (level) {
    case "danger":
      return "bg-rose-500/80";
    case "suspicious":
      return "bg-amber-400/75";
    default:
      return "bg-sky-400/70";
  }
}

export function ServicesAppsTab({
  atlas,
  loading = false,
  rules,
  actionBusy = false,
  pollIntervalSec,
  onChangePollInterval,
  onQuickRule,
  onInspectInTraffic,
}: ServicesAppsTabProps) {
  const { t, i18n } = useTranslation();
  const lang = resolveLang(i18n.language);

  const [viewMode, setViewMode] = useState<AtlasViewMode>("by_service");
  const [searchQuery, setSearchQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>("all");
  const [appKindFilter, setAppKindFilter] = useState<AppKindFilter>("all");
  const [selectedServiceId, setSelectedServiceId] = useState<string | null>(
    null,
  );
  const [selectedAppName, setSelectedAppName] = useState<string | null>(null);

  const services = useMemo(() => atlas?.services ?? [], [atlas]);
  const apps = useMemo(() => atlas?.apps ?? [], [atlas]);

  const activeRulesIndex = useMemo(() => {
    const map = new Map<string, RuleAction>();
    for (const rule of rules) {
      if (!rule.enabled) continue;
      map.set(
        `${rule.targetType}:${rule.targetValue.toLowerCase()}`,
        rule.action,
      );
    }
    return map;
  }, [rules]);

  const availableCategories = useMemo(() => {
    const present = new Set<ServiceCategory>(services.map((s) => s.category));
    return SERVICE_CATEGORIES.filter(
      (cat) => cat === "all" || present.has(cat),
    );
  }, [services]);

  const filteredServices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...services]
      .filter((svc) => {
        if (riskFilter !== "all" && svc.riskLevel !== riskFilter) return false;
        if (categoryFilter !== "all" && svc.category !== categoryFilter) {
          return false;
        }
        if (!q) return true;
        const fields = [
          svc.serviceName,
          svc.serviceKey,
          String(svc.port),
          svc.category,
          ...svc.protocols,
          ...svc.apps.map((a) => a.processName),
          ...svc.apps.flatMap((a) => a.remoteAddresses),
        ];
        return fields.some((f) => f.toLowerCase().includes(q));
      })
      .sort((a, b) => {
        const diff = RISK_PRIORITY[a.riskLevel] - RISK_PRIORITY[b.riskLevel];
        if (diff !== 0) return diff;
        if (b.totalConnections !== a.totalConnections) {
          return b.totalConnections - a.totalConnections;
        }
        return a.port - b.port;
      });
  }, [services, riskFilter, categoryFilter, searchQuery]);

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...apps]
      .filter((app) => {
        if (riskFilter !== "all" && app.riskLevel !== riskFilter) return false;
        if (appKindFilter === "user" && app.isSystemProcess) return false;
        if (appKindFilter === "system" && !app.isSystemProcess) return false;
        if (appKindFilter === "unrecognized" && app.knownAppKey !== null) {
          return false;
        }
        if (!q) return true;
        const known = explainKnownApp(app.knownAppKey ?? app.processName, lang);
        const fields = [
          app.processName,
          known.displayName,
          known.role,
          app.processPath ?? "",
          ...app.servicesUsed,
          ...app.remoteAddresses,
          ...app.pids.map(String),
        ];
        return fields.some((f) => f.toLowerCase().includes(q));
      })
      .sort((a, b) => {
        const diff = RISK_PRIORITY[a.riskLevel] - RISK_PRIORITY[b.riskLevel];
        if (diff !== 0) return diff;
        if (b.totalConnections !== a.totalConnections) {
          return b.totalConnections - a.totalConnections;
        }
        return a.processName.localeCompare(b.processName);
      });
  }, [apps, riskFilter, appKindFilter, searchQuery, lang]);

  const maxServiceConns = useMemo(
    () => Math.max(1, ...filteredServices.map((s) => s.totalConnections)),
    [filteredServices],
  );
  const maxAppConns = useMemo(
    () => Math.max(1, ...filteredApps.map((a) => a.totalConnections)),
    [filteredApps],
  );

  const activeService: ServiceUsageGroup | null = useMemo(() => {
    if (filteredServices.length === 0) return null;
    return (
      filteredServices.find((s) => s.id === selectedServiceId) ??
      filteredServices[0]
    );
  }, [filteredServices, selectedServiceId]);

  const activeApp: AppUsageGroup | null = useMemo(() => {
    if (filteredApps.length === 0) return null;
    return (
      filteredApps.find((a) => a.processName === selectedAppName) ??
      filteredApps[0]
    );
  }, [filteredApps, selectedAppName]);

  const flaggedCount = useMemo(
    () =>
      services.filter(
        (s) => s.riskLevel === "danger" || s.riskLevel === "suspicious",
      ).length,
    [services],
  );

  const hasActiveFilters =
    riskFilter !== "all" ||
    categoryFilter !== "all" ||
    appKindFilter !== "all" ||
    searchQuery.trim().length > 0;

  if (loading && !atlas) {
    return (
      <section
        data-testid="services-apps-tab"
        className="rounded-md border border-[#222938] bg-[#12161f] px-5 py-12 text-center text-xs text-slate-400"
      >
        {t("services.loading")}
      </section>
    );
  }

  return (
    <div data-testid="services-apps-tab" className="flex flex-col gap-4">
      {/* Compact Summary Strip */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <article className="density-card rounded-md border border-[#222938] bg-[#12161f] px-3.5 py-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("services.summary.totalServices")}
          </p>
          <p
            data-testid="atlas-total-services"
            className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100"
          >
            {atlas?.totalServices ?? services.length}
          </p>
        </article>

        <article className="density-card rounded-md border border-[#222938] bg-[#12161f] px-3.5 py-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("services.summary.totalApps")}
          </p>
          <p
            data-testid="atlas-total-apps"
            className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100"
          >
            {atlas?.totalApps ?? apps.length}
          </p>
        </article>

        <article className="density-card rounded-md border border-[#222938] bg-[#12161f] px-3.5 py-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("services.summary.totalConnections")}
          </p>
          <p
            data-testid="atlas-total-connections"
            className="mt-1 font-mono text-xl font-semibold tabular-nums text-sky-300"
          >
            {atlas?.totalConnections ?? 0}
          </p>
        </article>

        <article className="density-card rounded-md border border-[#222938] bg-[#12161f] px-3.5 py-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("services.summary.needsReview")}
          </p>
          <p
            className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
              flaggedCount > 0 ? "text-amber-300" : "text-emerald-400"
            }`}
          >
            {flaggedCount}
          </p>
        </article>
      </section>

      {/* Mode Switcher + Filters Toolbar */}
      <section className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-3.5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          {/* Mode Tabs: By Service vs By Application */}
          <div className="flex flex-wrap items-center gap-2">
            <div
              role="tablist"
              aria-label={t("services.modeLabel")}
              className="inline-flex rounded-md border border-[#222938] bg-[#0b0d11] p-0.5"
            >
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "by_service"}
                data-testid="atlas-mode-services"
                onClick={() => setViewMode("by_service")}
                className={`inline-flex cursor-pointer items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
                  viewMode === "by_service"
                    ? "bg-[#1c2230] text-slate-100 ring-1 ring-[#2d364a]"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Layers className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("services.modes.byService")}
                <span className="font-mono text-[10px] text-slate-400">
                  {services.length}
                </span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "by_app"}
                data-testid="atlas-mode-apps"
                onClick={() => setViewMode("by_app")}
                className={`inline-flex cursor-pointer items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
                  viewMode === "by_app"
                    ? "bg-[#1c2230] text-slate-100 ring-1 ring-[#2d364a]"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <AppWindow className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("services.modes.byApp")}
                <span className="font-mono text-[10px] text-slate-400">
                  {apps.length}
                </span>
              </button>
            </div>
            <InfoTip topic="serviceAtlas" />
          </div>

          {/* Search + Low-CPU Polling Selector */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 sm:w-64 sm:flex-none">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                type="search"
                data-testid="atlas-search-input"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
                placeholder={t("services.searchPlaceholder")}
                aria-label={t("services.searchPlaceholder")}
                className="w-full rounded-md border border-[#222938] bg-[#0b0d11] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
              />
            </div>

            <div
              role="group"
              aria-label={t("polling.label")}
              className="inline-flex items-center rounded-md border border-[#222938] bg-[#0b0d11] p-0.5 text-[11px]"
            >
              {POLL_OPTIONS.map((sec) => {
                const active = pollIntervalSec === sec;
                return (
                  <button
                    key={sec}
                    type="button"
                    aria-pressed={active}
                    data-testid={`atlas-poll-${sec}`}
                    onClick={() => onChangePollInterval(sec)}
                    className={`cursor-pointer rounded px-2 py-1 font-mono font-medium transition ${
                      active
                        ? "bg-[#1c2230] text-sky-300"
                        : "text-slate-500 hover:text-slate-200"
                    }`}
                  >
                    {sec === 0 ? t("polling.paused") : `${sec}s`}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Filter Pills Row */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#222938] pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "danger", "suspicious", "safe"] as RiskFilter[]).map(
              (level) => {
                const active = riskFilter === level;
                return (
                  <button
                    key={level}
                    type="button"
                    aria-pressed={active}
                    data-testid={`atlas-risk-${level}`}
                    onClick={() => setRiskFilter(level)}
                    className={`cursor-pointer rounded border px-2 py-0.5 text-[11px] font-medium transition ${
                      active
                        ? level === "all"
                          ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                          : RISK_STYLES[level].pillActive
                        : "border-[#222938] bg-[#0b0d11] text-slate-400 hover:bg-[#1c2230] hover:text-slate-200"
                    }`}
                  >
                    {level === "all"
                      ? t("traffic.filters.all")
                      : t(`risk.levels.${level}.label`)}
                  </button>
                );
              },
            )}

            <span className="mx-1 h-3.5 w-px bg-[#222938]" aria-hidden="true" />

            {viewMode === "by_service"
              ? availableCategories.map((cat) => {
                  const active = categoryFilter === cat;
                  return (
                    <button
                      key={cat}
                      type="button"
                      aria-pressed={active}
                      data-testid={`atlas-cat-${cat}`}
                      onClick={() => setCategoryFilter(cat)}
                      className={`cursor-pointer rounded border px-2 py-0.5 text-[11px] font-medium transition ${
                        active
                          ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                          : "border-[#222938] bg-[#0b0d11] text-slate-400 hover:bg-[#1c2230] hover:text-slate-200"
                      }`}
                    >
                      {t(`services.categories.${cat}`)}
                    </button>
                  );
                })
              : (["all", "user", "system", "unrecognized"] as AppKindFilter[]).map(
                  (kind) => {
                    const active = appKindFilter === kind;
                    return (
                      <button
                        key={kind}
                        type="button"
                        aria-pressed={active}
                        data-testid={`atlas-appkind-${kind}`}
                        onClick={() => setAppKindFilter(kind)}
                        className={`cursor-pointer rounded border px-2 py-0.5 text-[11px] font-medium transition ${
                          active
                            ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                            : "border-[#222938] bg-[#0b0d11] text-slate-400 hover:bg-[#1c2230] hover:text-slate-200"
                        }`}
                      >
                        {t(`services.appKinds.${kind}`)}
                      </button>
                    );
                  },
                )}
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={() => {
                setRiskFilter("all");
                setCategoryFilter("all");
                setAppKindFilter("all");
                setSearchQuery("");
              }}
              className="cursor-pointer text-[11px] font-medium text-sky-400 hover:text-sky-300"
            >
              {t("actions.clearFilters")}
            </button>
          )}
        </div>
      </section>

      {/* Master-Detail Atlas Split View */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_390px]">
        {/* Left List */}
        <section className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
          {viewMode === "by_service" ? (
            filteredServices.length === 0 ? (
              <div className="px-5 py-12 text-center text-xs text-slate-400">
                {t("services.emptyServices")}
              </div>
            ) : (
              <div
                data-testid="atlas-services-list"
                className="divide-y divide-[#222938]"
              >
                {filteredServices.map((svc) => {
                  const selected = activeService?.id === svc.id;
                  const style = RISK_STYLES[svc.riskLevel];
                  const sharePercent = Math.max(
                    5,
                    Math.round((svc.totalConnections / maxServiceConns) * 100),
                  );
                  return (
                    <button
                      key={svc.id}
                      type="button"
                      data-testid={`atlas-service-row-${svc.id}`}
                      onClick={() => setSelectedServiceId(svc.id)}
                      className={`density-row flex w-full cursor-pointer flex-col gap-2 px-4 py-3 text-left transition ${getRiskBorderAccent(
                        svc.riskLevel,
                      )} ${selected ? "bg-[#1c2230]" : "hover:bg-[#171c26]"}`}
                    >
                      <div className="flex w-full items-center justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-slate-100">
                              {svc.serviceName}
                            </span>
                            <span className="rounded border border-[#222938] bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[11px] text-sky-300">
                              :{svc.port}
                            </span>
                            <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                              {svc.protocols.join(" / ")}
                            </span>
                            {svc.isEncrypted ? (
                              <Lock
                                className="h-3 w-3 text-[#22c55e]"
                                aria-label={t("traffic.encrypted")}
                              />
                            ) : (
                              <Unlock
                                className="h-3 w-3 text-[#eab308]"
                                aria-label={t("traffic.cleartext")}
                              />
                            )}
                          </div>
                          <p className="mt-1 truncate text-xs text-slate-400">
                            {svc.apps.map((a) => a.processName).join(", ")}
                          </p>
                        </div>

                        <div className="flex shrink-0 items-center gap-2.5">
                          <div className="text-right font-mono text-[11px] tabular-nums">
                            <div className="font-semibold text-slate-200">
                              {t("services.appsCount", {
                                count: svc.apps.length,
                              })}
                            </div>
                            <div className="text-slate-500">
                              {t("services.connCount", {
                                count: svc.totalConnections,
                              })}
                            </div>
                          </div>
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${style.chip}`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${style.dot}`}
                              aria-hidden="true"
                            />
                            {t(`risk.levels.${svc.riskLevel}.label`)}
                          </span>
                        </div>
                      </div>

                      {/* Relative Activity Share Bar */}
                      <div className="h-1 w-full overflow-hidden rounded-full bg-[#0b0d11]">
                        <div
                          className={`h-full rounded-full transition-all ${getRiskBarFill(svc.riskLevel)}`}
                          style={{ width: `${sharePercent}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            )
          ) : filteredApps.length === 0 ? (
            <div className="px-5 py-12 text-center text-xs text-slate-400">
              {t("services.emptyApps")}
            </div>
          ) : (
            <div
              data-testid="atlas-apps-list"
              className="divide-y divide-[#222938]"
            >
              {filteredApps.map((app) => {
                const selected = activeApp?.processName === app.processName;
                const style = RISK_STYLES[app.riskLevel];
                const known = explainKnownApp(
                  app.knownAppKey ?? app.processName,
                  lang,
                );
                const appRule = activeRulesIndex.get(
                  `app:${app.processName.toLowerCase()}`,
                );
                const blocked = app.isBlockedByRule || appRule === "block";
                const sharePercent = Math.max(
                  5,
                  Math.round((app.totalConnections / maxAppConns) * 100),
                );

                return (
                  <button
                    key={app.processName}
                    type="button"
                    data-testid={`atlas-app-row-${app.processName}`}
                    onClick={() => setSelectedAppName(app.processName)}
                    className={`density-row flex w-full cursor-pointer flex-col gap-2 px-4 py-3 text-left transition ${getRiskBorderAccent(
                      app.riskLevel,
                    )} ${selected ? "bg-[#1c2230]" : "hover:bg-[#171c26]"}`}
                  >
                    <div className="flex w-full items-center justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-semibold text-slate-100">
                            {app.processName}
                          </span>
                          <span className="text-xs text-slate-400">
                            {known.role}
                          </span>
                          {app.isSystemProcess && (
                            <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                              {t("services.badges.system")}
                            </span>
                          )}
                          {!known.recognized && (
                            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                              {t("services.badges.unrecognized")}
                            </span>
                          )}
                          {blocked && (
                            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-200">
                              {t("traffic.quickActions.appBlocked")}
                            </span>
                          )}
                        </div>
                        <p className="mt-1 truncate font-mono text-[11px] text-slate-400">
                          {app.servicesUsed.join(" · ")}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-2.5">
                        <div className="text-right font-mono text-[11px] tabular-nums">
                          <div className="font-semibold text-slate-200">
                            {t("services.connCount", {
                              count: app.totalConnections,
                            })}
                          </div>
                          <div className="text-slate-500">
                            {t("services.servicesCount", {
                              count: app.servicesUsed.length,
                            })}
                          </div>
                        </div>
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${style.chip}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${style.dot}`}
                            aria-hidden="true"
                          />
                          {t(`risk.levels.${app.riskLevel}.label`)}
                        </span>
                      </div>
                    </div>

                    {/* Relative Activity Share Bar */}
                    <div className="h-1 w-full overflow-hidden rounded-full bg-[#0b0d11]">
                      <div
                        className={`h-full rounded-full transition-all ${getRiskBarFill(app.riskLevel)}`}
                        style={{ width: `${sharePercent}%` }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        {/* Right Detail Inspector (Scrollable Sticky) */}
        <aside
          data-testid="atlas-detail-inspector"
          className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4 lg:sticky lg:top-16 lg:max-h-[calc(100vh-5.5rem)] lg:self-start lg:overflow-y-auto"
        >
          {viewMode === "by_service" && activeService ? (
            (() => {
              const info = explainServiceByKey(
                activeService.serviceKey,
                activeService.port,
                lang,
              );
              const style = RISK_STYLES[activeService.riskLevel];
              const portBlocked =
                activeRulesIndex.get(`port:${activeService.port}`) === "block";

              return (
                <>
                  <div className="flex items-start justify-between gap-2 border-b border-[#222938] pb-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-slate-100">
                          {activeService.serviceName}
                        </h3>
                        <span className="rounded border border-[#222938] bg-[#0b0d11] px-1.5 py-0.5 font-mono text-xs text-sky-300">
                          :{activeService.port}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span className="font-mono uppercase">
                          {activeService.protocols.join(" / ")}
                        </span>
                        <span>·</span>
                        <span>
                          {t(`services.categories.${activeService.category}`)}
                        </span>
                        <span>·</span>
                        <span
                          className={
                            activeService.isEncrypted
                              ? "text-[#22c55e]"
                              : "text-[#eab308]"
                          }
                        >
                          {activeService.isEncrypted
                            ? t("traffic.encrypted")
                            : t("traffic.cleartext")}
                        </span>
                      </div>
                    </div>

                    {portBlocked ? (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200">
                        <ShieldBan className="h-3 w-3" aria-hidden="true" />
                        {t("ports.quickActions.portBlocked")}
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={actionBusy}
                        data-testid={`atlas-block-port-${activeService.port}`}
                        onClick={() =>
                          onQuickRule(
                            "port",
                            String(activeService.port),
                            "block",
                            `Blocked ${activeService.serviceName} (port ${activeService.port})`,
                          )
                        }
                        className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <ShieldBan className="h-3 w-3" aria-hidden="true" />
                        {t("ports.quickActions.blockPort")}
                      </button>
                    )}
                  </div>

                  {/* Plain-Language "What is this service?" */}
                  <div className="rounded-md border border-[#222938] bg-[#171c26] p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-sky-400">
                      {t("services.inspector.whatIsService")}
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-200">
                      {info.plainSummary}
                    </p>
                  </div>

                  {/* "Is it safe?" */}
                  <div className="rounded-md border border-[#222938] bg-[#0b0d11] p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        {t("services.inspector.isItSafe")}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${style.chip}`}
                      >
                        <RiskIcon
                          level={activeService.riskLevel}
                          className="h-3 w-3"
                        />
                        {t(`risk.levels.${activeService.riskLevel}.label`)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                      {info.safetyNote}
                    </p>
                    {activeService.riskReasons.length > 0 && (
                      <ul className="mt-2 space-y-1 border-t border-[#222938] pt-2">
                        {activeService.riskReasons.map((reason) => (
                          <li
                            key={reason}
                            className="flex items-start gap-1.5 text-[11px] text-slate-400"
                          >
                            <span
                              className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${style.dot}`}
                              aria-hidden="true"
                            />
                            <span>{translateRiskReason(t, reason)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  {/* Apps Using This Service */}
                  <div>
                    <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      {t("services.inspector.appsUsingService", {
                        count: activeService.apps.length,
                      })}
                    </p>
                    <div className="flex flex-col gap-2">
                      {activeService.apps.map((consumer) => {
                        const known = explainKnownApp(
                          consumer.knownAppKey ?? consumer.processName,
                          lang,
                        );
                        const appRule = activeRulesIndex.get(
                          `app:${consumer.processName.toLowerCase()}`,
                        );
                        const blocked =
                          consumer.isBlockedByRule || appRule === "block";

                        return (
                          <div
                            key={consumer.processName}
                            data-testid={`atlas-consumer-${consumer.processName}`}
                            className="rounded-md border border-[#222938] bg-[#171c26] p-2.5"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {onInspectInTraffic ? (
                                    <button
                                      type="button"
                                      data-testid={`atlas-jump-app-${consumer.processName}`}
                                      onClick={() =>
                                        onInspectInTraffic(consumer.processName)
                                      }
                                      title={t("contextMenu.inspectInTraffic")}
                                      className="inline-flex cursor-pointer items-center gap-1 font-mono text-xs font-semibold text-sky-300 hover:text-sky-200 hover:underline"
                                    >
                                      {consumer.processName}
                                      <ArrowUpRight
                                        className="h-3 w-3 opacity-75"
                                        aria-hidden="true"
                                      />
                                    </button>
                                  ) : (
                                    <span className="font-mono text-xs font-semibold text-slate-100">
                                      {consumer.processName}
                                    </span>
                                  )}
                                  {consumer.pids.length > 0 && (
                                    <span className="rounded bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                      PID {consumer.pids.join(", ")}
                                    </span>
                                  )}
                                </div>
                                <p className="mt-0.5 text-[11px] text-slate-400">
                                  {known.role} ·{" "}
                                  {t("services.connCount", {
                                    count: consumer.connectionCount,
                                  })}
                                </p>
                              </div>

                              {blocked ? (
                                <span className="inline-flex shrink-0 items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                                  <ShieldBan className="h-3 w-3" aria-hidden="true" />
                                  {t("traffic.quickActions.appBlocked")}
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  data-testid={`atlas-cut-app-${consumer.processName}`}
                                  onClick={() =>
                                    onQuickRule(
                                      "app",
                                      consumer.processName,
                                      "block",
                                      `Blocked from ${activeService.serviceName} atlas`,
                                    )
                                  }
                                  className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  <ShieldBan className="h-3 w-3" aria-hidden="true" />
                                  {t("traffic.quickActions.cutApp")}
                                </button>
                              )}
                            </div>

                            {consumer.remoteAddresses.length > 0 && (
                              <div className="mt-2 flex flex-wrap gap-1">
                                {consumer.remoteAddresses
                                  .slice(0, 4)
                                  .map((ip) => {
                                    const ipBlocked =
                                      activeRulesIndex.get(`ip:${ip.toLowerCase()}`) ===
                                      "block";
                                    return (
                                      <span
                                        key={ip}
                                        className="inline-flex items-center gap-0.5 rounded border border-[#222938] bg-[#0b0d11] pl-1.5 pr-0.5 py-0.5 font-mono text-[10px] text-slate-300"
                                      >
                                        <button
                                          type="button"
                                          data-testid={`atlas-jump-ip-${ip}`}
                                          onClick={() => onInspectInTraffic?.(ip)}
                                          title={t("contextMenu.inspectInTraffic")}
                                          className="cursor-pointer hover:text-sky-300"
                                        >
                                          {ip}
                                        </button>
                                        <CopyButton value={ip} label={ip} />
                                        {!ipBlocked && (
                                          <button
                                            type="button"
                                            disabled={actionBusy}
                                            title={`${t("traffic.quickActions.blockIp")} (${ip})`}
                                            aria-label={`${t("traffic.quickActions.blockIp")} ${ip}`}
                                            onClick={() =>
                                              onQuickRule("ip", ip, "block", null)
                                            }
                                            className="cursor-pointer rounded p-0.5 text-slate-500 hover:bg-rose-500/20 hover:text-rose-300"
                                          >
                                            <Ban className="h-2.5 w-2.5" aria-hidden="true" />
                                          </button>
                                        )}
                                      </span>
                                    );
                                  })}
                                {consumer.remoteAddresses.length > 4 && (
                                  <span className="px-1 font-mono text-[10px] text-slate-500">
                                    +{consumer.remoteAddresses.length - 4}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </>
              );
            })()
          ) : viewMode === "by_app" && activeApp ? (
            (() => {
              const known = explainKnownApp(
                activeApp.knownAppKey ?? activeApp.processName,
                lang,
              );
              const style = RISK_STYLES[activeApp.riskLevel];
              const appRule = activeRulesIndex.get(
                `app:${activeApp.processName.toLowerCase()}`,
              );
              const blocked = activeApp.isBlockedByRule || appRule === "block";

              return (
                <>
                  <div className="flex items-start justify-between gap-2 border-b border-[#222938] pb-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        {onInspectInTraffic ? (
                          <button
                            type="button"
                            onClick={() =>
                              onInspectInTraffic(activeApp.processName)
                            }
                            title={t("contextMenu.inspectInTraffic")}
                            className="inline-flex cursor-pointer items-center gap-1 font-mono text-sm font-semibold text-sky-300 hover:text-sky-200 hover:underline"
                          >
                            {activeApp.processName}
                            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        ) : (
                          <h3 className="font-mono text-sm font-semibold text-slate-100">
                            {activeApp.processName}
                          </h3>
                        )}
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold ${style.chip}`}
                        >
                          {t(`risk.levels.${activeApp.riskLevel}.label`)}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-slate-400">
                        {known.displayName} · {known.role}
                      </p>
                    </div>

                    {blocked ? (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200">
                        <ShieldBan className="h-3 w-3" aria-hidden="true" />
                        {t("traffic.quickActions.appBlocked")}
                      </span>
                    ) : appRule === "allow" ? (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-1 text-[11px] font-semibold text-emerald-200">
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        {t("traffic.quickActions.appAllowed")}
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={actionBusy}
                        data-testid={`atlas-app-cut-${activeApp.processName}`}
                        onClick={() =>
                          onQuickRule(
                            "app",
                            activeApp.processName,
                            "block",
                            "Blocked via Apps & Services Atlas",
                          )
                        }
                        className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <ShieldBan className="h-3 w-3" aria-hidden="true" />
                        {t("services.inspector.cutAppInternet")}
                      </button>
                    )}
                  </div>

                  {/* Plain-Language "What is this app?" */}
                  <div
                    className={`rounded-md border p-3 ${
                      known.recognized
                        ? "border-[#222938] bg-[#171c26]"
                        : "border-amber-500/40 bg-amber-950/20"
                    }`}
                  >
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-sky-400">
                      {!known.recognized && (
                        <ShieldAlert
                          className="h-3.5 w-3.5 text-amber-400"
                          aria-hidden="true"
                        />
                      )}
                      {t("services.inspector.whatIsApp")}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-200">
                      {known.plainSummary}
                    </p>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                      {known.typicalBehavior}
                    </p>
                  </div>

                  {/* Services Used by This App */}
                  <div>
                    <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      {t("services.inspector.servicesUsed")}
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {activeApp.servicesUsed.map((svcLabel) => (
                        <span
                          key={svcLabel}
                          className="inline-flex items-center gap-1 rounded border border-[#222938] bg-[#171c26] px-2 py-1 font-mono text-[11px] text-sky-300"
                        >
                          <Globe className="h-3 w-3" aria-hidden="true" />
                          {svcLabel}
                        </span>
                      ))}
                    </div>
                    {activeApp.listeningPorts.length > 0 && (
                      <p className="mt-2 font-mono text-[11px] text-amber-300">
                        {t("services.inspector.listeningPorts")}:{" "}
                        {activeApp.listeningPorts.map((p) => `:${p}`).join(", ")}
                      </p>
                    )}
                  </div>

                  {/* Remote Endpoints (Clickable to filter Live Traffic + Copy + Block) */}
                  {activeApp.remoteAddresses.length > 0 && (
                    <div>
                      <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        {t("services.inspector.remoteEndpoints")}
                      </p>
                      <div className="flex flex-wrap gap-1.5">
                        {activeApp.remoteAddresses.map((ip) => {
                          const ipBlocked =
                            activeRulesIndex.get(`ip:${ip.toLowerCase()}`) ===
                            "block";
                          return (
                            <span
                              key={ip}
                              className="inline-flex items-center gap-1 rounded border border-[#222938] bg-[#0b0d11] pl-2 pr-1 py-0.5 font-mono text-[11px] text-slate-300"
                            >
                              <button
                                type="button"
                                onClick={() => onInspectInTraffic?.(ip)}
                                title={t("contextMenu.inspectInTraffic")}
                                className="cursor-pointer hover:text-sky-300"
                              >
                                {ip}
                              </button>
                              <CopyButton value={ip} label={ip} />
                              {!ipBlocked && (
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  title={`${t("traffic.quickActions.blockIp")} (${ip})`}
                                  aria-label={`${t("traffic.quickActions.blockIp")} ${ip}`}
                                  onClick={() =>
                                    onQuickRule("ip", ip, "block", null)
                                  }
                                  className="cursor-pointer rounded p-0.5 text-slate-500 hover:bg-rose-500/20 hover:text-rose-300"
                                >
                                  <Ban className="h-3 w-3" aria-hidden="true" />
                                </button>
                              )}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {/* Binary Identity with Copy Buttons */}
                  <div className="rounded-md border border-[#222938] bg-[#0b0d11] p-3 font-mono text-[11px]">
                    <div className="mb-1.5 flex items-center gap-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      <Cpu className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                      {t("services.inspector.binaryIdentity")}
                      <InfoTip topic="sha256" align="right" />
                    </div>
                    <div className="space-y-1.5 text-slate-300">
                      <div>
                        <span className="text-slate-500">PID: </span>
                        {activeApp.pids.length > 0
                          ? activeApp.pids.join(", ")
                          : "—"}
                      </div>
                      <div className="flex items-start justify-between gap-2">
                        <span className="break-all">
                          <span className="text-slate-500">
                            {t("traffic.pathLabel")}:{" "}
                          </span>
                          {activeApp.processPath ?? "—"}
                        </span>
                        {activeApp.processPath && (
                          <CopyButton
                            value={activeApp.processPath}
                            label={t("traffic.pathLabel")}
                          />
                        )}
                      </div>
                      <div
                        className="flex items-start justify-between gap-2"
                        title={activeApp.processSha256 ?? undefined}
                      >
                        <span className="break-all">
                          <span className="text-slate-500">SHA-256: </span>
                          <span className="text-sky-300">
                            {truncateHash(activeApp.processSha256, 20)}
                          </span>
                        </span>
                        {activeApp.processSha256 && (
                          <CopyButton
                            value={activeApp.processSha256}
                            label="SHA-256"
                          />
                        )}
                      </div>
                    </div>
                  </div>
                </>
              );
            })()
          ) : (
            <p className="py-8 text-center text-xs text-slate-500">
              {t("services.inspector.selectHint")}
            </p>
          )}
        </aside>
      </div>
    </div>
  );
}
