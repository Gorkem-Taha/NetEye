import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Ban,
  BellRing,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  Lock,
  Pause,
  Play,
  Radar,
  Search,
  ShieldBan,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import type {
  LiveConnection,
  LiveTrafficSnapshot,
  ManagedFirewallRule,
  RiskLevel,
  RuleAction,
  RuleTargetType,
} from "../types/network";
import { formatNumber, truncateHash } from "../utils/format";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { RiskIcon } from "./RiskIcons";

type RiskFilter = "all" | RiskLevel;
type DirectionFilter = "all" | "outbound" | "inbound";

interface LiveTrafficTabProps {
  snapshot: LiveTrafficSnapshot | null;
  rules: ManagedFirewallRule[];
  autoRefresh: boolean;
  actionBusy?: boolean;
  locale: string;
  onToggleAutoRefresh: () => void;
  onQuickRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
}

function isLoopbackAddress(address: string): boolean {
  const normalized = address.trim().toLowerCase();
  return (
    normalized === "::1" ||
    normalized === "localhost" ||
    normalized === "0.0.0.0" ||
    normalized === "::" ||
    normalized.startsWith("127.")
  );
}

const RISK_PRIORITY: Record<RiskLevel, number> = {
  danger: 0,
  suspicious: 1,
  safe: 2,
};

function matchesQuery(conn: LiveConnection, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  const haystacks = [
    conn.processName ?? "",
    conn.processPath ?? "",
    conn.pid !== null ? String(conn.pid) : "",
    conn.localAddress,
    String(conn.localPort),
    conn.remoteAddress,
    String(conn.remotePort),
    conn.remoteHost ?? "",
    conn.protocol,
    conn.state,
    conn.threatCategory ?? "",
  ];
  return haystacks.some((item) => item.toLowerCase().includes(normalizedQuery));
}

export function LiveTrafficTab({
  snapshot,
  rules,
  autoRefresh,
  actionBusy = false,
  locale,
  onToggleAutoRefresh,
  onQuickRule,
}: LiveTrafficTabProps) {
  const { t } = useTranslation();
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [directionFilter, setDirectionFilter] =
    useState<DirectionFilter>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const connections = useMemo(() => snapshot?.connections ?? [], [snapshot]);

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

  const filteredConnections = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return connections
      .filter((conn) => {
        if (riskFilter !== "all" && conn.riskLevel !== riskFilter) {
          return false;
        }
        if (directionFilter !== "all" && conn.direction !== directionFilter) {
          return false;
        }
        return matchesQuery(conn, query);
      })
      .sort((a, b) => {
        const diff = RISK_PRIORITY[a.riskLevel] - RISK_PRIORITY[b.riskLevel];
        if (diff !== 0) return diff;
        return (a.processName ?? "").localeCompare(b.processName ?? "");
      });
  }, [connections, riskFilter, directionFilter, searchQuery]);

  const riskFilterPills: {
    value: RiskFilter;
    label: string;
    count: number;
    activeClass: string;
  }[] = [
    {
      value: "all",
      label: t("traffic.filters.all"),
      count: connections.length,
      activeClass: "border-cyan-500/50 bg-cyan-500/20 text-cyan-200",
    },
    {
      value: "danger",
      label: t("traffic.filters.danger"),
      count: snapshot?.summary.dangerCount ?? 0,
      activeClass: RISK_STYLES.danger.pillActive,
    },
    {
      value: "suspicious",
      label: t("traffic.filters.suspicious"),
      count: snapshot?.summary.suspiciousCount ?? 0,
      activeClass: RISK_STYLES.suspicious.pillActive,
    },
    {
      value: "safe",
      label: t("traffic.filters.safe"),
      count: snapshot?.summary.safeCount ?? 0,
      activeClass: RISK_STYLES.safe.pillActive,
    },
  ];

  const directionPills: { value: DirectionFilter; label: string }[] = [
    { value: "all", label: t("traffic.filters.allDirections") },
    { value: "outbound", label: t("traffic.filters.outbound") },
    { value: "inbound", label: t("traffic.filters.inbound") },
  ];

  const hasActiveFilters =
    riskFilter !== "all" ||
    directionFilter !== "all" ||
    searchQuery.trim().length > 0;

  return (
    <div className="flex flex-col gap-5">
      {/* Controls Bar */}
      <section className="flex flex-col gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4 sm:p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-2.5">
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/10 p-2 text-cyan-400">
              <Radar className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                {t("traffic.title")}
              </h2>
              <p className="text-xs text-slate-400">{t("traffic.subtitle")}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Offline Threat DB Counter Badge */}
            <span
              data-testid="threat-db-badge"
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-950/80 px-3 py-1.5 font-mono text-xs text-slate-300"
            >
              <Database className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              {t("traffic.threatDbBadge", {
                count: formatNumber(snapshot?.threatDbEntries ?? 0, locale),
              })}
            </span>

            {/* Auto-refresh Toggle */}
            <button
              type="button"
              onClick={onToggleAutoRefresh}
              aria-pressed={autoRefresh}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                autoRefresh
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
                  : "border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-600"
              }`}
            >
              {autoRefresh ? (
                <Pause className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {autoRefresh
                ? t("actions.autoRefreshOn")
                : t("actions.autoRefreshOff")}
            </button>
          </div>
        </div>

        {/* Filter Row */}
        <div className="flex flex-col gap-3 border-t border-slate-800/80 pt-3.5 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            {/* Risk Filter Pills */}
            <div
              role="group"
              aria-label={t("risk.label")}
              className="flex flex-wrap items-center gap-1.5"
            >
              {riskFilterPills.map((pill) => {
                const active = riskFilter === pill.value;
                return (
                  <button
                    key={pill.value}
                    type="button"
                    onClick={() => setRiskFilter(pill.value)}
                    aria-pressed={active}
                    className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${
                      active
                        ? pill.activeClass
                        : "border-slate-700/90 bg-slate-950/70 text-slate-300 hover:border-slate-600 hover:text-white"
                    }`}
                  >
                    <span>{pill.label}</span>{" "}
                    <span className="font-mono text-[11px] opacity-80">
                      {pill.count}
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Direction Filter */}
            <div
              role="group"
              aria-label={t("traffic.columns.direction")}
              className="inline-flex items-center rounded-lg border border-slate-700/90 bg-slate-950/80 p-0.5"
            >
              {directionPills.map((pill) => {
                const active = directionFilter === pill.value;
                return (
                  <button
                    key={pill.value}
                    type="button"
                    onClick={() => setDirectionFilter(pill.value)}
                    aria-pressed={active}
                    className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                      active
                        ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {pill.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Search Input */}
          <div className="relative w-full xl:w-80">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder={t("traffic.searchPlaceholder")}
              aria-label={t("traffic.searchLabel")}
              className="w-full rounded-lg border border-slate-700 bg-slate-950/90 py-1.5 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>
            {t("traffic.showingCount", {
              visible: filteredConnections.length,
              total: connections.length,
            })}
          </span>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={() => {
                setRiskFilter("all");
                setDirectionFilter("all");
                setSearchQuery("");
              }}
              className="cursor-pointer font-medium text-cyan-300 hover:text-cyan-200"
            >
              {t("actions.clearFilters")}
            </button>
          )}
        </div>
      </section>

      {/* Connections Table */}
      <section className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75">
        {filteredConnections.length === 0 ? (
          <div className="px-5 py-12 text-center text-sm text-slate-400">
            {connections.length === 0
              ? t("traffic.noConnections")
              : t("traffic.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="live-traffic-table"
              className="w-full min-w-[1080px] border-collapse text-left text-sm"
            >
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-950/60 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">{t("traffic.columns.risk")}</th>
                  <th className="px-4 py-3">{t("traffic.columns.direction")}</th>
                  <th className="px-4 py-3">{t("traffic.columns.process")}</th>
                  <th className="px-4 py-3">
                    {t("traffic.columns.protocolState")}
                  </th>
                  <th className="px-4 py-3">{t("traffic.columns.endpoints")}</th>
                  <th className="px-4 py-3">{t("traffic.columns.reasons")}</th>
                  <th className="px-4 py-3 text-right">
                    {t("traffic.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredConnections.map((conn) => {
                  const style = RISK_STYLES[conn.riskLevel];
                  const isExpanded = expandedId === conn.id;
                  const hasIdentityDetails = Boolean(
                    conn.processPath || conn.processSha256 || conn.threatCategory,
                  );

                  return (
                    <tr
                      key={conn.id}
                      data-risk={conn.riskLevel}
                      className={`transition ${style.rowAccent}`}
                    >
                      {/* Risk Pill */}
                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-col items-start gap-1.5">
                          <span
                            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${style.chip}`}
                          >
                            <RiskIcon
                              level={conn.riskLevel}
                              className="h-3.5 w-3.5"
                            />
                            {t(`risk.levels.${conn.riskLevel}.label`)}
                          </span>
                          {conn.promptRecommended && (
                            <span
                              data-testid="prompt-trigger-badge"
                              className="inline-flex items-center gap-1 rounded-md border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-rose-200"
                            >
                              <BellRing className="h-3 w-3" aria-hidden="true" />
                              {t("traffic.promptTrigger")}
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Direction */}
                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${
                            conn.direction === "outbound"
                              ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                              : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                          }`}
                        >
                          {conn.direction === "outbound" ? (
                            <ArrowUpRight
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                          ) : (
                            <ArrowDownLeft
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                          )}
                          {t(`traffic.directions.${conn.direction}`)}
                        </span>
                      </td>

                      {/* Process & Identity */}
                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-col gap-1">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-white">
                              {conn.processName ?? t("traffic.unknownProcess")}
                            </span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                              {conn.pid !== null
                                ? t("traffic.pidLabel", { pid: conn.pid })
                                : t("traffic.noPid")}
                            </span>
                          </div>

                          {conn.processSha256 && (
                            <span
                              title={conn.processSha256}
                              className="font-mono text-[11px] text-slate-400"
                            >
                              {t("traffic.sha256Label")}:{" "}
                              <span className="text-cyan-300/90">
                                {truncateHash(conn.processSha256)}
                              </span>
                            </span>
                          )}

                          {hasIdentityDetails && (
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedId(isExpanded ? null : conn.id)
                              }
                              className="inline-flex w-fit cursor-pointer items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                            >
                              {isExpanded ? (
                                <>
                                  <ChevronUp className="h-3 w-3" aria-hidden="true" />
                                  {t("actions.hideDetails")}
                                </>
                              ) : (
                                <>
                                  <ChevronDown className="h-3 w-3" aria-hidden="true" />
                                  {t("actions.showDetails")}
                                </>
                              )}
                            </button>
                          )}

                          {isExpanded && (
                            <div className="mt-1 flex flex-col gap-1 rounded-lg border border-slate-800 bg-slate-950/80 p-2 font-mono text-[11px] text-slate-300">
                              {conn.processPath && (
                                <div className="break-all">
                                  <span className="text-slate-500">
                                    {t("traffic.pathLabel")}:{" "}
                                  </span>
                                  {conn.processPath}
                                </div>
                              )}
                              {conn.processSha256 && (
                                <div className="break-all">
                                  <span className="text-slate-500">
                                    {t("traffic.sha256Label")}:{" "}
                                  </span>
                                  {conn.processSha256}
                                </div>
                              )}
                              {conn.threatCategory && (
                                <div>
                                  <span className="text-slate-500">
                                    {t("traffic.threatCategoryLabel")}:{" "}
                                  </span>
                                  <span className="text-rose-300">
                                    {conn.threatCategory}
                                  </span>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </td>

                      {/* Protocol & State */}
                      <td className="px-4 py-3.5 align-top font-mono text-xs">
                        <div className="flex flex-col gap-1">
                          <div className="flex items-center gap-1.5">
                            <span className="rounded border border-slate-700 bg-slate-950/80 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-cyan-200">
                              {conn.protocol}
                            </span>
                            {conn.isEncryptedPort ? (
                              <span
                                title={t("traffic.encrypted")}
                                className="text-emerald-400"
                              >
                                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                              </span>
                            ) : (
                              <span
                                title={t("traffic.cleartext")}
                                className="text-amber-400"
                              >
                                <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                              </span>
                            )}
                          </div>
                          <span className="text-[11px] text-slate-400">
                            {conn.state}
                          </span>
                        </div>
                      </td>

                      {/* Local -> Remote Endpoints */}
                      <td className="px-4 py-3.5 align-top font-mono text-xs">
                        <div className="flex flex-col gap-0.5">
                          <span className="text-slate-400">
                            {conn.localAddress}:{conn.localPort}
                          </span>
                          <span className="font-semibold text-white">
                            → {conn.remoteAddress}:{conn.remotePort}
                          </span>
                          {conn.remoteHost && (
                            <span className="text-[11px] text-cyan-300">
                              {conn.remoteHost}
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Risk Reasons */}
                      <td className="px-4 py-3.5 align-top">
                        <ul className="flex flex-col gap-1">
                          {conn.riskReasons.map((reason) => (
                            <li
                              key={reason}
                              className="flex items-start gap-1.5 text-xs text-slate-200"
                            >
                              <span
                                className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${style.dot}`}
                                aria-hidden="true"
                              />
                              <span>{translateRiskReason(t, reason)}</span>
                            </li>
                          ))}
                        </ul>
                      </td>

                      {/* One-Click Firewall Actions */}
                      <td className="px-4 py-3.5 text-right align-top">
                        {(() => {
                          const appRule = conn.processName
                            ? activeRulesIndex.get(
                                `app:${conn.processName.toLowerCase()}`,
                              )
                            : undefined;
                          const ipRule = activeRulesIndex.get(
                            `ip:${conn.remoteAddress.toLowerCase()}`,
                          );
                          const remoteIsLoopback = isLoopbackAddress(
                            conn.remoteAddress,
                          );

                          return (
                            <div className="flex flex-wrap justify-end gap-1.5">
                              {conn.processName &&
                                (appRule === "block" ? (
                                  <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200">
                                    <ShieldBan
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.appBlocked")}
                                  </span>
                                ) : appRule === "allow" ? (
                                  <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-1 text-[11px] font-semibold text-emerald-200">
                                    <ShieldCheck
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.appAllowed")}
                                  </span>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={actionBusy}
                                    data-testid={`cut-app-${conn.id}`}
                                    onClick={() =>
                                      onQuickRule(
                                        "app",
                                        conn.processName!,
                                        "block",
                                        null,
                                      )
                                    }
                                    className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-rose-500/45 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/30 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    <ShieldBan
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.cutApp")}
                                  </button>
                                ))}

                              {!remoteIsLoopback &&
                                (ipRule === "block" ? (
                                  <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200">
                                    <Ban className="h-3 w-3" aria-hidden="true" />
                                    {t("traffic.quickActions.ipBlocked")}
                                  </span>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={actionBusy}
                                    data-testid={`block-ip-${conn.id}`}
                                    onClick={() =>
                                      onQuickRule(
                                        "ip",
                                        conn.remoteAddress,
                                        "block",
                                        null,
                                      )
                                    }
                                    className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-amber-500/45 bg-amber-500/10 px-2 py-1 text-[11px] font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    <Ban className="h-3 w-3" aria-hidden="true" />
                                    {t("traffic.quickActions.blockIp")}
                                  </button>
                                ))}

                              {conn.riskLevel !== "safe" &&
                                appRule !== "allow" &&
                                ipRule !== "allow" && (
                                  <button
                                    type="button"
                                    disabled={actionBusy}
                                    data-testid={`allow-conn-${conn.id}`}
                                    onClick={() =>
                                      conn.processName
                                        ? onQuickRule(
                                            "app",
                                            conn.processName,
                                            "allow",
                                            null,
                                          )
                                        : onQuickRule(
                                            "ip",
                                            conn.remoteAddress,
                                            "allow",
                                            null,
                                          )
                                    }
                                    className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    <CheckCircle2
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.allow")}
                                  </button>
                                )}
                            </div>
                          );
                        })()}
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
