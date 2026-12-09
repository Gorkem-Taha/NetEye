import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Ban,
  BellRing,
  CheckCircle2,
  Database,
  Lock,
  Search,
  ShieldBan,
  ShieldCheck,
  Unlock,
  X,
} from "lucide-react";
import type {
  LiveConnection,
  LiveTrafficSnapshot,
  ManagedFirewallRule,
  RiskLevel,
  RuleAction,
  RuleTargetType,
} from "../types/network";
import {
  explainConnectionInPlainLanguage,
  explainKnownApp,
  explainPortService,
  explainTcpState,
  resolveLang,
} from "../utils/explainer";
import { formatNumber, truncateHash } from "../utils/format";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { InfoTip } from "./InfoTip";
import { RiskIcon } from "./RiskIcons";
import type { PollIntervalSec } from "./ServicesAppsTab";

type RiskFilter = "all" | RiskLevel;
type DirectionFilter = "all" | "outbound" | "inbound";

const PAGE_SIZE = 50;
const POLL_OPTIONS: PollIntervalSec[] = [0, 3, 5, 10];

interface LiveTrafficTabProps {
  snapshot: LiveTrafficSnapshot | null;
  rules: ManagedFirewallRule[];
  pollIntervalSec: PollIntervalSec;
  actionBusy?: boolean;
  locale: string;
  onChangePollInterval: (seconds: PollIntervalSec) => void;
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
  pollIntervalSec,
  actionBusy = false,
  locale,
  onChangePollInterval,
  onQuickRule,
}: LiveTrafficTabProps) {
  const { t, i18n } = useTranslation();
  const lang = resolveLang(i18n.language);

  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [directionFilter, setDirectionFilter] =
    useState<DirectionFilter>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [visibleLimit, setVisibleLimit] = useState<number>(PAGE_SIZE);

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

  const visibleConnections = useMemo(
    () => filteredConnections.slice(0, visibleLimit),
    [filteredConnections, visibleLimit],
  );

  const selectedConnection = useMemo(() => {
    if (!selectedId) return null;
    return filteredConnections.find((c) => c.id === selectedId) ?? null;
  }, [filteredConnections, selectedId]);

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
      activeClass: "border-sky-500/50 bg-sky-500/15 text-sky-200",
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
    <div className="flex flex-col gap-4">
      {/* Controls Bar */}
      <section className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-3.5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <span
              data-testid="threat-db-badge"
              className="inline-flex items-center gap-1.5 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1 font-mono text-xs text-slate-300"
            >
              <Database
                className="h-3.5 w-3.5 text-sky-400"
                aria-hidden="true"
              />
              {t("traffic.threatDbBadge", {
                count: formatNumber(snapshot?.threatDbEntries ?? 0, locale),
              })}
            </span>

            {/* Direction Filter */}
            <div
              role="group"
              aria-label={t("traffic.columns.direction")}
              className="inline-flex items-center rounded-md border border-[#222938] bg-[#0b0d11] p-0.5"
            >
              {directionPills.map((pill) => {
                const active = directionFilter === pill.value;
                return (
                  <button
                    key={pill.value}
                    type="button"
                    onClick={() => {
                      setDirectionFilter(pill.value);
                      setVisibleLimit(PAGE_SIZE);
                    }}
                    aria-pressed={active}
                    className={`cursor-pointer rounded px-2.5 py-1 text-xs font-medium transition ${
                      active
                        ? "bg-[#1c2230] text-slate-100"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {pill.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Search Input */}
            <div className="relative flex-1 sm:w-72 sm:flex-none">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(event) => {
                  setSearchQuery(event.target.value);
                  setVisibleLimit(PAGE_SIZE);
                }}
                placeholder={t("traffic.searchPlaceholder")}
                aria-label={t("traffic.searchLabel")}
                className="w-full rounded-md border border-[#222938] bg-[#0b0d11] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
              />
            </div>

            {/* Low-CPU Polling Interval Selector */}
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
                    data-testid={`traffic-poll-${sec}`}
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

        {/* Risk Filter Row */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#222938] pt-2.5">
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
                  onClick={() => {
                    setRiskFilter(pill.value);
                    setVisibleLimit(PAGE_SIZE);
                  }}
                  aria-pressed={active}
                  className={`inline-flex cursor-pointer items-center gap-1.5 rounded border px-2.5 py-0.5 text-xs font-medium transition ${
                    active
                      ? pill.activeClass
                      : "border-[#222938] bg-[#0b0d11] text-slate-300 hover:bg-[#1c2230] hover:text-slate-100"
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

          <div className="flex items-center gap-3 text-xs text-slate-400">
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
                  setVisibleLimit(PAGE_SIZE);
                }}
                className="cursor-pointer font-medium text-sky-400 hover:text-sky-300"
              >
                {t("actions.clearFilters")}
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Main Split: Connections Table + Right-Side Plain-Language Inspector */}
      <div
        className={`grid grid-cols-1 gap-4 ${
          selectedConnection ? "xl:grid-cols-[minmax(0,1fr)_360px]" : ""
        }`}
      >
        <section className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
          {filteredConnections.length === 0 ? (
            <div className="px-5 py-12 text-center text-xs text-slate-400">
              {connections.length === 0
                ? t("traffic.noConnections")
                : t("traffic.empty")}
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table
                  data-testid="live-traffic-table"
                  className="w-full min-w-[920px] border-collapse text-left text-xs"
                >
                  <thead>
                    <tr className="border-b border-[#222938] bg-[#171c26] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      <th className="px-3.5 py-2.5">
                        <span className="inline-flex items-center gap-1">
                          {t("traffic.columns.risk")}
                          <InfoTip topic="riskLevels" />
                        </span>
                      </th>
                      <th className="px-3.5 py-2.5">
                        {t("traffic.columns.direction")}
                      </th>
                      <th className="px-3.5 py-2.5">
                        <span className="inline-flex items-center gap-1">
                          {t("traffic.columns.process")}
                          <InfoTip topic="sha256" />
                        </span>
                      </th>
                      <th className="px-3.5 py-2.5">
                        <span className="inline-flex items-center gap-1">
                          {t("traffic.columns.protocolState")}
                          <InfoTip topic="tcpStates" />
                        </span>
                      </th>
                      <th className="px-3.5 py-2.5">
                        {t("traffic.columns.endpoints")}
                      </th>
                      <th className="px-3.5 py-2.5">
                        {t("traffic.columns.reasons")}
                      </th>
                      <th className="px-3.5 py-2.5 text-right">
                        {t("traffic.columns.actions")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#222938]">
                    {visibleConnections.map((conn) => {
                      const style = RISK_STYLES[conn.riskLevel];
                      const isSelected = selectedConnection?.id === conn.id;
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
                        <tr
                          key={conn.id}
                          data-risk={conn.riskLevel}
                          data-testid={`traffic-row-${conn.id}`}
                          onClick={() =>
                            setSelectedId(isSelected ? null : conn.id)
                          }
                          className={`cursor-pointer transition ${style.rowAccent} ${
                            isSelected ? "bg-[#1c2230]" : ""
                          }`}
                        >
                          {/* Risk */}
                          <td className="px-3.5 py-2.5 align-top">
                            <div className="flex flex-col items-start gap-1">
                              <span
                                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${style.chip}`}
                              >
                                <RiskIcon
                                  level={conn.riskLevel}
                                  className="h-3 w-3"
                                />
                                {t(`risk.levels.${conn.riskLevel}.label`)}
                              </span>
                              {conn.promptRecommended && (
                                <span
                                  data-testid="prompt-trigger-badge"
                                  className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-rose-200"
                                >
                                  <BellRing
                                    className="h-3 w-3"
                                    aria-hidden="true"
                                  />
                                  {t("traffic.promptTrigger")}
                                </span>
                              )}
                            </div>
                          </td>

                          {/* Direction */}
                          <td className="px-3.5 py-2.5 align-top">
                            <span
                              className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium ${
                                conn.direction === "outbound"
                                  ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                                  : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                              }`}
                            >
                              {conn.direction === "outbound" ? (
                                <ArrowUpRight
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                              ) : (
                                <ArrowDownLeft
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                              )}
                              {t(`traffic.directions.${conn.direction}`)}
                            </span>
                          </td>

                          {/* Process */}
                          <td className="px-3.5 py-2.5 align-top">
                            <div className="flex flex-col gap-0.5">
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono font-semibold text-slate-100">
                                  {conn.processName ??
                                    t("traffic.unknownProcess")}
                                </span>
                                <span className="rounded bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                  {conn.pid !== null
                                    ? t("traffic.pidLabel", { pid: conn.pid })
                                    : t("traffic.noPid")}
                                </span>
                              </div>
                              {conn.processSha256 && (
                                <span
                                  title={conn.processSha256}
                                  className="font-mono text-[10px] text-slate-500"
                                >
                                  SHA:{" "}
                                  <span className="text-sky-300/90">
                                    {truncateHash(conn.processSha256)}
                                  </span>
                                </span>
                              )}
                            </div>
                          </td>

                          {/* Protocol & State */}
                          <td className="px-3.5 py-2.5 align-top font-mono">
                            <div className="flex flex-col gap-1">
                              <div className="flex items-center gap-1.5">
                                <span className="rounded border border-[#222938] bg-[#0b0d11] px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sky-300">
                                  {conn.protocol}
                                </span>
                                {conn.isEncryptedPort ? (
                                  <span
                                    title={t("traffic.encrypted")}
                                    className="text-[#22c55e]"
                                  >
                                    <Lock
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                  </span>
                                ) : (
                                  <span
                                    title={t("traffic.cleartext")}
                                    className="text-[#eab308]"
                                  >
                                    <Unlock
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                  </span>
                                )}
                              </div>
                              <span className="text-[10px] text-slate-400">
                                {conn.state}
                              </span>
                            </div>
                          </td>

                          {/* Endpoints */}
                          <td className="px-3.5 py-2.5 align-top font-mono">
                            <div className="flex flex-col gap-0.5">
                              <span className="text-[11px] text-slate-500">
                                {conn.localAddress}:{conn.localPort}
                              </span>
                              <span className="font-semibold text-slate-100">
                                → {conn.remoteAddress}:{conn.remotePort}
                              </span>
                              {conn.remoteHost && (
                                <span className="text-[11px] text-sky-300">
                                  {conn.remoteHost}
                                </span>
                              )}
                            </div>
                          </td>

                          {/* Reasons */}
                          <td className="px-3.5 py-2.5 align-top">
                            <ul className="flex flex-col gap-0.5">
                              {conn.riskReasons.slice(0, 2).map((reason) => (
                                <li
                                  key={reason}
                                  className="flex items-start gap-1.5 text-[11px] text-slate-300"
                                >
                                  <span
                                    className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${style.dot}`}
                                    aria-hidden="true"
                                  />
                                  <span>{translateRiskReason(t, reason)}</span>
                                </li>
                              ))}
                              {conn.riskReasons.length > 2 && (
                                <li className="text-[10px] text-slate-500">
                                  +{conn.riskReasons.length - 2}
                                </li>
                              )}
                            </ul>
                          </td>

                          {/* One-Click Actions */}
                          <td
                            className="px-3.5 py-2.5 text-right align-top"
                            onClick={(event) => event.stopPropagation()}
                          >
                            <div className="flex flex-wrap justify-end gap-1">
                              {conn.processName &&
                                (appRule === "block" ? (
                                  <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
                                    <ShieldBan
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.appBlocked")}
                                  </span>
                                ) : appRule === "allow" ? (
                                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-200">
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
                                    className="inline-flex cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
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
                                  <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
                                    <Ban
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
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
                                    className="inline-flex cursor-pointer items-center gap-1 rounded border border-amber-500/45 bg-amber-500/10 px-2 py-0.5 text-[11px] font-semibold text-amber-200 transition hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    <Ban
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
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
                                    className="inline-flex cursor-pointer items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-200 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                                  >
                                    <CheckCircle2
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    {t("traffic.quickActions.allow")}
                                  </button>
                                )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Pagination Footer for Low-Resource DOM */}
              <div className="flex items-center justify-between border-t border-[#222938] bg-[#171c26] px-4 py-2 text-[11px] text-slate-400">
                <span>{t("traffic.inspectorHint")}</span>
                {filteredConnections.length > visibleConnections.length && (
                  <button
                    type="button"
                    data-testid="traffic-show-more"
                    onClick={() => setVisibleLimit((prev) => prev + PAGE_SIZE)}
                    className="cursor-pointer rounded border border-[#2d364a] bg-[#12161f] px-2.5 py-1 font-medium text-sky-300 transition hover:bg-[#1c2230]"
                  >
                    {t("traffic.showMore", {
                      count: Math.min(
                        PAGE_SIZE,
                        filteredConnections.length - visibleConnections.length,
                      ),
                    })}
                  </button>
                )}
              </div>
            </>
          )}
        </section>

        {/* Right-Side Plain-Language Connection Inspector */}
        {selectedConnection && (
          <aside
            data-testid="connection-inspector"
            className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4 xl:sticky xl:top-16 xl:self-start"
          >
            {(() => {
              const appInfo = explainKnownApp(
                selectedConnection.processName,
                lang,
              );
              const servicePort =
                selectedConnection.direction === "inbound"
                  ? selectedConnection.localPort
                  : selectedConnection.remotePort;
              const serviceInfo = explainPortService(
                servicePort,
                selectedConnection.protocol,
                lang,
              );
              const stateInfo = explainTcpState(selectedConnection.state, lang);
              const style = RISK_STYLES[selectedConnection.riskLevel];
              const appRule = selectedConnection.processName
                ? activeRulesIndex.get(
                    `app:${selectedConnection.processName.toLowerCase()}`,
                  )
                : undefined;
              const ipRule = activeRulesIndex.get(
                `ip:${selectedConnection.remoteAddress.toLowerCase()}`,
              );

              return (
                <>
                  <div className="flex items-start justify-between gap-2 border-b border-[#222938] pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-mono text-sm font-semibold text-slate-100">
                          {selectedConnection.processName ??
                            t("traffic.unknownProcess")}
                        </h3>
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${style.chip}`}
                        >
                          {t(
                            `risk.levels.${selectedConnection.riskLevel}.label`,
                          )}
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs text-slate-400">
                        {appInfo.role} · {serviceInfo.name}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSelectedId(null)}
                      aria-label={t("guide.close")}
                      className="cursor-pointer rounded p-1 text-slate-400 hover:bg-[#1c2230] hover:text-slate-100"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>

                  {/* Everyday Plain-Language Summary */}
                  <div className="rounded-md border border-[#222938] bg-[#171c26] p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-sky-400">
                      {t("traffic.inspector.whatIsHappening")}
                    </p>
                    <p
                      data-testid="connection-inspector-summary"
                      className="mt-1 text-xs leading-relaxed text-slate-200"
                    >
                      {explainConnectionInPlainLanguage(
                        selectedConnection,
                        lang,
                      )}
                    </p>
                  </div>

                  {/* State & Service Meaning */}
                  <div className="grid grid-cols-1 gap-2 rounded-md border border-[#222938] bg-[#0b0d11] p-3 text-xs">
                    <div>
                      <span className="font-mono text-[11px] font-semibold text-sky-300">
                        {selectedConnection.state} — {stateInfo.label}
                      </span>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {stateInfo.summary}
                      </p>
                    </div>
                    <div className="border-t border-[#222938] pt-2">
                      <span className="text-[11px] font-semibold text-slate-200">
                        {serviceInfo.name}
                      </span>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {serviceInfo.plainSummary}
                      </p>
                    </div>
                  </div>

                  {/* Technical Identity */}
                  <div className="space-y-1.5 rounded-md border border-[#222938] bg-[#0b0d11] p-3 font-mono text-[11px] text-slate-300">
                    <div>
                      <span className="text-slate-500">Local: </span>
                      {selectedConnection.localAddress}:
                      {selectedConnection.localPort}
                    </div>
                    <div>
                      <span className="text-slate-500">Remote: </span>
                      {selectedConnection.remoteAddress}:
                      {selectedConnection.remotePort}
                    </div>
                    {selectedConnection.remoteHost && (
                      <div className="break-all">
                        <span className="text-slate-500">Host: </span>
                        <span className="text-sky-300">
                          {selectedConnection.remoteHost}
                        </span>
                      </div>
                    )}
                    {selectedConnection.processPath && (
                      <div className="break-all">
                        <span className="text-slate-500">
                          {t("traffic.pathLabel")}:{" "}
                        </span>
                        {selectedConnection.processPath}
                      </div>
                    )}
                    {selectedConnection.processSha256 && (
                      <div className="break-all">
                        <span className="text-slate-500">SHA-256: </span>
                        <span className="text-sky-300">
                          {selectedConnection.processSha256}
                        </span>
                      </div>
                    )}
                    {selectedConnection.threatCategory && (
                      <div>
                        <span className="text-slate-500">
                          {t("traffic.threatCategoryLabel")}:{" "}
                        </span>
                        <span className="text-rose-300">
                          {selectedConnection.threatCategory}
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Risk Reasons */}
                  {selectedConnection.riskReasons.length > 0 && (
                    <div>
                      <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        {t("traffic.columns.reasons")}
                      </p>
                      <ul className="space-y-1">
                        {selectedConnection.riskReasons.map((reason) => (
                          <li
                            key={reason}
                            className="flex items-start gap-1.5 text-xs text-slate-300"
                          >
                            <span
                              className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${style.dot}`}
                              aria-hidden="true"
                            />
                            <span>{translateRiskReason(t, reason)}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Quick Actions in Inspector */}
                  <div className="flex flex-wrap gap-1.5 border-t border-[#222938] pt-3">
                    {selectedConnection.processName && appRule !== "block" && (
                      <button
                        type="button"
                        disabled={actionBusy}
                        onClick={() =>
                          onQuickRule(
                            "app",
                            selectedConnection.processName!,
                            "block",
                            null,
                          )
                        }
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
                      >
                        <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("traffic.quickActions.cutApp")}
                      </button>
                    )}
                    {!isLoopbackAddress(selectedConnection.remoteAddress) &&
                      ipRule !== "block" && (
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() =>
                            onQuickRule(
                              "ip",
                              selectedConnection.remoteAddress,
                              "block",
                              null,
                            )
                          }
                          className="inline-flex cursor-pointer items-center gap-1 rounded border border-amber-500/45 bg-amber-500/10 px-2.5 py-1 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20 disabled:opacity-50"
                        >
                          <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                          {t("traffic.quickActions.blockIp")}
                        </button>
                      )}
                  </div>
                </>
              );
            })()}
          </aside>
        )}
      </div>
    </div>
  );
}
