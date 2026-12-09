import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Copy,
  Download,
  Globe,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
} from "lucide-react";
import type {
  ListeningPort,
  ManagedFirewallRule,
  RiskLevel,
  RuleAction,
  RuleTargetType,
} from "../types/network";
import { explainPortService, resolveLang } from "../utils/explainer";
import { buildCsv, copyToClipboard, downloadTextFile } from "../utils/export";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { ContextMenu, type ContextMenuItem } from "./ContextMenu";
import { CopyButton } from "./CopyButton";
import { InfoTip } from "./InfoTip";
import { RiskIcon } from "./RiskIcons";

type PortFilter = "all" | "exposed" | "local" | "flagged";
type PortSortField = "risk" | "port" | "protocol" | "address" | "process" | "exposure";
type SortDir = "asc" | "desc";

interface ListeningPortsTabProps {
  ports: ListeningPort[];
  rules: ManagedFirewallRule[];
  actionBusy?: boolean;
  onQuickRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
}

const RISK_PRIORITY: Record<RiskLevel, number> = {
  danger: 0,
  suspicious: 1,
  safe: 2,
};

export function ListeningPortsTab({
  ports,
  rules,
  actionBusy = false,
  onQuickRule,
}: ListeningPortsTabProps) {
  const { t, i18n } = useTranslation();
  const lang = resolveLang(i18n.language);

  const [searchQuery, setSearchQuery] = useState("");
  const [filterMode, setFilterMode] = useState<PortFilter>("all");
  const [sortField, setSortField] = useState<PortSortField>("risk");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    port: ListeningPort;
  } | null>(null);

  const blockedPorts = useMemo(() => {
    const set = new Set<string>();
    for (const rule of rules) {
      if (
        rule.enabled &&
        rule.targetType === "port" &&
        rule.action === "block"
      ) {
        set.add(rule.targetValue.trim());
      }
    }
    return set;
  }, [rules]);

  const handleToggleSort = (field: PortSortField) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortField(field);
      setSortDir("asc");
    }
  };

  const renderSortIcon = (field: PortSortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="h-3 w-3 opacity-45" aria-hidden="true" />;
    }
    return sortDir === "asc" ? (
      <ArrowUp className="h-3 w-3 text-sky-400" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3 w-3 text-sky-400" aria-hidden="true" />
    );
  };

  const exposedCount = useMemo(
    () => ports.filter((port) => port.isExposed).length,
    [ports],
  );
  const localOnlyCount = ports.length - exposedCount;
  const flaggedCount = useMemo(
    () =>
      ports.filter(
        (port) => port.riskLevel === "danger" || port.riskLevel === "suspicious",
      ).length,
    [ports],
  );

  const filteredPorts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const mult = sortDir === "asc" ? 1 : -1;

    return ports
      .filter((port) => {
        if (filterMode === "exposed" && !port.isExposed) return false;
        if (filterMode === "local" && port.isExposed) return false;
        if (filterMode === "flagged" && port.riskLevel === "safe") return false;
        if (!q) return true;
        const fields = [
          port.protocol,
          port.address,
          String(port.port),
          port.serviceHint ?? "",
          port.processName ?? "",
          port.processPath ?? "",
          port.pid !== null ? String(port.pid) : "",
        ];
        return fields.some((f) => f.toLowerCase().includes(q));
      })
      .sort((a, b) => {
        let cmp: number;
        switch (sortField) {
          case "protocol":
            cmp = a.protocol.localeCompare(b.protocol);
            break;
          case "address":
            cmp = a.address.localeCompare(b.address);
            break;
          case "port":
            cmp = a.port - b.port;
            break;
          case "exposure":
            cmp = Number(b.isExposed) - Number(a.isExposed);
            break;
          case "process":
            cmp = (a.processName ?? "").localeCompare(b.processName ?? "");
            break;
          case "risk":
          default:
            cmp = RISK_PRIORITY[a.riskLevel] - RISK_PRIORITY[b.riskLevel];
            break;
        }
        if (cmp !== 0) return cmp * mult;
        if (a.isExposed !== b.isExposed) return a.isExposed ? -1 : 1;
        return a.port - b.port;
      });
  }, [ports, filterMode, searchQuery, sortField, sortDir]);

  const handleExportCsv = () => {
    const headers = [
      "Protocol",
      "Bind Address",
      "Port",
      "Service",
      "Exposure",
      "Process",
      "PID",
      "Path",
      "Risk",
      "Reasons",
    ];
    const rows = filteredPorts.map((p) => [
      p.protocol,
      p.address,
      p.port,
      p.serviceHint ?? "",
      p.isExposed ? "exposed" : "local_only",
      p.processName ?? "",
      p.pid ?? "",
      p.processPath ?? "",
      p.riskLevel,
      p.riskReasons.join("; "),
    ]);
    downloadTextFile(
      `neteye-listening-ports-${new Date().toISOString().slice(0, 10)}.csv`,
      buildCsv(headers, rows),
      "text/csv;charset=utf-8",
    );
  };

  const contextMenuItems: ContextMenuItem[] = useMemo(() => {
    if (!contextMenu) return [];
    const port = contextMenu.port;
    const isBlocked = blockedPorts.has(String(port.port));
    const items: ContextMenuItem[] = [];

    if (!isBlocked) {
      items.push({
        id: "block-port",
        label: `${t("ports.quickActions.blockPort")} (:${port.port})`,
        icon: <ShieldBan className="h-3.5 w-3.5" />,
        danger: true,
        disabled: actionBusy,
        onSelect: () => onQuickRule("port", String(port.port), "block", null),
      });
    }

    items.push({
      id: "copy-addr-port",
      label: t("contextMenu.copyAddressPort"),
      icon: <Copy className="h-3.5 w-3.5" />,
      dividerBefore: items.length > 0,
      onSelect: () => void copyToClipboard(`${port.address}:${port.port}`),
    });

    if (port.processPath) {
      items.push({
        id: "copy-path",
        label: t("contextMenu.copyPath"),
        icon: <Copy className="h-3.5 w-3.5" />,
        onSelect: () => void copyToClipboard(port.processPath!),
      });
    }

    return items;
  }, [contextMenu, blockedPorts, actionBusy, onQuickRule, t]);

  const filterPills: { id: PortFilter; label: string; count: number }[] = [
    { id: "all", label: t("ports.filters.all"), count: ports.length },
    { id: "exposed", label: t("ports.filters.exposed"), count: exposedCount },
    { id: "local", label: t("ports.filters.local"), count: localOnlyCount },
    { id: "flagged", label: t("ports.filters.flagged"), count: flaggedCount },
  ];

  const hasFilters = filterMode !== "all" || searchQuery.trim().length > 0;

  return (
    <div className="flex flex-col gap-4">
      {/* Summary Cards */}
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <article className="density-card rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("ports.summary.total")}
              <InfoTip topic="openPorts" />
            </span>
            <Server className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <p
            data-testid="ports-total-count"
            className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-100"
          >
            {ports.length}
          </p>
        </article>

        <article className="density-card rounded-md border border-[#222938] border-l-2 border-l-[#eab308] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
              {t("ports.summary.exposed")}
              <InfoTip topic="bindScope" />
            </span>
            <Globe className="h-4 w-4 text-amber-400" aria-hidden="true" />
          </div>
          <p
            data-testid="ports-exposed-count"
            className="mt-2 font-mono text-2xl font-semibold tabular-nums text-amber-200"
          >
            {exposedCount}
          </p>
        </article>

        <article className="density-card rounded-md border border-[#222938] border-l-2 border-l-[#22c55e] bg-[#12161f] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
              {t("ports.summary.localOnly")}
            </span>
            <Lock className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p
            data-testid="ports-local-count"
            className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-200"
          >
            {localOnlyCount}
          </p>
        </article>
      </section>

      {/* Listening Ports Table + Search/Filter/Export Toolbar */}
      <section
        aria-labelledby="ports-heading"
        className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
      >
        <div className="flex flex-col gap-3 border-b border-[#222938] px-4 py-3">
          <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <h2
                  id="ports-heading"
                  className="text-sm font-semibold text-slate-100"
                >
                  {t("ports.title")}
                </h2>
                <InfoTip topic="openPorts" />
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("ports.subtitle")}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 sm:w-64 sm:flex-none">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  data-testid="ports-search-input"
                  value={searchQuery}
                  onChange={(event) => setSearchQuery(event.target.value)}
                  placeholder={t("ports.searchPlaceholder")}
                  aria-label={t("ports.searchPlaceholder")}
                  className="w-full rounded-md border border-[#222938] bg-[#0b0d11] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
                />
              </div>

              <button
                type="button"
                data-testid="ports-export-csv"
                disabled={filteredPorts.length === 0}
                onClick={handleExportCsv}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Download className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("ports.exportCsv")}
              </button>
            </div>
          </div>

          {/* Exposure / Risk Filter Pills */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {filterPills.map((pill) => {
                const active = filterMode === pill.id;
                return (
                  <button
                    key={pill.id}
                    type="button"
                    aria-pressed={active}
                    data-testid={`ports-filter-${pill.id}`}
                    onClick={() => setFilterMode(pill.id)}
                    className={`inline-flex cursor-pointer items-center gap-1.5 rounded border px-2.5 py-0.5 text-xs font-medium transition ${
                      active
                        ? pill.id === "exposed" || pill.id === "flagged"
                          ? "border-amber-500/50 bg-amber-500/15 text-amber-200"
                          : pill.id === "local"
                            ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-200"
                            : "border-sky-500/50 bg-sky-500/15 text-sky-200"
                        : "border-[#222938] bg-[#0b0d11] text-slate-300 hover:bg-[#1c2230] hover:text-slate-100"
                    }`}
                  >
                    <span>{pill.label}</span>
                    <span className="font-mono text-[11px] opacity-80">
                      {pill.count}
                    </span>
                  </button>
                );
              })}
            </div>

            {hasFilters && (
              <button
                type="button"
                onClick={() => {
                  setFilterMode("all");
                  setSearchQuery("");
                }}
                className="cursor-pointer text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                {t("actions.clearFilters")}
              </button>
            )}
          </div>
        </div>

        {filteredPorts.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-slate-400">
            {ports.length === 0 ? t("ports.empty") : t("ports.emptyFiltered")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="listening-ports-table"
              className="w-full min-w-[820px] border-collapse text-left text-xs"
            >
              <thead>
                <tr className="border-b border-[#222938] bg-[#171c26] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleToggleSort("protocol")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                    >
                      {t("ports.columns.protocol")}
                      {renderSortIcon("protocol")}
                    </button>
                  </th>
                  <th className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleToggleSort("address")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                    >
                      {t("ports.columns.bindAddress")}
                      {renderSortIcon("address")}
                    </button>
                  </th>
                  <th className="px-4 py-2.5">
                    <button
                      type="button"
                      data-testid="ports-sort-port"
                      onClick={() => handleToggleSort("port")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                    >
                      {t("ports.columns.portService")}
                      {renderSortIcon("port")}
                    </button>
                  </th>
                  <th className="px-4 py-2.5">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => handleToggleSort("exposure")}
                        className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                      >
                        {t("ports.columns.exposure")}
                        {renderSortIcon("exposure")}
                      </button>
                      <InfoTip topic="bindScope" />
                    </div>
                  </th>
                  <th className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleToggleSort("process")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                    >
                      {t("ports.columns.process")}
                      {renderSortIcon("process")}
                    </button>
                  </th>
                  <th className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleToggleSort("risk")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase hover:text-slate-100"
                    >
                      {t("ports.columns.risk")}
                      {renderSortIcon("risk")}
                    </button>
                  </th>
                  <th className="px-4 py-2.5 text-right">
                    {t("ports.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#222938]">
                {filteredPorts.map((port) => {
                  const style = RISK_STYLES[port.riskLevel];
                  const explanation = explainPortService(
                    port.port,
                    port.protocol,
                    lang,
                  );

                  return (
                    <tr
                      key={`${port.protocol}-${port.address}-${port.port}-${port.pid ?? "none"}`}
                      onContextMenu={(event) => {
                        event.preventDefault();
                        setContextMenu({
                          x: event.clientX,
                          y: event.clientY,
                          port,
                        });
                      }}
                      className={`transition ${style.rowAccent}`}
                    >
                      <td className="px-4 py-2.5 align-top">
                        <span className="rounded border border-[#222938] bg-[#0b0d11] px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-sky-300">
                          {port.protocol}
                        </span>
                      </td>

                      <td className="px-4 py-2.5 align-top font-mono text-slate-200">
                        <span className="inline-flex items-center gap-1">
                          {port.address}
                          <CopyButton
                            value={`${port.address}:${port.port}`}
                            label={`${port.address}:${port.port}`}
                          />
                        </span>
                      </td>

                      <td className="px-4 py-2.5 align-top">
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-xs font-bold tabular-nums text-slate-100">
                              :{port.port}
                            </span>
                            {port.serviceHint && (
                              <span className="rounded border border-[#222938] bg-[#0b0d11] px-1.5 py-0.5 text-[11px] text-slate-300">
                                {port.serviceHint}
                              </span>
                            )}
                          </div>
                          <p className="max-w-xs text-[11px] leading-snug text-slate-400">
                            {explanation.plainSummary}
                          </p>
                        </div>
                      </td>

                      <td className="px-4 py-2.5 align-top">
                        {port.isExposed ? (
                          <span
                            data-exposure="exposed"
                            className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-200"
                          >
                            <ShieldAlert
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            {t("ports.badges.exposed")}
                          </span>
                        ) : (
                          <span
                            data-exposure="local"
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-300"
                          >
                            <Lock className="h-3 w-3" aria-hidden="true" />
                            {t("ports.badges.localOnly")}
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-2.5 align-top">
                        <div className="flex flex-col gap-0.5">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono font-semibold text-slate-100">
                              {port.processName ?? t("traffic.unknownProcess")}
                            </span>
                            <span className="rounded bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                              {port.pid !== null
                                ? t("traffic.pidLabel", { pid: port.pid })
                                : t("traffic.noPid")}
                            </span>
                          </div>
                          {port.processPath && (
                            <span className="break-all font-mono text-[10px] text-slate-500">
                              {port.processPath}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-2.5 align-top">
                        <div className="flex flex-col gap-1">
                          <span
                            className={`inline-flex w-fit items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${style.chip}`}
                          >
                            <RiskIcon
                              level={port.riskLevel}
                              className="h-3 w-3"
                            />
                            {t(`risk.levels.${port.riskLevel}.label`)}
                          </span>
                          {port.riskReasons.length > 0 && (
                            <ul className="flex flex-col gap-0.5">
                              {port.riskReasons.map((reason) => (
                                <li
                                  key={reason}
                                  className="text-[11px] text-slate-300"
                                >
                                  {translateRiskReason(t, reason)}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-2.5 text-right align-top">
                        {blockedPorts.has(String(port.port)) ? (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200">
                            <ShieldBan className="h-3 w-3" aria-hidden="true" />
                            {t("ports.quickActions.portBlocked")}
                          </span>
                        ) : (
                          <button
                            type="button"
                            disabled={actionBusy}
                            data-testid={`block-port-${port.port}`}
                            onClick={() =>
                              onQuickRule(
                                "port",
                                String(port.port),
                                "block",
                                null,
                              )
                            }
                            className="inline-flex cursor-pointer items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2 py-1 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <ShieldBan className="h-3 w-3" aria-hidden="true" />
                            {t("ports.quickActions.blockPort")}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          header={`${contextMenu.port.protocol.toUpperCase()} ${contextMenu.port.address}:${contextMenu.port.port}`}
          items={contextMenuItems}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  );
}
