import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Globe, Lock, Server, ShieldAlert, ShieldBan } from "lucide-react";
import type {
  ListeningPort,
  ManagedFirewallRule,
  RiskLevel,
  RuleAction,
  RuleTargetType,
} from "../types/network";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { RiskIcon } from "./RiskIcons";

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
  const { t } = useTranslation();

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

  const sortedPorts = useMemo(
    () =>
      [...ports].sort((a, b) => {
        const riskDiff = RISK_PRIORITY[a.riskLevel] - RISK_PRIORITY[b.riskLevel];
        if (riskDiff !== 0) return riskDiff;
        if (a.isExposed !== b.isExposed) return a.isExposed ? -1 : 1;
        return a.port - b.port;
      }),
    [ports],
  );

  const exposedCount = useMemo(
    () => ports.filter((port) => port.isExposed).length,
    [ports],
  );
  const localOnlyCount = ports.length - exposedCount;

  return (
    <div className="flex flex-col gap-5">
      {/* Summary Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <article className="rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("ports.summary.total")}
            </span>
            <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 p-1.5 text-cyan-400">
              <Server className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <p
            data-testid="ports-total-count"
            className="mt-2 font-mono text-2xl font-bold tabular-nums text-white"
          >
            {ports.length}
          </p>
        </article>

        <article className="rounded-2xl border border-amber-500/30 bg-amber-950/20 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-amber-300">
              {t("ports.summary.exposed")}
            </span>
            <div className="rounded-lg border border-amber-500/25 bg-amber-500/10 p-1.5 text-amber-400">
              <Globe className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <p
            data-testid="ports-exposed-count"
            className="mt-2 font-mono text-2xl font-bold tabular-nums text-amber-200"
          >
            {exposedCount}
          </p>
        </article>

        <article className="rounded-2xl border border-emerald-500/25 bg-emerald-950/20 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
              {t("ports.summary.localOnly")}
            </span>
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-1.5 text-emerald-400">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>
          <p
            data-testid="ports-local-count"
            className="mt-2 font-mono text-2xl font-bold tabular-nums text-emerald-200"
          >
            {localOnlyCount}
          </p>
        </article>
      </section>

      {/* Listening Ports Table */}
      <section
        aria-labelledby="ports-heading"
        className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
      >
        <div className="border-b border-slate-800/80 p-4 sm:px-5">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2 id="ports-heading" className="text-base font-semibold text-white">
              {t("ports.title")}
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">{t("ports.subtitle")}</p>
        </div>

        {sortedPorts.length === 0 ? (
          <div className="px-5 py-12 text-center text-sm text-slate-400">
            {t("ports.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="listening-ports-table"
              className="w-full min-w-[880px] border-collapse text-left text-sm"
            >
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-950/60 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">{t("ports.columns.protocol")}</th>
                  <th className="px-4 py-3">{t("ports.columns.bindAddress")}</th>
                  <th className="px-4 py-3">{t("ports.columns.portService")}</th>
                  <th className="px-4 py-3">{t("ports.columns.exposure")}</th>
                  <th className="px-4 py-3">{t("ports.columns.process")}</th>
                  <th className="px-4 py-3">{t("ports.columns.risk")}</th>
                  <th className="px-4 py-3 text-right">
                    {t("ports.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {sortedPorts.map((port) => {
                  const style = RISK_STYLES[port.riskLevel];
                  return (
                    <tr
                      key={`${port.protocol}-${port.address}-${port.port}-${port.pid ?? "none"}`}
                      className={`transition ${style.rowAccent}`}
                    >
                      <td className="px-4 py-3.5 align-top">
                        <span className="rounded border border-slate-700 bg-slate-950/80 px-2 py-0.5 font-mono text-xs font-semibold uppercase text-cyan-200">
                          {port.protocol}
                        </span>
                      </td>

                      <td className="px-4 py-3.5 align-top font-mono text-xs text-slate-200">
                        {port.address}
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-bold tabular-nums text-white">
                            :{port.port}
                          </span>
                          {port.serviceHint && (
                            <span className="rounded-md border border-slate-700 bg-slate-950/70 px-2 py-0.5 text-xs text-slate-300">
                              {port.serviceHint}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        {port.isExposed ? (
                          <span
                            data-exposure="exposed"
                            className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-200"
                          >
                            <ShieldAlert
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            {t("ports.badges.exposed")}
                          </span>
                        ) : (
                          <span
                            data-exposure="local"
                            className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300"
                          >
                            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("ports.badges.localOnly")}
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-col gap-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-white">
                              {port.processName ?? t("traffic.unknownProcess")}
                            </span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                              {port.pid !== null
                                ? t("traffic.pidLabel", { pid: port.pid })
                                : t("traffic.noPid")}
                            </span>
                          </div>
                          {port.processPath && (
                            <span className="break-all font-mono text-[11px] text-slate-400">
                              {port.processPath}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-col gap-1.5">
                          <span
                            className={`inline-flex w-fit items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${style.chip}`}
                          >
                            <RiskIcon
                              level={port.riskLevel}
                              className="h-3.5 w-3.5"
                            />
                            {t(`risk.levels.${port.riskLevel}.label`)}
                          </span>
                          {port.riskReasons.length > 0 && (
                            <ul className="flex flex-col gap-1">
                              {port.riskReasons.map((reason) => (
                                <li
                                  key={reason}
                                  className="text-xs text-slate-300"
                                >
                                  {translateRiskReason(t, reason)}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 text-right align-top">
                        {blockedPorts.has(String(port.port)) ? (
                          <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-200">
                            <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
                            {t("ports.quickActions.portBlocked")}
                          </span>
                        ) : (
                          <button
                            type="button"
                            disabled={actionBusy}
                            data-testid={`block-port-${port.port}`}
                            onClick={() =>
                              onQuickRule("port", String(port.port), "block", null)
                            }
                            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-rose-500/45 bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/30 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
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
    </div>
  );
}
