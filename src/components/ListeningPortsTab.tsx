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
import { explainPortService, resolveLang } from "../utils/explainer";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { InfoTip } from "./InfoTip";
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
  const { t, i18n } = useTranslation();
  const lang = resolveLang(i18n.language);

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
    <div className="flex flex-col gap-4">
      {/* Summary Cards */}
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <article className="rounded-md border border-[#222938] bg-[#12161f] p-4">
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

        <article className="rounded-md border border-[#222938] border-l-2 border-l-[#eab308] bg-[#12161f] p-4">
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

        <article className="rounded-md border border-[#222938] border-l-2 border-l-[#22c55e] bg-[#12161f] p-4">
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

      {/* Listening Ports Table */}
      <section
        aria-labelledby="ports-heading"
        className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
      >
        <div className="border-b border-[#222938] px-4 py-3">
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
          <p className="mt-0.5 text-xs text-slate-400">{t("ports.subtitle")}</p>
        </div>

        {sortedPorts.length === 0 ? (
          <div className="px-5 py-12 text-center text-xs text-slate-400">
            {t("ports.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="listening-ports-table"
              className="w-full min-w-[880px] border-collapse text-left text-xs"
            >
              <thead>
                <tr className="border-b border-[#222938] bg-[#171c26] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-2.5">{t("ports.columns.protocol")}</th>
                  <th className="px-4 py-2.5">
                    {t("ports.columns.bindAddress")}
                  </th>
                  <th className="px-4 py-2.5">
                    {t("ports.columns.portService")}
                  </th>
                  <th className="px-4 py-2.5">
                    <span className="inline-flex items-center gap-1">
                      {t("ports.columns.exposure")}
                      <InfoTip topic="bindScope" />
                    </span>
                  </th>
                  <th className="px-4 py-2.5">{t("ports.columns.process")}</th>
                  <th className="px-4 py-2.5">{t("ports.columns.risk")}</th>
                  <th className="px-4 py-2.5 text-right">
                    {t("ports.columns.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#222938]">
                {sortedPorts.map((port) => {
                  const style = RISK_STYLES[port.riskLevel];
                  const explanation = explainPortService(
                    port.port,
                    port.protocol,
                    lang,
                  );

                  return (
                    <tr
                      key={`${port.protocol}-${port.address}-${port.port}-${port.pid ?? "none"}`}
                      className={`transition ${style.rowAccent}`}
                    >
                      <td className="px-4 py-3 align-top">
                        <span className="rounded border border-[#222938] bg-[#0b0d11] px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-sky-300">
                          {port.protocol}
                        </span>
                      </td>

                      <td className="px-4 py-3 align-top font-mono text-slate-200">
                        {port.address}
                      </td>

                      <td className="px-4 py-3 align-top">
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

                      <td className="px-4 py-3 align-top">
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

                      <td className="px-4 py-3 align-top">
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

                      <td className="px-4 py-3 align-top">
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

                      <td className="px-4 py-3 text-right align-top">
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
    </div>
  );
}
