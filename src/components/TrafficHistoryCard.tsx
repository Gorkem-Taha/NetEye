import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  BarChart3,
  ExternalLink,
  ShieldBan,
  Trash2,
} from "lucide-react";
import type {
  ManagedFirewallRule,
  RuleAction,
  RuleTargetType,
  TrafficHistorySnapshot,
} from "../types/network";
import { formatBytes } from "../utils/format";
import { RISK_STYLES } from "../utils/risk";

interface TrafficHistoryCardProps {
  history: TrafficHistorySnapshot | null;
  rules: ManagedFirewallRule[];
  busy?: boolean;
  onClearHistory: () => Promise<void>;
  onQuickRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
  onJumpToTraffic?: (query: string) => void;
}

export function TrafficHistoryCard({
  history,
  rules,
  busy = false,
  onClearHistory,
  onQuickRule,
  onJumpToTraffic,
}: TrafficHistoryCardProps) {
  const { t } = useTranslation();

  const blockedApps = useMemo(() => {
    const set = new Set<string>();
    for (const rule of rules) {
      if (
        rule.enabled &&
        rule.targetType === "app" &&
        rule.action === "block"
      ) {
        set.add(rule.targetValue.trim().toLowerCase());
      }
    }
    return set;
  }, [rules]);

  if (!history) {
    return null;
  }

  const buckets = history.hourlyBuckets;
  const maxBucketBytes = Math.max(
    1,
    ...buckets.map((b) => b.rxBytes + b.txBytes),
  );

  return (
    <section
      data-testid="traffic-history-card"
      className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div className="rounded-md border border-[#222938] bg-[#171c26] p-1.5 text-sky-400">
            <BarChart3 className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              {t("history.title")}
            </h3>
            <p className="text-[11px] text-slate-400">{t("history.subtitle")}</p>
          </div>
        </div>

        <button
          type="button"
          disabled={busy}
          data-testid="clear-traffic-history-button"
          onClick={() => void onClearHistory()}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] hover:text-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Trash2 className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
          {t("history.clearButton")}
        </button>
      </div>

      {/* 24h / 7d / 30d Summary KPIs */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            {t("history.window24h")}
          </span>
          <div
            data-testid="history-24h-total"
            className="mt-1 font-mono text-sm font-bold text-slate-100"
          >
            {formatBytes(history.totalRxBytes24h + history.totalTxBytes24h)}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-400">
            ↓ {formatBytes(history.totalRxBytes24h)} · ↑{" "}
            {formatBytes(history.totalTxBytes24h)}
          </div>
        </div>

        <div className="rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            {t("history.window7d")}
          </span>
          <div className="mt-1 font-mono text-sm font-bold text-slate-100">
            {formatBytes(history.totalRxBytes7d + history.totalTxBytes7d)}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-400">
            ↓ {formatBytes(history.totalRxBytes7d)} · ↑{" "}
            {formatBytes(history.totalTxBytes7d)}
          </div>
        </div>

        <div className="rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            {t("history.window30d")}
          </span>
          <div className="mt-1 font-mono text-sm font-bold text-slate-100">
            {formatBytes(history.totalRxBytes30d + history.totalTxBytes30d)}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-slate-400">
            ↓ {formatBytes(history.totalRxBytes30d)} · ↑{" "}
            {formatBytes(history.totalTxBytes30d)}
          </div>
        </div>
      </div>

      {/* Pure-SVG 24-Hour Stacked RX/TX Bar Chart */}
      <div className="rounded-md border border-[#222938] bg-[#0b0d11] p-3">
        <div className="mb-1.5 flex items-center justify-between text-[10px] text-slate-400">
          <span className="font-semibold uppercase tracking-wider">
            {t("history.hourlyChartTitle")}
          </span>
          <div className="flex items-center gap-3 font-mono">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-sm bg-sky-400" />
              RX
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-sm bg-emerald-400" />
              TX
            </span>
          </div>
        </div>
        <svg
          viewBox="0 0 480 76"
          role="img"
          aria-label={t("history.hourlyChartTitle")}
          className="h-20 w-full"
        >
          {buckets.map((bucket, idx) => {
            const total = bucket.rxBytes + bucket.txBytes;
            const totalH = total > 0 ? Math.max(4, (total / maxBucketBytes) * 64) : 2;
            const txH =
              total > 0 ? Math.round((bucket.txBytes / total) * totalH) : 0;
            const rxH = Math.max(0, totalH - txH);
            const x = idx * 20 + 3;
            const yRx = 70 - rxH;
            const yTx = yRx - txH;
            return (
              <g key={bucket.hourStartUnixMs}>
                <rect
                  x={x}
                  y={yRx}
                  width={14}
                  height={rxH}
                  rx={2}
                  className={total > 0 ? "fill-sky-400/80" : "fill-[#1c2230]"}
                />
                {txH > 0 && (
                  <rect
                    x={x}
                    y={yTx}
                    width={14}
                    height={txH}
                    rx={2}
                    className="fill-emerald-400/85"
                  />
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Top Apps Usage Table */}
      <div>
        <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          {t("history.topAppsTitle")} ({history.topApps.length})
        </h4>
        {history.topApps.length === 0 ? (
          <p className="rounded-md border border-[#222938] bg-[#0e1117] px-3 py-4 text-center text-xs text-slate-400">
            {t("history.emptyApps")}
          </p>
        ) : (
          <div
            role="list"
            className="divide-y divide-[#222938] rounded-md border border-[#222938] bg-[#0e1117]"
          >
            <div className="hidden grid-cols-12 gap-2 bg-[#171c26] px-3 py-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 sm:grid">
              <span className="col-span-4">{t("history.columns.app")}</span>
              <span className="col-span-3">{t("history.columns.usage")}</span>
              <span className="col-span-2">{t("history.columns.endpoints")}</span>
              <span className="col-span-3 text-right">
                {t("history.columns.action")}
              </span>
            </div>
            {history.topApps.slice(0, 8).map((app) => {
              const isBlocked = blockedApps.has(app.processName.toLowerCase());
              const riskStyle = RISK_STYLES[app.highestRisk];
              return (
                <div
                  key={app.processName}
                  role="listitem"
                  data-testid={`history-app-row-${app.processName}`}
                  className="grid grid-cols-1 items-center gap-2 px-3 py-2 text-xs transition hover:bg-[#171c26] sm:grid-cols-12"
                >
                  <div className="flex items-center gap-2 sm:col-span-4">
                    <span
                      className={`h-2 w-2 rounded-full ${riskStyle.dot}`}
                      aria-hidden="true"
                    />
                    <span className="truncate font-mono font-semibold text-slate-100">
                      {app.processName}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-200 sm:col-span-3">
                    <div>
                      {formatBytes(app.estimatedRxBytes + app.estimatedTxBytes)}
                    </div>
                    <div className="text-[10px] text-slate-500">
                      ↓ {formatBytes(app.estimatedRxBytes)} · ↑{" "}
                      {formatBytes(app.estimatedTxBytes)}
                    </div>
                  </div>
                  <div className="font-mono text-[11px] text-slate-300 sm:col-span-2">
                    {app.uniqueEndpoints}
                  </div>
                  <div className="flex items-center gap-1.5 sm:col-span-3 sm:justify-end">
                    {onJumpToTraffic && (
                      <button
                        type="button"
                        onClick={() => onJumpToTraffic(app.processName)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#12161f] px-2 py-0.5 text-[11px] text-sky-300 transition hover:bg-[#1c2230]"
                      >
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        {t("history.inspect")}
                      </button>
                    )}
                    {isBlocked ? (
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                        {t("history.blocked")}
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={busy}
                        data-testid={`history-block-app-${app.processName}`}
                        onClick={() =>
                          onQuickRule(
                            "app",
                            app.processName,
                            "block",
                            "Blocked from Traffic History",
                          )
                        }
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
                      >
                        <ShieldBan className="h-3 w-3" aria-hidden="true" />
                        {t("history.blockApp")}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
