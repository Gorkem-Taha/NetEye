import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Pause,
  RotateCcw,
} from "lucide-react";
import type { LiveTelemetrySnapshot } from "../types/network";
import { formatBytes, formatRate } from "../utils/format";

export type TelemetryIntervalMs = 0 | 1000 | 3000 | 5000;

interface BandwidthChartProps {
  telemetry: LiveTelemetrySnapshot | null;
  intervalMs: TelemetryIntervalMs;
  resetting?: boolean;
  onChangeInterval: (ms: TelemetryIntervalMs) => void;
  onResetStats: () => void;
}

const INTERVAL_OPTIONS: { ms: TelemetryIntervalMs; labelKey?: string; label?: string }[] = [
  { ms: 1000, label: "1s" },
  { ms: 3000, label: "3s" },
  { ms: 5000, label: "5s" },
  { ms: 0, labelKey: "polling.paused" },
];

const SVG_W = 640;
const SVG_H = 148;
const PAD_TOP = 12;
const PAD_BOTTOM = 10;
const PAD_LEFT = 4;
const PAD_RIGHT = 4;
const CHART_W = SVG_W - PAD_LEFT - PAD_RIGHT;
const CHART_H = SVG_H - PAD_TOP - PAD_BOTTOM;

function buildSeriesPaths(
  values: number[],
  maxScale: number,
): { linePath: string; areaPath: string; lastX: number; lastY: number } {
  if (values.length === 0) {
    return { linePath: "", areaPath: "", lastX: PAD_LEFT, lastY: SVG_H - PAD_BOTTOM };
  }

  const denom = Math.max(values.length - 1, 1);
  const points = values.map((val, idx) => {
    const x =
      values.length === 1
        ? PAD_LEFT + CHART_W
        : PAD_LEFT + (idx / denom) * CHART_W;
    const clamped = Math.max(0, Math.min(val, maxScale));
    const y = PAD_TOP + CHART_H - (clamped / maxScale) * CHART_H;
    return { x, y };
  });

  const linePath = points
    .map((pt, idx) => `${idx === 0 ? "M" : "L"}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
    .join(" ");

  const first = points[0];
  const last = points[points.length - 1];
  const baseline = (PAD_TOP + CHART_H).toFixed(1);
  const areaPath =
    points.length >= 2
      ? `${linePath} L${last.x.toFixed(1)},${baseline} L${first.x.toFixed(1)},${baseline} Z`
      : "";

  return { linePath, areaPath, lastX: last.x, lastY: last.y };
}

export function BandwidthChart({
  telemetry,
  intervalMs,
  resetting = false,
  onChangeInterval,
  onResetStats,
}: BandwidthChartProps) {
  const { t } = useTranslation();

  const chartGeometry = useMemo(() => {
    const history = telemetry?.history ?? [];
    if (history.length === 0) {
      return null;
    }

    const rxValues = history.map((p) => p.rxBytesPerSec);
    const txValues = history.map((p) => p.txBytesPerSec);
    const rawMax = Math.max(...rxValues, ...txValues, 1024);
    const maxScale = rawMax * 1.15;

    const rx = buildSeriesPaths(rxValues, maxScale);
    const tx = buildSeriesPaths(txValues, maxScale);

    const denom = Math.max(history.length - 1, 1);
    const dangerMarkers = history
      .map((pt, idx) => ({
        hasDanger: pt.dangerConnections > 0,
        x:
          history.length === 1
            ? PAD_LEFT + CHART_W
            : PAD_LEFT + (idx / denom) * CHART_W,
      }))
      .filter((item) => item.hasDanger);

    return {
      maxScale,
      rx,
      tx,
      sampleCount: history.length,
      dangerMarkers,
    };
  }, [telemetry]);

  return (
    <section
      aria-label={t("telemetry.bandwidthTitle")}
      data-testid="bandwidth-chart-section"
      className="rounded-md border border-[#222938] bg-[#12161f] p-3.5"
    >
      {/* Top Control & Live Readout Strip */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                {t("telemetry.bandwidthTitle")}
              </h2>
              <p className="text-[11px] text-slate-400">
                {t("telemetry.bandwidthSubtitle")}
              </p>
            </div>
          </div>

          {/* Live RX / TX Big Monospace Readouts */}
          <div className="flex flex-wrap items-center gap-4 border-l border-[#222938] pl-4">
            <div className="flex items-center gap-2">
              <span className="inline-flex h-6 w-6 items-center justify-center rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
                <ArrowDownLeft className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t("telemetry.downloadRx")}
                </p>
                <p
                  data-testid="telemetry-current-rx"
                  className="font-mono text-sm font-bold tabular-nums text-emerald-300"
                >
                  {formatRate(telemetry?.currentRxBps ?? 0)}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="inline-flex h-6 w-6 items-center justify-center rounded border border-sky-500/30 bg-sky-500/10 text-sky-400">
                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t("telemetry.uploadTx")}
                </p>
                <p
                  data-testid="telemetry-current-tx"
                  className="font-mono text-sm font-bold tabular-nums text-sky-300"
                >
                  {formatRate(telemetry?.currentTxBps ?? 0)}
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Right Controls: 1s/3s/5s/Pause + Reset Min/Max/Avg */}
        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label={t("polling.label")}
            className="inline-flex items-center rounded-md border border-[#222938] bg-[#0b0d11] p-0.5 text-[11px]"
          >
            {INTERVAL_OPTIONS.map((opt) => {
              const active = intervalMs === opt.ms;
              return (
                <button
                  key={opt.ms}
                  type="button"
                  aria-pressed={active}
                  data-testid={`telemetry-interval-${opt.ms}`}
                  onClick={() => onChangeInterval(opt.ms)}
                  className={`inline-flex cursor-pointer items-center gap-1 rounded px-2 py-1 font-mono font-medium transition ${
                    active
                      ? "bg-[#1c2230] text-sky-300"
                      : "text-slate-500 hover:text-slate-200"
                  }`}
                >
                  {opt.ms === 0 && (
                    <Pause className="h-2.5 w-2.5" aria-hidden="true" />
                  )}
                  {opt.labelKey ? t(opt.labelKey) : opt.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            disabled={resetting}
            data-testid="reset-telemetry-stats-button"
            onClick={onResetStats}
            title={t("telemetry.resetStatsTooltip")}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RotateCcw
              className={`h-3 w-3 text-sky-400 ${resetting ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            {t("telemetry.resetStats")}
          </button>
        </div>
      </div>

      {/* Pure SVG Dual-Series Area & Line Chart */}
      <div className="relative mt-3 overflow-hidden rounded-md border border-[#222938] bg-[#0b0d11] px-2.5 py-2">
        {chartGeometry ? (
          <>
            <div className="pointer-events-none absolute left-3 top-2 z-10 flex flex-col gap-0.5 font-mono text-[10px] tabular-nums text-slate-500">
              <span>{formatRate(chartGeometry.maxScale)}</span>
            </div>
            <div className="pointer-events-none absolute left-3 top-1/2 z-10 -translate-y-1/2 font-mono text-[10px] tabular-nums text-slate-600">
              {formatRate(chartGeometry.maxScale / 2)}
            </div>
            <svg
              viewBox={`0 0 ${SVG_W} ${SVG_H}`}
              preserveAspectRatio="none"
              role="img"
              aria-label={t("telemetry.bandwidthChartAria")}
              data-testid="bandwidth-svg-chart"
              className="h-36 w-full"
            >
              <defs>
                <linearGradient id="neteye-rx-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#22c55e" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#22c55e" stopOpacity="0.02" />
                </linearGradient>
                <linearGradient id="neteye-tx-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.24" />
                  <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {/* Horizontal Gridlines */}
              <line
                x1={PAD_LEFT}
                y1={PAD_TOP}
                x2={SVG_W - PAD_RIGHT}
                y2={PAD_TOP}
                stroke="#1e2536"
                strokeDasharray="3 4"
                strokeWidth="1"
              />
              <line
                x1={PAD_LEFT}
                y1={PAD_TOP + CHART_H / 2}
                x2={SVG_W - PAD_RIGHT}
                y2={PAD_TOP + CHART_H / 2}
                stroke="#1e2536"
                strokeDasharray="3 4"
                strokeWidth="1"
              />
              <line
                x1={PAD_LEFT}
                y1={PAD_TOP + CHART_H}
                x2={SVG_W - PAD_RIGHT}
                y2={PAD_TOP + CHART_H}
                stroke="#222938"
                strokeWidth="1"
              />

              {/* RX Area + Line */}
              {chartGeometry.rx.areaPath && (
                <path d={chartGeometry.rx.areaPath} fill="url(#neteye-rx-fill)" />
              )}
              {chartGeometry.rx.linePath && (
                <path
                  d={chartGeometry.rx.linePath}
                  fill="none"
                  stroke="#22c55e"
                  strokeWidth="1.75"
                  vectorEffect="non-scaling-stroke"
                />
              )}

              {/* TX Area + Line */}
              {chartGeometry.tx.areaPath && (
                <path d={chartGeometry.tx.areaPath} fill="url(#neteye-tx-fill)" />
              )}
              {chartGeometry.tx.linePath && (
                <path
                  d={chartGeometry.tx.linePath}
                  fill="none"
                  stroke="#38bdf8"
                  strokeWidth="1.75"
                  vectorEffect="non-scaling-stroke"
                />
              )}

              {/* Latest sample dots */}
              <circle
                cx={chartGeometry.rx.lastX}
                cy={chartGeometry.rx.lastY}
                r="3"
                fill="#22c55e"
              />
              <circle
                cx={chartGeometry.tx.lastX}
                cy={chartGeometry.tx.lastY}
                r="3"
                fill="#38bdf8"
              />

              {/* Subtle danger baseline tick marks if active danger connections */}
              {chartGeometry.dangerMarkers.slice(-1).map((m, idx) => (
                <circle
                  key={idx}
                  cx={m.x}
                  cy={SVG_H - 4}
                  r="2.5"
                  fill="#ef4444"
                />
              ))}
            </svg>
          </>
        ) : (
          <div className="flex h-36 items-center justify-center text-xs text-slate-500">
            {t("telemetry.samplingWaiting")}
          </div>
        )}
      </div>

      {/* Summary Footer: Peak, Average & Session Totals */}
      <div className="mt-2.5 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
        <div className="flex items-center justify-between rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5 font-mono tabular-nums">
          <span className="font-sans text-slate-400">{t("telemetry.peakRx")}</span>
          <span data-testid="telemetry-peak-rx" className="font-semibold text-emerald-300">
            {formatRate(telemetry?.peakRxBps ?? 0)}
          </span>
        </div>
        <div className="flex items-center justify-between rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5 font-mono tabular-nums">
          <span className="font-sans text-slate-400">{t("telemetry.peakTx")}</span>
          <span data-testid="telemetry-peak-tx" className="font-semibold text-sky-300">
            {formatRate(telemetry?.peakTxBps ?? 0)}
          </span>
        </div>
        <div className="flex items-center justify-between rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5 font-mono tabular-nums">
          <span className="font-sans text-slate-400">{t("telemetry.sessionRx")}</span>
          <span className="font-semibold text-slate-200">
            {formatBytes(telemetry?.sessionRxBytes ?? 0)}
          </span>
        </div>
        <div className="flex items-center justify-between rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1.5 font-mono tabular-nums">
          <span className="font-sans text-slate-400">{t("telemetry.sessionTx")}</span>
          <span className="font-semibold text-slate-200">
            {formatBytes(telemetry?.sessionTxBytes ?? 0)}
          </span>
        </div>
      </div>
    </section>
  );
}
