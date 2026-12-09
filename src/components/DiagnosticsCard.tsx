import { memo, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertOctagon,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  Play,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { NetworkDiagnostics } from "../types/network";
import { formatTimestamp } from "../utils/format";

interface DiagnosticsCardProps {
  diagnostics: NetworkDiagnostics | null;
  running: boolean;
  error: string | null;
  includeExternalIp: boolean;
  locale: string;
  onToggleIncludeExternalIp: (checked: boolean) => void;
  onRunDiagnostics: () => void;
}

export const DiagnosticsCard = memo(function DiagnosticsCard({
  diagnostics,
  running,
  error,
  includeExternalIp,
  locale,
  onToggleIncludeExternalIp,
  onRunDiagnostics,
}: DiagnosticsCardProps) {
  const { t } = useTranslation();
  const [copiedIp, setCopiedIp] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyPublicIp = (ip: string) => {
    void navigator.clipboard?.writeText(ip);
    setCopiedIp(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedIp(false);
    }, 1500);
  };

  return (
    <section
      aria-label={t("diagnostics.title")}
      data-testid="diagnostics-card"
      className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4"
    >
      <div>
        <div className="flex flex-wrap items-start justify-between gap-2.5">
          <div className="flex items-center gap-2.5">
            <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
              <Activity className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  {t("diagnostics.title")}
                </h2>
                <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                  <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                  {t("diagnostics.offlineBadge")}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("diagnostics.subtitle")}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onRunDiagnostics}
            disabled={running}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {running ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {running ? t("diagnostics.runningButton") : t("diagnostics.runButton")}
          </button>
        </div>

        {/* Opt-in External IP Checkbox */}
        <label className="mt-3 flex cursor-pointer items-start gap-2.5 rounded-md border border-[#222938] bg-[#171c26] px-3 py-2 text-xs transition hover:bg-[#1c2230]">
          <input
            type="checkbox"
            checked={includeExternalIp}
            onChange={(event) => onToggleIncludeExternalIp(event.target.checked)}
            className="mt-0.5 h-3.5 w-3.5 cursor-pointer rounded border-[#2d3548] bg-[#0e1117] accent-sky-400"
          />
          <div>
            <span className="font-semibold text-slate-200">
              {t("diagnostics.includeExternalIp")}
            </span>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {t("diagnostics.includeExternalIpHint")}
            </p>
          </div>
        </label>

        {/* Error banner */}
        {error && (
          <div
            role="alert"
            className="mt-3 flex items-start gap-2 rounded-md border border-rose-500/35 bg-[#1b1218] px-3 py-2 text-xs text-rose-200"
          >
            <AlertOctagon
              className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
              aria-hidden="true"
            />
            <div>
              <p className="font-semibold">{t("diagnostics.errorTitle")}</p>
              <p className="mt-0.5 text-rose-200/80">{error}</p>
            </div>
          </div>
        )}

        {/* Idle prompt */}
        {!diagnostics && !error && (
          <p className="mt-3 rounded-md border border-dashed border-[#222938] bg-[#0e1117] px-3.5 py-3 text-xs text-slate-400">
            {t("diagnostics.idlePrompt")}
          </p>
        )}

        {/* Results */}
        {diagnostics && (
          <div className="mt-3 flex flex-col gap-2.5">
            <ul className="grid gap-1.5">
              {diagnostics.probes.map((probe) => (
                <li
                  key={`${probe.label}-${probe.target}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    {probe.reachable ? (
                      <CheckCircle2
                        className="h-3.5 w-3.5 shrink-0 text-emerald-400"
                        aria-hidden="true"
                      />
                    ) : (
                      <XCircle
                        className="h-3.5 w-3.5 shrink-0 text-rose-400"
                        aria-hidden="true"
                      />
                    )}
                    <div>
                      <span className="font-semibold text-slate-100">
                        {probe.label}
                      </span>
                      <span className="ml-2 font-mono text-[11px] text-slate-400">
                        {probe.target}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums">
                    {probe.reachable ? (
                      <>
                        <span className="text-emerald-300">
                          {t("diagnostics.latency")}:{" "}
                          {probe.latencyMs !== null
                            ? `${probe.latencyMs.toFixed(1)} ms`
                            : "—"}
                        </span>
                        <span className="text-sky-300">
                          {t("diagnostics.jitter")}:{" "}
                          {probe.jitterMs !== null
                            ? `${probe.jitterMs.toFixed(1)} ms`
                            : "—"}
                        </span>
                        <span
                          className={
                            probe.packetLossPercent > 0
                              ? "text-amber-300"
                              : "text-slate-400"
                          }
                        >
                          {t("diagnostics.loss")}:{" "}
                          {probe.packetLossPercent.toFixed(0)}%
                        </span>
                      </>
                    ) : (
                      <span className="font-semibold text-rose-300">
                        {t("diagnostics.unreachable")}
                      </span>
                    )}
                  </div>
                </li>
              ))}
            </ul>

            {/* External IP + Observed DNS footer */}
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <Globe className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                    {t("diagnostics.externalIpTitle")}
                  </div>
                  {diagnostics.externalIp && (
                    <button
                      type="button"
                      data-testid="copy-public-ip"
                      onClick={() =>
                        handleCopyPublicIp(diagnostics.externalIp!.publicIp)
                      }
                      aria-label={t("common.copyPublicIp", {
                        defaultValue: "Copy public IP",
                      })}
                      className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
                    >
                      {copiedIp ? (
                        <>
                          <Check
                            className="h-3 w-3 text-emerald-400"
                            aria-hidden="true"
                          />
                          <span className="text-emerald-300">
                            {t("common.copied", { defaultValue: "Copied" })}
                          </span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>
                            {t("common.copy", { defaultValue: "Copy" })}
                          </span>
                        </>
                      )}
                    </button>
                  )}
                </div>
                {diagnostics.externalIp ? (
                  <div className="mt-1">
                    <p className="font-mono text-sm font-bold text-sky-200">
                      {diagnostics.externalIp.publicIp}
                    </p>
                    <p className="text-[11px] text-slate-400">
                      {t("diagnostics.provider", {
                        provider: diagnostics.externalIp.provider,
                      })}
                    </p>
                  </div>
                ) : diagnostics.externalIpError ? (
                  <p className="mt-1 text-[11px] text-amber-300">
                    {t("diagnostics.externalIpError", {
                      message: diagnostics.externalIpError,
                    })}
                  </p>
                ) : (
                  <p className="mt-1 text-[11px] text-slate-400">
                    {t("diagnostics.externalIpSkipped")}
                  </p>
                )}
              </div>

              <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5 text-xs">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t("diagnostics.dnsObserved")}
                </div>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {diagnostics.dnsServersObserved.length > 0 ? (
                    diagnostics.dnsServersObserved.map((dns) => (
                      <span
                        key={dns}
                        className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[11px] text-slate-200"
                      >
                        {dns}
                      </span>
                    ))
                  ) : (
                    <span className="text-slate-500">{t("status.none")}</span>
                  )}
                </div>
                <p className="mt-1.5 font-mono text-[10px] text-slate-500">
                  {t("diagnostics.ranAt", {
                    time: formatTimestamp(diagnostics.ranAtUnixMs, locale),
                  })}
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
});
