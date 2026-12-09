import { memo, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Cpu,
  FileWarning,
  Fingerprint,
  Globe,
  Radio,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Skull,
  Upload,
  WifiOff,
  X,
} from "lucide-react";
import type {
  PendingPrompt,
  PromptDecision,
  PromptTrigger,
} from "../types/network";
import { formatNumber, formatTimestamp, truncateHash } from "../utils/format";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { RiskIcon } from "./RiskIcons";

interface SecurityPromptModalProps {
  prompts: PendingPrompt[];
  activeIndex: number;
  busy: boolean;
  locale: string;
  onSelectIndex: (index: number) => void;
  onResolve: (promptId: string, decision: PromptDecision) => void;
  onClose: () => void;
}

function TriggerIcon({
  trigger,
  className,
}: {
  trigger: PromptTrigger;
  className?: string;
}) {
  switch (trigger) {
    case "exfiltration_spike":
      return <Upload className={className} aria-hidden="true" />;
    case "binary_hash_changed":
      return <FileWarning className={className} aria-hidden="true" />;
    case "threat_match":
      return <AlertOctagon className={className} aria-hidden="true" />;
    case "inbound_connection":
      return <ArrowDownLeft className={className} aria-hidden="true" />;
    case "arp_spoof":
      return <Radio className={className} aria-hidden="true" />;
    case "insecure_wifi":
      return <WifiOff className={className} aria-hidden="true" />;
    default:
      return <ShieldAlert className={className} aria-hidden="true" />;
  }
}

export const SecurityPromptModal = memo(function SecurityPromptModal({
  prompts,
  activeIndex,
  busy,
  locale,
  onSelectIndex,
  onResolve,
  onClose,
}: SecurityPromptModalProps) {
  const { t } = useTranslation();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyHash = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedKey(null);
    }, 1500);
  };

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy) {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [busy, onClose]);

  if (prompts.length === 0) {
    return null;
  }

  const safeIndex = Math.max(0, Math.min(activeIndex, prompts.length - 1));
  const prompt = prompts[safeIndex];
  const riskStyle = RISK_STYLES[prompt.riskLevel];
  const hasHashMismatch = Boolean(
    prompt.expectedSha256 &&
      prompt.processSha256 &&
      prompt.expectedSha256 !== prompt.processSha256,
  );

  const topAccentBarClass =
    prompt.riskLevel === "danger"
      ? "bg-rose-500"
      : prompt.riskLevel === "suspicious"
        ? "bg-amber-500"
        : "bg-emerald-500";

  const triggerPillClass =
    prompt.riskLevel === "danger"
      ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
      : prompt.riskLevel === "suspicious"
        ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
        : "border-sky-500/40 bg-sky-500/15 text-sky-200";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget && !busy) {
          onClose();
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="security-prompt-modal-title"
        data-testid="security-prompt-modal"
        data-risk={prompt.riskLevel}
        className="relative flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-md border border-[#2d3548] bg-[#12161f] text-slate-100"
      >
        {/* Crisp 3px Native Alert Top Bar */}
        <div
          className={`h-[3px] w-full shrink-0 ${topAccentBarClass}`}
          aria-hidden="true"
        />

        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#222938] bg-[#171c26] px-4 py-3.5">
          <div className="flex items-start gap-3">
            <div
              className={`mt-0.5 rounded-md border p-2 ${
                prompt.riskLevel === "danger"
                  ? "border-rose-500/40 bg-rose-500/15 text-rose-400"
                  : prompt.riskLevel === "suspicious"
                    ? "border-amber-500/40 bg-amber-500/15 text-amber-400"
                    : "border-emerald-500/40 bg-emerald-500/15 text-emerald-400"
              }`}
            >
              <RiskIcon level={prompt.riskLevel} className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  data-testid="prompt-trigger-type"
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold ${triggerPillClass}`}
                >
                  <TriggerIcon trigger={prompt.trigger} className="h-3.5 w-3.5" />
                  {t(`prompt.triggers.${prompt.trigger}`)}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${riskStyle.chip}`}
                >
                  {t(`risk.levels.${prompt.riskLevel}.label`)}
                </span>
              </div>
              <h2
                id="security-prompt-modal-title"
                className="mt-1.5 text-base font-bold tracking-tight text-white"
              >
                {t("prompt.modalTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("prompt.modalSubtitle")}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            aria-label={t("prompt.closeModal")}
            className="cursor-pointer rounded-md border border-[#2d3548] bg-[#12161f] p-1.5 text-slate-400 transition hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Queue Navigation Bar (if multiple pending prompts) */}
        {prompts.length > 1 && (
          <div className="flex items-center justify-between border-b border-[#222938] bg-[#0e1117] px-4 py-2 text-xs">
            <span
              data-testid="prompt-queue-counter"
              className="font-mono font-semibold text-slate-300"
            >
              {t("prompt.queueCounter", {
                current: safeIndex + 1,
                total: prompts.length,
              })}
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy || safeIndex === 0}
                onClick={() => onSelectIndex(safeIndex - 1)}
                className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1 font-medium text-slate-200 transition hover:bg-[#1c2230] disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                {t("prompt.prevPrompt")}
              </button>
              <button
                type="button"
                disabled={busy || safeIndex >= prompts.length - 1}
                onClick={() => onSelectIndex(safeIndex + 1)}
                className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1 font-medium text-slate-200 transition hover:bg-[#1c2230] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {t("prompt.nextPrompt")}
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* Body */}
        <div className="flex flex-col gap-3.5 overflow-y-auto p-4">
          {/* Upload Spike Highlight */}
          {prompt.estimatedUploadKbps !== null && (
            <div className="flex items-center justify-between gap-3 rounded-md border border-rose-500/40 border-l-2 border-l-rose-500 bg-[#1b1218] px-3.5 py-2.5">
              <div className="flex items-center gap-2">
                <Upload
                  className="h-4 w-4 shrink-0 text-rose-400"
                  aria-hidden="true"
                />
                <span className="text-xs font-semibold uppercase tracking-wider text-rose-200">
                  {t("prompt.uploadRate")}
                </span>
              </div>
              <span
                data-testid="prompt-upload-rate"
                className="font-mono text-sm font-bold tabular-nums text-rose-100"
              >
                {t("prompt.uploadRateValue", {
                  kbps: formatNumber(prompt.estimatedUploadKbps, locale),
                })}
              </span>
            </div>
          )}

          {/* Process & Endpoint Grid */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {/* Process Identity */}
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <Cpu className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("prompt.processSection")}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <span
                  data-testid="prompt-process-name"
                  className="font-mono text-sm font-bold text-white"
                >
                  {prompt.processName ?? t("traffic.unknownProcess")}
                </span>
                <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                  {prompt.pid !== null
                    ? t("traffic.pidLabel", { pid: prompt.pid })
                    : t("traffic.noPid")}
                </span>
              </div>
              {prompt.processPath && (
                <p className="mt-1.5 break-all font-mono text-[11px] text-slate-300">
                  {prompt.processPath}
                </p>
              )}
              {prompt.processSha256 && !hasHashMismatch && (
                <div className="mt-2 flex items-center justify-between gap-2 text-[11px] text-slate-400">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <Fingerprint
                      className="h-3.5 w-3.5 shrink-0 text-sky-400"
                      aria-hidden="true"
                    />
                    <span className="truncate font-mono" title={prompt.processSha256}>
                      SHA-256: {truncateHash(prompt.processSha256, 20)}
                    </span>
                  </div>
                  <button
                    type="button"
                    data-testid="copy-prompt-sha256"
                    onClick={() =>
                      handleCopyHash("process-sha256", prompt.processSha256!)
                    }
                    aria-label={t("common.copySha256", {
                      defaultValue: "Copy SHA-256",
                    })}
                    className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
                  >
                    {copiedKey === "process-sha256" ? (
                      <>
                        <Check
                          className="h-2.5 w-2.5 text-emerald-400"
                          aria-hidden="true"
                        />
                        <span className="text-emerald-300">
                          {t("common.copied", { defaultValue: "Copied" })}
                        </span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-2.5 w-2.5" aria-hidden="true" />
                        <span>{t("common.copy", { defaultValue: "Copy" })}</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* Remote Endpoint */}
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <Globe className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {t("prompt.endpointSection")}
              </div>
              <p
                data-testid="prompt-remote-endpoint"
                className="mt-1.5 font-mono text-sm font-bold text-white"
              >
                {prompt.remoteAddress}:{prompt.remotePort}
              </p>
              {prompt.remoteHost && (
                <p className="mt-0.5 break-all font-mono text-xs text-sky-300">
                  {prompt.remoteHost}
                </p>
              )}
              <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="inline-flex items-center gap-1 rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono font-semibold uppercase text-sky-300">
                  {prompt.protocol}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-medium ${
                    prompt.direction === "outbound"
                      ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {prompt.direction === "outbound" ? (
                    <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <ArrowDownLeft className="h-3 w-3" aria-hidden="true" />
                  )}
                  {t(`traffic.directions.${prompt.direction}`)}
                </span>
              </div>
            </div>
          </div>

          {/* Side-by-side SHA-256 Hash Mismatch Warning */}
          {prompt.expectedSha256 && (
            <div
              data-testid="hash-mismatch-panel"
              className="rounded-md border border-rose-500/45 bg-[#1b1218] p-3"
            >
              <div className="flex items-center gap-2 text-xs font-bold text-rose-200">
                <AlertTriangle
                  className="h-4 w-4 shrink-0 text-rose-400"
                  aria-hidden="true"
                />
                {t("prompt.hashMismatchTitle")}
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="rounded-md border border-emerald-500/30 bg-[#0e1117] p-2">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="block text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                      {t("prompt.expectedHash")}
                    </span>
                    <button
                      type="button"
                      data-testid="copy-expected-sha256"
                      onClick={() =>
                        handleCopyHash("expected-sha256", prompt.expectedSha256!)
                      }
                      aria-label={t("common.copySha256", {
                        defaultValue: "Copy SHA-256",
                      })}
                      className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
                    >
                      {copiedKey === "expected-sha256" ? (
                        <>
                          <Check
                            className="h-2.5 w-2.5 text-emerald-400"
                            aria-hidden="true"
                          />
                          <span className="text-emerald-300">
                            {t("common.copied", { defaultValue: "Copied" })}
                          </span>
                        </>
                      ) : (
                        <Copy className="h-2.5 w-2.5" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                  <code className="mt-1 block break-all font-mono text-[11px] text-emerald-200">
                    {prompt.expectedSha256}
                  </code>
                </div>
                <div className="rounded-md border border-rose-500/40 bg-[#0e1117] p-2">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="block text-[10px] font-semibold uppercase tracking-wider text-rose-300">
                      {t("prompt.currentHash")}
                    </span>
                    {prompt.processSha256 && (
                      <button
                        type="button"
                        data-testid="copy-current-sha256"
                        onClick={() =>
                          handleCopyHash("current-sha256", prompt.processSha256!)
                        }
                        aria-label={t("common.copySha256", {
                          defaultValue: "Copy SHA-256",
                        })}
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
                      >
                        {copiedKey === "current-sha256" ? (
                          <>
                            <Check
                              className="h-2.5 w-2.5 text-emerald-400"
                              aria-hidden="true"
                            />
                            <span className="text-emerald-300">
                              {t("common.copied", { defaultValue: "Copied" })}
                            </span>
                          </>
                        ) : (
                          <Copy className="h-2.5 w-2.5" aria-hidden="true" />
                        )}
                      </button>
                    )}
                  </div>
                  <code className="mt-1 block break-all font-mono text-[11px] text-rose-200">
                    {prompt.processSha256 ?? t("status.notAvailable")}
                  </code>
                </div>
              </div>
            </div>
          )}

          {/* Reasons List */}
          {prompt.reasons.length > 0 && (
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("prompt.reasonsSection")}
              </span>
              <ul className="mt-1.5 flex flex-col gap-1">
                {prompt.reasons.map((reason) => (
                  <li
                    key={reason}
                    className="flex items-start gap-2 text-xs text-slate-200"
                  >
                    <span
                      className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${riskStyle.dot}`}
                      aria-hidden="true"
                    />
                    <span>{translateRiskReason(t, reason)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="text-right font-mono text-[11px] text-slate-500">
            {formatTimestamp(prompt.createdAtUnixMs, locale)}
          </div>
        </div>

        {/* Decision Buttons Footer */}
        <div className="flex flex-col gap-2.5 border-t border-[#222938] bg-[#171c26] px-4 py-3.5">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {/* 1. Allow Once */}
            <button
              type="button"
              disabled={busy}
              data-testid="prompt-decision-allow-once"
              onClick={() => onResolve(prompt.id, "allow_once")}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-md border border-[#2d3548] bg-[#12161f] px-3 py-2 text-xs font-semibold text-slate-100 transition hover:border-sky-500/50 hover:bg-[#1c2230] hover:text-sky-200 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Check className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              {t("prompt.decisions.allow_once")}
            </button>

            {/* 2. Allow Always & Trust Hash */}
            <button
              type="button"
              disabled={busy}
              data-testid="prompt-decision-allow-always"
              onClick={() => onResolve(prompt.id, "allow_always")}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              {t("prompt.decisions.allow_always")}
            </button>

            {/* 3. Not Me — Block Always */}
            <button
              type="button"
              disabled={busy}
              data-testid="prompt-decision-block-always"
              onClick={() => onResolve(prompt.id, "block_always")}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-md border border-rose-500/50 bg-rose-600/20 px-3 py-2 text-xs font-bold text-rose-100 transition hover:bg-rose-600/35 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
              {t("prompt.decisions.block_always")}
            </button>

            {/* 4. Block & Kill Process */}
            <button
              type="button"
              disabled={busy || prompt.pid === null}
              title={
                prompt.pid === null ? t("prompt.decisions.noPidHint") : undefined
              }
              data-testid="prompt-decision-block-and-kill"
              onClick={() => onResolve(prompt.id, "block_and_kill")}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-md border border-rose-500 bg-rose-600 px-3 py-2 text-xs font-bold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Skull className="h-3.5 w-3.5" aria-hidden="true" />
              {t("prompt.decisions.block_and_kill")}
            </button>
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="cursor-pointer text-xs font-medium text-slate-400 transition hover:text-slate-200 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {t("prompt.decideLater")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});
