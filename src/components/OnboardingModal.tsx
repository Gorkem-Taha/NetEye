import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  CheckCircle2,
  Lock,
  Shield,
  Sliders,
  Sparkles,
  X,
} from "lucide-react";
import type { DaemonIpcStatus, DesktopPreferences } from "../types/network";
import { CopyButton } from "./CopyButton";

export type UiMode = "simple" | "expert";

interface OnboardingModalProps {
  open: boolean;
  currentMode: UiMode;
  daemonStatus: DaemonIpcStatus | null;
  desktopPrefs: DesktopPreferences | null;
  dnsProxyRunning: boolean;
  onSelectMode: (mode: UiMode) => void;
  onToggleMinimizeToTray: () => void;
  onStartDnsProxy: () => Promise<void>;
  onClose: () => void;
}

export function OnboardingModal({
  open,
  currentMode,
  daemonStatus,
  desktopPrefs,
  dnsProxyRunning,
  onSelectMode,
  onToggleMinimizeToTray,
  onStartDnsProxy,
  onClose,
}: OnboardingModalProps) {
  const { t } = useTranslation();
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [startingDns, setStartingDns] = useState<boolean>(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const daemonCmd = "sudo neteye-daemon --serve";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-title"
      data-testid="onboarding-modal"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
    >
      <div className="flex w-full max-w-xl flex-col gap-4 rounded-md border border-[#2d3548] bg-[#12161f] p-5 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#222938] pb-3">
          <div className="flex items-center gap-2.5">
            <div className="rounded-md border border-sky-500/35 bg-sky-500/15 p-2 text-sky-300">
              <Sparkles className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="onboarding-title"
                className="text-sm font-bold text-white"
              >
                {t("onboarding.title")}
              </h2>
              <p className="text-[11px] text-slate-400">
                {t("onboarding.stepIndicator", { step, total: 3 })}
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label={t("guide.close")}
            data-testid="onboarding-close-button"
            onClick={onClose}
            className="cursor-pointer rounded p-1 text-slate-400 hover:bg-[#1c2230] hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Step 1: Simple vs Expert Mode */}
        {step === 1 && (
          <div data-testid="onboarding-step-1" className="flex flex-col gap-3">
            <p className="text-xs text-slate-300">{t("onboarding.step1Desc")}</p>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                data-testid="onboarding-choose-simple"
                onClick={() => onSelectMode("simple")}
                className={`flex cursor-pointer flex-col gap-1.5 rounded-md border p-3.5 text-left transition ${
                  currentMode === "simple"
                    ? "border-sky-400 bg-sky-500/15"
                    : "border-[#222938] bg-[#0e1117] hover:border-[#2d3548]"
                }`}
              >
                <span className="flex items-center gap-1.5 text-xs font-bold text-white">
                  <Shield className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                  {t("onboarding.simpleOptionTitle")}
                </span>
                <span className="text-[11px] text-slate-400">
                  {t("onboarding.simpleOptionDesc")}
                </span>
              </button>

              <button
                type="button"
                data-testid="onboarding-choose-expert"
                onClick={() => onSelectMode("expert")}
                className={`flex cursor-pointer flex-col gap-1.5 rounded-md border p-3.5 text-left transition ${
                  currentMode === "expert"
                    ? "border-sky-400 bg-sky-500/15"
                    : "border-[#222938] bg-[#0e1117] hover:border-[#2d3548]"
                }`}
              >
                <span className="flex items-center gap-1.5 text-xs font-bold text-white">
                  <Sliders className="h-4 w-4 text-sky-400" aria-hidden="true" />
                  {t("onboarding.expertOptionTitle")}
                </span>
                <span className="text-[11px] text-slate-400">
                  {t("onboarding.expertOptionDesc")}
                </span>
              </button>
            </div>
          </div>
        )}

        {/* Step 2: Background Daemon & System Tray */}
        {step === 2 && (
          <div data-testid="onboarding-step-2" className="flex flex-col gap-3">
            <p className="text-xs text-slate-300">{t("onboarding.step2Desc")}</p>
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">
                  neteye-daemon
                </span>
                <span
                  className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                    daemonStatus?.connected && daemonStatus.isPrivileged
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                  }`}
                >
                  {daemonStatus?.connected && daemonStatus.isPrivileged
                    ? t("daemon.connectedPrivileged")
                    : t("daemon.offlineLocal")}
                </span>
              </div>
              <div className="mt-2 flex items-center justify-between gap-2 rounded border border-[#222938] bg-[#090c12] px-2.5 py-1.5 font-mono text-[11px] text-sky-300">
                <span className="truncate">{daemonCmd}</span>
                <CopyButton value={daemonCmd} label="Daemon Command" />
              </div>
            </div>

            <div className="flex items-center justify-between rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2.5 text-xs">
              <span className="text-slate-200">{t("daemon.trayTooltip")}</span>
              <button
                type="button"
                onClick={onToggleMinimizeToTray}
                className={`ml-3 shrink-0 cursor-pointer rounded border px-2.5 py-1 font-mono text-[11px] font-semibold ${
                  desktopPrefs?.minimizeToTray
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                    : "border-[#2d3548] bg-[#171c26] text-slate-300"
                }`}
              >
                {desktopPrefs?.minimizeToTray
                  ? t("daemon.trayMinimizeOn")
                  : t("daemon.trayMinimizeOff")}
              </button>
            </div>
          </div>
        )}

        {/* Step 3: Encrypted DNS Shield */}
        {step === 3 && (
          <div data-testid="onboarding-step-3" className="flex flex-col gap-3">
            <p className="text-xs text-slate-300">{t("onboarding.step3Desc")}</p>
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] p-3.5">
              <div className="flex items-center gap-2.5">
                <Lock className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <div>
                  <p className="text-xs font-semibold text-white">
                    {t("simpleMode.cards.dnsTitle")}
                  </p>
                  <p className="text-[11px] text-slate-400">
                    DoH (TLS 1.3) · {dnsProxyRunning ? "127.0.0.1:5354" : "Offline"}
                  </p>
                </div>
              </div>

              {dnsProxyRunning ? (
                <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-200">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {t("onboarding.dnsActive")}
                </span>
              ) : (
                <button
                  type="button"
                  disabled={startingDns}
                  data-testid="onboarding-start-dns"
                  onClick={() => {
                    setStartingDns(true);
                    void onStartDnsProxy().finally(() => setStartingDns(false));
                  }}
                  className="cursor-pointer rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 hover:bg-sky-500/25 disabled:opacity-50"
                >
                  {t("onboarding.startDnsButton")}
                </button>
              )}
            </div>
          </div>
        )}

        {/* Footer Navigation */}
        <div className="flex items-center justify-between border-t border-[#222938] pt-3">
          <button
            type="button"
            disabled={step === 1}
            onClick={() => setStep((s) => (s > 1 ? ((s - 1) as 1 | 2 | 3) : 1))}
            className="cursor-pointer rounded-md border border-[#2d3548] bg-[#171c26] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {t("onboarding.back")}
          </button>

          {step < 3 ? (
            <button
              type="button"
              data-testid="onboarding-next-button"
              onClick={() => setStep((s) => ((s + 1) as 1 | 2 | 3))}
              className="cursor-pointer rounded-md border border-sky-500/45 bg-sky-500/15 px-4 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25"
            >
              {t("onboarding.next")}
            </button>
          ) : (
            <button
              type="button"
              data-testid="onboarding-finish-button"
              onClick={onClose}
              className="cursor-pointer rounded-md border border-emerald-500/45 bg-emerald-500/20 px-4 py-1.5 text-xs font-semibold text-emerald-100 transition hover:bg-emerald-500/30"
            >
              {t("onboarding.finish")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
