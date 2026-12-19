import { useTranslation } from "react-i18next";
import {
  BellRing,
  Lock,
  Power,
  ShieldCheck,
  Sliders,
  Sparkles,
  Wifi,
  WifiOff,
} from "lucide-react";
import type {
  DaemonIpcStatus,
  DesktopPreferences,
  FirewallStateSnapshot,
  NetworkOverview,
  PrivacyStateSnapshot,
  RuleAction,
  RuleTargetType,
  TrafficHistorySnapshot,
} from "../types/network";
import { RISK_STYLES } from "../utils/risk";
import { TrafficHistoryCard } from "./TrafficHistoryCard";

interface SimpleModeViewProps {
  overview: NetworkOverview;
  firewall: FirewallStateSnapshot | null;
  privacy: PrivacyStateSnapshot | null;
  daemonStatus: DaemonIpcStatus | null;
  desktopPrefs: DesktopPreferences | null;
  trafficHistory: TrafficHistorySnapshot | null;
  busy: boolean;
  onToggleKillSwitch: () => void;
  onToggleDnsProxy: (running: boolean) => Promise<void>;
  onToggleMinimizeToTray: () => void;
  onOpenPrompts: () => void;
  onOpenOnboarding: () => void;
  onSwitchToExpert: () => void;
  onClearHistory: () => Promise<void>;
  onQuickRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => void;
  onJumpToTraffic: (query: string) => void;
}

export function SimpleModeView({
  overview,
  firewall,
  privacy,
  daemonStatus,
  desktopPrefs,
  trafficHistory,
  busy,
  onToggleKillSwitch,
  onToggleDnsProxy,
  onToggleMinimizeToTray,
  onOpenPrompts,
  onOpenOnboarding,
  onSwitchToExpert,
  onClearHistory,
  onQuickRule,
  onJumpToTraffic,
}: SimpleModeViewProps) {
  const { t } = useTranslation();

  const riskStyle = RISK_STYLES[overview.overallRisk];
  const killSwitchActive = firewall?.killSwitchActive ?? false;
  const pendingCount = firewall?.pendingPrompts.length ?? 0;
  const dnsProxyRunning = privacy?.runtime.dnsProxyRunning ?? false;

  return (
    <div data-testid="simple-mode-view" className="flex flex-col gap-4">
      {/* Everyday Protection Hero Card */}
      <section className="flex flex-col justify-between gap-4 rounded-md border border-[#222938] bg-[#12161f] p-5 lg:flex-row lg:items-center">
        <div className="flex items-start gap-3.5">
          <div className="rounded-md border border-[#222938] bg-[#171c26] p-2.5 text-sky-400">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-white">
                {t("simpleMode.title")}
              </h2>
              <span
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold ${riskStyle.chip}`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${riskStyle.dot}`}
                  aria-hidden="true"
                />
                {t(`risk.levels.${overview.overallRisk}.label`)}
              </span>
              <span className="inline-flex items-center gap-1 rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 text-[11px] text-slate-300">
                {overview.online ? (
                  <Wifi className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                ) : (
                  <WifiOff className="h-3 w-3 text-rose-400" aria-hidden="true" />
                )}
                {overview.online ? t("status.online") : t("status.offline")}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {t("simpleMode.subtitle")}
            </p>
            {daemonStatus && (
              <p className="mt-1.5 text-[11px] text-slate-400">
                {daemonStatus.connected && daemonStatus.isPrivileged
                  ? t("daemon.connectedPrivileged")
                  : t("daemon.offlineLocal")}{" "}
                · {daemonStatus.hint}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="simple-open-onboarding"
            onClick={onOpenOnboarding}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-[#1c2230]"
          >
            <Sparkles className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            {t("onboarding.openButton")}
          </button>
          <button
            type="button"
            data-testid="simple-switch-expert"
            onClick={onSwitchToExpert}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25"
          >
            <Sliders className="h-3.5 w-3.5" aria-hidden="true" />
            {t("simpleMode.switchExpert")}
          </button>
        </div>
      </section>

      {/* Pending Alert Banner */}
      {pendingCount > 0 && (
        <section className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-950/25 px-4 py-3">
          <div className="flex items-center gap-2 text-xs text-amber-100">
            <BellRing className="h-4 w-4 text-amber-300" aria-hidden="true" />
            <span>{t("prompt.pendingButton", { count: pendingCount })}</span>
          </div>
          <button
            type="button"
            onClick={onOpenPrompts}
            className="cursor-pointer rounded-md border border-amber-400/50 bg-amber-500/20 px-3 py-1 text-xs font-semibold text-amber-100 hover:bg-amber-500/30"
          >
            {t("simpleMode.reviewAlerts")}
          </button>
        </section>
      )}

      {/* 3 Everyday One-Click Protection Controls */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="flex flex-col justify-between gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
              <Power className="h-3.5 w-3.5 text-rose-400" aria-hidden="true" />
              {t("simpleMode.cards.killSwitchTitle")}
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              {t("simpleMode.cards.killSwitchDesc")}
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            data-testid="simple-kill-switch-button"
            onClick={onToggleKillSwitch}
            className={`w-full cursor-pointer rounded-md border px-3 py-2 text-xs font-semibold transition ${
              killSwitchActive
                ? "border-rose-400 bg-rose-600 text-white hover:bg-rose-500"
                : "border-rose-500/40 bg-rose-950/40 text-rose-200 hover:bg-rose-900/50"
            }`}
          >
            {killSwitchActive
              ? t("killSwitch.buttonActive")
              : t("killSwitch.buttonInactive")}
          </button>
        </div>

        <div className="flex flex-col justify-between gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
              <Lock className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              {t("simpleMode.cards.dnsTitle")}
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              {t("simpleMode.cards.dnsDesc")}
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            data-testid="simple-dns-toggle-button"
            onClick={() => void onToggleDnsProxy(!dnsProxyRunning)}
            className={`w-full cursor-pointer rounded-md border px-3 py-2 text-xs font-semibold transition ${
              dnsProxyRunning
                ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-100 hover:bg-emerald-500/25"
                : "border-sky-500/45 bg-sky-500/15 text-sky-100 hover:bg-sky-500/25"
            }`}
          >
            {dnsProxyRunning
              ? t("simpleMode.cards.dnsStop")
              : t("simpleMode.cards.dnsStart")}
          </button>
        </div>

        <div className="flex flex-col justify-between gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
              <ShieldCheck
                className="h-3.5 w-3.5 text-emerald-400"
                aria-hidden="true"
              />
              {t("simpleMode.cards.trayTitle")}
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              {t("simpleMode.cards.trayDesc")}
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleMinimizeToTray}
            className={`w-full cursor-pointer rounded-md border px-3 py-2 text-xs font-semibold transition ${
              desktopPrefs?.minimizeToTray
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-100"
                : "border-[#2d3548] bg-[#171c26] text-slate-200"
            }`}
          >
            {desktopPrefs?.minimizeToTray
              ? t("daemon.trayMinimizeOn")
              : t("daemon.trayMinimizeOff")}
          </button>
        </div>
      </div>

      {/* Offline 24h / 7d / 30d & Per-App History */}
      <TrafficHistoryCard
        history={trafficHistory}
        rules={firewall?.rules ?? []}
        busy={busy}
        onClearHistory={onClearHistory}
        onQuickRule={onQuickRule}
        onJumpToTraffic={onJumpToTraffic}
      />
    </div>
  );
}
