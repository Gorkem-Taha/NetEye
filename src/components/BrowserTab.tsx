import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Cpu,
  EyeOff,
  Fingerprint,
  Globe,
  Link2,
  Plus,
  Power,
  Puzzle,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Volume2,
  WifiOff,
  X,
} from "lucide-react";
import type {
  SyncBrowserCompanionTelemetryArgs,
  UpdateBrowserShieldSettingsArgs,
} from "../services/network";
import type {
  BrowserCompanionStateSnapshot,
  NativeHostBrowser,
} from "../types/network";
import { formatNumber, formatTimestamp } from "../utils/format";

interface BrowserTabProps {
  browser: BrowserCompanionStateSnapshot | null;
  busy: boolean;
  syncing: boolean;
  locale: string;
  onUpdateSettings: (args: UpdateBrowserShieldSettingsArgs) => Promise<void>;
  onAddExemptDomain: (domain: string) => Promise<void>;
  onRemoveExemptDomain: (domain: string) => Promise<void>;
  onSyncTelemetry: (args: SyncBrowserCompanionTelemetryArgs) => Promise<void>;
}

function normalizeClientDomain(raw: string): string {
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, "");
  cleaned = cleaned.split("/")[0] ?? "";
  cleaned = cleaned.split(":")[0] ?? "";
  cleaned = cleaned.replace(/^\*\./, "").replace(/\.+$/, "");
  return cleaned;
}

function isValidDomain(domain: string): boolean {
  return (
    domain.length > 0 &&
    domain.includes(".") &&
    /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)
  );
}

function getBrowserBadgeLabel(browser: NativeHostBrowser): string {
  switch (browser) {
    case "chrome":
      return "Google Chrome";
    case "chromium":
      return "Chromium";
    case "firefox":
      return "Mozilla Firefox";
  }
}

export function BrowserTab({
  browser,
  busy,
  syncing,
  locale,
  onUpdateSettings,
  onAddExemptDomain,
  onRemoveExemptDomain,
  onSyncTelemetry,
}: BrowserTabProps) {
  const { t } = useTranslation();

  // Hardening settings overlay drafts (avoids useEffect state syncing)
  const [webrtcDraft, setWebrtcDraft] = useState<boolean | null>(null);
  const [fingerprintDraft, setFingerprintDraft] = useState<boolean | null>(
    null,
  );
  const [canvasDraft, setCanvasDraft] = useState<boolean | null>(null);
  const [webglDraft, setWebglDraft] = useState<boolean | null>(null);
  const [audioDraft, setAudioDraft] = useState<boolean | null>(null);
  const [trackingDraft, setTrackingDraft] = useState<boolean | null>(null);
  const [gpcDraft, setGpcDraft] = useState<boolean | null>(null);
  const [killSwitchSyncDraft, setKillSwitchSyncDraft] = useState<
    boolean | null
  >(null);
  const [savingSettings, setSavingSettings] = useState<boolean>(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  // Exemption domain form state
  const [domainInput, setDomainInput] = useState<string>("");
  const [domainError, setDomainError] = useState<string | null>(null);
  const [addingDomain, setAddingDomain] = useState<boolean>(false);

  // Collapsible Native Host JSON previews
  const [showChromeManifest, setShowChromeManifest] = useState<boolean>(false);
  const [showFirefoxManifest, setShowFirefoxManifest] =
    useState<boolean>(false);

  if (!browser) {
    return (
      <section
        data-testid="browser-tab-loading"
        className="flex flex-col items-center justify-center gap-3 rounded-2xl border border-slate-800/80 bg-slate-900/60 px-6 py-16 text-center"
      >
        <Puzzle
          className="h-8 w-8 animate-pulse text-cyan-400"
          aria-hidden="true"
        />
        <p className="text-sm font-medium text-slate-300">
          {t("browser.loading")}
        </p>
      </section>
    );
  }

  const displayedWebrtc = webrtcDraft ?? browser.settings.webrtcLeakBlock;
  const displayedFingerprint =
    fingerprintDraft ?? browser.settings.fingerprintHardening;
  const displayedCanvas = canvasDraft ?? browser.settings.canvasNoise;
  const displayedWebgl = webglDraft ?? browser.settings.webglMasking;
  const displayedAudio = audioDraft ?? browser.settings.audioNoise;
  const displayedTracking =
    trackingDraft ?? browser.settings.trackingParamStripping;
  const displayedGpc = gpcDraft ?? browser.settings.globalPrivacyControl;
  const displayedKillSwitchSync =
    killSwitchSyncDraft ?? browser.settings.syncWithDesktopKillSwitch;

  const clearSettingsDrafts = () => {
    setWebrtcDraft(null);
    setFingerprintDraft(null);
    setCanvasDraft(null);
    setWebglDraft(null);
    setAudioDraft(null);
    setTrackingDraft(null);
    setGpcDraft(null);
    setKillSwitchSyncDraft(null);
  };

  const handleSaveSettings = async (event: FormEvent) => {
    event.preventDefault();
    setSettingsError(null);
    setSavingSettings(true);
    try {
      await onUpdateSettings({
        webrtcLeakBlock: displayedWebrtc,
        fingerprintHardening: displayedFingerprint,
        canvasNoise: displayedCanvas,
        webglMasking: displayedWebgl,
        audioNoise: displayedAudio,
        trackingParamStripping: displayedTracking,
        globalPrivacyControl: displayedGpc,
        syncWithDesktopKillSwitch: displayedKillSwitchSync,
      });
      clearSettingsDrafts();
    } catch (err: unknown) {
      setSettingsError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingSettings(false);
    }
  };

  const handleAddExemptSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const normalized = normalizeClientDomain(domainInput);
    if (!isValidDomain(normalized)) {
      setDomainError(t("browser.exemptions.validationInvalid"));
      return;
    }
    if (browser.settings.exemptDomains.includes(normalized)) {
      setDomainError(t("browser.exemptions.validationDuplicate"));
      return;
    }

    setDomainError(null);
    setAddingDomain(true);
    try {
      await onAddExemptDomain(normalized);
      setDomainInput("");
    } catch (err: unknown) {
      setDomainError(err instanceof Error ? err.message : String(err));
    } finally {
      setAddingDomain(false);
    }
  };

  const handleSyncHeartbeat = () => {
    void onSyncTelemetry({
      trackingParamsStripped: browser.telemetry.trackingParamsStripped,
      fingerprintAttemptsMitigated:
        browser.telemetry.fingerprintAttemptsMitigated,
      webrtcLeaksBlocked: browser.telemetry.webrtcLeaksBlocked,
      blockedTrackersCount: browser.telemetry.blockedTrackersCount,
      activeProtectedTabs: Math.max(1, browser.telemetry.activeProtectedTabs),
    });
  };

  const installedCount = browser.nativeHostTargets.filter(
    (target) => target.installed,
  ).length;

  return (
    <div data-testid="browser-tab" className="flex flex-col gap-6">
      {/* ================================================================= */}
      {/* 1. Browser Companion Status & Telemetry Hero Card                 */}
      {/* ================================================================= */}
      <section
        data-testid="browser-hero-card"
        aria-labelledby="browser-hero-heading"
        className="rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 sm:p-5"
      >
        <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 rounded-xl border border-cyan-500/35 bg-cyan-500/15 p-2.5 text-cyan-300">
              <Puzzle className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="browser-hero-heading"
                  className="text-base font-bold text-white sm:text-lg"
                >
                  {t("browser.hero.title")}
                </h2>
                <span
                  data-testid="browser-connection-badge"
                  data-connected={browser.companionConnected ? "true" : "false"}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                    browser.companionConnected
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      browser.companionConnected
                        ? "bg-emerald-400"
                        : "bg-amber-400"
                    }`}
                    aria-hidden="true"
                  />
                  {browser.companionConnected
                    ? t("browser.hero.connected")
                    : t("browser.hero.standby")}
                </span>
                <span className="rounded-full border border-slate-700 bg-slate-950/80 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                  v{browser.extensionVersion}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {t("browser.hero.subtitle")}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
                <span className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-slate-950/80 px-2 py-0.5 font-mono text-cyan-200">
                  <Terminal className="h-3 w-3 text-cyan-400" aria-hidden="true" />
                  {browser.nativeHostName}
                </span>
                <span className="rounded-md border border-slate-800 bg-slate-950/80 px-2 py-0.5 font-mono text-slate-400">
                  {t("browser.hero.lastHeartbeat", {
                    time: browser.lastHeartbeatUnixMs
                      ? formatTimestamp(browser.lastHeartbeatUnixMs, locale)
                      : t("browser.hero.neverHeartbeat"),
                  })}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={busy || syncing}
            data-testid="browser-sync-heartbeat-button"
            onClick={handleSyncHeartbeat}
            className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 self-start rounded-lg border border-cyan-500/45 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-50 lg:self-center"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            {syncing
              ? t("browser.hero.syncingButton")
              : t("browser.hero.syncButton")}
          </button>
        </div>

        {/* 4 Telemetry KPI Tiles */}
        <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-xl border border-cyan-500/25 bg-cyan-950/20 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                {t("browser.telemetry.trackingParams")}
              </p>
              <Link2 className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
            </div>
            <p
              data-testid="browser-kpi-tracking-params"
              className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-cyan-100"
            >
              {formatNumber(browser.telemetry.trackingParamsStripped, locale)}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {t("browser.telemetry.trackingParamsSub", {
                count: browser.strippedParamsCount,
              })}
            </p>
          </div>

          <div className="rounded-xl border border-violet-500/25 bg-violet-950/20 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-violet-300">
                {t("browser.telemetry.fingerprintMitigated")}
              </p>
              <Fingerprint
                className="h-3.5 w-3.5 text-violet-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-fingerprint"
              className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-violet-100"
            >
              {formatNumber(
                browser.telemetry.fingerprintAttemptsMitigated,
                locale,
              )}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {t("browser.telemetry.fingerprintSub")}
            </p>
          </div>

          <div className="rounded-xl border border-rose-500/25 bg-rose-950/20 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-rose-300">
                {t("browser.telemetry.webrtcBlocked")}
              </p>
              <WifiOff
                className="h-3.5 w-3.5 text-rose-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-webrtc"
              className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-rose-100"
            >
              {formatNumber(browser.telemetry.webrtcLeaksBlocked, locale)}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {t("browser.telemetry.webrtcSub")}
            </p>
          </div>

          <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/20 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                {t("browser.telemetry.protectedTabs")}
              </p>
              <Activity
                className="h-3.5 w-3.5 text-emerald-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-tabs"
              className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-emerald-100"
            >
              {formatNumber(browser.telemetry.activeProtectedTabs, locale)}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {t("browser.telemetry.trackersBlockedSub", {
                count: browser.telemetry.blockedTrackersCount,
              })}
            </p>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 2. Web & Fingerprint Hardening Controls Card                      */}
      {/* ================================================================= */}
      <section
        data-testid="browser-hardening-card"
        aria-labelledby="browser-hardening-heading"
        className="rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 sm:p-5"
      >
        <div className="border-b border-slate-800/80 pb-4">
          <h2
            id="browser-hardening-heading"
            className="text-base font-bold text-white"
          >
            {t("browser.hardening.title")}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {t("browser.hardening.subtitle")}
          </p>
        </div>

        <form
          onSubmit={(e) => void handleSaveSettings(e)}
          className="mt-4 flex flex-col gap-3.5"
        >
          {/* WebRTC IP Leak Protection */}
          <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <WifiOff
                  className="h-4 w-4 shrink-0 text-rose-400"
                  aria-hidden="true"
                />
                <p className="text-xs font-semibold text-slate-100 sm:text-sm">
                  {t("browser.hardening.webrtc.label")}
                </p>
                <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                  disable_non_proxied_udp
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {t("browser.hardening.webrtc.description")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={displayedWebrtc}
              aria-label={t("browser.hardening.webrtc.label")}
              data-testid="browser-toggle-webrtc"
              onClick={() => setWebrtcDraft(!displayedWebrtc)}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition ${
                displayedWebrtc
                  ? "border-emerald-400/60 bg-emerald-500/80"
                  : "border-slate-700 bg-slate-800"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                  displayedWebrtc ? "translate-x-5" : "translate-x-1"
                }`}
              />
            </button>
          </div>

          {/* Fingerprint Hardening Master + 3 Sub-Toggles */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <Fingerprint
                    className="h-4 w-4 shrink-0 text-violet-400"
                    aria-hidden="true"
                  />
                  <p className="text-xs font-semibold text-slate-100 sm:text-sm">
                    {t("browser.hardening.fingerprint.label")}
                  </p>
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  {t("browser.hardening.fingerprint.description")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={displayedFingerprint}
                aria-label={t("browser.hardening.fingerprint.label")}
                data-testid="browser-toggle-fingerprint"
                onClick={() => setFingerprintDraft(!displayedFingerprint)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition ${
                  displayedFingerprint
                    ? "border-violet-400/60 bg-violet-500/80"
                    : "border-slate-700 bg-slate-800"
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                    displayedFingerprint ? "translate-x-5" : "translate-x-1"
                  }`}
                />
              </button>
            </div>

            <div
              className={`mt-3.5 grid grid-cols-1 gap-2.5 border-t border-slate-800/80 pt-3.5 md:grid-cols-3 ${
                displayedFingerprint ? "" : "opacity-60"
              }`}
            >
              {/* Canvas 2D Noise */}
              <div className="flex items-center justify-between gap-2.5 rounded-lg border border-slate-800/90 bg-slate-900/70 px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <EyeOff
                      className="h-3.5 w-3.5 shrink-0 text-violet-300"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-200">
                      {t("browser.hardening.canvas.label")}
                    </p>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {t("browser.hardening.canvas.description")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={displayedCanvas}
                  aria-label={t("browser.hardening.canvas.label")}
                  data-testid="browser-toggle-canvas"
                  disabled={!displayedFingerprint}
                  onClick={() => setCanvasDraft(!displayedCanvas)}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed ${
                    displayedCanvas && displayedFingerprint
                      ? "border-violet-400/60 bg-violet-500/80"
                      : "border-slate-700 bg-slate-800"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                      displayedCanvas ? "translate-x-4" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              {/* WebGL Vendor/Renderer Masking */}
              <div className="flex items-center justify-between gap-2.5 rounded-lg border border-slate-800/90 bg-slate-900/70 px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Cpu
                      className="h-3.5 w-3.5 shrink-0 text-violet-300"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-200">
                      {t("browser.hardening.webgl.label")}
                    </p>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {t("browser.hardening.webgl.description")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={displayedWebgl}
                  aria-label={t("browser.hardening.webgl.label")}
                  data-testid="browser-toggle-webgl"
                  disabled={!displayedFingerprint}
                  onClick={() => setWebglDraft(!displayedWebgl)}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed ${
                    displayedWebgl && displayedFingerprint
                      ? "border-violet-400/60 bg-violet-500/80"
                      : "border-slate-700 bg-slate-800"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                      displayedWebgl ? "translate-x-4" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              {/* AudioContext Micro-Noise */}
              <div className="flex items-center justify-between gap-2.5 rounded-lg border border-slate-800/90 bg-slate-900/70 px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Volume2
                      className="h-3.5 w-3.5 shrink-0 text-violet-300"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-200">
                      {t("browser.hardening.audio.label")}
                    </p>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {t("browser.hardening.audio.description")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={displayedAudio}
                  aria-label={t("browser.hardening.audio.label")}
                  data-testid="browser-toggle-audio"
                  disabled={!displayedFingerprint}
                  onClick={() => setAudioDraft(!displayedAudio)}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed ${
                    displayedAudio && displayedFingerprint
                      ? "border-violet-400/60 bg-violet-500/80"
                      : "border-slate-700 bg-slate-800"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                      displayedAudio ? "translate-x-4" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>
            </div>
          </div>

          {/* URL Tracking Param Stripper, GPC, and Kill-Switch Sync */}
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            {/* URL Tracking Parameter Stripper */}
            <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Link2
                    className="h-3.5 w-3.5 shrink-0 text-cyan-400"
                    aria-hidden="true"
                  />
                  <p className="text-xs font-semibold text-slate-100">
                    {t("browser.hardening.trackingParams.label")}
                  </p>
                  <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                    {t("browser.hardening.trackingParams.countBadge", {
                      count: browser.strippedParamsCount,
                    })}
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {t("browser.hardening.trackingParams.description")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={displayedTracking}
                aria-label={t("browser.hardening.trackingParams.label")}
                data-testid="browser-toggle-tracking-params"
                onClick={() => setTrackingDraft(!displayedTracking)}
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                  displayedTracking
                    ? "border-cyan-400/60 bg-cyan-500/80"
                    : "border-slate-700 bg-slate-800"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                    displayedTracking ? "translate-x-5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Global Privacy Control (Sec-GPC: 1) */}
            <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Globe
                    className="h-3.5 w-3.5 shrink-0 text-emerald-400"
                    aria-hidden="true"
                  />
                  <p className="text-xs font-semibold text-slate-100">
                    {t("browser.hardening.gpc.label")}
                  </p>
                  <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                    Sec-GPC: 1
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {t("browser.hardening.gpc.description")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={displayedGpc}
                aria-label={t("browser.hardening.gpc.label")}
                data-testid="browser-toggle-gpc"
                onClick={() => setGpcDraft(!displayedGpc)}
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                  displayedGpc
                    ? "border-emerald-400/60 bg-emerald-500/80"
                    : "border-slate-700 bg-slate-800"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                    displayedGpc ? "translate-x-5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Sync with Desktop Kill-Switch */}
            <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Power
                    className="h-3.5 w-3.5 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <p className="text-xs font-semibold text-slate-100">
                    {t("browser.hardening.killSwitchSync.label")}
                  </p>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {t("browser.hardening.killSwitchSync.description")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={displayedKillSwitchSync}
                aria-label={t("browser.hardening.killSwitchSync.label")}
                data-testid="browser-toggle-kill-switch-sync"
                onClick={() =>
                  setKillSwitchSyncDraft(!displayedKillSwitchSync)
                }
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                  displayedKillSwitchSync
                    ? "border-rose-400/60 bg-rose-500/80"
                    : "border-slate-700 bg-slate-800"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                    displayedKillSwitchSync
                      ? "translate-x-5"
                      : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>
          </div>

          {settingsError && (
            <p
              role="alert"
              className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200"
            >
              {settingsError}
            </p>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy || savingSettings}
              data-testid="browser-save-settings-button"
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-cyan-500/45 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              {savingSettings
                ? t("browser.hardening.savingButton")
                : t("browser.hardening.saveButton")}
            </button>
          </div>
        </form>
      </section>

      {/* ================================================================= */}
      {/* 3. Site Exemption Allowlist Card                                  */}
      {/* ================================================================= */}
      <section
        data-testid="browser-exemptions-card"
        aria-labelledby="browser-exemptions-heading"
        className="rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 sm:p-5"
      >
        <div className="flex flex-col gap-1 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              id="browser-exemptions-heading"
              className="text-base font-bold text-white"
            >
              {t("browser.exemptions.title")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("browser.exemptions.subtitle")}
            </p>
          </div>
          <span className="rounded-full border border-slate-700 bg-slate-950/80 px-2.5 py-0.5 font-mono text-xs text-slate-300">
            {t("browser.exemptions.countBadge", {
              count: browser.settings.exemptDomains.length,
            })}
          </span>
        </div>

        <form
          onSubmit={(e) => void handleAddExemptSubmit(e)}
          className="mt-4 flex flex-col gap-2.5 sm:flex-row"
        >
          <div className="flex-1">
            <label htmlFor="browser-exempt-domain" className="sr-only">
              {t("browser.exemptions.inputLabel")}
            </label>
            <input
              id="browser-exempt-domain"
              type="text"
              data-testid="browser-exempt-domain-input"
              value={domainInput}
              onChange={(e) => {
                setDomainInput(e.target.value);
                if (domainError) setDomainError(null);
              }}
              placeholder={t("browser.exemptions.inputPlaceholder")}
              className="w-full rounded-lg border border-slate-700 bg-slate-950/80 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={busy || addingDomain}
            data-testid="browser-add-exempt-submit"
            className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-cyan-500/45 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {addingDomain
              ? t("browser.exemptions.addingButton")
              : t("browser.exemptions.addButton")}
          </button>
        </form>

        {domainError && (
          <p
            role="alert"
            data-testid="browser-exempt-error"
            className="mt-2.5 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-1.5 text-xs text-rose-200"
          >
            {domainError}
          </p>
        )}

        <div data-testid="browser-exempt-list" className="mt-4">
          {browser.settings.exemptDomains.length === 0 ? (
            <p className="rounded-xl border border-slate-800 bg-slate-950/50 px-4 py-6 text-center text-xs text-slate-400">
              {t("browser.exemptions.empty")}
            </p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {browser.settings.exemptDomains.map((domain) => (
                <span
                  key={domain}
                  data-testid={`browser-exempt-pill-${domain}`}
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-950/85 py-1 pr-1.5 pl-3 font-mono text-xs text-slate-200"
                >
                  <span>{domain}</span>
                  <button
                    type="button"
                    disabled={busy}
                    data-testid={`browser-remove-exempt-${domain}`}
                    aria-label={t("browser.exemptions.removeAria", { domain })}
                    onClick={() => void onRemoveExemptDomain(domain)}
                    className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-full text-slate-400 transition hover:bg-rose-500/20 hover:text-rose-300 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* ================================================================= */}
      {/* 4. Chrome & Firefox MV3 Installation & Native Host Manifests Card */}
      {/* ================================================================= */}
      <section
        data-testid="browser-install-card"
        aria-labelledby="browser-install-heading"
        className="rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 sm:p-5"
      >
        <div className="flex flex-col gap-2 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              id="browser-install-heading"
              className="text-base font-bold text-white"
            >
              {t("browser.install.title")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("browser.install.subtitle")}
            </p>
          </div>
          <span className="rounded-full border border-slate-700 bg-slate-950/80 px-2.5 py-0.5 font-mono text-xs text-cyan-200">
            {t("browser.install.installedSummary", {
              installed: installedCount,
              total: browser.nativeHostTargets.length,
            })}
          </span>
        </div>

        {/* Detected Native Host Targets */}
        <div
          data-testid="browser-native-targets"
          className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-3"
        >
          {browser.nativeHostTargets.map((target) => (
            <article
              key={target.browser}
              data-testid={`browser-target-${target.browser}`}
              className="flex flex-col justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/65 p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-white">
                  {getBrowserBadgeLabel(target.browser)}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    target.installed
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-slate-700 bg-slate-800/80 text-slate-400"
                  }`}
                >
                  {target.installed && (
                    <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  )}
                  {target.installed
                    ? t("browser.install.installed")
                    : t("browser.install.notInstalled")}
                </span>
              </div>
              <p className="break-all font-mono text-[11px] text-slate-400">
                {target.manifestPath}
              </p>
            </article>
          ))}
        </div>

        {/* Concise 3-Step Unpacked Extension Load Instructions */}
        <div className="mt-4 rounded-xl border border-cyan-500/25 bg-cyan-950/15 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-200">
              {t("browser.install.stepsTitle")}
            </h3>
            <span className="rounded border border-cyan-500/30 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
              extensions/browser-companion/
            </span>
          </div>
          <ol className="mt-2.5 grid grid-cols-1 gap-2.5 text-xs text-slate-300 md:grid-cols-3">
            <li className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
              <span className="font-mono text-[11px] font-bold text-cyan-400">
                01
              </span>
              <p className="mt-1 leading-relaxed">
                {t("browser.install.step1")}
              </p>
            </li>
            <li className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
              <span className="font-mono text-[11px] font-bold text-cyan-400">
                02
              </span>
              <p className="mt-1 leading-relaxed">
                {t("browser.install.step2")}
              </p>
            </li>
            <li className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
              <span className="font-mono text-[11px] font-bold text-cyan-400">
                03
              </span>
              <p className="mt-1 leading-relaxed">
                {t("browser.install.step3")}
              </p>
            </li>
          </ol>
          <p className="mt-2.5 font-mono text-[11px] text-slate-400">
            {t("browser.install.firefoxIdLabel")}:{" "}
            <span className="text-slate-200">{browser.firefoxExtensionId}</span>
          </p>
        </div>

        {/* Collapsible Chrome & Firefox Native Host Manifest JSON Previews */}
        <div className="mt-4 flex flex-col gap-3">
          {/* Chrome/Chromium Manifest */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
            <button
              type="button"
              data-testid="browser-toggle-chrome-manifest"
              aria-expanded={showChromeManifest}
              onClick={() => setShowChromeManifest((prev) => !prev)}
              className="flex w-full cursor-pointer items-center justify-between gap-2 px-4 py-3 text-left text-xs font-semibold text-slate-200 transition hover:bg-slate-800/40"
            >
              <span className="inline-flex items-center gap-2">
                <Code2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                {t("browser.install.chromeManifestTitle")}
              </span>
              {showChromeManifest ? (
                <ChevronUp className="h-4 w-4 text-slate-400" aria-hidden="true" />
              ) : (
                <ChevronDown
                  className="h-4 w-4 text-slate-400"
                  aria-hidden="true"
                />
              )}
            </button>
            {showChromeManifest && (
              <pre
                data-testid="browser-chrome-manifest-json"
                className="overflow-x-auto border-t border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-cyan-200"
              >
                {browser.chromeHostManifestJson}
              </pre>
            )}
          </div>

          {/* Firefox Manifest */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
            <button
              type="button"
              data-testid="browser-toggle-firefox-manifest"
              aria-expanded={showFirefoxManifest}
              onClick={() => setShowFirefoxManifest((prev) => !prev)}
              className="flex w-full cursor-pointer items-center justify-between gap-2 px-4 py-3 text-left text-xs font-semibold text-slate-200 transition hover:bg-slate-800/40"
            >
              <span className="inline-flex items-center gap-2">
                <Code2 className="h-4 w-4 text-amber-400" aria-hidden="true" />
                {t("browser.install.firefoxManifestTitle")}
              </span>
              {showFirefoxManifest ? (
                <ChevronUp className="h-4 w-4 text-slate-400" aria-hidden="true" />
              ) : (
                <ChevronDown
                  className="h-4 w-4 text-slate-400"
                  aria-hidden="true"
                />
              )}
            </button>
            {showFirefoxManifest && (
              <pre
                data-testid="browser-firefox-manifest-json"
                className="overflow-x-auto border-t border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-amber-200"
              >
                {browser.firefoxHostManifestJson}
              </pre>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
