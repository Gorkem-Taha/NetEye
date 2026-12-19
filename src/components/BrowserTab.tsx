import { memo, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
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
  onInstallNativeHost?: (browser: NativeHostBrowser) => Promise<void>;
  onUninstallNativeHost?: (browser: NativeHostBrowser) => Promise<void>;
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

export const BrowserTab = memo(function BrowserTab({
  browser,
  busy,
  syncing,
  locale,
  onUpdateSettings,
  onAddExemptDomain,
  onRemoveExemptDomain,
  onSyncTelemetry,
  onInstallNativeHost,
  onUninstallNativeHost,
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
  const [copiedManifest, setCopiedManifest] = useState<
    "chrome" | "firefox" | null
  >(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyManifest = (target: "chrome" | "firefox", json: string) => {
    void navigator.clipboard?.writeText(json);
    setCopiedManifest(target);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedManifest(null);
    }, 1500);
  };

  if (!browser) {
    return (
      <section
        data-testid="browser-tab-loading"
        className="flex flex-col items-center justify-center gap-2.5 rounded-md border border-[#222938] bg-[#12161f] px-4 py-12 text-center"
      >
        <Puzzle className="h-6 w-6 text-sky-400" aria-hidden="true" />
        <p className="text-xs font-medium text-slate-300">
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
    <div data-testid="browser-tab" className="flex flex-col gap-4">
      {/* ================================================================= */}
      {/* 1. Browser Companion Status & Telemetry Hero Card                 */}
      {/* ================================================================= */}
      <section
        data-testid="browser-hero-card"
        aria-labelledby="browser-hero-heading"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex flex-col gap-3 border-b border-[#222938] pb-3.5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
              <Puzzle className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="browser-hero-heading"
                  className="text-sm font-bold text-slate-100 sm:text-base"
                >
                  {t("browser.hero.title")}
                </h2>
                <span
                  data-testid="browser-connection-badge"
                  data-connected={browser.companionConnected ? "true" : "false"}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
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
                <span className="rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-[11px] text-slate-300">
                  v{browser.extensionVersion}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("browser.hero.subtitle")}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="inline-flex items-center gap-1 rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-sky-300">
                  <Terminal className="h-3 w-3 text-sky-400" aria-hidden="true" />
                  {browser.nativeHostName}
                </span>
                <span className="rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-slate-400">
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
            className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 self-start rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50 lg:self-center"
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
        <div className="mt-3.5 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
          <div className="rounded-md border border-[#222938] border-l-2 border-l-sky-500 bg-[#0e1117] p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("browser.telemetry.trackingParams")}
              </p>
              <Link2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            </div>
            <p
              data-testid="browser-kpi-tracking-params"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-sky-200"
            >
              {formatNumber(browser.telemetry.trackingParamsStripped, locale)}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {t("browser.telemetry.trackingParamsSub", {
                count: browser.strippedParamsCount,
              })}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] border-l-2 border-l-violet-500 bg-[#0e1117] p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("browser.telemetry.fingerprintMitigated")}
              </p>
              <Fingerprint
                className="h-3.5 w-3.5 text-violet-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-fingerprint"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-violet-200"
            >
              {formatNumber(
                browser.telemetry.fingerprintAttemptsMitigated,
                locale,
              )}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {t("browser.telemetry.fingerprintSub")}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] border-l-2 border-l-rose-500 bg-[#0e1117] p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("browser.telemetry.webrtcBlocked")}
              </p>
              <WifiOff
                className="h-3.5 w-3.5 text-rose-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-webrtc"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-rose-200"
            >
              {formatNumber(browser.telemetry.webrtcLeaksBlocked, locale)}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {t("browser.telemetry.webrtcSub")}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] border-l-2 border-l-emerald-500 bg-[#0e1117] p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("browser.telemetry.protectedTabs")}
              </p>
              <Activity
                className="h-3.5 w-3.5 text-emerald-400"
                aria-hidden="true"
              />
            </div>
            <p
              data-testid="browser-kpi-tabs"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-emerald-200"
            >
              {formatNumber(browser.telemetry.activeProtectedTabs, locale)}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {t("browser.telemetry.trackersBlockedSub", {
                count: browser.telemetry.blockedTrackersCount,
              })}
            </p>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 2 & 3. Hardening Controls + Site Exemption Allowlist (2-Column)   */}
      {/* ================================================================= */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* 2. Web & Fingerprint Hardening Controls Card */}
        <section
          data-testid="browser-hardening-card"
          aria-labelledby="browser-hardening-heading"
          className="rounded-md border border-[#222938] bg-[#12161f] p-4 xl:col-span-8"
        >
          <div className="border-b border-[#222938] pb-3">
            <h2
              id="browser-hardening-heading"
              className="text-sm font-bold text-slate-100"
            >
              {t("browser.hardening.title")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("browser.hardening.subtitle")}
            </p>
          </div>

          <form
            onSubmit={(e) => void handleSaveSettings(e)}
            className="mt-3.5 flex flex-col gap-3"
          >
            {/* WebRTC IP Leak Protection */}
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <WifiOff
                    className="h-3.5 w-3.5 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <p className="text-xs font-semibold text-slate-100">
                    {t("browser.hardening.webrtc.label")}
                  </p>
                  <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                    disable_non_proxied_udp
                  </span>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-400">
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
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                  displayedWebrtc
                    ? "border-emerald-400/60 bg-emerald-500/75"
                    : "border-[#2d3548] bg-[#171c26]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                    displayedWebrtc ? "translate-x-5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Fingerprint Hardening Master + 3 Sub-Toggles */}
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3.5">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Fingerprint
                      className="h-3.5 w-3.5 shrink-0 text-violet-400"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-100">
                      {t("browser.hardening.fingerprint.label")}
                    </p>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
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
                  className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                    displayedFingerprint
                      ? "border-violet-400/60 bg-violet-500/75"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      displayedFingerprint ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              <div
                className={`mt-3 grid grid-cols-1 gap-2 border-t border-[#222938] pt-3 md:grid-cols-3 ${
                  displayedFingerprint ? "" : "opacity-60"
                }`}
              >
                {/* Canvas 2D Noise */}
                <div className="flex items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-2">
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
                        ? "border-violet-400/60 bg-violet-500/75"
                        : "border-[#2d3548] bg-[#12161f]"
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                        displayedCanvas ? "translate-x-4" : "translate-x-0.5"
                      }`}
                    />
                  </button>
                </div>

                {/* WebGL Vendor/Renderer Masking */}
                <div className="flex items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-2">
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
                        ? "border-violet-400/60 bg-violet-500/75"
                        : "border-[#2d3548] bg-[#12161f]"
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                        displayedWebgl ? "translate-x-4" : "translate-x-0.5"
                      }`}
                    />
                  </button>
                </div>

                {/* AudioContext Micro-Noise */}
                <div className="flex items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-2">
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
                        ? "border-violet-400/60 bg-violet-500/75"
                        : "border-[#2d3548] bg-[#12161f]"
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                        displayedAudio ? "translate-x-4" : "translate-x-0.5"
                      }`}
                    />
                  </button>
                </div>
              </div>
            </div>

            {/* URL Tracking Param Stripper, GPC, and Kill-Switch Sync */}
            <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-3">
              {/* URL Tracking Parameter Stripper */}
              <div className="flex items-center justify-between gap-2.5 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Link2
                      className="h-3.5 w-3.5 shrink-0 text-sky-400"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-100">
                      {t("browser.hardening.trackingParams.label")}
                    </p>
                    <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-200">
                      {t("browser.hardening.trackingParams.countBadge", {
                        count: browser.strippedParamsCount,
                      })}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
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
                      ? "border-sky-400/60 bg-sky-500/75"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      displayedTracking ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              {/* Global Privacy Control (Sec-GPC: 1) */}
              <div className="flex items-center justify-between gap-2.5 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Globe
                      className="h-3.5 w-3.5 shrink-0 text-emerald-400"
                      aria-hidden="true"
                    />
                    <p className="text-xs font-semibold text-slate-100">
                      {t("browser.hardening.gpc.label")}
                    </p>
                    <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                      Sec-GPC: 1
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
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
                      ? "border-emerald-400/60 bg-emerald-500/75"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      displayedGpc ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              {/* Sync with Desktop Kill-Switch */}
              <div className="flex items-center justify-between gap-2.5 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2.5">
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
                  <p className="mt-0.5 text-[11px] text-slate-400">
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
                      ? "border-rose-400/60 bg-rose-500/75"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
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
                className="rounded-md border border-rose-500/40 bg-[#1b1218] px-3 py-2 text-xs text-rose-200"
              >
                {settingsError}
              </p>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy || savingSettings}
                data-testid="browser-save-settings-button"
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3.5 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                {savingSettings
                  ? t("browser.hardening.savingButton")
                  : t("browser.hardening.saveButton")}
              </button>
            </div>
          </form>
        </section>

        {/* 3. Site Exemption Allowlist Card */}
        <section
          data-testid="browser-exemptions-card"
          aria-labelledby="browser-exemptions-heading"
          className="flex flex-col rounded-md border border-[#222938] bg-[#12161f] p-4 xl:col-span-4"
        >
          <div className="flex items-start justify-between gap-2 border-b border-[#222938] pb-3">
            <div>
              <h2
                id="browser-exemptions-heading"
                className="text-sm font-bold text-slate-100"
              >
                {t("browser.exemptions.title")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("browser.exemptions.subtitle")}
              </p>
            </div>
            <span className="shrink-0 rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {t("browser.exemptions.countBadge", {
                count: browser.settings.exemptDomains.length,
              })}
            </span>
          </div>

          <form
            onSubmit={(e) => void handleAddExemptSubmit(e)}
            className="mt-3.5 flex gap-2"
          >
            <div className="min-w-0 flex-1">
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
                className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={busy || addingDomain}
              data-testid="browser-add-exempt-submit"
              className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-1 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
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
              className="mt-2 rounded-md border border-rose-500/40 bg-[#1b1218] px-2.5 py-1.5 text-xs text-rose-200"
            >
              {domainError}
            </p>
          )}

          <div data-testid="browser-exempt-list" className="mt-3 flex-1">
            {browser.settings.exemptDomains.length === 0 ? (
              <p className="rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-5 text-center text-xs text-slate-400">
                {t("browser.exemptions.empty")}
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {browser.settings.exemptDomains.map((domain) => (
                  <span
                    key={domain}
                    data-testid={`browser-exempt-pill-${domain}`}
                    className="inline-flex items-center gap-1 rounded-md border border-[#2d3548] bg-[#0e1117] py-1 pr-1 pl-2.5 font-mono text-xs text-slate-200"
                  >
                    <span>{domain}</span>
                    <button
                      type="button"
                      disabled={busy}
                      data-testid={`browser-remove-exempt-${domain}`}
                      aria-label={t("browser.exemptions.removeAria", { domain })}
                      onClick={() => void onRemoveExemptDomain(domain)}
                      className="inline-flex h-4 w-4 cursor-pointer items-center justify-center rounded text-slate-400 transition hover:bg-rose-500/20 hover:text-rose-300 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* ================================================================= */}
      {/* 4. Chrome & Firefox MV3 Installation & Native Host Manifests Card */}
      {/* ================================================================= */}
      <section
        data-testid="browser-install-card"
        aria-labelledby="browser-install-heading"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex flex-col gap-2 border-b border-[#222938] pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              id="browser-install-heading"
              className="text-sm font-bold text-slate-100"
            >
              {t("browser.install.title")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("browser.install.subtitle")}
            </p>
          </div>
          <span className="rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-xs text-sky-300">
            {t("browser.install.installedSummary", {
              installed: installedCount,
              total: browser.nativeHostTargets.length,
            })}
          </span>
        </div>

        {/* Detected Native Host Targets */}
        <div
          data-testid="browser-native-targets"
          className="mt-3.5 grid grid-cols-1 gap-2.5 lg:grid-cols-3"
        >
          {browser.nativeHostTargets.map((target) => (
            <article
              key={target.browser}
              data-testid={`browser-target-${target.browser}`}
              className="flex flex-col justify-between gap-1.5 rounded-md border border-[#222938] bg-[#0e1117] p-3"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-slate-100">
                  {getBrowserBadgeLabel(target.browser)}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                    target.installed
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-[#2d3548] bg-[#171c26] text-slate-400"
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
              {(onInstallNativeHost || onUninstallNativeHost) && (
                <div className="mt-2 flex items-center justify-end gap-1.5">
                  {target.installed
                    ? onUninstallNativeHost && (
                        <button
                          type="button"
                          disabled={busy}
                          data-testid={`uninstall-host-${target.browser}`}
                          onClick={() =>
                            void onUninstallNativeHost(target.browser)
                          }
                          className="cursor-pointer rounded border border-[#2d3548] bg-[#171c26] px-2.5 py-1 text-[11px] font-medium text-slate-300 transition hover:bg-[#1c2230] disabled:opacity-50"
                        >
                          {t("browser.install.uninstallButton")}
                        </button>
                      )
                    : onInstallNativeHost && (
                        <button
                          type="button"
                          disabled={busy}
                          data-testid={`install-host-${target.browser}`}
                          onClick={() =>
                            void onInstallNativeHost(target.browser)
                          }
                          className="cursor-pointer rounded border border-sky-500/45 bg-sky-500/15 px-2.5 py-1 text-[11px] font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:opacity-50"
                        >
                          {t("browser.install.installButton")}
                        </button>
                      )}
                </div>
              )}
            </article>
          ))}
        </div>

        {/* Concise 3-Step Unpacked Extension Load Instructions */}
        <div className="mt-3.5 rounded-md border border-[#222938] bg-[#171c26] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-sky-300">
              {t("browser.install.stepsTitle")}
            </h3>
            <span className="rounded border border-[#2d3548] bg-[#0e1117] px-2 py-0.5 font-mono text-[11px] text-sky-300">
              extensions/browser-companion/
            </span>
          </div>
          <ol className="mt-2.5 grid grid-cols-1 gap-2 text-xs text-slate-300 md:grid-cols-3">
            <li className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
              <span className="font-mono text-[11px] font-bold text-sky-400">
                01
              </span>
              <p className="mt-0.5 leading-relaxed">
                {t("browser.install.step1")}
              </p>
            </li>
            <li className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
              <span className="font-mono text-[11px] font-bold text-sky-400">
                02
              </span>
              <p className="mt-0.5 leading-relaxed">
                {t("browser.install.step2")}
              </p>
            </li>
            <li className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
              <span className="font-mono text-[11px] font-bold text-sky-400">
                03
              </span>
              <p className="mt-0.5 leading-relaxed">
                {t("browser.install.step3")}
              </p>
            </li>
          </ol>
          <p className="mt-2 font-mono text-[11px] text-slate-400">
            {t("browser.install.firefoxIdLabel")}:{" "}
            <span className="text-slate-200">{browser.firefoxExtensionId}</span>
          </p>
        </div>

        {/* Collapsible Chrome & Firefox Native Host Manifest JSON Previews */}
        <div className="mt-3.5 grid grid-cols-1 gap-3 lg:grid-cols-2">
          {/* Chrome/Chromium Manifest */}
          <div className="overflow-hidden rounded-md border border-[#222938] bg-[#0e1117]">
            <div className="flex items-center justify-between gap-2 bg-[#171c26] pr-2.5">
              <button
                type="button"
                data-testid="browser-toggle-chrome-manifest"
                aria-expanded={showChromeManifest}
                onClick={() => setShowChromeManifest((prev) => !prev)}
                className="flex flex-1 cursor-pointer items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-semibold text-slate-200 transition hover:bg-[#1c2230]"
              >
                <span className="inline-flex items-center gap-2">
                  <Code2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  {t("browser.install.chromeManifestTitle")}
                </span>
                {showChromeManifest ? (
                  <ChevronUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                ) : (
                  <ChevronDown
                    className="h-3.5 w-3.5 text-slate-400"
                    aria-hidden="true"
                  />
                )}
              </button>
              <button
                type="button"
                data-testid="browser-copy-chrome-manifest"
                onClick={() =>
                  handleCopyManifest("chrome", browser.chromeHostManifestJson)
                }
                aria-label={t("common.copyChromeManifest", {
                  defaultValue: "Copy Chrome manifest JSON",
                })}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#0e1117] px-2 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
              >
                {copiedManifest === "chrome" ? (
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
                    <span>{t("common.copy", { defaultValue: "Copy" })}</span>
                  </>
                )}
              </button>
            </div>
            {showChromeManifest && (
              <pre
                data-testid="browser-chrome-manifest-json"
                className="max-h-64 overflow-auto border-t border-[#222938] bg-[#0a0d12] p-3 font-mono text-xs leading-relaxed text-sky-200"
              >
                {browser.chromeHostManifestJson}
              </pre>
            )}
          </div>

          {/* Firefox Manifest */}
          <div className="overflow-hidden rounded-md border border-[#222938] bg-[#0e1117]">
            <div className="flex items-center justify-between gap-2 bg-[#171c26] pr-2.5">
              <button
                type="button"
                data-testid="browser-toggle-firefox-manifest"
                aria-expanded={showFirefoxManifest}
                onClick={() => setShowFirefoxManifest((prev) => !prev)}
                className="flex flex-1 cursor-pointer items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-semibold text-slate-200 transition hover:bg-[#1c2230]"
              >
                <span className="inline-flex items-center gap-2">
                  <Code2 className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                  {t("browser.install.firefoxManifestTitle")}
                </span>
                {showFirefoxManifest ? (
                  <ChevronUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                ) : (
                  <ChevronDown
                    className="h-3.5 w-3.5 text-slate-400"
                    aria-hidden="true"
                  />
                )}
              </button>
              <button
                type="button"
                data-testid="browser-copy-firefox-manifest"
                onClick={() =>
                  handleCopyManifest("firefox", browser.firefoxHostManifestJson)
                }
                aria-label={t("common.copyFirefoxManifest", {
                  defaultValue: "Copy Firefox manifest JSON",
                })}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#0e1117] px-2 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
              >
                {copiedManifest === "firefox" ? (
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
                    <span>{t("common.copy", { defaultValue: "Copy" })}</span>
                  </>
                )}
              </button>
            </div>
            {showFirefoxManifest && (
              <pre
                data-testid="browser-firefox-manifest-json"
                className="max-h-64 overflow-auto border-t border-[#222938] bg-[#0a0d12] p-3 font-mono text-xs leading-relaxed text-amber-200"
              >
                {browser.firefoxHostManifestJson}
              </pre>
            )}
          </div>
        </div>
      </section>
    </div>
  );
});
