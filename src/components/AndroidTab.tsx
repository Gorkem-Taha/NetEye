import { memo, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Cpu,
  Globe,
  Info,
  Layers,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Signal,
  Smartphone,
  Terminal,
  Usb,
  Wifi,
} from "lucide-react";
import type {
  SetAndroidAppPolicyArgs,
  UpdateAndroidVpnConfigArgs,
} from "../services/network";
import type {
  AndroidAppCategory,
  AndroidAppPolicy,
  AndroidStateSnapshot,
  AndroidUpstreamExit,
  AndroidVpnMode,
} from "../types/network";
import { formatBytes } from "../utils/format";
import { RISK_STYLES, translateRiskReason } from "../utils/risk";
import { RiskIcon } from "./RiskIcons";

interface AndroidTabProps {
  android: AndroidStateSnapshot | null;
  busy: boolean;
  scanningAdb: boolean;
  onUpdateVpnConfig: (args: UpdateAndroidVpnConfigArgs) => Promise<void>;
  onSetAppPolicy: (args: SetAndroidAppPolicyArgs) => Promise<void>;
  onAddAppEntry: (
    packageName: string,
    appName: string,
    category: AndroidAppCategory,
  ) => Promise<void>;
  onSetRootConsent: (consented: boolean) => Promise<void>;
  onScanAdbDevices: () => Promise<void>;
}

type AppFilterKind = "all" | "blocked" | "user" | "system" | "flagged";

const NETEYE_SELF_PACKAGE = "com.owog.neteye";

const UPSTREAM_EXITS: AndroidUpstreamExit[] = [
  "direct_filtered",
  "wireguard",
  "tor",
];

function getExitButtonAccent(exit: AndroidUpstreamExit, active: boolean): string {
  if (!active) {
    return "border-[#222938] bg-[#0e1117] text-slate-300 hover:border-[#2d3548] hover:bg-[#1c2230] hover:text-white";
  }
  switch (exit) {
    case "wireguard":
      return "border-emerald-500/50 bg-emerald-500/15 text-emerald-200";
    case "tor":
      return "border-violet-500/50 bg-violet-500/15 text-violet-200";
    default:
      return "border-sky-500/50 bg-sky-500/15 text-sky-200";
  }
}

export const AndroidTab = memo(function AndroidTab({
  android,
  busy,
  scanningAdb,
  onUpdateVpnConfig,
  onSetAppPolicy,
  onAddAppEntry,
  onSetRootConsent,
  onScanAdbDevices,
}: AndroidTabProps) {
  const { t } = useTranslation();

  // VPN Tunnel config drafts (overlay pattern avoids syncing state in effects)
  const [enabledDraft, setEnabledDraft] = useState<boolean | null>(null);
  const [modeDraft, setModeDraft] = useState<AndroidVpnMode | null>(null);
  const [exitDraft, setExitDraft] = useState<AndroidUpstreamExit | null>(null);
  const [dnsDraft, setDnsDraft] = useState<string | null>(null);
  const [adsDraft, setAdsDraft] = useState<boolean | null>(null);
  const [bgDraft, setBgDraft] = useState<boolean | null>(null);
  const [lockdownDraft, setLockdownDraft] = useState<boolean | null>(null);
  const [notifyDraft, setNotifyDraft] = useState<boolean | null>(null);
  const [vpnError, setVpnError] = useState<string | null>(null);
  const [savingVpn, setSavingVpn] = useState<boolean>(false);

  // Per-app firewall filter & search state
  const [filterKind, setFilterKind] = useState<AppFilterKind>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  // Inline Add Package Policy form state
  const [newPackageName, setNewPackageName] = useState<string>("");
  const [newAppName, setNewAppName] = useState<string>("");
  const [newCategory, setNewCategory] = useState<AndroidAppCategory>("user");
  const [addFormError, setAddFormError] = useState<string | null>(null);
  const [addingApp, setAddingApp] = useState<boolean>(false);

  // Collapsible NetEyeVpnService JSON preview
  const [showVpnPlanJson, setShowVpnPlanJson] = useState<boolean>(false);
  const [copiedVpnJson, setCopiedVpnJson] = useState<boolean>(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyVpnJson = (json: string) => {
    void navigator.clipboard?.writeText(json);
    setCopiedVpnJson(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedVpnJson(false);
    }, 1500);
  };

  const filterCounts = useMemo(() => {
    const apps = android?.apps ?? [];
    return {
      all: apps.length,
      blocked: apps.filter((a) => a.blocked).length,
      user: apps.filter((a) => a.category === "user").length,
      system: apps.filter((a) => a.category === "system").length,
      flagged: apps.filter((a) => a.riskLevel !== "safe").length,
    };
  }, [android]);

  const filteredApps = useMemo(() => {
    const apps = android?.apps ?? [];
    const q = searchQuery.trim().toLowerCase();

    return apps.filter((app) => {
      if (filterKind === "blocked" && !app.blocked) return false;
      if (filterKind === "user" && app.category !== "user") return false;
      if (filterKind === "system" && app.category !== "system") return false;
      if (filterKind === "flagged" && app.riskLevel === "safe") return false;

      if (q.length > 0) {
        const matchName = app.appName.toLowerCase().includes(q);
        const matchPkg = app.packageName.toLowerCase().includes(q);
        if (!matchName && !matchPkg) return false;
      }

      return true;
    });
  }, [android, filterKind, searchQuery]);

  if (!android) {
    return (
      <section
        data-testid="android-tab-loading"
        className="flex flex-col items-center justify-center gap-2.5 rounded-md border border-[#222938] bg-[#12161f] px-4 py-12 text-center"
      >
        <Smartphone className="h-6 w-6 text-sky-400" aria-hidden="true" />
        <p className="text-xs font-medium text-slate-300">
          {t("android.loading")}
        </p>
      </section>
    );
  }

  const displayedEnabled = enabledDraft ?? android.vpnConfig.enabled;
  const displayedMode = modeDraft ?? android.vpnConfig.mode;
  const displayedExit = exitDraft ?? android.vpnConfig.upstreamExit;
  const displayedDns = dnsDraft ?? android.vpnConfig.dnsServer;
  const displayedAds = adsDraft ?? android.vpnConfig.blockAdsTrackers;
  const displayedBg = bgDraft ?? android.vpnConfig.blockBackgroundByDefault;
  const displayedLockdown = lockdownDraft ?? android.vpnConfig.strictLockdown;
  const displayedNotify =
    notifyDraft ?? android.vpnConfig.notifyNewAppConnections;

  const clearVpnDrafts = () => {
    setEnabledDraft(null);
    setModeDraft(null);
    setExitDraft(null);
    setDnsDraft(null);
    setAdsDraft(null);
    setBgDraft(null);
    setLockdownDraft(null);
    setNotifyDraft(null);
  };

  const handleSaveVpnConfig = async (event: FormEvent) => {
    event.preventDefault();
    const trimmedDns = displayedDns.trim();
    if (!trimmedDns) {
      setVpnError(t("android.vpn.validationDns"));
      return;
    }

    setVpnError(null);
    setSavingVpn(true);
    try {
      await onUpdateVpnConfig({
        enabled: displayedEnabled,
        mode: displayedMode,
        upstreamExit: displayedExit,
        dnsServer: trimmedDns,
        blockAdsTrackers: displayedAds,
        blockBackgroundByDefault: displayedBg,
        strictLockdown: displayedLockdown,
        notifyNewAppConnections: displayedNotify,
      });
      clearVpnDrafts();
    } catch (err: unknown) {
      setVpnError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingVpn(false);
    }
  };

  const handleAddAppSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const pkg = newPackageName.trim();
    const name = newAppName.trim();
    if (!pkg || !name) {
      setAddFormError(t("android.apps.addForm.validationEmpty"));
      return;
    }
    if (!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/.test(pkg)) {
      setAddFormError(t("android.apps.addForm.validationFormat"));
      return;
    }

    setAddFormError(null);
    setAddingApp(true);
    try {
      await onAddAppEntry(pkg, name, newCategory);
      setNewPackageName("");
      setNewAppName("");
      setNewCategory("user");
    } catch (err: unknown) {
      setAddFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setAddingApp(false);
    }
  };

  const handleUpdateAppPolicy = (
    app: AndroidAppPolicy,
    patch: Partial<Omit<SetAndroidAppPolicyArgs, "packageName">>,
  ) => {
    void onSetAppPolicy({
      packageName: app.packageName,
      blocked: patch.blocked ?? app.blocked,
      allowWifi: patch.allowWifi ?? app.allowWifi,
      allowCellular: patch.allowCellular ?? app.allowCellular,
      allowBackground: patch.allowBackground ?? app.allowBackground,
      routeViaExit: patch.routeViaExit ?? app.routeViaExit,
    });
  };

  const filterPills: { id: AppFilterKind; label: string; count: number }[] = [
    { id: "all", label: t("android.apps.filters.all"), count: filterCounts.all },
    {
      id: "blocked",
      label: t("android.apps.filters.blocked"),
      count: filterCounts.blocked,
    },
    {
      id: "user",
      label: t("android.apps.filters.user"),
      count: filterCounts.user,
    },
    {
      id: "system",
      label: t("android.apps.filters.system"),
      count: filterCounts.system,
    },
    {
      id: "flagged",
      label: t("android.apps.filters.flagged"),
      count: filterCounts.flagged,
    },
  ];

  const { rootDiagnostics } = android;

  return (
    <div data-testid="android-tab" className="flex flex-col gap-4">
      {/* ================================================================= */}
      {/* 1. Android VpnService Tunnel Control Hero Card                    */}
      {/* ================================================================= */}
      <section
        data-testid="android-vpn-hero"
        aria-labelledby="android-vpn-heading"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        {/* Hero Header */}
        <div className="flex flex-col gap-3 border-b border-[#222938] pb-3.5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
              <Smartphone className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="android-vpn-heading"
                  className="text-sm font-bold text-slate-100 sm:text-base"
                >
                  {t("android.vpn.title")}
                </h2>
                <span
                  data-testid="android-platform-pill"
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                    android.isRunningOnAndroid
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-sky-500/40 bg-sky-500/15 text-sky-200"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      android.isRunningOnAndroid
                        ? "bg-emerald-400"
                        : "bg-sky-400"
                    }`}
                    aria-hidden="true"
                  />
                  {android.isRunningOnAndroid
                    ? t("android.platform.androidDevice")
                    : t("android.platform.desktopStaging")}
                </span>
                <span className="rounded border border-[#222938] bg-[#0e1117] px-2 py-0.5 font-mono text-[11px] text-slate-300">
                  {t("android.platform.runtimeLabel", {
                    platform: android.runtimePlatform,
                  })}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("android.vpn.subtitle")}
              </p>
            </div>
          </div>

          {/* Rootless VpnService Master Switch */}
          <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2 sm:justify-end">
            <div className="text-left sm:text-right">
              <p className="text-xs font-semibold text-slate-100">
                {t("android.vpn.activeLabel")}
              </p>
              <p
                className={`text-[11px] font-medium ${
                  displayedEnabled ? "text-emerald-300" : "text-slate-400"
                }`}
              >
                {displayedEnabled
                  ? t("android.vpn.activeState")
                  : t("android.vpn.inactiveState")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={displayedEnabled}
              aria-label={t("android.vpn.toggleLabel")}
              data-testid="android-vpn-enabled-toggle"
              disabled={busy || savingVpn}
              onClick={() => setEnabledDraft(!displayedEnabled)}
              className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                displayedEnabled
                  ? "border-emerald-400/60 bg-emerald-500/75"
                  : "border-[#2d3548] bg-[#171c26]"
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                  displayedEnabled ? "translate-x-5" : "translate-x-0.5"
                }`}
              />
            </button>
          </div>
        </div>

        {/* Summary Counters Strip */}
        <div className="mt-3.5 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
          <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {t("android.vpn.counters.totalApps")}
            </p>
            <p
              data-testid="android-total-apps-count"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-slate-100"
            >
              {android.totalAppsCount}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] border-l-2 border-l-rose-500 bg-[#0e1117] p-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-rose-300">
              {t("android.vpn.counters.blockedApps")}
            </p>
            <p
              data-testid="android-blocked-apps-count"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-rose-200"
            >
              {android.blockedAppsCount}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {t("android.vpn.counters.tunnelMtu")}
            </p>
            <p
              data-testid="android-tunnel-mtu"
              className="mt-1 font-mono text-xl font-bold tabular-nums text-sky-300"
            >
              {android.vpnIntentPlan.mtu}
            </p>
          </div>

          <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {t("android.vpn.counters.tunnelAddresses")}
            </p>
            <p className="mt-1 truncate font-mono text-xs font-semibold text-slate-200">
              {android.vpnConfig.localTunnelIpv4}
            </p>
            <p className="truncate font-mono text-[11px] text-slate-400">
              {android.vpnConfig.localTunnelIpv6}
            </p>
          </div>
        </div>

        {/* Tunnel Configuration Form */}
        <form
          onSubmit={(e) => void handleSaveVpnConfig(e)}
          className="mt-3.5 flex flex-col gap-3"
        >
          {/* Unified Single-Tunnel Exit Selector */}
          <div className="rounded-md border border-[#222938] bg-[#171c26] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                {t("android.vpn.exitLabel")}
              </span>
              <span className="inline-flex items-center gap-1 rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold text-sky-200">
                <Layers className="h-3 w-3" aria-hidden="true" />
                Single VpnService
              </span>
            </div>

            <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-3">
              {UPSTREAM_EXITS.map((exit) => {
                const selected = displayedExit === exit;
                return (
                  <button
                    key={exit}
                    type="button"
                    aria-pressed={selected}
                    data-testid={`android-exit-${exit}`}
                    onClick={() => setExitDraft(exit)}
                    className={`flex cursor-pointer items-center justify-center gap-2 rounded-md border px-3 py-2 text-xs font-semibold transition ${getExitButtonAccent(exit, selected)}`}
                  >
                    {exit === "direct_filtered" && (
                      <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    {exit === "wireguard" && (
                      <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    {exit === "tor" && (
                      <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{t(`android.vpn.exits.${exit}`)}</span>
                  </button>
                );
              })}
            </div>

            <p className="mt-2 flex items-start gap-1.5 text-[11px] leading-relaxed text-slate-400">
              <Info
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400"
                aria-hidden="true"
              />
              <span>{t("android.vpn.exitConflictNote")}</span>
            </p>
          </div>

          {/* DNS & Firewall Mode Row */}
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            <div className="flex flex-col gap-1">
              <label
                htmlFor="android-dns-server"
                className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
              >
                {t("android.vpn.dnsLabel")}
              </label>
              <input
                id="android-dns-server"
                type="text"
                data-testid="android-dns-input"
                value={displayedDns}
                onChange={(e) => setDnsDraft(e.target.value)}
                placeholder={t("android.vpn.dnsPlaceholder")}
                className="rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="android-vpn-mode"
                className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
              >
                {t("android.vpn.modeLabel")}
              </label>
              <select
                id="android-vpn-mode"
                data-testid="android-vpn-mode-select"
                value={displayedMode}
                onChange={(e) =>
                  setModeDraft(e.target.value as AndroidVpnMode)
                }
                className="rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="rootless_vpn">
                  {t("android.vpn.modes.rootless_vpn")}
                </option>
                <option value="root_assisted">
                  {t("android.vpn.modes.root_assisted")}
                </option>
              </select>
            </div>
          </div>

          {/* 4 Mobile Protection Toggles */}
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {(
              [
                {
                  key: "blockAdsTrackers",
                  testId: "android-toggle-ads",
                  checked: displayedAds,
                  onToggle: () => setAdsDraft(!displayedAds),
                },
                {
                  key: "blockBackgroundByDefault",
                  testId: "android-toggle-bg",
                  checked: displayedBg,
                  onToggle: () => setBgDraft(!displayedBg),
                },
                {
                  key: "strictLockdown",
                  testId: "android-toggle-lockdown",
                  checked: displayedLockdown,
                  onToggle: () => setLockdownDraft(!displayedLockdown),
                },
                {
                  key: "notifyNewAppConnections",
                  testId: "android-toggle-notify",
                  checked: displayedNotify,
                  onToggle: () => setNotifyDraft(!displayedNotify),
                },
              ] as const
            ).map(({ key, testId, checked, onToggle }) => (
              <div
                key={key}
                className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2"
              >
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-slate-100">
                    {t(`android.vpn.toggles.${key}`)}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {t(`android.vpn.toggles.${key}Hint`)}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={checked}
                  aria-label={t(`android.vpn.toggles.${key}`)}
                  data-testid={testId}
                  onClick={onToggle}
                  className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                    checked
                      ? key === "strictLockdown"
                        ? "border-rose-400/60 bg-rose-500/75"
                        : "border-sky-400/60 bg-sky-500/75"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      checked ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>
            ))}
          </div>

          {vpnError && (
            <p
              role="alert"
              className="rounded-md border border-rose-500/40 bg-[#1b1218] px-3 py-2 text-xs text-rose-200"
            >
              {vpnError}
            </p>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy || savingVpn}
              data-testid="android-vpn-save-button"
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3.5 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              {savingVpn
                ? t("android.vpn.savingButton")
                : t("android.vpn.saveButton")}
            </button>
          </div>
        </form>
      </section>

      {/* ================================================================= */}
      {/* 2. Per-App Android Firewall Section                               */}
      {/* ================================================================= */}
      <section
        data-testid="android-apps-section"
        aria-labelledby="android-apps-heading"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex flex-col gap-2 border-b border-[#222938] pb-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2
              id="android-apps-heading"
              className="text-sm font-bold text-slate-100"
            >
              {t("android.apps.title")}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("android.apps.subtitle")}
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {t("android.apps.showingCount", {
              visible: filteredApps.length,
              total: android.apps.length,
            })}
          </span>
        </div>

        {/* Filter Pills + Search Input */}
        <div className="mt-3 flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-1.5">
            {filterPills.map(({ id, label, count }) => {
              const active = filterKind === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-pressed={active}
                  data-testid={`android-filter-${id}`}
                  onClick={() => setFilterKind(id)}
                  className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold transition ${
                    active
                      ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                      : "border-[#222938] bg-[#0e1117] text-slate-400 hover:border-[#2d3548] hover:text-slate-200"
                  }`}
                >
                  <span>{label}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                      active
                        ? "bg-sky-500/25 text-sky-100"
                        : "bg-[#171c26] text-slate-300"
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="relative w-full lg:w-64">
            <Search
              className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label={t("android.apps.searchLabel")}
              data-testid="android-app-search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t("android.apps.searchPlaceholder")}
              className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>

        {/* Inline Add Package Policy Form */}
        <form
          data-testid="android-add-app-form"
          onSubmit={(e) => void handleAddAppSubmit(e)}
          className="mt-3 rounded-md border border-[#222938] bg-[#171c26] p-3"
        >
          <p className="text-xs font-semibold text-slate-200">
            {t("android.apps.addForm.title")}
          </p>
          <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col gap-1">
              <label
                htmlFor="android-add-package"
                className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
              >
                {t("android.apps.addForm.packageLabel")}
              </label>
              <input
                id="android-add-package"
                type="text"
                data-testid="android-add-package-input"
                value={newPackageName}
                onChange={(e) => setNewPackageName(e.target.value)}
                placeholder={t("android.apps.addForm.packagePlaceholder")}
                className="rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="android-add-name"
                className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
              >
                {t("android.apps.addForm.nameLabel")}
              </label>
              <input
                id="android-add-name"
                type="text"
                data-testid="android-add-name-input"
                value={newAppName}
                onChange={(e) => setNewAppName(e.target.value)}
                placeholder={t("android.apps.addForm.namePlaceholder")}
                className="rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="android-add-category"
                className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
              >
                {t("android.apps.addForm.categoryLabel")}
              </label>
              <select
                id="android-add-category"
                data-testid="android-add-category-select"
                value={newCategory}
                onChange={(e) =>
                  setNewCategory(e.target.value as AndroidAppCategory)
                }
                className="rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="user">{t("android.apps.categories.user")}</option>
                <option value="system">
                  {t("android.apps.categories.system")}
                </option>
              </select>
            </div>

            <div className="flex items-end">
              <button
                type="submit"
                disabled={busy || addingApp}
                data-testid="android-add-app-submit"
                className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                {addingApp
                  ? t("android.apps.addForm.submitting")
                  : t("android.apps.addForm.submitButton")}
              </button>
            </div>
          </div>

          {addFormError && (
            <p
              role="alert"
              data-testid="android-add-app-error"
              className="mt-2 rounded-md border border-rose-500/40 bg-[#1b1218] px-2.5 py-1.5 text-xs text-rose-200"
            >
              {addFormError}
            </p>
          )}
        </form>

        {/* Responsive Per-App Policy Cards */}
        {filteredApps.length === 0 ? (
          <div className="mt-3 rounded-md border border-[#222938] bg-[#0e1117] px-4 py-8 text-center text-xs text-slate-400">
            {t("android.apps.empty")}
          </div>
        ) : (
          <div
            data-testid="android-apps-list"
            className="mt-3 flex flex-col gap-2.5"
          >
            {filteredApps.map((app) => {
              const riskStyle = RISK_STYLES[app.riskLevel];
              const isSelfProtected = app.packageName === NETEYE_SELF_PACKAGE;
              const controlsDisabled = busy || isSelfProtected;

              return (
                <article
                  key={app.packageName}
                  data-testid={`android-app-${app.packageName}`}
                  className={`flex flex-col gap-2.5 rounded-md border p-3 transition ${
                    app.blocked
                      ? "border-rose-500/35 border-l-2 border-l-rose-500 bg-[#181217]"
                      : "border-[#222938] bg-[#0e1117]"
                  }`}
                >
                  {/* Top Row: Identity, Risk, Counters, Primary Block Button */}
                  <div className="flex flex-col justify-between gap-2.5 lg:flex-row lg:items-start">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${riskStyle.chip}`}
                        >
                          <RiskIcon
                            level={app.riskLevel}
                            className="h-3 w-3"
                          />
                          {t(`risk.levels.${app.riskLevel}.label`)}
                        </span>
                        <h3 className="text-xs font-bold text-slate-100 sm:text-sm">
                          {app.appName}
                        </h3>
                        <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[11px] text-sky-300">
                          {app.packageName}
                        </span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                            app.category === "system"
                              ? "border-amber-500/35 bg-amber-500/10 text-amber-200"
                              : "border-[#222938] bg-[#171c26] text-slate-300"
                          }`}
                        >
                          {t(`android.apps.categories.${app.category}`)}
                        </span>
                        <span className="font-mono text-[11px] text-slate-400">
                          {t("android.apps.controls.uid", { uid: app.uid })}
                        </span>
                      </div>

                      {/* RX/TX Counters + Risk Reasons */}
                      <div className="mt-1.5 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs">
                        <span className="inline-flex items-center gap-1 font-mono text-emerald-300">
                          <ArrowDownLeft
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
                          <span className="text-[10px] uppercase text-slate-400">
                            {t("android.apps.controls.rx")}
                          </span>
                          <span>{formatBytes(app.lastSeenRxBytes)}</span>
                        </span>
                        <span className="inline-flex items-center gap-1 font-mono text-sky-300">
                          <ArrowUpRight
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
                          <span className="text-[10px] uppercase text-slate-400">
                            {t("android.apps.controls.tx")}
                          </span>
                          <span>{formatBytes(app.lastSeenTxBytes)}</span>
                        </span>

                        {app.riskReasons.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {app.riskReasons.map((reason) => (
                              <span
                                key={reason}
                                className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 text-[10px] text-slate-300"
                              >
                                {translateRiskReason(t, reason)}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Primary Block / Allow Button */}
                    <div className="flex shrink-0 items-center">
                      {isSelfProtected ? (
                        <button
                          type="button"
                          disabled
                          data-testid={`android-app-block-${app.packageName}`}
                          className="inline-flex cursor-not-allowed items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 opacity-85"
                        >
                          <ShieldCheck
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          {t("android.apps.controls.selfProtected")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busy}
                          data-testid={`android-app-block-${app.packageName}`}
                          onClick={() =>
                            handleUpdateAppPolicy(app, {
                              blocked: !app.blocked,
                            })
                          }
                          className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-bold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                            app.blocked
                              ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
                              : "border-rose-500/45 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                          }`}
                        >
                          {app.blocked ? (
                            <>
                              <ShieldCheck
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {t("android.apps.controls.allowInternet")}
                            </>
                          ) : (
                            <>
                              <ShieldBan
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {t("android.apps.controls.blockInternet")}
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Bottom Control Strip: Wi-Fi, Cellular, Background pills + Exit Route selector */}
                  <div className="flex flex-col gap-2 border-t border-[#222938] pt-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        aria-pressed={app.allowWifi}
                        disabled={controlsDisabled}
                        data-testid={`android-app-wifi-${app.packageName}`}
                        onClick={() =>
                          handleUpdateAppPolicy(app, {
                            allowWifi: !app.allowWifi,
                          })
                        }
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          app.allowWifi && !app.blocked
                            ? "border-sky-500/40 bg-sky-500/15 text-sky-200"
                            : "border-[#222938] bg-[#171c26] text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        <Wifi className="h-3 w-3" aria-hidden="true" />
                        {t("android.apps.controls.wifi")}
                      </button>

                      <button
                        type="button"
                        aria-pressed={app.allowCellular}
                        disabled={controlsDisabled}
                        data-testid={`android-app-cellular-${app.packageName}`}
                        onClick={() =>
                          handleUpdateAppPolicy(app, {
                            allowCellular: !app.allowCellular,
                          })
                        }
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          app.allowCellular && !app.blocked
                            ? "border-sky-500/40 bg-sky-500/15 text-sky-200"
                            : "border-[#222938] bg-[#171c26] text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        <Signal className="h-3 w-3" aria-hidden="true" />
                        {t("android.apps.controls.cellular")}
                      </button>

                      <button
                        type="button"
                        aria-pressed={app.allowBackground}
                        disabled={controlsDisabled}
                        data-testid={`android-app-bg-${app.packageName}`}
                        onClick={() =>
                          handleUpdateAppPolicy(app, {
                            allowBackground: !app.allowBackground,
                          })
                        }
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          app.allowBackground && !app.blocked
                            ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                            : "border-[#222938] bg-[#171c26] text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        <Cpu className="h-3 w-3" aria-hidden="true" />
                        {t("android.apps.controls.background")}
                      </button>
                    </div>

                    <div className="flex items-center gap-2">
                      <label
                        htmlFor={`android-exit-select-${app.packageName}`}
                        className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                      >
                        {t("android.apps.controls.exitRouteLabel")}
                      </label>
                      <select
                        id={`android-exit-select-${app.packageName}`}
                        data-testid={`android-app-exit-${app.packageName}`}
                        disabled={controlsDisabled}
                        value={app.routeViaExit}
                        onChange={(e) =>
                          handleUpdateAppPolicy(app, {
                            routeViaExit: e.target.value as AndroidUpstreamExit,
                          })
                        }
                        className="rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1 text-xs text-slate-100 focus:border-sky-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <option value="direct_filtered">
                          {t("android.vpn.exits.direct_filtered")}
                        </option>
                        <option value="wireguard">
                          {t("android.vpn.exits.wireguard")}
                        </option>
                        <option value="tor">
                          {t("android.vpn.exits.tor")}
                        </option>
                      </select>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* ================================================================= */}
      {/* 3. Opt-In Root Diagnostics & ADB Device Bridge                    */}
      {/* ================================================================= */}
      <div
        data-testid="android-root-adb-section"
        className="grid grid-cols-1 gap-4 xl:grid-cols-2"
      >
        {/* Optional Root Diagnostics Card */}
        <section
          aria-labelledby="android-root-heading"
          className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex items-start gap-2.5">
              <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2 text-amber-400">
                <Terminal className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2
                  id="android-root-heading"
                  className="text-sm font-bold text-slate-100"
                >
                  {t("android.root.title")}
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  {t("android.root.subtitle")}
                </p>
              </div>
            </div>

            <span
              className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                rootDiagnostics.rootModeConsented
                  ? "border-amber-500/45 bg-amber-500/15 text-amber-200"
                  : "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
              }`}
            >
              {rootDiagnostics.rootModeConsented
                ? t("android.root.consentedBadge")
                : t("android.root.disabledBadge")}
            </span>
          </div>

          <div className="flex items-start gap-2 rounded-md border border-amber-500/30 border-l-2 border-l-amber-500 bg-[#1a1712] p-2.5 text-xs text-amber-100/90">
            <AlertTriangle
              className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
              aria-hidden="true"
            />
            <p className="leading-relaxed">{t("android.root.warningBanner")}</p>
          </div>

          {/* Explicit Opt-In Consent Toggle */}
          <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-2.5">
            <div>
              <p className="text-xs font-semibold text-slate-100">
                {t("android.root.consentLabel")}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {t("android.root.consentHint")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={rootDiagnostics.rootModeConsented}
              aria-label={t("android.root.consentLabel")}
              data-testid="android-root-consent-toggle"
              disabled={busy}
              onClick={() =>
                void onSetRootConsent(!rootDiagnostics.rootModeConsented)
              }
              className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                rootDiagnostics.rootModeConsented
                  ? "border-amber-400/60 bg-amber-500/75"
                  : "border-[#2d3548] bg-[#171c26]"
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                  rootDiagnostics.rootModeConsented
                    ? "translate-x-5"
                    : "translate-x-0.5"
                }`}
              />
            </button>
          </div>

          {/* Diagnostic Metadata Grid */}
          <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.rootDetected")}
              </dt>
              <dd
                className={`mt-1 font-mono font-semibold ${
                  rootDiagnostics.rootDetected
                    ? "text-amber-300"
                    : "text-emerald-300"
                }`}
              >
                {rootDiagnostics.rootDetected
                  ? t("android.root.detected")
                  : t("android.root.notDetected")}
              </dd>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.suPath")}
              </dt>
              <dd className="mt-1 truncate font-mono text-slate-200">
                {rootDiagnostics.suBinaryPath ?? "—"}
              </dd>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.selinux")}
              </dt>
              <dd className="mt-1 font-mono text-slate-200">
                {rootDiagnostics.selinuxMode ?? "—"}
              </dd>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.kernel")}
              </dt>
              <dd className="mt-1 truncate font-mono text-slate-200">
                {rootDiagnostics.kernelVersion ?? "—"}
              </dd>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.netfilter")}
              </dt>
              <dd className="mt-1 font-mono text-slate-200">
                {rootDiagnostics.iptablesAvailable ? "iptables" : "—"} /{" "}
                {rootDiagnostics.nftAvailable ? "nft" : "—"}
              </dd>
            </div>

            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.fields.sockets")}
              </dt>
              <dd className="mt-1 font-mono text-sky-300">
                {rootDiagnostics.socketCount !== null
                  ? rootDiagnostics.socketCount
                  : "—"}
              </dd>
            </div>
          </dl>

          {rootDiagnostics.notes.length > 0 && (
            <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("android.root.notesTitle")}
              </p>
              <ul className="mt-1 flex flex-col gap-1 text-xs text-slate-300">
                {rootDiagnostics.notes.map((note) => (
                  <li key={note} className="flex items-start gap-1.5">
                    <span
                      className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-sky-400"
                      aria-hidden="true"
                    />
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* ADB Connected Devices Card */}
        <section
          aria-labelledby="android-adb-heading"
          className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex items-start gap-2.5">
              <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
                <Usb className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2
                  id="android-adb-heading"
                  className="text-sm font-bold text-slate-100"
                >
                  {t("android.adb.title")}
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  {t("android.adb.subtitle")}
                </p>
              </div>
            </div>

            <span
              className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                android.adbAvailable
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                  : "border-[#2d3548] bg-[#171c26] text-slate-400"
              }`}
            >
              {android.adbAvailable
                ? t("android.adb.adbReady")
                : t("android.adb.adbMissing")}
            </span>
          </div>

          <div>
            <button
              type="button"
              disabled={busy || scanningAdb}
              data-testid="android-scan-adb-button"
              onClick={() => void onScanAdbDevices()}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${scanningAdb ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {scanningAdb
                ? t("android.adb.scanningButton")
                : t("android.adb.scanButton")}
            </button>
          </div>

          <div
            data-testid="android-adb-devices-list"
            className="flex flex-1 flex-col gap-2"
          >
            {android.adbDevices.length === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-md border border-dashed border-[#222938] bg-[#0e1117] px-4 py-6 text-center">
                <ShieldAlert
                  className="h-5 w-5 text-slate-500"
                  aria-hidden="true"
                />
                <p className="max-w-sm text-xs leading-relaxed text-slate-400">
                  {t("android.adb.empty")}
                </p>
              </div>
            ) : (
              android.adbDevices.map((device) => (
                <article
                  key={device.serial}
                  data-testid={`android-adb-device-${device.serial}`}
                  className="flex flex-col gap-1.5 rounded-md border border-emerald-500/35 border-l-2 border-l-emerald-500 bg-[#0e1117] p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Smartphone
                        className="h-3.5 w-3.5 text-emerald-400"
                        aria-hidden="true"
                      />
                      <span className="font-mono text-xs font-bold text-slate-100">
                        {device.model ?? t("android.adb.modelUnknown")}
                      </span>
                    </div>
                    <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-200">
                      {device.state}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-slate-300">
                    <span className="text-sky-300">{device.serial}</span>
                    {device.device && (
                      <span>
                        {t("android.adb.deviceLabel")}: {device.device}
                      </span>
                    )}
                    {device.transportId && (
                      <span>
                        {t("android.adb.transportLabel")}: #{device.transportId}
                      </span>
                    )}
                  </div>
                </article>
              ))
            )}
          </div>
        </section>
      </div>

      {/* ================================================================= */}
      {/* 4. Collapsible NetEyeVpnService Policy JSON Preview               */}
      {/* ================================================================= */}
      <section
        aria-labelledby="android-vpn-plan-heading"
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
              <Code2 className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="android-vpn-plan-heading"
                className="text-sm font-bold text-slate-100"
              >
                {t("android.vpnPlan.title")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("android.vpnPlan.subtitle")}
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5 font-mono text-[11px]">
                <span className="rounded border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-rose-200">
                  {t("android.vpnPlan.blockedBadge", {
                    count: android.vpnIntentPlan.blockedPackages.length,
                  })}
                </span>
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-emerald-200">
                  {t("android.vpnPlan.allowedBadge", {
                    count: android.vpnIntentPlan.allowedPackages.length,
                  })}
                </span>
                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 text-sky-200">
                  {t("android.vpnPlan.disallowedBadge", {
                    count:
                      android.vpnIntentPlan.disallowedFromVpnPackages.length,
                  })}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <button
              type="button"
              data-testid="android-copy-vpn-plan-json"
              onClick={() => handleCopyVpnJson(android.vpnPlanJsonPreview)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-sky-500/45 hover:bg-[#1c2230] hover:text-sky-200"
            >
              {copiedVpnJson ? (
                <>
                  <Check
                    className="h-3.5 w-3.5 text-emerald-400"
                    aria-hidden="true"
                  />
                  <span className="text-emerald-300">
                    {t("common.copied", { defaultValue: "Copied" })}
                  </span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("common.copy", { defaultValue: "Copy" })}</span>
                </>
              )}
            </button>

            <button
              type="button"
              aria-expanded={showVpnPlanJson}
              data-testid="android-toggle-vpn-plan-json"
              onClick={() => setShowVpnPlanJson((prev) => !prev)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-sky-500/45 hover:bg-[#1c2230] hover:text-sky-200"
            >
              {showVpnPlanJson ? (
                <>
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                  {t("android.vpnPlan.hideButton")}
                </>
              ) : (
                <>
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  {t("android.vpnPlan.showButton")}
                </>
              )}
            </button>
          </div>
        </div>

        {showVpnPlanJson && (
          <pre
            data-testid="android-vpn-plan-json"
            className="mt-3 max-h-72 overflow-auto rounded-md border border-[#222938] bg-[#0a0d12] p-3 font-mono text-xs leading-relaxed text-sky-200"
          >
            {android.vpnPlanJsonPreview}
          </pre>
        )}
      </section>
    </div>
  );
});
