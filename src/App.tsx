import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  AppWindow,
  BellRing,
  BookOpen,
  CheckCircle2,
  Eye,
  FileJson,
  FileText,
  Flame,
  Layers,
  LayoutDashboard,
  Lock,
  Menu,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Power,
  Radar,
  RefreshCw,
  RotateCcw,
  Rows3,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Sliders,
  Sparkles,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import type { TelemetryIntervalMs } from "./components/BandwidthChart";
import {
  CommandPalette,
  type CommandPaletteItem,
} from "./components/CommandPalette";
import { GlossaryDrawer } from "./components/GlossaryDrawer";
import { InfoTip } from "./components/InfoTip";
import { ListeningPortsTab } from "./components/ListeningPortsTab";
import { LiveTrafficTab } from "./components/LiveTrafficTab";
import { OnboardingModal, type UiMode } from "./components/OnboardingModal";
import { OverviewTab } from "./components/OverviewTab";
import { RiskIcon } from "./components/RiskIcons";
import { SecurityPromptModal } from "./components/SecurityPromptModal";
import {
  ServicesAppsTab,
  type PollIntervalSec,
} from "./components/ServicesAppsTab";
import { SimpleModeView } from "./components/SimpleModeView";
import type { SystemSubTab } from "./components/SystemEndpointsTab";
import { setAppLanguage, type SupportedLanguage } from "./i18n";
import {
  addAndroidAppEntry,
  addBrowserExemptDomain,
  addDnsCustomDomain,
  addFirewallRule,
  applySystemDnsRedirect,
  clearTrafficHistory,
  exportSecurityReport,
  fetchAndroidState,
  fetchBrowserCompanionState,
  fetchDaemonStatus,
  fetchDeepNetworkInventory,
  fetchDesktopPreferences,
  fetchFirewallState,
  fetchLiveTrafficSnapshot,
  fetchNetworkOverview,
  fetchPrivacyState,
  fetchServiceAppAtlas,
  fetchTrafficHistory,
  importDnsBlocklist,
  importWireguardProfile,
  installBrowserNativeHost,
  isTauriRuntime,
  refreshBlocklistFeed,
  removeBrowserExemptDomain,
  removeDnsCustomDomain,
  removeFirewallRule,
  removeTrustedProcess,
  removeWireguardProfile,
  resetTelemetryStats,
  resolveSecurityPrompt,
  restoreSystemDns,
  runNetworkDiagnostics,
  runPrivacyLeakAudit,
  sampleLiveTelemetry,
  scanAdbDevices,
  scanAndEvaluatePrompts,
  setAndroidAppPolicy,
  setAndroidRootConsent,
  setDnsProxyRunning,
  setFirewallSettings,
  setKillSwitch,
  setMinimizeToTray,
  setWireguardProfileActive,
  syncBrowserCompanionTelemetry,
  terminateFlaggedProcess,
  testDnsDomain,
  toggleFirewallRule,
  uninstallBrowserNativeHost,
  updateAndroidVpnConfig,
  updateBrowserShieldSettings,
  updateDnsSettings,
  updateLeakProtection,
  updateTorConfig,
  updateWireguardSplitTunnel,
  type SetAndroidAppPolicyArgs,
  type SyncBrowserCompanionTelemetryArgs,
  type UpdateAndroidVpnConfigArgs,
  type UpdateBrowserShieldSettingsArgs,
  type UpdateDnsSettingsArgs,
  type UpdateLeakProtectionArgs,
  type UpdateTorConfigArgs,
} from "./services/network";
import type {
  AndroidActionResult,
  AndroidAppCategory,
  AndroidStateSnapshot,
  BrowserActionResult,
  BrowserCompanionStateSnapshot,
  DaemonIpcStatus,
  DeepNetworkInventory,
  DesktopPreferences,
  DnsCheckResult,
  FirewallEnforcementMode,
  FirewallStateSnapshot,
  LiveTelemetrySnapshot,
  LiveTrafficSnapshot,
  NativeHostBrowser,
  NetworkDiagnostics,
  NetworkOverview,
  PrivacyActionResult,
  PrivacyStateSnapshot,
  PromptDecision,
  QuickActionResult,
  RuleAction,
  RuleTargetType,
  ServiceAppAtlas,
  SplitTunnelMode,
  TrafficHistorySnapshot,
} from "./types/network";
import { downloadTextFile } from "./utils/export";
import { formatTimestamp } from "./utils/format";
import { RISK_STYLES } from "./utils/risk";

const FirewallTab = lazy(() =>
  import("./components/FirewallTab").then((m) => ({ default: m.FirewallTab })),
);
const PrivacyTab = lazy(() =>
  import("./components/PrivacyTab").then((m) => ({ default: m.PrivacyTab })),
);
const SystemEndpointsTab = lazy(() =>
  import("./components/SystemEndpointsTab").then((m) => ({
    default: m.SystemEndpointsTab,
  })),
);

type ActiveTab =
  | "overview"
  | "services"
  | "traffic"
  | "ports"
  | "firewall"
  | "privacy"
  | "system";

interface ActionToast {
  message: string;
  enforcementMode: FirewallEnforcementMode;
  success: boolean;
  processKilled: boolean;
}

interface SidebarNavItem {
  id: ActiveTab;
  label: string;
  icon: typeof LayoutDashboard;
  count: number | null;
  secondaryCount?: number | null;
  alertDot?: "danger" | "suspicious" | "safe" | null;
}

type UiDensity = "comfortable" | "compact";

const SIDEBAR_COLLAPSED_KEY = "neteye.sidebarCollapsed";
const DENSITY_KEY = "neteye.density";
const UI_MODE_KEY = "neteye.uiMode";

function readStoredUiMode(): UiMode {
  try {
    if (typeof window === "undefined") return "expert";
    return window.localStorage.getItem(UI_MODE_KEY) === "simple"
      ? "simple"
      : "expert";
  } catch {
    return "expert";
  }
}

function readStoredBool(key: string, fallback: boolean): boolean {
  try {
    if (typeof window === "undefined") return fallback;
    const raw = window.localStorage.getItem(key);
    if (raw === "true") return true;
    if (raw === "false") return false;
    return fallback;
  } catch {
    return fallback;
  }
}

function readStoredDensity(): UiDensity {
  try {
    if (typeof window === "undefined") return "comfortable";
    return window.localStorage.getItem(DENSITY_KEY) === "compact"
      ? "compact"
      : "comfortable";
  } catch {
    return "comfortable";
  }
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  return (
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    target.isContentEditable
  );
}

const TAB_NUMBER_MAP: ActiveTab[] = [
  "overview",
  "services",
  "traffic",
  "ports",
  "firewall",
  "privacy",
  "system",
];

function LazyTabFallback({ label }: { label: string }) {
  return (
    <div className="flex items-center justify-center gap-2 rounded-md border border-[#222938] bg-[#12161f] px-4 py-12 text-xs text-slate-400">
      <RefreshCw className="h-4 w-4 animate-spin text-sky-400" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function App() {
  const { t, i18n } = useTranslation();
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [systemSubTab, setSystemSubTab] = useState<SystemSubTab>("hardware");
  const [mobileNavOpen, setMobileNavOpen] = useState<boolean>(false);
  const [glossaryOpen, setGlossaryOpen] = useState<boolean>(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState<boolean>(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() =>
    readStoredBool(SIDEBAR_COLLAPSED_KEY, false),
  );
  const [density, setDensity] = useState<UiDensity>(() => readStoredDensity());
  const [uiMode, setUiMode] = useState<UiMode>(() => readStoredUiMode());
  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(false);
  const [trafficInitialSearch, setTrafficInitialSearch] = useState<string>("");
  const [trafficSearchNonce, setTrafficSearchNonce] = useState<number>(0);

  // Core telemetry (loaded on initial mount)
  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [traffic, setTraffic] = useState<LiveTrafficSnapshot | null>(null);
  const [firewall, setFirewall] = useState<FirewallStateSnapshot | null>(null);
  const [daemonStatus, setDaemonStatus] = useState<DaemonIpcStatus | null>(null);
  const [desktopPrefs, setDesktopPrefs] = useState<DesktopPreferences | null>(
    null,
  );
  const [trafficHistory, setTrafficHistory] =
    useState<TrafficHistorySnapshot | null>(null);
  const [telemetry, setTelemetry] = useState<LiveTelemetrySnapshot | null>(
    null,
  );
  const [telemetryIntervalMs, setTelemetryIntervalMs] =
    useState<TelemetryIntervalMs>(3000);
  const [telemetryResetting, setTelemetryResetting] = useState<boolean>(false);
  const [exportingReport, setExportingReport] = useState<boolean>(false);

  // On-demand lazy telemetry (fetched when section is visited)
  const [serviceAtlas, setServiceAtlas] = useState<ServiceAppAtlas | null>(null);
  const [serviceAtlasLoading, setServiceAtlasLoading] = useState<boolean>(false);
  const [inventory, setInventory] = useState<DeepNetworkInventory | null>(null);
  const [privacy, setPrivacy] = useState<PrivacyStateSnapshot | null>(null);
  const [android, setAndroid] = useState<AndroidStateSnapshot | null>(null);
  const [browser, setBrowser] = useState<BrowserCompanionStateSnapshot | null>(
    null,
  );

  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lazyError, setLazyError] = useState<string | null>(null);
  const [lazyRetryNonce, setLazyRetryNonce] = useState<number>(0);

  // Interactive firewall state
  const [firewallBusy, setFirewallBusy] = useState<boolean>(false);
  const [firewallScanning, setFirewallScanning] = useState<boolean>(false);
  const [promptModalOpen, setPromptModalOpen] = useState<boolean>(false);
  const [activePromptIndex, setActivePromptIndex] = useState<number>(0);
  const [actionToast, setActionToast] = useState<ActionToast | null>(null);

  // Privacy shield state
  const [privacyBusy, setPrivacyBusy] = useState<boolean>(false);
  const [privacyAuditing, setPrivacyAuditing] = useState<boolean>(false);

  // Android shield state
  const [androidBusy, setAndroidBusy] = useState<boolean>(false);
  const [adbScanning, setAdbScanning] = useState<boolean>(false);

  // Browser shield state
  const [browserBusy, setBrowserBusy] = useState<boolean>(false);
  const [browserSyncing, setBrowserSyncing] = useState<boolean>(false);

  // Visibility-aware low-CPU polling (default 5s)
  const [pollIntervalSec, setPollIntervalSec] = useState<PollIntervalSec>(5);
  const [isPageVisible, setIsPageVisible] = useState<boolean>(() =>
    typeof document === "undefined"
      ? true
      : document.visibilityState !== "hidden",
  );
  const pollInFlight = useRef<boolean>(false);
  const telemetryPollInFlight = useRef<boolean>(false);

  // Track which lazy sections have already been requested to avoid duplicate fetches
  const fetchedLazyRef = useRef<{
    services: boolean;
    privacy: boolean;
    inventory: boolean;
    android: boolean;
    browser: boolean;
  }>({
    services: false,
    privacy: false,
    inventory: false,
    android: false,
    browser: false,
  });

  // On-demand network diagnostics (offline-first, never runs automatically)
  const [diagnostics, setDiagnostics] = useState<NetworkDiagnostics | null>(
    null,
  );
  const [diagnosticsRunning, setDiagnosticsRunning] = useState<boolean>(false);
  const [diagnosticsError, setDiagnosticsError] = useState<string | null>(null);
  const [includeExternalIp, setIncludeExternalIp] = useState<boolean>(false);

  const currentLang: SupportedLanguage = i18n.language.startsWith("tr")
    ? "tr"
    : "en";
  const locale = currentLang === "tr" ? "tr-TR" : "en-US";
  const inTauri = isTauriRuntime();

  const handleToggleSidebar = useCallback(() => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SIDEBAR_COLLAPSED_KEY, String(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

  const handleToggleDensity = useCallback(() => {
    setDensity((prev) => {
      const next: UiDensity =
        prev === "comfortable" ? "compact" : "comfortable";
      try {
        window.localStorage.setItem(DENSITY_KEY, next);
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

  const handleJumpToTraffic = useCallback((filterQuery?: string) => {
    setTrafficInitialSearch(filterQuery ?? "");
    setTrafficSearchNonce((n) => n + 1);
    setLazyError(null);
    setUiMode("expert");
    try {
      window.localStorage.setItem(UI_MODE_KEY, "expert");
    } catch {
      // Ignore storage errors
    }
    setActiveTab("traffic");
    setMobileNavOpen(false);
  }, []);

  const handleSetUiMode = useCallback((next: UiMode) => {
    setUiMode(next);
    try {
      window.localStorage.setItem(UI_MODE_KEY, next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const applyQuickActionResult = useCallback((result: QuickActionResult) => {
    setFirewall(result.state);
    setActionToast({
      message: result.message,
      enforcementMode: result.enforcementMode,
      success: result.success,
      processKilled: result.processKilled,
    });
    if (result.state.pendingPrompts.length === 0) {
      setPromptModalOpen(false);
    }
  }, []);

  const applyPrivacyActionResult = useCallback(
    (result: PrivacyActionResult) => {
      setPrivacy(result.state);
      setActionToast({
        message: result.message,
        enforcementMode: result.enforcementMode,
        success: result.success,
        processKilled: false,
      });
    },
    [],
  );

  const applyAndroidActionResult = useCallback(
    (result: AndroidActionResult) => {
      setAndroid(result.state);
      setActionToast({
        message: result.message,
        enforcementMode: result.state.isRunningOnAndroid
          ? "enforced"
          : "dry_run",
        success: result.success,
        processKilled: false,
      });
    },
    [],
  );

  const applyBrowserActionResult = useCallback(
    (result: BrowserActionResult) => {
      setBrowser(result.state);
      setActionToast({
        message: result.message,
        enforcementMode: result.state.companionConnected
          ? "enforced"
          : "dry_run",
        success: result.success,
        processKilled: false,
      });
    },
    [],
  );

  // Track window visibility to pause polling at 0% CPU when hidden/minimized
  useEffect(() => {
    const handleVisibility = () => {
      setIsPageVisible(document.visibilityState !== "hidden");
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, []);

  // Auto-dismiss action feedback toast after 5 seconds
  useEffect(() => {
    if (!actionToast) return;
    const timer = window.setTimeout(() => {
      setActionToast(null);
    }, 5000);
    return () => window.clearTimeout(timer);
  }, [actionToast]);

  // Initial mount: fetch core overview, traffic, firewall, live telemetry & lightweight inventory (for Wi-Fi card)
  useEffect(() => {
    let active = true;

    const runInitialLoad = async () => {
      try {
        const [
          overviewResult,
          trafficResult,
          firewallResult,
          telemetryResult,
          inventoryResult,
          daemonResult,
          prefsResult,
          historyResult,
        ] = await Promise.allSettled([
          fetchNetworkOverview(),
          fetchLiveTrafficSnapshot(),
          fetchFirewallState(),
          sampleLiveTelemetry(),
          fetchDeepNetworkInventory(),
          fetchDaemonStatus(),
          fetchDesktopPreferences(),
          fetchTrafficHistory(),
        ]);

        if (!active) return;

        if (overviewResult.status === "fulfilled") {
          setOverview(overviewResult.value);
          setError(null);
        } else {
          const reason = overviewResult.reason;
          const message =
            reason instanceof Error ? reason.message : String(reason);
          setError(message);
        }

        if (trafficResult.status === "fulfilled") {
          setTraffic(trafficResult.value);
        }

        if (firewallResult.status === "fulfilled") {
          setFirewall(firewallResult.value);
        }

        if (telemetryResult.status === "fulfilled") {
          setTelemetry(telemetryResult.value);
        }

        if (inventoryResult.status === "fulfilled") {
          setInventory(inventoryResult.value);
          fetchedLazyRef.current.inventory = true;
        }

        if (daemonResult.status === "fulfilled") {
          setDaemonStatus(daemonResult.value);
        }

        if (prefsResult.status === "fulfilled") {
          setDesktopPrefs(prefsResult.value);
        }

        if (historyResult.status === "fulfilled") {
          setTrafficHistory(historyResult.value);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void runInitialLoad();

    return () => {
      active = false;
    };
  }, []);

  // Lazy on-demand data loading when user navigates to a section (with explicit retryable error handling)
  useEffect(() => {
    let active = true;

    const recordError = (err: unknown) => {
      if (!active) return;
      setLazyError(err instanceof Error ? err.message : String(err));
    };

    if (activeTab === "services" && !fetchedLazyRef.current.services) {
      fetchedLazyRef.current.services = true;
      setServiceAtlasLoading(true);
      fetchServiceAppAtlas()
        .then((atlas) => {
          if (active) {
            setServiceAtlas(atlas);
            setLazyError(null);
          }
        })
        .catch((err: unknown) => {
          fetchedLazyRef.current.services = false;
          recordError(err);
        })
        .finally(() => {
          if (active) setServiceAtlasLoading(false);
        });
    }

    if (activeTab === "privacy" && !fetchedLazyRef.current.privacy) {
      fetchedLazyRef.current.privacy = true;
      fetchPrivacyState()
        .then((state) => {
          if (active) {
            setPrivacy(state);
            setLazyError(null);
          }
        })
        .catch((err: unknown) => {
          fetchedLazyRef.current.privacy = false;
          recordError(err);
        });
    }

    if (activeTab === "system") {
      if (systemSubTab === "hardware" && !fetchedLazyRef.current.inventory) {
        fetchedLazyRef.current.inventory = true;
        fetchDeepNetworkInventory()
          .then((inv) => {
            if (active) {
              setInventory(inv);
              setLazyError(null);
            }
          })
          .catch((err: unknown) => {
            fetchedLazyRef.current.inventory = false;
            recordError(err);
          });
      } else if (
        systemSubTab === "android" &&
        !fetchedLazyRef.current.android
      ) {
        fetchedLazyRef.current.android = true;
        fetchAndroidState()
          .then((state) => {
            if (active) {
              setAndroid(state);
              setLazyError(null);
            }
          })
          .catch((err: unknown) => {
            fetchedLazyRef.current.android = false;
            recordError(err);
          });
      } else if (
        systemSubTab === "browser" &&
        !fetchedLazyRef.current.browser
      ) {
        fetchedLazyRef.current.browser = true;
        fetchBrowserCompanionState()
          .then((state) => {
            if (active) {
              setBrowser(state);
              setLazyError(null);
            }
          })
          .catch((err: unknown) => {
            fetchedLazyRef.current.browser = false;
            recordError(err);
          });
      }
    }

    return () => {
      active = false;
    };
  }, [activeTab, systemSubTab, lazyRetryNonce]);

  // Visibility-aware live throughput telemetry polling on Overview (0% CPU when hidden/paused)
  useEffect(() => {
    if (
      !overview ||
      !isPageVisible ||
      telemetryIntervalMs === 0 ||
      activeTab !== "overview"
    ) {
      return;
    }

    let cancelled = false;
    const timer = window.setInterval(() => {
      if (telemetryPollInFlight.current) return;
      telemetryPollInFlight.current = true;
      sampleLiveTelemetry()
        .then((snap) => {
          if (!cancelled) setTelemetry(snap);
        })
        .catch(() => {
          // Retain last good telemetry sample
        })
        .finally(() => {
          telemetryPollInFlight.current = false;
        });
    }, telemetryIntervalMs);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, isPageVisible, overview, telemetryIntervalMs]);

  // Visibility-aware polling for Live Traffic & Services Atlas (0% CPU when hidden/paused)
  useEffect(() => {
    if (
      !overview ||
      !isPageVisible ||
      pollIntervalSec === 0 ||
      (activeTab !== "traffic" && activeTab !== "services")
    ) {
      return;
    }

    let cancelled = false;

    const timer = window.setInterval(() => {
      if (pollInFlight.current) return;
      pollInFlight.current = true;

      const task =
        activeTab === "traffic"
          ? fetchLiveTrafficSnapshot().then((snapshot) => {
              if (!cancelled) setTraffic(snapshot);
            })
          : fetchServiceAppAtlas().then((atlas) => {
              if (!cancelled) setServiceAtlas(atlas);
            });

      task
        .catch(() => {
          // Retain last good snapshot on transient errors
        })
        .finally(() => {
          pollInFlight.current = false;
        });
    }, pollIntervalSec * 1000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, isPageVisible, overview, pollIntervalSec]);

  const killSwitchActive = firewall?.killSwitchActive ?? false;

  const handleToggleKillSwitch = useCallback(
    async (nextActive?: boolean) => {
      if (firewallBusy) return;
      const targetState =
        typeof nextActive === "boolean" ? nextActive : !killSwitchActive;
      setFirewallBusy(true);
      try {
        const result = await setKillSwitch(targetState);
        applyQuickActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode:
            firewall?.capabilities.enforcementMode ?? "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult, firewall, firewallBusy, killSwitchActive],
  );

  const handleResetTelemetryStats = useCallback(async () => {
    if (telemetryResetting) return;
    setTelemetryResetting(true);
    try {
      const next = await resetTelemetryStats();
      setTelemetry(next);
      setActionToast({
        message: t("telemetry.statsResetToast"),
        enforcementMode: firewall?.capabilities.enforcementMode ?? "dry_run",
        success: true,
        processKilled: false,
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setActionToast({
        message,
        enforcementMode: firewall?.capabilities.enforcementMode ?? "dry_run",
        success: false,
        processKilled: false,
      });
    } finally {
      setTelemetryResetting(false);
    }
  }, [firewall, t, telemetryResetting]);

  const handleExportReport = useCallback(
    async (format: "markdown" | "json") => {
      if (exportingReport) return;
      setExportingReport(true);
      try {
        const content = await exportSecurityReport(format);
        const ext = format === "markdown" ? "md" : "json";
        const mime =
          format === "markdown"
            ? "text/markdown;charset=utf-8"
            : "application/json;charset=utf-8";
        const stamp = new Date().toISOString().slice(0, 16).replace(":", "-");
        downloadTextFile(`neteye-security-report-${stamp}.${ext}`, content, mime);
        setActionToast({
          message: t("report.exportedToast", { format: format.toUpperCase() }),
          enforcementMode: firewall?.capabilities.enforcementMode ?? "dry_run",
          success: true,
          processKilled: false,
        });
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode: firewall?.capabilities.enforcementMode ?? "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setExportingReport(false);
      }
    },
    [exportingReport, firewall, t],
  );

  const handleAddFirewallRule = useCallback(
    async (
      targetType: RuleTargetType,
      targetValue: string,
      action: RuleAction,
      note: string | null = null,
    ) => {
      setFirewallBusy(true);
      try {
        const result = await addFirewallRule(
          targetType,
          targetValue,
          action,
          note,
        );
        applyQuickActionResult(result);
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult],
  );

  const handleQuickRule = useCallback(
    (
      targetType: RuleTargetType,
      targetValue: string,
      action: RuleAction,
      note: string | null = null,
    ) => {
      void handleAddFirewallRule(targetType, targetValue, action, note).catch(
        (err: unknown) => {
          const message = err instanceof Error ? err.message : String(err);
          setActionToast({
            message,
            enforcementMode:
              firewall?.capabilities.enforcementMode ?? "dry_run",
            success: false,
            processKilled: false,
          });
        },
      );
    },
    [firewall, handleAddFirewallRule],
  );

  const handleToggleFirewallRule = useCallback(
    async (ruleId: string, enabled: boolean) => {
      setFirewallBusy(true);
      try {
        const result = await toggleFirewallRule(ruleId, enabled);
        applyQuickActionResult(result);
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult],
  );

  const handleRemoveFirewallRule = useCallback(
    async (ruleId: string) => {
      setFirewallBusy(true);
      try {
        const result = await removeFirewallRule(ruleId);
        applyQuickActionResult(result);
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult],
  );

  const handleUpdateFirewallSettings = useCallback(
    async (
      interactiveModeEnabled: boolean,
      exfiltrationThresholdKbps: number,
    ) => {
      setFirewallBusy(true);
      try {
        const nextState = await setFirewallSettings(
          interactiveModeEnabled,
          exfiltrationThresholdKbps,
        );
        setFirewall(nextState);
      } finally {
        setFirewallBusy(false);
      }
    },
    [],
  );

  const handleScanPrompts = useCallback(async () => {
    setFirewallScanning(true);
    try {
      const nextState = await scanAndEvaluatePrompts();
      setFirewall(nextState);
    } finally {
      setFirewallScanning(false);
    }
  }, []);

  const handleRemoveTrustedProcess = useCallback(
    async (processName: string) => {
      setFirewallBusy(true);
      try {
        const nextState = await removeTrustedProcess(processName);
        setFirewall(nextState);
      } finally {
        setFirewallBusy(false);
      }
    },
    [],
  );

  const handleResolvePrompt = useCallback(
    async (promptId: string, decision: PromptDecision) => {
      setFirewallBusy(true);
      try {
        const result = await resolveSecurityPrompt(promptId, decision);
        applyQuickActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode:
            firewall?.capabilities.enforcementMode ?? "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult, firewall],
  );

  const handleTerminateProcess = useCallback(
    async (pid: number, processName: string) => {
      setFirewallBusy(true);
      try {
        const result = await terminateFlaggedProcess(pid, processName);
        applyQuickActionResult(result);
      } finally {
        setFirewallBusy(false);
      }
    },
    [applyQuickActionResult],
  );

  // Privacy Shield handlers
  const handleUpdateDnsSettings = useCallback(
    async (args: UpdateDnsSettingsArgs) => {
      setPrivacyBusy(true);
      try {
        const result = await updateDnsSettings(args);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleSetDnsProxyRunning = useCallback(
    async (running: boolean) => {
      setPrivacyBusy(true);
      try {
        const result = await setDnsProxyRunning(running);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleAddDnsCustomDomain = useCallback(
    async (domain: string, blocked: boolean) => {
      setPrivacyBusy(true);
      try {
        const result = await addDnsCustomDomain(domain, blocked);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleRemoveDnsCustomDomain = useCallback(
    async (domain: string, blocked: boolean) => {
      setPrivacyBusy(true);
      try {
        const result = await removeDnsCustomDomain(domain, blocked);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleTestDnsDomain = useCallback(
    async (domain: string): Promise<DnsCheckResult> => {
      const result = await testDnsDomain(domain);
      try {
        const refreshed = await fetchPrivacyState();
        setPrivacy(refreshed);
      } catch {
        // Keep existing snapshot if background refresh fails
      }
      return result;
    },
    [],
  );

  const handleImportDnsBlocklist = useCallback(
    async (content: string) => {
      setPrivacyBusy(true);
      try {
        const result = await importDnsBlocklist(content);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleApplySystemDnsRedirect = useCallback(async () => {
    setPrivacyBusy(true);
    try {
      const result = await applySystemDnsRedirect();
      applyPrivacyActionResult(result);
    } finally {
      setPrivacyBusy(false);
    }
  }, [applyPrivacyActionResult]);

  const handleRestoreSystemDns = useCallback(async () => {
    setPrivacyBusy(true);
    try {
      const result = await restoreSystemDns();
      applyPrivacyActionResult(result);
    } finally {
      setPrivacyBusy(false);
    }
  }, [applyPrivacyActionResult]);

  const handleRefreshBlocklistFeed = useCallback(
    async (feedId: string) => {
      setPrivacyBusy(true);
      try {
        const result = await refreshBlocklistFeed(feedId);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleToggleMinimizeToTray = useCallback(async () => {
    const next = !(desktopPrefs?.minimizeToTray ?? true);
    try {
      const updated = await setMinimizeToTray(next);
      setDesktopPrefs(updated);
    } catch {
      // Ignore preference update failure
    }
  }, [desktopPrefs]);

  const handleClearTrafficHistory = useCallback(async () => {
    const cleared = await clearTrafficHistory();
    setTrafficHistory(cleared);
  }, []);

  const handleInstallBrowserNativeHost = useCallback(
    async (browserTarget: NativeHostBrowser) => {
      setBrowserBusy(true);
      try {
        const result = await installBrowserNativeHost(browserTarget, null);
        applyBrowserActionResult(result);
      } finally {
        setBrowserBusy(false);
      }
    },
    [applyBrowserActionResult],
  );

  const handleUninstallBrowserNativeHost = useCallback(
    async (browserTarget: NativeHostBrowser) => {
      setBrowserBusy(true);
      try {
        const result = await uninstallBrowserNativeHost(browserTarget);
        applyBrowserActionResult(result);
      } finally {
        setBrowserBusy(false);
      }
    },
    [applyBrowserActionResult],
  );

  const handleImportWireguardProfile = useCallback(
    async (name: string, configText: string) => {
      setPrivacyBusy(true);
      try {
        const result = await importWireguardProfile(name, configText);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleSetWireguardProfileActive = useCallback(
    async (profileId: string, active: boolean) => {
      setPrivacyBusy(true);
      try {
        const result = await setWireguardProfileActive(profileId, active);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleUpdateWireguardSplitTunnel = useCallback(
    async (profileId: string, mode: SplitTunnelMode, apps: string[]) => {
      setPrivacyBusy(true);
      try {
        const result = await updateWireguardSplitTunnel(profileId, mode, apps);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleRemoveWireguardProfile = useCallback(
    async (profileId: string) => {
      setPrivacyBusy(true);
      try {
        const result = await removeWireguardProfile(profileId);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleUpdateTorConfig = useCallback(
    async (args: UpdateTorConfigArgs) => {
      setPrivacyBusy(true);
      try {
        const result = await updateTorConfig(args);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleUpdateLeakProtection = useCallback(
    async (args: UpdateLeakProtectionArgs) => {
      setPrivacyBusy(true);
      try {
        const result = await updateLeakProtection(args);
        applyPrivacyActionResult(result);
      } finally {
        setPrivacyBusy(false);
      }
    },
    [applyPrivacyActionResult],
  );

  const handleRunPrivacyLeakAudit = useCallback(async () => {
    setPrivacyAuditing(true);
    try {
      const result = await runPrivacyLeakAudit();
      applyPrivacyActionResult(result);
    } finally {
      setPrivacyAuditing(false);
    }
  }, [applyPrivacyActionResult]);

  // Android Shield handlers
  const handleUpdateAndroidVpnConfig = useCallback(
    async (args: UpdateAndroidVpnConfigArgs) => {
      setAndroidBusy(true);
      try {
        const result = await updateAndroidVpnConfig(args);
        applyAndroidActionResult(result);
      } finally {
        setAndroidBusy(false);
      }
    },
    [applyAndroidActionResult],
  );

  const handleSetAndroidAppPolicy = useCallback(
    async (args: SetAndroidAppPolicyArgs) => {
      setAndroidBusy(true);
      try {
        const result = await setAndroidAppPolicy(args);
        applyAndroidActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode: android?.isRunningOnAndroid ? "enforced" : "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setAndroidBusy(false);
      }
    },
    [android, applyAndroidActionResult],
  );

  const handleAddAndroidAppEntry = useCallback(
    async (
      packageName: string,
      appName: string,
      category: AndroidAppCategory,
    ) => {
      setAndroidBusy(true);
      try {
        const result = await addAndroidAppEntry(packageName, appName, category);
        applyAndroidActionResult(result);
      } finally {
        setAndroidBusy(false);
      }
    },
    [applyAndroidActionResult],
  );

  const handleSetAndroidRootConsent = useCallback(
    async (consented: boolean) => {
      setAndroidBusy(true);
      try {
        const result = await setAndroidRootConsent(consented);
        applyAndroidActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode: android?.isRunningOnAndroid ? "enforced" : "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setAndroidBusy(false);
      }
    },
    [android, applyAndroidActionResult],
  );

  const handleScanAdbDevices = useCallback(async () => {
    setAdbScanning(true);
    try {
      const result = await scanAdbDevices();
      applyAndroidActionResult(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setActionToast({
        message,
        enforcementMode: android?.isRunningOnAndroid ? "enforced" : "dry_run",
        success: false,
        processKilled: false,
      });
    } finally {
      setAdbScanning(false);
    }
  }, [android, applyAndroidActionResult]);

  // Browser Shield handlers
  const handleUpdateBrowserSettings = useCallback(
    async (args: UpdateBrowserShieldSettingsArgs) => {
      setBrowserBusy(true);
      try {
        const result = await updateBrowserShieldSettings(args);
        applyBrowserActionResult(result);
      } finally {
        setBrowserBusy(false);
      }
    },
    [applyBrowserActionResult],
  );

  const handleAddBrowserExemptDomain = useCallback(
    async (domain: string) => {
      setBrowserBusy(true);
      try {
        const result = await addBrowserExemptDomain(domain);
        applyBrowserActionResult(result);
      } finally {
        setBrowserBusy(false);
      }
    },
    [applyBrowserActionResult],
  );

  const handleRemoveBrowserExemptDomain = useCallback(
    async (domain: string) => {
      setBrowserBusy(true);
      try {
        const result = await removeBrowserExemptDomain(domain);
        applyBrowserActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode: browser?.companionConnected ? "enforced" : "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setBrowserBusy(false);
      }
    },
    [applyBrowserActionResult, browser],
  );

  const handleSyncBrowserTelemetry = useCallback(
    async (args: SyncBrowserCompanionTelemetryArgs) => {
      setBrowserSyncing(true);
      try {
        const result = await syncBrowserCompanionTelemetry(args);
        applyBrowserActionResult(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        setActionToast({
          message,
          enforcementMode: browser?.companionConnected ? "enforced" : "dry_run",
          success: false,
          processKilled: false,
        });
      } finally {
        setBrowserSyncing(false);
      }
    },
    [applyBrowserActionResult, browser],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    setLazyError(null);
    try {
      const [overviewResult, trafficResult, firewallResult, telemetryResult] =
        await Promise.allSettled([
          fetchNetworkOverview(),
          fetchLiveTrafficSnapshot(),
          fetchFirewallState(),
          sampleLiveTelemetry(),
        ]);

      if (overviewResult.status === "fulfilled") {
        setOverview(overviewResult.value);
        setError(null);
      } else {
        const reason = overviewResult.reason;
        const message =
          reason instanceof Error ? reason.message : String(reason);
        setError(message);
      }

      if (trafficResult.status === "fulfilled") {
        setTraffic(trafficResult.value);
      }

      if (firewallResult.status === "fulfilled") {
        setFirewall(firewallResult.value);
      }

      if (telemetryResult.status === "fulfilled") {
        setTelemetry(telemetryResult.value);
      }

      // Refresh active lazy section on demand
      if (activeTab === "services") {
        const atlas = await fetchServiceAppAtlas().catch(() => null);
        if (atlas) setServiceAtlas(atlas);
      } else if (activeTab === "privacy") {
        const nextPrivacy = await fetchPrivacyState().catch(() => null);
        if (nextPrivacy) setPrivacy(nextPrivacy);
      } else if (activeTab === "system") {
        if (systemSubTab === "hardware") {
          const nextInv = await fetchDeepNetworkInventory().catch(() => null);
          if (nextInv) setInventory(nextInv);
        } else if (systemSubTab === "android") {
          const nextAndroid = await fetchAndroidState().catch(() => null);
          if (nextAndroid) setAndroid(nextAndroid);
        } else if (systemSubTab === "browser") {
          const nextBrowser = await fetchBrowserCompanionState().catch(
            () => null,
          );
          if (nextBrowser) setBrowser(nextBrowser);
        }
      }
    } finally {
      setRefreshing(false);
      setLoading(false);
    }
  }, [activeTab, systemSubTab]);

  const handleLanguageChange = useCallback((lang: SupportedLanguage) => {
    void setAppLanguage(lang);
  }, []);

  const handleRunDiagnostics = useCallback(async () => {
    setDiagnosticsRunning(true);
    setDiagnosticsError(null);
    try {
      const result = await runNetworkDiagnostics(includeExternalIp);
      setDiagnostics(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setDiagnosticsError(message);
    } finally {
      setDiagnosticsRunning(false);
    }
  }, [includeExternalIp]);

  const handleSelectTab = useCallback((tab: ActiveTab) => {
    setLazyError(null);
    if (tab !== "traffic") {
      setTrafficInitialSearch("");
    }
    setActiveTab(tab);
    setMobileNavOpen(false);
  }, []);

  // Global keyboard shortcuts: Ctrl+Shift+K, Ctrl+K, Ctrl+R, and 1-7 tab jump
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      const keyLower = event.key.toLowerCase();

      // Emergency Panic Kill-Switch (Ctrl+Shift+K)
      if (event.ctrlKey && event.shiftKey && !event.altKey && keyLower === "k") {
        event.preventDefault();
        void handleToggleKillSwitch();
        return;
      }

      // Command Palette (Ctrl+K or Cmd+K)
      if (
        (event.ctrlKey || event.metaKey) &&
        !event.shiftKey &&
        !event.altKey &&
        keyLower === "k"
      ) {
        event.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
        return;
      }

      // Refresh current view (Ctrl+R)
      if (
        event.ctrlKey &&
        !event.shiftKey &&
        !event.altKey &&
        keyLower === "r"
      ) {
        event.preventDefault();
        void handleRefresh();
        return;
      }

      // Numeric quick tab switcher (1-7) when not typing in an input or overlay
      if (
        !event.ctrlKey &&
        !event.metaKey &&
        !event.altKey &&
        !commandPaletteOpen &&
        !glossaryOpen &&
        !promptModalOpen &&
        !isEditableElement(event.target)
      ) {
        const idx = Number(event.key) - 1;
        if (idx >= 0 && idx < TAB_NUMBER_MAP.length) {
          event.preventDefault();
          setActiveTab(TAB_NUMBER_MAP[idx]);
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [
    commandPaletteOpen,
    glossaryOpen,
    handleRefresh,
    handleToggleKillSwitch,
    promptModalOpen,
  ]);

  const commandPaletteItems = useMemo<CommandPaletteItem[]>(() => {
    const navItems: CommandPaletteItem[] = [
      {
        id: "nav-overview",
        group: "navigation",
        label: t("tabs.overview"),
        subtitle: t("header.subtitles.overview"),
        shortcut: "1",
        icon: <LayoutDashboard className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("overview"),
      },
      {
        id: "nav-services",
        group: "navigation",
        label: t("tabs.services"),
        subtitle: t("header.subtitles.services"),
        shortcut: "2",
        icon: <Layers className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("services"),
      },
      {
        id: "nav-traffic",
        group: "navigation",
        label: t("tabs.traffic"),
        subtitle: t("header.subtitles.traffic"),
        shortcut: "3",
        icon: <Radar className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("traffic"),
      },
      {
        id: "nav-ports",
        group: "navigation",
        label: t("tabs.ports"),
        subtitle: t("header.subtitles.ports"),
        shortcut: "4",
        icon: <Server className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("ports"),
      },
      {
        id: "nav-firewall",
        group: "navigation",
        label: t("tabs.firewall"),
        subtitle: t("header.subtitles.firewall"),
        shortcut: "5",
        icon: <Flame className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("firewall"),
      },
      {
        id: "nav-privacy",
        group: "navigation",
        label: t("tabs.privacy"),
        subtitle: t("header.subtitles.privacy"),
        shortcut: "6",
        icon: <Lock className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("privacy"),
      },
      {
        id: "nav-system",
        group: "navigation",
        label: t("tabs.system"),
        subtitle: t("header.subtitles.system"),
        shortcut: "7",
        icon: <Network className="h-3.5 w-3.5" />,
        onSelect: () => handleSelectTab("system"),
      },
    ];

    const actionItems: CommandPaletteItem[] = [
      {
        id: "action-kill-switch",
        group: "actions",
        label: killSwitchActive
          ? t("killSwitch.restoreButton")
          : t("killSwitch.buttonInactive"),
        subtitle: t("killSwitch.tooltip"),
        shortcut: "Ctrl+Shift+K",
        danger: true,
        icon: <Power className="h-3.5 w-3.5" />,
        onSelect: () => void handleToggleKillSwitch(),
      },
      {
        id: "action-glossary",
        group: "actions",
        label: t("guide.title"),
        subtitle: t("guide.subtitle"),
        icon: <BookOpen className="h-3.5 w-3.5" />,
        onSelect: () => setGlossaryOpen(true),
      },
      {
        id: "action-density",
        group: "actions",
        label:
          density === "compact"
            ? t("commandPalette.actions.switchComfortable")
            : t("commandPalette.actions.switchCompact"),
        subtitle: t("density.tooltip"),
        icon: <Rows3 className="h-3.5 w-3.5" />,
        onSelect: handleToggleDensity,
      },
      {
        id: "action-sidebar",
        group: "actions",
        label: sidebarCollapsed
          ? t("sidebar.expand")
          : t("sidebar.collapse"),
        icon: sidebarCollapsed ? (
          <PanelLeftOpen className="h-3.5 w-3.5" />
        ) : (
          <PanelLeftClose className="h-3.5 w-3.5" />
        ),
        onSelect: handleToggleSidebar,
      },
      {
        id: "action-export-md",
        group: "actions",
        label: t("report.exportMd"),
        subtitle: t("commandPalette.actions.exportMdHint"),
        icon: <FileText className="h-3.5 w-3.5" />,
        onSelect: () => void handleExportReport("markdown"),
      },
      {
        id: "action-export-json",
        group: "actions",
        label: t("report.exportJson"),
        subtitle: t("commandPalette.actions.exportJsonHint"),
        icon: <FileJson className="h-3.5 w-3.5" />,
        onSelect: () => void handleExportReport("json"),
      },
      {
        id: "action-reset-telemetry",
        group: "actions",
        label: t("telemetry.resetMinMaxAvg"),
        subtitle: t("telemetry.resetStatsTooltip"),
        icon: <RotateCcw className="h-3.5 w-3.5" />,
        onSelect: () => void handleResetTelemetryStats(),
      },
    ];

    // Live active process entries from traffic snapshot
    const seenProcs = new Set<string>();
    const appItems: CommandPaletteItem[] = [];
    for (const conn of traffic?.connections ?? []) {
      if (!conn.processName || seenProcs.has(conn.processName)) continue;
      seenProcs.add(conn.processName);
      const procName = conn.processName;
      appItems.push({
        id: `app-${procName}`,
        group: "apps",
        label: procName,
        subtitle: `${conn.remoteAddress}:${conn.remotePort}${conn.remoteHost ? ` (${conn.remoteHost})` : ""}`,
        keywords: `${conn.remoteAddress} ${conn.remoteHost ?? ""} ${conn.protocol}`,
        icon: <AppWindow className="h-3.5 w-3.5" />,
        onSelect: () => handleJumpToTraffic(procName),
      });
    }

    const serviceItems: CommandPaletteItem[] = (serviceAtlas?.services ?? [])
      .slice(0, 8)
      .map((svc) => ({
        id: `svc-${svc.id}`,
        group: "services" as const,
        label: `${svc.serviceName} (:${svc.port})`,
        subtitle: svc.apps.map((a) => a.processName).join(", "),
        keywords: `${svc.port} ${svc.protocols.join(" ")}`,
        icon: <Layers className="h-3.5 w-3.5" />,
        onSelect: () => handleJumpToTraffic(String(svc.port)),
      }));

    return [...navItems, ...actionItems, ...appItems, ...serviceItems];
  }, [
    density,
    handleExportReport,
    handleJumpToTraffic,
    handleResetTelemetryStats,
    handleSelectTab,
    handleToggleDensity,
    handleToggleKillSwitch,
    handleToggleSidebar,
    killSwitchActive,
    serviceAtlas,
    sidebarCollapsed,
    t,
    traffic,
  ]);

  const riskStyle = overview
    ? RISK_STYLES[overview.overallRisk]
    : RISK_STYLES.safe;
  const pendingPrompts = firewall?.pendingPrompts ?? [];
  const activeBlockRulesCount = firewall
    ? firewall.rules.filter((r) => r.enabled && r.action === "block").length
    : null;

  const privacyShieldActive = Boolean(
    privacy &&
      (privacy.runtime.dnsProxyRunning ||
        privacy.runtime.activeWireguardProfileId !== null ||
        privacy.tor.enabled),
  );

  const sidebarSections: {
    key: string;
    label: string;
    items: SidebarNavItem[];
  }[] = [
    {
      key: "monitor",
      label: t("sidebar.categories.monitor"),
      items: [
        {
          id: "overview",
          label: t("tabs.overview"),
          icon: LayoutDashboard,
          count: overview ? overview.interfaces.length : null,
          alertDot: null,
        },
        {
          id: "services",
          label: t("tabs.services"),
          icon: Layers,
          count: serviceAtlas ? serviceAtlas.totalServices : null,
          alertDot:
            serviceAtlas &&
            serviceAtlas.services.some((s) => s.riskLevel === "danger")
              ? "danger"
              : serviceAtlas &&
                  serviceAtlas.services.some(
                    (s) => s.riskLevel === "suspicious",
                  )
                ? "suspicious"
                : null,
        },
        {
          id: "traffic",
          label: t("tabs.traffic"),
          icon: Radar,
          count: traffic ? traffic.summary.totalConnections : null,
          alertDot:
            traffic && traffic.summary.dangerCount > 0
              ? "danger"
              : traffic && traffic.summary.suspiciousCount > 0
                ? "suspicious"
                : null,
        },
        {
          id: "ports",
          label: t("tabs.ports"),
          icon: Server,
          count: traffic ? traffic.listeningPorts.length : null,
          alertDot:
            traffic &&
            traffic.listeningPorts.some((p) => p.riskLevel === "danger")
              ? "danger"
              : traffic && traffic.listeningPorts.some((p) => p.isExposed)
                ? "suspicious"
                : null,
        },
      ],
    },
    {
      key: "defense",
      label: t("sidebar.categories.defense"),
      items: [
        {
          id: "firewall",
          label: t("tabs.firewall"),
          icon: Flame,
          count: activeBlockRulesCount,
          secondaryCount:
            pendingPrompts.length > 0 ? pendingPrompts.length : null,
          alertDot:
            pendingPrompts.length > 0 || killSwitchActive ? "danger" : null,
        },
        {
          id: "privacy",
          label: t("tabs.privacy"),
          icon: Lock,
          count: privacy?.lastLeakAudit
            ? privacy.lastLeakAudit.privacyScore
            : null,
          alertDot: privacyShieldActive
            ? "safe"
            : privacy?.lastLeakAudit?.overallRisk === "danger"
              ? "danger"
              : privacy?.lastLeakAudit?.overallRisk === "suspicious"
                ? "suspicious"
                : null,
        },
      ],
    },
    {
      key: "system",
      label: t("sidebar.categories.system"),
      items: [
        {
          id: "system",
          label: t("tabs.system"),
          icon: Network,
          count: inventory
            ? inventory.routes.length + inventory.arpNeighbors.length
            : null,
          alertDot: inventory?.arpSpoofSuspected ? "danger" : null,
        },
      ],
    },
  ];

  const sectionHeaderMeta: Record<
    ActiveTab,
    { title: string; subtitle: string }
  > = {
    overview: {
      title: t("tabs.overview"),
      subtitle: t("header.subtitles.overview"),
    },
    services: {
      title: t("tabs.services"),
      subtitle: t("header.subtitles.services"),
    },
    traffic: {
      title: t("tabs.traffic"),
      subtitle: t("header.subtitles.traffic"),
    },
    ports: {
      title: t("tabs.ports"),
      subtitle: t("header.subtitles.ports"),
    },
    firewall: {
      title: t("tabs.firewall"),
      subtitle: t("header.subtitles.firewall"),
    },
    privacy: {
      title: t("tabs.privacy"),
      subtitle: t("header.subtitles.privacy"),
    },
    system: {
      title: t("tabs.system"),
      subtitle: t("header.subtitles.system"),
    },
  };

  const lastUpdatedMs = Math.max(
    overview?.collectedAtUnixMs ?? 0,
    traffic?.collectedAtUnixMs ?? 0,
    telemetry?.sampledAtUnixMs ?? 0,
    serviceAtlas?.collectedAtUnixMs ?? 0,
    inventory?.collectedAtUnixMs ?? 0,
    firewall?.lastSyncedAtUnixMs ?? 0,
    privacy?.lastLeakAudit?.auditedAtUnixMs ?? 0,
    android?.lastUpdatedUnixMs ?? 0,
    browser?.lastHeartbeatUnixMs ?? 0,
  );

  const renderSidebarBody = (collapsed: boolean) => (
    <div className="flex h-full flex-col justify-between bg-[#0e1117]">
      {/* Brand + Navigation */}
      <div className="flex flex-col overflow-y-auto">
        <div
          className={`flex h-12 shrink-0 items-center border-b border-[#222938] ${
            collapsed ? "justify-center px-1.5" : "justify-between px-3.5"
          }`}
        >
          {!collapsed && (
            <div className="flex items-center gap-2.5">
              <div className="relative flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#2d364a] bg-[#171c26]">
                <Shield className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <Eye
                  className="absolute h-2 w-2 fill-sky-300 text-[#0e1117]"
                  aria-hidden="true"
                />
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-bold tracking-tight text-slate-100">
                  {t("app.name")}
                </span>
                {!inTauri && (
                  <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-400">
                    {t("app.previewShort")}
                  </span>
                )}
              </div>
            </div>
          )}

          {/* Desktop Sidebar Collapse Toggle */}
          <button
            type="button"
            data-testid="sidebar-collapse-toggle"
            onClick={handleToggleSidebar}
            title={collapsed ? t("sidebar.expand") : t("sidebar.collapse")}
            aria-label={collapsed ? t("sidebar.expand") : t("sidebar.collapse")}
            aria-expanded={!collapsed}
            className="hidden cursor-pointer rounded p-1.5 text-slate-400 transition hover:bg-[#1c2230] hover:text-slate-100 lg:inline-flex"
          >
            {collapsed ? (
              <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
            ) : (
              <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label={t("guide.close")}
            className="cursor-pointer rounded p-1 text-slate-400 hover:bg-[#1c2230] hover:text-slate-100 lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Categorized Navigation */}
        <nav
          role="tablist"
          aria-label={t("tabs.label")}
          className={`flex flex-col gap-3.5 py-3 ${collapsed ? "px-1.5" : "px-2.5"}`}
        >
          {sidebarSections.map((section) => (
            <div key={section.key} className="flex flex-col gap-0.5">
              {!collapsed && (
                <p className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {section.label}
                </p>
              )}
              {section.items.map(
                ({
                  id,
                  label,
                  icon: Icon,
                  count,
                  secondaryCount,
                  alertDot,
                }) => {
                  const selected = activeTab === id;
                  return (
                    <button
                      key={id}
                      role="tab"
                      type="button"
                      aria-selected={selected}
                      data-testid={`tab-${id}`}
                      title={collapsed ? label : undefined}
                      onClick={() => handleSelectTab(id)}
                      className={`group relative flex w-full cursor-pointer items-center rounded-md text-left text-xs font-medium transition ${
                        collapsed
                          ? "justify-center px-2 py-2"
                          : "justify-between gap-2 px-2.5 py-1.5"
                      } ${
                        selected
                          ? "bg-[#1c2230] text-slate-100 ring-1 ring-[#2d364a]"
                          : "text-slate-400 hover:bg-[#171c26] hover:text-slate-200"
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Icon
                          className={`h-3.5 w-3.5 shrink-0 ${
                            selected
                              ? "text-sky-400"
                              : "text-slate-500 group-hover:text-slate-300"
                          }`}
                          aria-hidden="true"
                        />
                        {!collapsed && <span className="truncate">{label}</span>}
                      </span>

                      {collapsed ? (
                        alertDot && (
                          <span
                            className={`absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full ${
                              alertDot === "danger"
                                ? "bg-[#ef4444]"
                                : alertDot === "safe"
                                  ? "bg-[#22c55e]"
                                  : "bg-[#eab308]"
                            }`}
                            aria-hidden="true"
                          />
                        )
                      ) : (
                        <span className="flex shrink-0 items-center gap-1">
                          {alertDot && (
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${
                                alertDot === "danger"
                                  ? "bg-[#ef4444]"
                                  : alertDot === "safe"
                                    ? "bg-[#22c55e]"
                                    : "bg-[#eab308]"
                              }`}
                              aria-hidden="true"
                            />
                          )}
                          {secondaryCount !== null &&
                            secondaryCount !== undefined && (
                              <span
                                title={t("prompt.pendingButton", {
                                  count: secondaryCount,
                                })}
                                className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-amber-300"
                              >
                                !{secondaryCount}
                              </span>
                            )}
                          {count !== null && (
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                                selected
                                  ? "bg-[#0b0d11] text-slate-200"
                                  : "bg-[#12161f] text-slate-400"
                              }`}
                            >
                              {count}
                            </span>
                          )}
                        </span>
                      )}
                    </button>
                  );
                },
              )}
            </div>
          ))}
        </nav>
      </div>

      {/* Sidebar Footer: Daemon IPC Status, Kill-Switch, Beginner Guide, TR/EN */}
      <div
        className={`flex flex-col gap-2 border-t border-[#222938] ${
          collapsed ? "items-center p-2" : "p-3"
        }`}
      >
        {/* Daemon IPC & Tray Status Strip */}
        {!collapsed && daemonStatus && (
          <div className="flex items-center justify-between gap-1.5 rounded-md border border-[#222938] bg-[#0e1117] px-2 py-1 text-[10px]">
            <span
              data-testid="daemon-ipc-status"
              title={daemonStatus.hint}
              className={`inline-flex items-center gap-1.5 truncate font-medium ${
                daemonStatus.connected && daemonStatus.isPrivileged
                  ? "text-emerald-300"
                  : daemonStatus.connected
                    ? "text-sky-300"
                    : "text-slate-400"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                  daemonStatus.connected && daemonStatus.isPrivileged
                    ? "bg-emerald-400"
                    : daemonStatus.connected
                      ? "bg-sky-400"
                      : "bg-slate-500"
                }`}
                aria-hidden="true"
              />
              <span className="truncate">
                {daemonStatus.connected
                  ? daemonStatus.isPrivileged
                    ? t("daemon.connectedPrivileged")
                    : t("daemon.connectedUnprivileged")
                  : t("daemon.offlineLocal")}
              </span>
            </span>
            {desktopPrefs && (
              <button
                type="button"
                data-testid="tray-minimize-toggle"
                title={t("daemon.trayTooltip")}
                onClick={() => void handleToggleMinimizeToTray()}
                className={`shrink-0 cursor-pointer rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold transition ${
                  desktopPrefs.minimizeToTray
                    ? "border-sky-500/40 bg-sky-500/15 text-sky-200 hover:bg-sky-500/25"
                    : "border-[#222938] bg-[#171c26] text-slate-400 hover:text-slate-200"
                }`}
              >
                {desktopPrefs.minimizeToTray
                  ? t("daemon.trayMinimizeOn")
                  : t("daemon.trayMinimizeOff")}
              </button>
            )}
          </div>
        )}

        {/* Emergency Kill-Switch */}
        <div className={`flex items-center gap-1.5 ${collapsed ? "w-full justify-center" : ""}`}>
          <button
            type="button"
            data-testid="kill-switch-button"
            aria-pressed={killSwitchActive}
            title={t("killSwitch.tooltip")}
            disabled={firewallBusy}
            onClick={() => void handleToggleKillSwitch()}
            className={`flex cursor-pointer items-center justify-center gap-1.5 rounded-md border text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-60 ${
              collapsed ? "h-8 w-8 p-0" : "flex-1 px-2.5 py-1.5"
            } ${
              killSwitchActive
                ? "border-rose-400 bg-rose-600 text-white hover:bg-rose-500"
                : "border-rose-500/40 bg-rose-950/40 text-rose-200 hover:border-rose-400/60 hover:bg-rose-900/50"
            }`}
          >
            <Power className="h-3.5 w-3.5" aria-hidden="true" />
            {!collapsed && (
              <span>
                {killSwitchActive
                  ? t("killSwitch.buttonActive")
                  : t("killSwitch.buttonInactive")}
              </span>
            )}
          </button>
          {!collapsed && <InfoTip topic="killSwitch" align="right" />}
        </div>

        {/* Beginner Guide & Language Switcher Row */}
        {collapsed ? (
          <>
            <button
              type="button"
              data-testid="open-glossary-button"
              title={t("sidebar.guideButton")}
              aria-label={t("sidebar.guideButton")}
              onClick={() => {
                setGlossaryOpen(true);
                setMobileNavOpen(false);
              }}
              className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-md border border-[#222938] bg-[#12161f] text-slate-300 transition hover:bg-[#1c2230] hover:text-slate-100"
            >
              <BookOpen className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() =>
                handleLanguageChange(currentLang === "tr" ? "en" : "tr")
              }
              title={t("actions.switchLanguage")}
              className="inline-flex h-7 w-8 cursor-pointer items-center justify-center rounded border border-[#222938] bg-[#0b0d11] font-mono text-[10px] font-semibold text-sky-300 hover:bg-[#1c2230]"
            >
              {currentLang.toUpperCase()}
            </button>
          </>
        ) : (
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              data-testid="open-glossary-button"
              onClick={() => {
                setGlossaryOpen(true);
                setMobileNavOpen(false);
              }}
              className="inline-flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[#222938] bg-[#12161f] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] hover:text-slate-100"
            >
              <BookOpen className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              <span>{t("sidebar.guideButton")}</span>
            </button>

            <div
              role="group"
              aria-label={t("actions.switchLanguage")}
              className="inline-flex items-center rounded-md border border-[#222938] bg-[#0b0d11] p-0.5"
            >
              <button
                type="button"
                onClick={() => handleLanguageChange("tr")}
                aria-pressed={currentLang === "tr"}
                className={`cursor-pointer rounded px-2 py-1 text-[11px] font-semibold transition ${
                  currentLang === "tr"
                    ? "bg-[#1c2230] text-sky-300"
                    : "text-slate-500 hover:text-slate-200"
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => handleLanguageChange("en")}
                aria-pressed={currentLang === "en"}
                className={`cursor-pointer rounded px-2 py-1 text-[11px] font-semibold transition ${
                  currentLang === "en"
                    ? "bg-[#1c2230] text-sky-300"
                    : "text-slate-500 hover:text-slate-200"
                }`}
              >
                EN
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div
      data-testid="app-root"
      data-density={density}
      className="flex min-h-screen bg-[#0b0d11] text-slate-100"
    >
      {/* Desktop Fixed Sidebar (Collapsible w-56 <-> w-14 Icon Rail) */}
      <aside
        data-testid="desktop-sidebar"
        data-collapsed={sidebarCollapsed ? "true" : "false"}
        className={`hidden shrink-0 border-r border-[#222938] transition-[width] duration-150 lg:sticky lg:top-0 lg:block lg:h-screen ${
          sidebarCollapsed ? "w-14" : "w-56"
        }`}
      >
        {renderSidebarBody(sidebarCollapsed)}
      </aside>

      {/* Mobile Slide-Over Sidebar */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 flex bg-black/70 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        >
          <aside
            className="h-full w-64 border-r border-[#222938]"
            onClick={(event) => event.stopPropagation()}
          >
            {renderSidebarBody(false)}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Sharp Crimson Kill-Switch Active Top Bar */}
        {killSwitchActive && (
          <section
            role="alert"
            data-testid="kill-switch-banner"
            className="flex flex-col items-start justify-between gap-2 border-b border-rose-500/60 bg-rose-950/90 px-4 py-2.5 sm:flex-row sm:items-center lg:px-6"
          >
            <div className="flex items-center gap-2.5">
              <ShieldAlert
                className="h-4 w-4 shrink-0 text-rose-300"
                aria-hidden="true"
              />
              <div>
                <span className="text-xs font-bold uppercase tracking-wide text-rose-100">
                  {t("killSwitch.bannerTitle")}
                </span>
                <span className="ml-2 text-xs text-rose-200/90">
                  {t("killSwitch.bannerDescription")}
                </span>
              </div>
            </div>
            <button
              type="button"
              disabled={firewallBusy}
              data-testid="restore-network-button"
              onClick={() => void handleToggleKillSwitch(false)}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border border-rose-300/60 bg-rose-600 px-3 py-1 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Power className="h-3.5 w-3.5" aria-hidden="true" />
              {t("killSwitch.restoreButton")}
            </button>
          </section>
        )}

        {/* Slim Top Header Bar (48px) */}
        <header className="sticky top-0 z-20 flex min-h-12 flex-wrap items-center justify-between gap-2 border-b border-[#222938] bg-[#0e1117] px-4 py-2 lg:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label={t("tabs.label")}
              className="cursor-pointer rounded-md border border-[#222938] bg-[#12161f] p-1.5 text-slate-300 hover:bg-[#1c2230] lg:hidden"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>

            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="truncate text-sm font-semibold text-slate-100">
                  {sectionHeaderMeta[activeTab].title}
                </h1>
                <span className="hidden truncate text-xs text-slate-500 md:inline">
                  — {sectionHeaderMeta[activeTab].subtitle}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Command Palette Quick Trigger (Ctrl+K) */}
            <button
              type="button"
              data-testid="command-palette-trigger"
              onClick={() => setCommandPaletteOpen(true)}
              title={t("commandPalette.triggerTooltip")}
              className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-[#222938] bg-[#12161f] px-2.5 py-1 text-xs text-slate-400 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-slate-200"
            >
              <Search className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
              <span className="hidden sm:inline">{t("commandPalette.triggerLabel")}</span>
              <kbd className="rounded border border-[#2d364a] bg-[#0b0d11] px-1 py-0.25 font-mono text-[10px] text-slate-400">
                Ctrl+K
              </kbd>
            </button>

            {/* Density Toggle (Comfortable / Compact HWiNFO Mode) */}
            <button
              type="button"
              data-testid="density-toggle"
              aria-pressed={density === "compact"}
              onClick={handleToggleDensity}
              title={t("density.tooltip")}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium transition ${
                density === "compact"
                  ? "border-sky-500/50 bg-sky-500/15 text-sky-300"
                  : "border-[#222938] bg-[#12161f] text-slate-400 hover:bg-[#1c2230] hover:text-slate-200"
              }`}
            >
              <Rows3 className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden xl:inline">
                {density === "compact"
                  ? t("density.compact")
                  : t("density.comfortable")}
              </span>
            </button>

            {/* Pending Security Prompts Quick Button */}
            {pendingPrompts.length > 0 && (
              <button
                type="button"
                data-testid="pending-prompts-button"
                onClick={() => {
                  setActivePromptIndex(0);
                  setPromptModalOpen(true);
                }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/25"
              >
                <BellRing
                  className="h-3.5 w-3.5 text-amber-300"
                  aria-hidden="true"
                />
                <span>
                  {t("prompt.pendingButton", { count: pendingPrompts.length })}
                </span>
              </button>
            )}

            {overview && (
              <>
                {/* Online / Offline status */}
                <span
                  data-testid="connectivity-badge"
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium ${
                    overview.online
                      ? "border-[#222938] bg-[#12161f] text-emerald-300"
                      : "border-rose-500/40 bg-rose-950/40 text-rose-300"
                  }`}
                >
                  {overview.online ? (
                    <Wifi className="h-3 w-3 text-[#22c55e]" aria-hidden="true" />
                  ) : (
                    <WifiOff
                      className="h-3 w-3 text-[#ef4444]"
                      aria-hidden="true"
                    />
                  )}
                  {overview.online ? t("status.online") : t("status.offline")}
                </span>

                {/* Overall Risk Pill */}
                <span
                  data-testid="overall-risk-badge"
                  data-risk={overview.overallRisk}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-semibold ${riskStyle.chip}`}
                >
                  <RiskIcon
                    level={overview.overallRisk}
                    className="h-3.5 w-3.5"
                  />
                  <span>
                    {t(`risk.levels.${overview.overallRisk}.label`)}
                  </span>
                </span>
              </>
            )}

            {/* Simple / Expert Mode Toggle + Onboarding Wizard */}
            <button
              type="button"
              data-testid="ui-mode-toggle"
              onClick={() =>
                handleSetUiMode(uiMode === "simple" ? "expert" : "simple")
              }
              className="hidden cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#12161f] px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-[#1c2230] sm:inline-flex"
            >
              <Sliders className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              {uiMode === "simple"
                ? t("simpleMode.modeBadgeSimple")
                : t("simpleMode.modeBadgeExpert")}
            </button>
            <button
              type="button"
              data-testid="open-onboarding-button"
              onClick={() => setOnboardingOpen(true)}
              title={t("onboarding.openButton")}
              className="hidden cursor-pointer items-center gap-1 rounded-md border border-[#222938] bg-[#12161f] px-2 py-1 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] hover:text-white md:inline-flex"
            >
              <Sparkles
                className="h-3.5 w-3.5 text-sky-400"
                aria-hidden="true"
              />
              {t("onboarding.shortButton")}
            </button>

            {/* Refresh Button */}
            <button
              type="button"
              onClick={handleRefresh}
              disabled={loading || refreshing}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#222938] bg-[#12161f] px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-[#1c2230] hover:text-white disabled:cursor-not-allowed disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-sky-400" : "text-slate-400"}`}
                aria-hidden="true"
              />
              {refreshing ? t("actions.refreshing") : t("actions.refresh")}
            </button>
          </div>
        </header>

        {/* Page Content Container */}
        <div className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-4 px-4 py-4 lg:px-6">
          {/* Initial Loading State */}
          {loading && !overview && (
            <section
              aria-live="polite"
              className="flex flex-col items-center justify-center gap-2.5 rounded-md border border-[#222938] bg-[#12161f] px-6 py-16 text-center"
            >
              <RefreshCw
                className="h-6 w-6 animate-spin text-sky-400"
                aria-hidden="true"
              />
              <p className="text-xs font-medium text-slate-300">
                {t("states.loading")}
              </p>
            </section>
          )}

          {/* Core Error State */}
          {error && !loading && (
            <section
              role="alert"
              className="flex flex-col items-start justify-between gap-4 rounded-md border border-rose-500/40 bg-rose-950/30 p-4 sm:flex-row sm:items-center"
            >
              <div className="flex items-start gap-3">
                <AlertOctagon
                  className="mt-0.5 h-5 w-5 shrink-0 text-[#ef4444]"
                  aria-hidden="true"
                />
                <div>
                  <h2 className="text-sm font-semibold text-rose-200">
                    {t("states.errorTitle")}
                  </h2>
                  <p className="mt-1 text-xs text-rose-200/80">
                    {error || t("states.errorFallback")}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleRefresh}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/30"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                {t("actions.retry")}
              </button>
            </section>
          )}

          {/* Explicit Lazy Section Load Error Retry Banner */}
          {lazyError && (
            <section
              role="alert"
              data-testid="lazy-error-banner"
              className="flex flex-col items-start justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-950/30 px-4 py-3 sm:flex-row sm:items-center"
            >
              <div className="flex items-start gap-2.5 text-xs">
                <AlertOctagon
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                  aria-hidden="true"
                />
                <div>
                  <p className="font-semibold text-amber-200">
                    {t("lazyError.title")}
                  </p>
                  <p className="mt-0.5 text-amber-200/80">{lazyError}</p>
                </div>
              </div>
              <button
                type="button"
                data-testid="lazy-error-retry"
                onClick={() => {
                  setLazyError(null);
                  setLazyRetryNonce((n) => n + 1);
                }}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border border-amber-400/40 bg-amber-500/20 px-3 py-1 text-xs font-semibold text-amber-100 transition hover:bg-amber-500/30"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                {t("actions.retry")}
              </button>
            </section>
          )}

          {/* Active Section Content */}
          {overview && (
            <main className="flex-1">
              {uiMode === "simple" ? (
                <SimpleModeView
                  overview={overview}
                  firewall={firewall}
                  privacy={privacy}
                  daemonStatus={daemonStatus}
                  desktopPrefs={desktopPrefs}
                  trafficHistory={trafficHistory}
                  busy={firewallBusy || privacyBusy}
                  onToggleKillSwitch={() => void handleToggleKillSwitch()}
                  onToggleDnsProxy={handleSetDnsProxyRunning}
                  onToggleMinimizeToTray={() => void handleToggleMinimizeToTray()}
                  onOpenPrompts={() => {
                    setActivePromptIndex(0);
                    setPromptModalOpen(true);
                  }}
                  onOpenOnboarding={() => setOnboardingOpen(true)}
                  onSwitchToExpert={() => handleSetUiMode("expert")}
                  onClearHistory={handleClearTrafficHistory}
                  onQuickRule={handleQuickRule}
                  onJumpToTraffic={handleJumpToTraffic}
                />
              ) : (
                <>
                  {activeTab === "overview" && (
                    <OverviewTab
                      overview={overview}
                      inventory={inventory}
                      traffic={traffic}
                      telemetry={telemetry}
                      trafficHistory={trafficHistory}
                      firewallRules={firewall?.rules ?? []}
                      firewallBusy={firewallBusy}
                      telemetryIntervalMs={telemetryIntervalMs}
                      telemetryResetting={telemetryResetting}
                      exportingReport={exportingReport}
                      diagnostics={diagnostics}
                      diagnosticsRunning={diagnosticsRunning}
                      diagnosticsError={diagnosticsError}
                      includeExternalIp={includeExternalIp}
                      locale={locale}
                      onChangeTelemetryInterval={setTelemetryIntervalMs}
                      onResetTelemetryStats={() =>
                        void handleResetTelemetryStats()
                      }
                      onClearTrafficHistory={handleClearTrafficHistory}
                      onQuickRule={handleQuickRule}
                      onExportReport={(fmt) => void handleExportReport(fmt)}
                      onToggleIncludeExternalIp={setIncludeExternalIp}
                      onRunDiagnostics={() => void handleRunDiagnostics()}
                      onJumpToTraffic={handleJumpToTraffic}
                      onJumpToServices={() => setActiveTab("services")}
                    />
                  )}

              {activeTab === "services" && (
                <ServicesAppsTab
                  atlas={serviceAtlas}
                  loading={serviceAtlasLoading}
                  rules={firewall?.rules ?? []}
                  actionBusy={firewallBusy}
                  pollIntervalSec={pollIntervalSec}
                  onChangePollInterval={setPollIntervalSec}
                  onQuickRule={handleQuickRule}
                  onInspectInTraffic={handleJumpToTraffic}
                />
              )}

              {activeTab === "traffic" && (
                <LiveTrafficTab
                  key={trafficSearchNonce}
                  snapshot={traffic}
                  rules={firewall?.rules ?? []}
                  pollIntervalSec={pollIntervalSec}
                  actionBusy={firewallBusy}
                  locale={locale}
                  newConnectionIds={telemetry?.newConnectionIds ?? []}
                  initialSearchQuery={trafficInitialSearch}
                  onChangePollInterval={setPollIntervalSec}
                  onQuickRule={handleQuickRule}
                />
              )}

              {activeTab === "ports" && (
                <ListeningPortsTab
                  ports={traffic?.listeningPorts ?? []}
                  rules={firewall?.rules ?? []}
                  actionBusy={firewallBusy}
                  onQuickRule={handleQuickRule}
                />
              )}

              {activeTab === "firewall" && (
                <Suspense fallback={<LazyTabFallback label={t("states.loading")} />}>
                  <FirewallTab
                    firewall={firewall}
                    busy={firewallBusy}
                    scanning={firewallScanning}
                    locale={locale}
                    onAddRule={handleAddFirewallRule}
                    onToggleRule={handleToggleFirewallRule}
                    onRemoveRule={handleRemoveFirewallRule}
                    onUpdateSettings={handleUpdateFirewallSettings}
                    onScanPrompts={handleScanPrompts}
                    onRemoveTrustedProcess={handleRemoveTrustedProcess}
                    onOpenPromptModal={(index) => {
                      setActivePromptIndex(index);
                      setPromptModalOpen(true);
                    }}
                    onTerminateProcess={handleTerminateProcess}
                  />
                </Suspense>
              )}

              {activeTab === "privacy" && (
                <Suspense fallback={<LazyTabFallback label={t("states.loading")} />}>
                  <PrivacyTab
                    privacy={privacy}
                    busy={privacyBusy}
                    auditing={privacyAuditing}
                    locale={locale}
                    onUpdateDnsSettings={handleUpdateDnsSettings}
                    onSetDnsProxyRunning={handleSetDnsProxyRunning}
                    onAddDnsCustomDomain={handleAddDnsCustomDomain}
                    onRemoveDnsCustomDomain={handleRemoveDnsCustomDomain}
                    onTestDnsDomain={handleTestDnsDomain}
                    onImportDnsBlocklist={handleImportDnsBlocklist}
                    onApplySystemDnsRedirect={handleApplySystemDnsRedirect}
                    onRestoreSystemDns={handleRestoreSystemDns}
                    onRefreshBlocklistFeed={handleRefreshBlocklistFeed}
                    onImportWireguardProfile={handleImportWireguardProfile}
                    onSetWireguardProfileActive={handleSetWireguardProfileActive}
                    onUpdateWireguardSplitTunnel={
                      handleUpdateWireguardSplitTunnel
                    }
                    onRemoveWireguardProfile={handleRemoveWireguardProfile}
                    onUpdateTorConfig={handleUpdateTorConfig}
                    onUpdateLeakProtection={handleUpdateLeakProtection}
                    onRunLeakAudit={handleRunPrivacyLeakAudit}
                  />
                </Suspense>
              )}

              {activeTab === "system" && (
                <Suspense fallback={<LazyTabFallback label={t("states.loading")} />}>
                  <SystemEndpointsTab
                    activeSubTab={systemSubTab}
                    onChangeSubTab={setSystemSubTab}
                    inventory={inventory}
                    android={android}
                    browser={browser}
                    androidBusy={androidBusy}
                    adbScanning={adbScanning}
                    browserBusy={browserBusy}
                    browserSyncing={browserSyncing}
                    locale={locale}
                    onUpdateAndroidVpnConfig={handleUpdateAndroidVpnConfig}
                    onSetAndroidAppPolicy={handleSetAndroidAppPolicy}
                    onAddAndroidAppEntry={handleAddAndroidAppEntry}
                    onSetAndroidRootConsent={handleSetAndroidRootConsent}
                    onScanAdbDevices={handleScanAdbDevices}
                    onUpdateBrowserSettings={handleUpdateBrowserSettings}
                    onAddBrowserExemptDomain={handleAddBrowserExemptDomain}
                    onRemoveBrowserExemptDomain={
                      handleRemoveBrowserExemptDomain
                    }
                    onSyncBrowserTelemetry={handleSyncBrowserTelemetry}
                    onInstallBrowserNativeHost={handleInstallBrowserNativeHost}
                    onUninstallBrowserNativeHost={
                      handleUninstallBrowserNativeHost
                    }
                  />
                </Suspense>
              )}
                </>
              )}
            </main>
          )}

          {/* Slim Status Footer */}
          <footer className="mt-auto flex flex-col items-start justify-between gap-2 border-t border-[#222938] pt-3 text-[11px] text-slate-500 sm:flex-row sm:items-center">
            <span>{t("app.offlineFirstNote")}</span>
            {overview && lastUpdatedMs > 0 && (
              <span className="font-mono tabular-nums text-slate-400">
                {t("app.lastUpdated", {
                  time: formatTimestamp(lastUpdatedMs, locale),
                })}
              </span>
            )}
          </footer>
        </div>
      </div>

      {/* Floating Fixed Bottom-Right Action Toast (Zero Layout Jump) */}
      {actionToast && (
        <div
          role="status"
          data-testid="action-feedback-toast"
          className={`fixed bottom-4 right-4 z-50 flex max-w-md items-center justify-between gap-3 rounded-md border px-3.5 py-2.5 text-xs ${
            actionToast.success
              ? "border-[#2d364a] border-l-2 border-l-sky-400 bg-[#12161f] text-slate-100"
              : "border-rose-500/50 border-l-2 border-l-rose-500 bg-[#241218] text-rose-100"
          }`}
        >
          <div className="flex flex-wrap items-center gap-2">
            {actionToast.success ? (
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-[#22c55e]"
                aria-hidden="true"
              />
            ) : (
              <AlertOctagon
                className="h-4 w-4 shrink-0 text-[#ef4444]"
                aria-hidden="true"
              />
            )}
            <span className="font-medium">{actionToast.message}</span>
            <span
              className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                actionToast.enforcementMode === "enforced"
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                  : "border-amber-500/40 bg-amber-500/15 text-amber-200"
              }`}
            >
              {t(`firewall.capabilities.${actionToast.enforcementMode}`)}
            </span>
            {actionToast.processKilled && (
              <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-rose-200">
                {t("toast.processKilled")}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setActionToast(null)}
            aria-label={t("toast.dismiss")}
            className="cursor-pointer rounded p-1 text-slate-400 transition hover:bg-[#1c2230] hover:text-white"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Command Palette (Ctrl+K) */}
      <CommandPalette
        open={commandPaletteOpen}
        items={commandPaletteItems}
        onClose={() => setCommandPaletteOpen(false)}
      />

      {/* Plain-Language Network & Security Beginner Guide Drawer */}
      <GlossaryDrawer
        open={glossaryOpen}
        onClose={() => setGlossaryOpen(false)}
      />

      {/* 3-Step Setup & Protection Onboarding Wizard */}
      <OnboardingModal
        open={onboardingOpen}
        currentMode={uiMode}
        daemonStatus={daemonStatus}
        desktopPrefs={desktopPrefs}
        dnsProxyRunning={privacy?.runtime.dnsProxyRunning ?? false}
        onSelectMode={handleSetUiMode}
        onToggleMinimizeToTray={() => void handleToggleMinimizeToTray()}
        onStartDnsProxy={() => handleSetDnsProxyRunning(true)}
        onClose={() => setOnboardingOpen(false)}
      />

      {/* Interactive "Was That You?" Security Prompt Modal */}
      {promptModalOpen && pendingPrompts.length > 0 && (
        <SecurityPromptModal
          prompts={pendingPrompts}
          activeIndex={activePromptIndex}
          busy={firewallBusy}
          locale={locale}
          onSelectIndex={setActivePromptIndex}
          onResolve={(promptId, decision) =>
            void handleResolvePrompt(promptId, decision)
          }
          onClose={() => setPromptModalOpen(false)}
        />
      )}
    </div>
  );
}

export default App;
