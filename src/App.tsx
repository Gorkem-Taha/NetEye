import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  BellRing,
  BookOpen,
  CheckCircle2,
  Eye,
  Flame,
  Layers,
  LayoutDashboard,
  Lock,
  Menu,
  Network,
  Power,
  Radar,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { GlossaryDrawer } from "./components/GlossaryDrawer";
import { InfoTip } from "./components/InfoTip";
import { ListeningPortsTab } from "./components/ListeningPortsTab";
import { LiveTrafficTab } from "./components/LiveTrafficTab";
import { OverviewTab } from "./components/OverviewTab";
import { RiskIcon } from "./components/RiskIcons";
import { SecurityPromptModal } from "./components/SecurityPromptModal";
import {
  ServicesAppsTab,
  type PollIntervalSec,
} from "./components/ServicesAppsTab";
import type { SystemSubTab } from "./components/SystemEndpointsTab";
import { setAppLanguage, type SupportedLanguage } from "./i18n";
import {
  addAndroidAppEntry,
  addBrowserExemptDomain,
  addDnsCustomDomain,
  addFirewallRule,
  fetchAndroidState,
  fetchBrowserCompanionState,
  fetchDeepNetworkInventory,
  fetchFirewallState,
  fetchLiveTrafficSnapshot,
  fetchNetworkOverview,
  fetchPrivacyState,
  fetchServiceAppAtlas,
  importWireguardProfile,
  isTauriRuntime,
  removeBrowserExemptDomain,
  removeDnsCustomDomain,
  removeFirewallRule,
  removeTrustedProcess,
  removeWireguardProfile,
  resolveSecurityPrompt,
  runNetworkDiagnostics,
  runPrivacyLeakAudit,
  scanAdbDevices,
  scanAndEvaluatePrompts,
  setAndroidAppPolicy,
  setAndroidRootConsent,
  setDnsProxyRunning,
  setFirewallSettings,
  setKillSwitch,
  setWireguardProfileActive,
  syncBrowserCompanionTelemetry,
  terminateFlaggedProcess,
  testDnsDomain,
  toggleFirewallRule,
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
  DeepNetworkInventory,
  DnsCheckResult,
  FirewallEnforcementMode,
  FirewallStateSnapshot,
  LiveTrafficSnapshot,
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
} from "./types/network";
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

  // Core telemetry (loaded on initial mount)
  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [traffic, setTraffic] = useState<LiveTrafficSnapshot | null>(null);
  const [firewall, setFirewall] = useState<FirewallStateSnapshot | null>(null);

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

  // Initial mount: fetch ONLY core overview, traffic, and firewall
  useEffect(() => {
    let active = true;

    const runInitialLoad = async () => {
      try {
        const [overviewResult, trafficResult, firewallResult] =
          await Promise.allSettled([
            fetchNetworkOverview(),
            fetchLiveTrafficSnapshot(),
            fetchFirewallState(),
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

  // Lazy on-demand data loading when user navigates to a section
  useEffect(() => {
    let active = true;

    if (activeTab === "services" && !fetchedLazyRef.current.services) {
      fetchedLazyRef.current.services = true;
      setServiceAtlasLoading(true);
      fetchServiceAppAtlas()
        .then((atlas) => {
          if (active) setServiceAtlas(atlas);
        })
        .catch(() => {
          fetchedLazyRef.current.services = false;
        })
        .finally(() => {
          if (active) setServiceAtlasLoading(false);
        });
    }

    if (activeTab === "privacy" && !fetchedLazyRef.current.privacy) {
      fetchedLazyRef.current.privacy = true;
      fetchPrivacyState()
        .then((state) => {
          if (active) setPrivacy(state);
        })
        .catch(() => {
          fetchedLazyRef.current.privacy = false;
        });
    }

    if (activeTab === "system") {
      if (systemSubTab === "hardware" && !fetchedLazyRef.current.inventory) {
        fetchedLazyRef.current.inventory = true;
        fetchDeepNetworkInventory()
          .then((inv) => {
            if (active) setInventory(inv);
          })
          .catch(() => {
            fetchedLazyRef.current.inventory = false;
          });
      } else if (
        systemSubTab === "android" &&
        !fetchedLazyRef.current.android
      ) {
        fetchedLazyRef.current.android = true;
        fetchAndroidState()
          .then((state) => {
            if (active) setAndroid(state);
          })
          .catch(() => {
            fetchedLazyRef.current.android = false;
          });
      } else if (
        systemSubTab === "browser" &&
        !fetchedLazyRef.current.browser
      ) {
        fetchedLazyRef.current.browser = true;
        fetchBrowserCompanionState()
          .then((state) => {
            if (active) setBrowser(state);
          })
          .catch(() => {
            fetchedLazyRef.current.browser = false;
          });
      }
    }

    return () => {
      active = false;
    };
  }, [activeTab, systemSubTab]);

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

  // Global keyboard shortcut: Ctrl+Shift+K toggles Emergency Kill-Switch
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (
        event.ctrlKey &&
        event.shiftKey &&
        !event.altKey &&
        event.key.toLowerCase() === "k"
      ) {
        event.preventDefault();
        void handleToggleKillSwitch();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [handleToggleKillSwitch]);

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
    try {
      const [overviewResult, trafficResult, firewallResult] =
        await Promise.allSettled([
          fetchNetworkOverview(),
          fetchLiveTrafficSnapshot(),
          fetchFirewallState(),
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
    setActiveTab(tab);
    setMobileNavOpen(false);
  }, []);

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
    serviceAtlas?.collectedAtUnixMs ?? 0,
    inventory?.collectedAtUnixMs ?? 0,
    firewall?.lastSyncedAtUnixMs ?? 0,
    privacy?.lastLeakAudit?.auditedAtUnixMs ?? 0,
    android?.lastUpdatedUnixMs ?? 0,
    browser?.lastHeartbeatUnixMs ?? 0,
  );

  const renderSidebarBody = () => (
    <div className="flex h-full flex-col justify-between bg-[#0e1117]">
      {/* Brand + Navigation */}
      <div className="flex flex-col overflow-y-auto">
        <div className="flex h-12 shrink-0 items-center justify-between border-b border-[#222938] px-4">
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
          className="flex flex-col gap-4 px-2.5 py-3"
        >
          {sidebarSections.map((section) => (
            <div key={section.key} className="flex flex-col gap-0.5">
              <p className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {section.label}
              </p>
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
                      onClick={() => handleSelectTab(id)}
                      className={`group flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs font-medium transition ${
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
                        <span className="truncate">{label}</span>
                      </span>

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
                    </button>
                  );
                },
              )}
            </div>
          ))}
        </nav>
      </div>

      {/* Sidebar Footer: Kill-Switch, Beginner Guide, TR/EN */}
      <div className="flex flex-col gap-2 border-t border-[#222938] p-3">
        {/* Emergency Kill-Switch */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            data-testid="kill-switch-button"
            aria-pressed={killSwitchActive}
            title={t("killSwitch.tooltip")}
            disabled={firewallBusy}
            onClick={() => void handleToggleKillSwitch()}
            className={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-60 ${
              killSwitchActive
                ? "border-rose-400 bg-rose-600 text-white hover:bg-rose-500"
                : "border-rose-500/40 bg-rose-950/40 text-rose-200 hover:border-rose-400/60 hover:bg-rose-900/50"
            }`}
          >
            <Power className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {killSwitchActive
                ? t("killSwitch.buttonActive")
                : t("killSwitch.buttonInactive")}
            </span>
          </button>
          <InfoTip topic="killSwitch" align="right" />
        </div>

        {/* Beginner Guide & Language Switcher Row */}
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
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#0b0d11] text-slate-100">
      {/* Desktop Fixed Sidebar (w-56) */}
      <aside className="hidden w-56 shrink-0 border-r border-[#222938] lg:sticky lg:top-0 lg:block lg:h-screen">
        {renderSidebarBody()}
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
            {renderSidebarBody()}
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
          {/* Action Feedback Toast */}
          {actionToast && (
            <div
              role="status"
              data-testid="action-feedback-toast"
              className={`flex items-center justify-between gap-3 rounded-md border px-3.5 py-2 text-xs ${
                actionToast.success
                  ? "border-[#222938] border-l-2 border-l-sky-400 bg-[#12161f] text-slate-100"
                  : "border-rose-500/50 bg-rose-950/50 text-rose-100"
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

          {/* Error State */}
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

          {/* Active Section Content */}
          {overview && (
            <main className="flex-1">
              {activeTab === "overview" && (
                <OverviewTab
                  overview={overview}
                  inventory={inventory}
                  traffic={traffic}
                  diagnostics={diagnostics}
                  diagnosticsRunning={diagnosticsRunning}
                  diagnosticsError={diagnosticsError}
                  includeExternalIp={includeExternalIp}
                  locale={locale}
                  onToggleIncludeExternalIp={setIncludeExternalIp}
                  onRunDiagnostics={() => void handleRunDiagnostics()}
                  onJumpToTraffic={() => setActiveTab("traffic")}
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
                />
              )}

              {activeTab === "traffic" && (
                <LiveTrafficTab
                  snapshot={traffic}
                  rules={firewall?.rules ?? []}
                  pollIntervalSec={pollIntervalSec}
                  actionBusy={firewallBusy}
                  locale={locale}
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
                  />
                </Suspense>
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

      {/* Plain-Language Network & Security Beginner Guide Drawer */}
      <GlossaryDrawer
        open={glossaryOpen}
        onClose={() => setGlossaryOpen(false)}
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
