import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  BellRing,
  CheckCircle2,
  Eye,
  Flame,
  LayoutDashboard,
  Lock,
  Network,
  Power,
  Puzzle,
  Radar,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  Smartphone,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { AndroidTab } from "./components/AndroidTab";
import { BrowserTab } from "./components/BrowserTab";
import { DeepInventoryTab } from "./components/DeepInventoryTab";
import { FirewallTab } from "./components/FirewallTab";
import { ListeningPortsTab } from "./components/ListeningPortsTab";
import { LiveTrafficTab } from "./components/LiveTrafficTab";
import { OverviewTab } from "./components/OverviewTab";
import { PrivacyTab } from "./components/PrivacyTab";
import { RiskIcon } from "./components/RiskIcons";
import { SecurityPromptModal } from "./components/SecurityPromptModal";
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
  SplitTunnelMode,
} from "./types/network";
import { formatTimestamp } from "./utils/format";
import { RISK_STYLES } from "./utils/risk";

type ActiveTab =
  | "overview"
  | "traffic"
  | "ports"
  | "inventory"
  | "firewall"
  | "privacy"
  | "android"
  | "browser";

interface ActionToast {
  message: string;
  enforcementMode: FirewallEnforcementMode;
  success: boolean;
  processKilled: boolean;
}

export function App() {
  const { t, i18n } = useTranslation();
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [inventory, setInventory] = useState<DeepNetworkInventory | null>(null);
  const [traffic, setTraffic] = useState<LiveTrafficSnapshot | null>(null);
  const [firewall, setFirewall] = useState<FirewallStateSnapshot | null>(null);
  const [privacy, setPrivacy] = useState<PrivacyStateSnapshot | null>(null);
  const [android, setAndroid] = useState<AndroidStateSnapshot | null>(null);
  const [browser, setBrowser] = useState<BrowserCompanionStateSnapshot | null>(
    null,
  );
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Phase 2 interactive firewall state
  const [firewallBusy, setFirewallBusy] = useState<boolean>(false);
  const [firewallScanning, setFirewallScanning] = useState<boolean>(false);
  const [promptModalOpen, setPromptModalOpen] = useState<boolean>(false);
  const [activePromptIndex, setActivePromptIndex] = useState<number>(0);
  const [actionToast, setActionToast] = useState<ActionToast | null>(null);

  // Phase 3 privacy shield state
  const [privacyBusy, setPrivacyBusy] = useState<boolean>(false);
  const [privacyAuditing, setPrivacyAuditing] = useState<boolean>(false);

  // Phase 4 Android APK & mobile shield state
  const [androidBusy, setAndroidBusy] = useState<boolean>(false);
  const [adbScanning, setAdbScanning] = useState<boolean>(false);

  // Phase 5 Browser Companion Shield state
  const [browserBusy, setBrowserBusy] = useState<boolean>(false);
  const [browserSyncing, setBrowserSyncing] = useState<boolean>(false);

  // Live traffic auto-refresh (2s polling while on traffic tab)
  const [autoRefreshTraffic, setAutoRefreshTraffic] = useState<boolean>(true);
  const trafficPollInFlight = useRef<boolean>(false);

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

  // Auto-dismiss action feedback toast after 6 seconds
  useEffect(() => {
    if (!actionToast) {
      return;
    }
    const timer = window.setTimeout(() => {
      setActionToast(null);
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [actionToast]);

  const loadAllTelemetry = useCallback(async () => {
    const [
      overviewResult,
      inventoryResult,
      trafficResult,
      firewallResult,
      privacyResult,
      androidResult,
      browserResult,
    ] = await Promise.allSettled([
      fetchNetworkOverview(),
      fetchDeepNetworkInventory(),
      fetchLiveTrafficSnapshot(),
      fetchFirewallState(),
      fetchPrivacyState(),
      fetchAndroidState(),
      fetchBrowserCompanionState(),
    ]);

    if (overviewResult.status === "fulfilled") {
      setOverview(overviewResult.value);
      setError(null);
    } else {
      const reason = overviewResult.reason;
      const message = reason instanceof Error ? reason.message : String(reason);
      setError(message);
    }

    if (inventoryResult.status === "fulfilled") {
      setInventory(inventoryResult.value);
    }

    if (trafficResult.status === "fulfilled") {
      setTraffic(trafficResult.value);
    }

    if (firewallResult.status === "fulfilled") {
      setFirewall(firewallResult.value);
    }

    if (privacyResult.status === "fulfilled") {
      setPrivacy(privacyResult.value);
    }

    if (androidResult.status === "fulfilled") {
      setAndroid(androidResult.value);
    }

    if (browserResult.status === "fulfilled") {
      setBrowser(browserResult.value);
    }
  }, []);

  useEffect(() => {
    let active = true;

    const runInitialLoad = async () => {
      try {
        const [
          overviewResult,
          inventoryResult,
          trafficResult,
          firewallResult,
          privacyResult,
          androidResult,
          browserResult,
        ] = await Promise.allSettled([
          fetchNetworkOverview(),
          fetchDeepNetworkInventory(),
          fetchLiveTrafficSnapshot(),
          fetchFirewallState(),
          fetchPrivacyState(),
          fetchAndroidState(),
          fetchBrowserCompanionState(),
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

        if (inventoryResult.status === "fulfilled") {
          setInventory(inventoryResult.value);
        }

        if (trafficResult.status === "fulfilled") {
          setTraffic(trafficResult.value);
        }

        if (firewallResult.status === "fulfilled") {
          setFirewall(firewallResult.value);
        }

        if (privacyResult.status === "fulfilled") {
          setPrivacy(privacyResult.value);
        }

        if (androidResult.status === "fulfilled") {
          setAndroid(androidResult.value);
        }

        if (browserResult.status === "fulfilled") {
          setBrowser(browserResult.value);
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

  // Poll live traffic every 2s when on Live Traffic tab and auto-refresh is active
  useEffect(() => {
    if (activeTab !== "traffic" || !autoRefreshTraffic || !overview) {
      return;
    }

    let cancelled = false;

    const timer = window.setInterval(() => {
      if (trafficPollInFlight.current) {
        return;
      }
      trafficPollInFlight.current = true;
      fetchLiveTrafficSnapshot()
        .then((snapshot) => {
          if (!cancelled) {
            setTraffic(snapshot);
          }
        })
        .catch(() => {
          // Keep existing snapshot on transient polling errors
        })
        .finally(() => {
          trafficPollInFlight.current = false;
        });
    }, 2000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, autoRefreshTraffic, overview]);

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

  // Phase 3 Privacy Shield handlers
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

  // Phase 4 Android APK & Mobile Shield handlers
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

  // Phase 5 Browser Companion Shield handlers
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
      await loadAllTelemetry();
    } finally {
      setRefreshing(false);
      setLoading(false);
    }
  }, [loadAllTelemetry]);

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

  const riskStyle = overview ? RISK_STYLES[overview.overallRisk] : RISK_STYLES.safe;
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

  const tabs: {
    id: ActiveTab;
    label: string;
    icon: typeof LayoutDashboard;
    count: number | null;
    alertDot?: "danger" | "suspicious" | "safe" | null;
  }[] = [
    {
      id: "overview",
      label: t("tabs.overview"),
      icon: LayoutDashboard,
      count: overview ? overview.interfaces.length : null,
      alertDot: null,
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
        traffic && traffic.listeningPorts.some((p) => p.riskLevel === "danger")
          ? "danger"
          : traffic && traffic.listeningPorts.some((p) => p.isExposed)
            ? "suspicious"
            : null,
    },
    {
      id: "inventory",
      label: t("tabs.inventory"),
      icon: Network,
      count: inventory
        ? inventory.routes.length + inventory.arpNeighbors.length
        : null,
      alertDot: inventory?.arpSpoofSuspected ? "danger" : null,
    },
    {
      id: "firewall",
      label: t("tabs.firewall"),
      icon: Flame,
      count: activeBlockRulesCount,
      alertDot:
        pendingPrompts.length > 0 || killSwitchActive ? "danger" : null,
    },
    {
      id: "privacy",
      label: t("tabs.privacy"),
      icon: Lock,
      count: privacy?.lastLeakAudit ? privacy.lastLeakAudit.privacyScore : null,
      alertDot: privacyShieldActive
        ? "safe"
        : privacy?.lastLeakAudit?.overallRisk === "danger"
          ? "danger"
          : privacy?.lastLeakAudit?.overallRisk === "suspicious"
            ? "suspicious"
            : null,
    },
    {
      id: "android",
      label: t("tabs.android"),
      icon: Smartphone,
      count:
        android && android.blockedAppsCount > 0
          ? android.blockedAppsCount
          : null,
      alertDot: android?.vpnConfig.enabled
        ? "safe"
        : android &&
            android.apps.some((a) => a.riskLevel === "danger" && !a.blocked)
          ? "danger"
          : null,
    },
    {
      id: "browser",
      label: t("tabs.browser"),
      icon: Puzzle,
      count:
        browser && browser.telemetry.activeProtectedTabs > 0
          ? browser.telemetry.activeProtectedTabs
          : null,
      alertDot: browser
        ? browser.companionConnected
          ? "safe"
          : "suspicious"
        : null,
    },
  ];

  const lastUpdatedMs = Math.max(
    overview?.collectedAtUnixMs ?? 0,
    traffic?.collectedAtUnixMs ?? 0,
    inventory?.collectedAtUnixMs ?? 0,
    firewall?.lastSyncedAtUnixMs ?? 0,
    privacy?.lastLeakAudit?.auditedAtUnixMs ?? 0,
    android?.lastUpdatedUnixMs ?? 0,
    browser?.lastHeartbeatUnixMs ?? 0,
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Subtle top glow */}
      <div
        className={`pointer-events-none fixed inset-x-0 top-0 h-64 bg-gradient-to-b ${
          killSwitchActive
            ? "from-rose-600/20 via-slate-950/0 to-transparent"
            : "from-cyan-500/10 via-slate-950/0 to-transparent"
        }`}
        aria-hidden="true"
      />

      <div className="relative mx-auto flex max-w-7xl flex-col gap-5 px-4 py-6 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="flex flex-col gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/80 p-4 backdrop-blur-md lg:flex-row lg:items-center lg:justify-between lg:p-5">
          <div className="flex items-center gap-3.5">
            <div className="relative flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-cyan-500/35 bg-gradient-to-br from-cyan-500/20 to-slate-900 shadow-[0_0_24px_-6px_rgba(6,182,212,0.6)]">
              <Shield className="h-6 w-6 text-cyan-400" aria-hidden="true" />
              <Eye
                className="absolute h-3 w-3 fill-cyan-300 text-slate-950"
                aria-hidden="true"
              />
            </div>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold tracking-tight text-white sm:text-2xl">
                  {t("app.name")}
                </h1>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
                  {t("app.phaseBadge")}
                </span>
                {!inTauri && (
                  <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs font-medium text-slate-300">
                    {t("app.previewMode")}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-sm text-slate-400">
                {t("app.subtitle")}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Pending Security Prompts Alert Badge Button */}
            {pendingPrompts.length > 0 && (
              <button
                type="button"
                data-testid="pending-prompts-button"
                onClick={() => {
                  setActivePromptIndex(0);
                  setPromptModalOpen(true);
                }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-amber-500/55 bg-amber-500/15 px-3 py-1.5 text-xs font-bold text-amber-200 shadow-[0_0_22px_-6px_rgba(245,158,11,0.85)] transition hover:bg-amber-500/25"
              >
                <BellRing
                  className="h-3.5 w-3.5 animate-pulse text-amber-300"
                  aria-hidden="true"
                />
                <span>
                  {t("prompt.pendingButton", { count: pendingPrompts.length })}
                </span>
              </button>
            )}

            {/* Emergency Kill-Switch (Panic Button) */}
            <button
              type="button"
              data-testid="kill-switch-button"
              aria-pressed={killSwitchActive}
              title={t("killSwitch.tooltip")}
              disabled={firewallBusy}
              onClick={() => void handleToggleKillSwitch()}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-bold transition disabled:cursor-not-allowed disabled:opacity-60 ${
                killSwitchActive
                  ? "border-rose-400 bg-rose-600 text-white shadow-[0_0_24px_-4px_rgba(244,63,94,0.95)] hover:bg-rose-500"
                  : "border-rose-500/45 bg-rose-950/50 text-rose-200 hover:border-rose-400/70 hover:bg-rose-900/55"
              }`}
            >
              <Power
                className={`h-3.5 w-3.5 ${killSwitchActive ? "animate-pulse" : ""}`}
                aria-hidden="true"
              />
              <span>
                {killSwitchActive
                  ? t("killSwitch.buttonActive")
                  : t("killSwitch.buttonInactive")}
              </span>
            </button>

            {overview && (
              <>
                {/* Online / Offline badge */}
                <span
                  data-testid="connectivity-badge"
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold ${
                    overview.online
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/35 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  {overview.online ? (
                    <Wifi className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {overview.online ? t("status.online") : t("status.offline")}
                </span>

                {/* Overall Risk badge */}
                <span
                  data-testid="overall-risk-badge"
                  data-risk={overview.overallRisk}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold ${riskStyle.badge}`}
                >
                  <RiskIcon
                    level={overview.overallRisk}
                    className="h-3.5 w-3.5"
                  />
                  <span>
                    {t(`risk.levels.${overview.overallRisk}.label`)}
                  </span>
                  <span className="opacity-75">
                    ({t(`risk.levels.${overview.overallRisk}.color`)})
                  </span>
                </span>
              </>
            )}

            {/* Refresh Button */}
            <button
              type="button"
              onClick={handleRefresh}
              disabled={loading || refreshing}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/90 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:border-cyan-500/50 hover:bg-slate-800 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`}
                aria-hidden="true"
              />
              {refreshing ? t("actions.refreshing") : t("actions.refresh")}
            </button>

            {/* TR / EN Language Switcher */}
            <div
              role="group"
              aria-label={t("actions.switchLanguage")}
              className="inline-flex items-center rounded-lg border border-slate-700/90 bg-slate-950/90 p-0.5"
            >
              <button
                type="button"
                onClick={() => handleLanguageChange("tr")}
                aria-pressed={currentLang === "tr"}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                  currentLang === "tr"
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => handleLanguageChange("en")}
                aria-pressed={currentLang === "en"}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                  currentLang === "en"
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                EN
              </button>
            </div>
          </div>
        </header>

        {/* Full-Width Emergency Kill-Switch Active Banner */}
        {killSwitchActive && (
          <section
            role="alert"
            data-testid="kill-switch-banner"
            className="flex flex-col items-start justify-between gap-3 rounded-2xl border-2 border-rose-500/75 bg-rose-950/75 px-5 py-4 shadow-[0_0_32px_-8px_rgba(244,63,94,0.75)] sm:flex-row sm:items-center"
          >
            <div className="flex items-start gap-3">
              <div className="mt-0.5 rounded-lg border border-rose-400/50 bg-rose-500/25 p-2 text-rose-200">
                <ShieldAlert
                  className="h-5 w-5 animate-pulse"
                  aria-hidden="true"
                />
              </div>
              <div>
                <h2 className="text-sm font-bold uppercase tracking-wide text-rose-100 sm:text-base">
                  {t("killSwitch.bannerTitle")}
                </h2>
                <p className="mt-0.5 text-xs text-rose-200/90">
                  {t("killSwitch.bannerDescription")}
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={firewallBusy}
              data-testid="restore-network-button"
              onClick={() => void handleToggleKillSwitch(false)}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-rose-300/60 bg-rose-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Power className="h-3.5 w-3.5" aria-hidden="true" />
              {t("killSwitch.restoreButton")}
            </button>
          </section>
        )}

        {/* Action Feedback Toast / Banner */}
        {actionToast && (
          <div
            role="status"
            data-testid="action-feedback-toast"
            className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs ${
              actionToast.success
                ? "border-cyan-500/40 bg-slate-900/95 text-slate-100"
                : "border-rose-500/50 bg-rose-950/60 text-rose-100"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              {actionToast.success ? (
                <CheckCircle2
                  className="h-4 w-4 shrink-0 text-emerald-400"
                  aria-hidden="true"
                />
              ) : (
                <AlertOctagon
                  className="h-4 w-4 shrink-0 text-rose-400"
                  aria-hidden="true"
                />
              )}
              <span className="font-medium">{actionToast.message}</span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                  actionToast.enforcementMode === "enforced"
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                    : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                }`}
              >
                {t(`firewall.capabilities.${actionToast.enforcementMode}`)}
              </span>
              {actionToast.processKilled && (
                <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-200">
                  {t("toast.processKilled")}
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() => setActionToast(null)}
              aria-label={t("toast.dismiss")}
              className="cursor-pointer rounded-md p-1 text-slate-400 transition hover:bg-slate-800 hover:text-white"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Tab Navigation Bar */}
        {overview && (
          <nav
            role="tablist"
            aria-label={t("tabs.label")}
            className="flex items-center gap-2 overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/75 p-2 sm:flex-wrap"
          >
            {tabs.map(({ id, label, icon: Icon, count, alertDot }) => {
              const selected = activeTab === id;
              return (
                <button
                  key={id}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  data-testid={`tab-${id}`}
                  onClick={() => setActiveTab(id)}
                  className={`inline-flex shrink-0 cursor-pointer items-center gap-2 whitespace-nowrap rounded-xl px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                    selected
                      ? "border border-cyan-500/40 bg-cyan-500/15 text-cyan-200 shadow-[0_0_18px_-8px_rgba(6,182,212,0.8)]"
                      : "border border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  <span>{label}</span>
                  {count !== null ? (
                    <>
                      {" "}
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                          selected
                            ? "bg-cyan-500/20 text-cyan-100"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {alertDot && (
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              alertDot === "danger"
                                ? "bg-rose-400"
                                : alertDot === "safe"
                                  ? "bg-emerald-400"
                                  : "bg-amber-400"
                            }`}
                            aria-hidden="true"
                          />
                        )}
                        {count}
                      </span>
                    </>
                  ) : (
                    alertDot && (
                      <span
                        className={`h-2 w-2 rounded-full ${
                          alertDot === "danger"
                            ? "bg-rose-400"
                            : alertDot === "safe"
                              ? "bg-emerald-400"
                              : "bg-amber-400"
                        }`}
                        aria-hidden="true"
                      />
                    )
                  )}
                </button>
              );
            })}
          </nav>
        )}

        {/* Loading State */}
        {loading && !overview && (
          <section
            aria-live="polite"
            className="flex flex-col items-center justify-center gap-3 rounded-2xl border border-slate-800/80 bg-slate-900/60 px-6 py-16 text-center"
          >
            <RefreshCw
              className="h-8 w-8 animate-spin text-cyan-400"
              aria-hidden="true"
            />
            <p className="text-sm font-medium text-slate-300">
              {t("states.loading")}
            </p>
          </section>
        )}

        {/* Error State */}
        {error && !loading && (
          <section
            role="alert"
            className="flex flex-col items-start justify-between gap-4 rounded-2xl border border-rose-500/40 bg-rose-950/35 p-5 sm:flex-row sm:items-center"
          >
            <div className="flex items-start gap-3">
              <AlertOctagon
                className="mt-0.5 h-5 w-5 shrink-0 text-rose-400"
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
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3.5 py-2 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/30"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              {t("actions.retry")}
            </button>
          </section>
        )}

        {/* Active Tab Content */}
        {overview && (
          <main>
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
              />
            )}

            {activeTab === "traffic" && (
              <LiveTrafficTab
                snapshot={traffic}
                rules={firewall?.rules ?? []}
                autoRefresh={autoRefreshTraffic}
                actionBusy={firewallBusy}
                locale={locale}
                onToggleAutoRefresh={() =>
                  setAutoRefreshTraffic((prev) => !prev)
                }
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

            {activeTab === "inventory" && (
              <DeepInventoryTab inventory={inventory} locale={locale} />
            )}

            {activeTab === "firewall" && (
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
            )}

            {activeTab === "privacy" && (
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
                onUpdateWireguardSplitTunnel={handleUpdateWireguardSplitTunnel}
                onRemoveWireguardProfile={handleRemoveWireguardProfile}
                onUpdateTorConfig={handleUpdateTorConfig}
                onUpdateLeakProtection={handleUpdateLeakProtection}
                onRunLeakAudit={handleRunPrivacyLeakAudit}
              />
            )}

            {activeTab === "android" && (
              <AndroidTab
                android={android}
                busy={androidBusy}
                scanningAdb={adbScanning}
                onUpdateVpnConfig={handleUpdateAndroidVpnConfig}
                onSetAppPolicy={handleSetAndroidAppPolicy}
                onAddAppEntry={handleAddAndroidAppEntry}
                onSetRootConsent={handleSetAndroidRootConsent}
                onScanAdbDevices={handleScanAdbDevices}
              />
            )}

            {activeTab === "browser" && (
              <BrowserTab
                browser={browser}
                busy={browserBusy}
                syncing={browserSyncing}
                locale={locale}
                onUpdateSettings={handleUpdateBrowserSettings}
                onAddExemptDomain={handleAddBrowserExemptDomain}
                onRemoveExemptDomain={handleRemoveBrowserExemptDomain}
                onSyncTelemetry={handleSyncBrowserTelemetry}
              />
            )}
          </main>
        )}

        {/* Footer */}
        <footer className="flex flex-col items-start justify-between gap-2 border-t border-slate-800/80 pt-4 text-xs text-slate-500 sm:flex-row sm:items-center">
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
