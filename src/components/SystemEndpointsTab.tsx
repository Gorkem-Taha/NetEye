import { useTranslation } from "react-i18next";
import { Network, Puzzle, Smartphone } from "lucide-react";
import type {
  SetAndroidAppPolicyArgs,
  SyncBrowserCompanionTelemetryArgs,
  UpdateAndroidVpnConfigArgs,
  UpdateBrowserShieldSettingsArgs,
} from "../services/network";
import type {
  AndroidAppCategory,
  AndroidStateSnapshot,
  BrowserCompanionStateSnapshot,
  DeepNetworkInventory,
  NativeHostBrowser,
} from "../types/network";
import { AndroidTab } from "./AndroidTab";
import { BrowserTab } from "./BrowserTab";
import { DeepInventoryTab } from "./DeepInventoryTab";

export type SystemSubTab = "hardware" | "android" | "browser";

interface SystemEndpointsTabProps {
  activeSubTab: SystemSubTab;
  onChangeSubTab: (subTab: SystemSubTab) => void;
  inventory: DeepNetworkInventory | null;
  android: AndroidStateSnapshot | null;
  browser: BrowserCompanionStateSnapshot | null;
  androidBusy: boolean;
  adbScanning: boolean;
  browserBusy: boolean;
  browserSyncing: boolean;
  locale: string;
  onUpdateAndroidVpnConfig: (args: UpdateAndroidVpnConfigArgs) => Promise<void>;
  onSetAndroidAppPolicy: (args: SetAndroidAppPolicyArgs) => Promise<void>;
  onAddAndroidAppEntry: (
    packageName: string,
    appName: string,
    category: AndroidAppCategory,
  ) => Promise<void>;
  onSetAndroidRootConsent: (consented: boolean) => Promise<void>;
  onScanAdbDevices: () => Promise<void>;
  onUpdateBrowserSettings: (
    args: UpdateBrowserShieldSettingsArgs,
  ) => Promise<void>;
  onAddBrowserExemptDomain: (domain: string) => Promise<void>;
  onRemoveBrowserExemptDomain: (domain: string) => Promise<void>;
  onSyncBrowserTelemetry: (
    args: SyncBrowserCompanionTelemetryArgs,
  ) => Promise<void>;
  onInstallBrowserNativeHost?: (browser: NativeHostBrowser) => Promise<void>;
  onUninstallBrowserNativeHost?: (browser: NativeHostBrowser) => Promise<void>;
}

export function SystemEndpointsTab({
  activeSubTab,
  onChangeSubTab,
  inventory,
  android,
  browser,
  androidBusy,
  adbScanning,
  browserBusy,
  browserSyncing,
  locale,
  onUpdateAndroidVpnConfig,
  onSetAndroidAppPolicy,
  onAddAndroidAppEntry,
  onSetAndroidRootConsent,
  onScanAdbDevices,
  onUpdateBrowserSettings,
  onAddBrowserExemptDomain,
  onRemoveBrowserExemptDomain,
  onSyncBrowserTelemetry,
  onInstallBrowserNativeHost,
  onUninstallBrowserNativeHost,
}: SystemEndpointsTabProps) {
  const { t } = useTranslation();

  const subTabs: {
    id: SystemSubTab;
    label: string;
    icon: typeof Network;
    count: number | null;
    alertDot?: "danger" | "suspicious" | "safe" | null;
  }[] = [
    {
      id: "hardware",
      label: t("system.subTabs.hardware"),
      icon: Network,
      count: inventory
        ? inventory.routes.length + inventory.arpNeighbors.length
        : null,
      alertDot: inventory?.arpSpoofSuspected ? "danger" : null,
    },
    {
      id: "android",
      label: t("system.subTabs.android"),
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
      label: t("system.subTabs.browser"),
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

  return (
    <div data-testid="system-endpoints-tab" className="flex flex-col gap-4">
      {/* Crisp Segmented Sub-Tab Strip */}
      <div
        role="tablist"
        aria-label={t("system.subTabsLabel")}
        className="flex flex-wrap items-center gap-1 rounded-md border border-[#222938] bg-[#12161f] p-1"
      >
        {subTabs.map(({ id, label, icon: Icon, count, alertDot }) => {
          const selected = activeSubTab === id;
          return (
            <button
              key={id}
              role="tab"
              type="button"
              aria-selected={selected}
              data-testid={`system-subtab-${id}`}
              onClick={() => onChangeSubTab(id)}
              className={`inline-flex cursor-pointer items-center gap-2 rounded px-3 py-1.5 text-xs font-medium transition ${
                selected
                  ? "bg-[#1c2230] text-slate-100 ring-1 ring-[#2d364a]"
                  : "text-slate-400 hover:bg-[#171c26] hover:text-slate-200"
              }`}
            >
              <Icon
                className={`h-3.5 w-3.5 ${selected ? "text-sky-400" : "text-slate-500"}`}
                aria-hidden="true"
              />
              <span>{label}</span>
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
              {count !== null && (
                <span className="rounded bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-slate-300">
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Active Sub-Tab View */}
      {activeSubTab === "hardware" && (
        <DeepInventoryTab inventory={inventory} locale={locale} />
      )}

      {activeSubTab === "android" && (
        <AndroidTab
          android={android}
          busy={androidBusy}
          scanningAdb={adbScanning}
          onUpdateVpnConfig={onUpdateAndroidVpnConfig}
          onSetAppPolicy={onSetAndroidAppPolicy}
          onAddAppEntry={onAddAndroidAppEntry}
          onSetRootConsent={onSetAndroidRootConsent}
          onScanAdbDevices={onScanAdbDevices}
        />
      )}

      {activeSubTab === "browser" && (
        <BrowserTab
          browser={browser}
          busy={browserBusy}
          syncing={browserSyncing}
          locale={locale}
          onUpdateSettings={onUpdateBrowserSettings}
          onAddExemptDomain={onAddBrowserExemptDomain}
          onRemoveExemptDomain={onRemoveBrowserExemptDomain}
          onSyncTelemetry={onSyncBrowserTelemetry}
          onInstallNativeHost={onInstallBrowserNativeHost}
          onUninstallNativeHost={onUninstallBrowserNativeHost}
        />
      )}
    </div>
  );
}
