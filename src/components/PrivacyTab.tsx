import { memo, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Globe,
  Info,
  KeyRound,
  Lock,
  Plus,
  Power,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  UpdateDnsSettingsArgs,
  UpdateLeakProtectionArgs,
  UpdateTorConfigArgs,
} from "../services/network";
import type {
  ActiveTunnelKind,
  BlocklistCategory,
  DnsCheckResult,
  DnsProtocol,
  DnsProviderPreset,
  FirewallEnforcementMode,
  PrivacyStateSnapshot,
  RiskLevel,
  SplitTunnelMode,
  TorRoutingMode,
  WireGuardProfileSummary,
} from "../types/network";
import { formatNumber, formatTimestamp } from "../utils/format";
import { RISK_STYLES } from "../utils/risk";

interface PrivacyTabProps {
  privacy: PrivacyStateSnapshot | null;
  busy: boolean;
  auditing: boolean;
  locale: string;
  onUpdateDnsSettings: (args: UpdateDnsSettingsArgs) => Promise<void>;
  onSetDnsProxyRunning: (running: boolean) => Promise<void>;
  onAddDnsCustomDomain: (domain: string, blocked: boolean) => Promise<void>;
  onRemoveDnsCustomDomain: (domain: string, blocked: boolean) => Promise<void>;
  onTestDnsDomain: (domain: string) => Promise<DnsCheckResult>;
  onImportDnsBlocklist?: (content: string) => Promise<void>;
  onApplySystemDnsRedirect?: () => Promise<void>;
  onRestoreSystemDns?: () => Promise<void>;
  onRefreshBlocklistFeed?: (feedId: string) => Promise<void>;
  onImportWireguardProfile: (name: string, configText: string) => Promise<void>;
  onSetWireguardProfileActive: (
    profileId: string,
    active: boolean,
  ) => Promise<void>;
  onUpdateWireguardSplitTunnel: (
    profileId: string,
    mode: SplitTunnelMode,
    apps: string[],
  ) => Promise<void>;
  onRemoveWireguardProfile: (profileId: string) => Promise<void>;
  onUpdateTorConfig: (args: UpdateTorConfigArgs) => Promise<void>;
  onUpdateLeakProtection: (args: UpdateLeakProtectionArgs) => Promise<void>;
  onRunLeakAudit: () => Promise<void>;
}

type PrivacyViewFilter = "all" | "dns" | "tunnels" | "leaks";

const ALL_CATEGORIES: BlocklistCategory[] = [
  "ads",
  "trackers",
  "telemetry",
  "malware",
  "phishing",
];

const DNS_PROTOCOLS: DnsProtocol[] = ["doh", "dot", "system"];
const DNS_PROVIDERS: DnsProviderPreset[] = [
  "cloudflare",
  "quad9",
  "mullvad",
  "adguard",
  "custom",
];

function getScoreRiskLevel(score: number): RiskLevel {
  if (score >= 75) return "safe";
  if (score >= 40) return "suspicious";
  return "danger";
}

function getTunnelBadgeStyle(kind: ActiveTunnelKind): string {
  switch (kind) {
    case "wireguard":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-200";
    case "tor":
      return "border-violet-500/40 bg-violet-500/15 text-violet-200";
    default:
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
  }
}

function getEnforcementStyle(mode: FirewallEnforcementMode): string {
  switch (mode) {
    case "enforced":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-200";
    case "dry_run":
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
    default:
      return "border-rose-500/40 bg-rose-500/15 text-rose-200";
  }
}

function parseCommaList(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

interface WireGuardProfileCardProps {
  profile: WireGuardProfileSummary;
  busy: boolean;
  onToggleActive: (profileId: string, active: boolean) => Promise<void>;
  onUpdateSplitTunnel: (
    profileId: string,
    mode: SplitTunnelMode,
    apps: string[],
  ) => Promise<void>;
  onRemove: (profileId: string) => Promise<void>;
}

const WireGuardProfileCard = memo(function WireGuardProfileCard({
  profile,
  busy,
  onToggleActive,
  onUpdateSplitTunnel,
  onRemove,
}: WireGuardProfileCardProps) {
  const { t } = useTranslation();
  const [modeDraft, setModeDraft] = useState<SplitTunnelMode | null>(null);
  const [appsDraft, setAppsDraft] = useState<string | null>(null);
  const [savingSplit, setSavingSplit] = useState<boolean>(false);

  const displayedMode = modeDraft ?? profile.splitTunnelMode;
  const displayedApps = appsDraft ?? profile.splitTunnelApps.join(", ");

  const handleSaveSplit = async (event: FormEvent) => {
    event.preventDefault();
    setSavingSplit(true);
    try {
      await onUpdateSplitTunnel(
        profile.id,
        displayedMode,
        displayedMode === "all_traffic" ? [] : parseCommaList(displayedApps),
      );
      setModeDraft(null);
      setAppsDraft(null);
    } finally {
      setSavingSplit(false);
    }
  };

  return (
    <article
      data-testid={`wg-profile-${profile.id}`}
      className={`flex flex-col gap-2.5 rounded-md border p-3 transition ${
        profile.active
          ? "border-emerald-500/40 border-l-2 border-l-emerald-500 bg-[#101918]"
          : "border-[#222938] bg-[#0e1117]"
      }`}
    >
      <div className="flex flex-col justify-between gap-2.5 sm:flex-row sm:items-start">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <h4 className="font-mono text-xs font-bold text-slate-100 sm:text-sm">
              {profile.name}
            </h4>
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold ${
                profile.active
                  ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200"
                  : "border-[#2d3548] bg-[#171c26] text-slate-300"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  profile.active ? "bg-emerald-400" : "bg-slate-500"
                }`}
                aria-hidden="true"
              />
              {profile.active
                ? t("privacy.wireguard.activeBadge")
                : t("privacy.wireguard.inactiveBadge")}
            </span>
            {profile.hasPresharedKey && (
              <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-200">
                {t("privacy.wireguard.presharedKeyBadge")}
              </span>
            )}
          </div>

          <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.wireguard.endpointLabel")}
              </dt>
              <dd className="truncate font-mono text-slate-200">
                {profile.endpoint}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.wireguard.addressLabel")}
              </dt>
              <dd className="truncate font-mono text-sky-300">
                {profile.interfaceAddresses.join(", ") || "—"}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.wireguard.peerKeyLabel")}
              </dt>
              <dd className="truncate font-mono text-slate-300">
                {profile.peerPublicKeyPreview}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.wireguard.dnsLabel")} /{" "}
                {t("privacy.wireguard.mtuLabel")}
              </dt>
              <dd className="truncate font-mono text-slate-300">
                {profile.dnsServers.length > 0
                  ? profile.dnsServers.join(", ")
                  : "—"}
                {profile.mtu !== null ? ` · MTU ${profile.mtu}` : ""}
              </dd>
            </div>
          </dl>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            data-testid={`wg-toggle-${profile.id}`}
            onClick={() => void onToggleActive(profile.id, !profile.active)}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
              profile.active
                ? "border-rose-500/45 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                : "border-emerald-500/45 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
            }`}
          >
            <Power className="h-3.5 w-3.5" aria-hidden="true" />
            {profile.active
              ? t("privacy.wireguard.disconnectButton")
              : t("privacy.wireguard.connectButton")}
          </button>

          <button
            type="button"
            disabled={busy}
            data-testid={`wg-delete-${profile.id}`}
            aria-label={`${t("privacy.wireguard.deleteButton")} ${profile.name}`}
            onClick={() => void onRemove(profile.id)}
            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1.5 text-xs font-semibold text-slate-300 transition hover:border-rose-500/45 hover:bg-rose-500/15 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Split Tunneling Controls */}
      <form
        onSubmit={(e) => void handleSaveSplit(e)}
        className="flex flex-col gap-2 border-t border-[#222938] pt-2.5 sm:flex-row sm:items-end"
      >
        <div className="flex flex-col gap-1 sm:w-44">
          <label
            htmlFor={`wg-split-mode-${profile.id}`}
            className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
          >
            {t("privacy.wireguard.splitTunnel.title")} ·{" "}
            {t("privacy.wireguard.splitTunnel.modeLabel")}
          </label>
          <select
            id={`wg-split-mode-${profile.id}`}
            data-testid={`wg-split-mode-${profile.id}`}
            value={displayedMode}
            onChange={(e) => setModeDraft(e.target.value as SplitTunnelMode)}
            className="rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            <option value="all_traffic">
              {t("privacy.wireguard.splitTunnel.modes.all_traffic")}
            </option>
            <option value="exclude_apps">
              {t("privacy.wireguard.splitTunnel.modes.exclude_apps")}
            </option>
            <option value="include_apps">
              {t("privacy.wireguard.splitTunnel.modes.include_apps")}
            </option>
          </select>
        </div>

        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <label
            htmlFor={`wg-split-apps-${profile.id}`}
            className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
          >
            {t("privacy.wireguard.splitTunnel.appsLabel")}
          </label>
          <input
            id={`wg-split-apps-${profile.id}`}
            data-testid={`wg-split-apps-${profile.id}`}
            type="text"
            disabled={displayedMode === "all_traffic"}
            value={displayedMode === "all_traffic" ? "" : displayedApps}
            onChange={(e) => setAppsDraft(e.target.value)}
            placeholder={t("privacy.wireguard.splitTunnel.appsPlaceholder")}
            className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
          />
        </div>

        <button
          type="submit"
          disabled={busy || savingSplit}
          data-testid={`wg-save-split-${profile.id}`}
          className="inline-flex shrink-0 cursor-pointer items-center justify-center rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {t("privacy.wireguard.splitTunnel.saveButton")}
        </button>
      </form>
    </article>
  );
});

export const PrivacyTab = memo(function PrivacyTab({
  privacy,
  busy,
  auditing,
  locale,
  onUpdateDnsSettings,
  onSetDnsProxyRunning,
  onAddDnsCustomDomain,
  onRemoveDnsCustomDomain,
  onTestDnsDomain,
  onImportDnsBlocklist,
  onApplySystemDnsRedirect,
  onRestoreSystemDns,
  onRefreshBlocklistFeed,
  onImportWireguardProfile,
  onSetWireguardProfileActive,
  onUpdateWireguardSplitTunnel,
  onRemoveWireguardProfile,
  onUpdateTorConfig,
  onUpdateLeakProtection,
  onRunLeakAudit,
}: PrivacyTabProps) {
  const { t } = useTranslation();

  // Compact sub-tab filter (defaults to "all" so every section is immediately accessible)
  const [activeView, setActiveView] = useState<PrivacyViewFilter>("all");

  // Audit checks collapse toggle (expanded by default)
  const [showAuditChecks, setShowAuditChecks] = useState<boolean>(true);

  // Recent DNS query log drawer (collapsed by default to cut vertical height)
  const [showRecentDnsLog, setShowRecentDnsLog] = useState<boolean>(false);

  // DNS settings drafts (null = mirror server snapshot)
  const [dnsProtocolDraft, setDnsProtocolDraft] = useState<DnsProtocol | null>(
    null,
  );
  const [dnsProviderDraft, setDnsProviderDraft] =
    useState<DnsProviderPreset | null>(null);
  const [dnsCustomEndpointDraft, setDnsCustomEndpointDraft] = useState<
    string | null
  >(null);
  const [dnsPortDraft, setDnsPortDraft] = useState<string | null>(null);
  const [savingDns, setSavingDns] = useState<boolean>(false);

  // Live domain tester state
  const [testDomainInput, setTestDomainInput] = useState<string>("");
  const [testingDomain, setTestingDomain] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<DnsCheckResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  // Custom domain lists quick-add & bulk import
  const [customBlockedInput, setCustomBlockedInput] = useState<string>("");
  const [customAllowedInput, setCustomAllowedInput] = useState<string>("");
  const [bulkBlocklistText, setBulkBlocklistText] = useState<string>("");
  const [importingBlocklist, setImportingBlocklist] = useState<boolean>(false);
  const [bulkImportError, setBulkImportError] = useState<string | null>(null);
  const [systemDnsBusy, setSystemDnsBusy] = useState<boolean>(false);
  const [refreshingFeedId, setRefreshingFeedId] = useState<string | null>(null);

  // WireGuard import form
  const [showWgImport, setShowWgImport] = useState<boolean>(true);
  const [wgName, setWgName] = useState<string>("");
  const [wgConfigText, setWgConfigText] = useState<string>("");
  const [wgImportError, setWgImportError] = useState<string | null>(null);
  const [importingWg, setImportingWg] = useState<boolean>(false);

  // Tor settings drafts (null = mirror server snapshot)
  const [torRoutingModeDraft, setTorRoutingModeDraft] =
    useState<TorRoutingMode | null>(null);
  const [torSocksPortDraft, setTorSocksPortDraft] = useState<string | null>(
    null,
  );
  const [torExitCountryDraft, setTorExitCountryDraft] = useState<string | null>(
    null,
  );
  const [torUseBridgesDraft, setTorUseBridgesDraft] = useState<boolean | null>(
    null,
  );
  const [torRoutedAppsDraft, setTorRoutedAppsDraft] = useState<string | null>(
    null,
  );
  const [savingTor, setSavingTor] = useState<boolean>(false);

  // Collapsible privacy nftables preview
  const [showNftables, setShowNftables] = useState<boolean>(false);
  const [copiedNftables, setCopiedNftables] = useState<boolean>(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyNftables = (preview: string) => {
    void navigator.clipboard?.writeText(preview);
    setCopiedNftables(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedNftables(false);
    }, 1500);
  };

  if (!privacy) {
    return (
      <section className="rounded-md border border-[#222938] bg-[#12161f] px-4 py-10 text-center text-xs text-slate-400">
        {t("states.loading")}
      </section>
    );
  }

  const { dns, wireguardProfiles, tor, leakProtection, runtime, lastLeakAudit } =
    privacy;

  const displayedProtocol = dnsProtocolDraft ?? dns.protocol;
  const displayedProvider = dnsProviderDraft ?? dns.provider;
  const displayedCustomEndpoint =
    dnsCustomEndpointDraft ?? dns.customEndpoint ?? "";
  const displayedListenPort = dnsPortDraft ?? String(dns.listenPort);

  const displayedTorRoutingMode = torRoutingModeDraft ?? tor.routingMode;
  const displayedTorSocksPort = torSocksPortDraft ?? String(tor.socksPort);
  const displayedTorExitCountry = torExitCountryDraft ?? tor.exitCountry ?? "";
  const displayedTorUseBridges = torUseBridgesDraft ?? tor.useBridges;
  const displayedTorRoutedApps =
    torRoutedAppsDraft ?? tor.routedApps.join(", ");

  const activeTunnelKind: ActiveTunnelKind = lastLeakAudit
    ? lastLeakAudit.activeTunnelKind
    : runtime.activeWireguardProfileId
      ? "wireguard"
      : tor.enabled
        ? "tor"
        : "none";

  const scoreRisk = lastLeakAudit
    ? getScoreRiskLevel(lastLeakAudit.privacyScore)
    : "suspicious";
  const scoreStyle = RISK_STYLES[scoreRisk];

  const handleSaveDnsSettings = async (event: FormEvent) => {
    event.preventDefault();
    const parsedPort = Number.parseInt(displayedListenPort, 10);
    const validPort =
      Number.isFinite(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535
        ? parsedPort
        : dns.listenPort;
    setSavingDns(true);
    try {
      await onUpdateDnsSettings({
        enabled: dns.enabled,
        protocol: displayedProtocol,
        provider: displayedProvider,
        customEndpoint:
          displayedProvider === "custom" &&
          displayedCustomEndpoint.trim().length > 0
            ? displayedCustomEndpoint.trim()
            : null,
        listenPort: validPort,
        enabledCategories: dns.enabledCategories,
      });
      setDnsProtocolDraft(null);
      setDnsProviderDraft(null);
      setDnsCustomEndpointDraft(null);
      setDnsPortDraft(null);
    } finally {
      setSavingDns(false);
    }
  };

  const handleToggleDnsEnabled = async () => {
    setSavingDns(true);
    try {
      await onUpdateDnsSettings({
        enabled: !dns.enabled,
        protocol: displayedProtocol,
        provider: displayedProvider,
        customEndpoint:
          displayedProvider === "custom" &&
          displayedCustomEndpoint.trim().length > 0
            ? displayedCustomEndpoint.trim()
            : null,
        listenPort: Number.parseInt(displayedListenPort, 10) || dns.listenPort,
        enabledCategories: dns.enabledCategories,
      });
    } finally {
      setSavingDns(false);
    }
  };

  const handleToggleCategory = async (category: BlocklistCategory) => {
    const exists = dns.enabledCategories.includes(category);
    const nextCategories = exists
      ? dns.enabledCategories.filter((c) => c !== category)
      : [...dns.enabledCategories, category];
    setSavingDns(true);
    try {
      await onUpdateDnsSettings({
        enabled: dns.enabled,
        protocol: displayedProtocol,
        provider: displayedProvider,
        customEndpoint:
          displayedProvider === "custom" &&
          displayedCustomEndpoint.trim().length > 0
            ? displayedCustomEndpoint.trim()
            : null,
        listenPort: Number.parseInt(displayedListenPort, 10) || dns.listenPort,
        enabledCategories: nextCategories,
      });
    } finally {
      setSavingDns(false);
    }
  };

  const handleTestDomainSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = testDomainInput.trim();
    if (!trimmed) {
      setTestError(t("privacy.dns.tester.validationEmpty"));
      return;
    }
    setTestError(null);
    setTestingDomain(true);
    try {
      const result = await onTestDnsDomain(trimmed);
      setTestResult(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setTestError(message);
    } finally {
      setTestingDomain(false);
    }
  };

  const handleAddCustomDomainSubmit = async (
    event: FormEvent,
    blocked: boolean,
  ) => {
    event.preventDefault();
    const value = (blocked ? customBlockedInput : customAllowedInput).trim();
    if (!value) return;
    await onAddDnsCustomDomain(value, blocked);
    if (blocked) {
      setCustomBlockedInput("");
    } else {
      setCustomAllowedInput("");
    }
  };

  const handleImportWireguardSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmedName = wgName.trim();
    const trimmedConfig = wgConfigText.trim();
    if (!trimmedName) {
      setWgImportError(t("privacy.wireguard.validationName"));
      return;
    }
    if (!trimmedConfig) {
      setWgImportError(t("privacy.wireguard.validationConfig"));
      return;
    }

    setWgImportError(null);
    setImportingWg(true);
    try {
      await onImportWireguardProfile(trimmedName, trimmedConfig);
      setWgName("");
      setWgConfigText("");
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setWgImportError(message);
    } finally {
      setImportingWg(false);
    }
  };

  const handleToggleTorEnabled = async () => {
    const parsedPort = Number.parseInt(displayedTorSocksPort, 10);
    setSavingTor(true);
    try {
      await onUpdateTorConfig({
        enabled: !tor.enabled,
        routingMode: displayedTorRoutingMode,
        socksPort:
          Number.isFinite(parsedPort) && parsedPort >= 1024
            ? parsedPort
            : tor.socksPort,
        exitCountry:
          displayedTorExitCountry.trim().length > 0
            ? displayedTorExitCountry.trim().toUpperCase()
            : null,
        useBridges: displayedTorUseBridges,
        routedApps: parseCommaList(displayedTorRoutedApps),
      });
    } finally {
      setSavingTor(false);
    }
  };

  const handleSaveTorConfig = async (event: FormEvent) => {
    event.preventDefault();
    const parsedPort = Number.parseInt(displayedTorSocksPort, 10);
    setSavingTor(true);
    try {
      await onUpdateTorConfig({
        enabled: tor.enabled,
        routingMode: displayedTorRoutingMode,
        socksPort:
          Number.isFinite(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535
            ? parsedPort
            : tor.socksPort,
        exitCountry:
          displayedTorExitCountry.trim().length > 0
            ? displayedTorExitCountry.trim().toUpperCase()
            : null,
        useBridges: displayedTorUseBridges,
        routedApps: parseCommaList(displayedTorRoutedApps),
      });
      setTorRoutingModeDraft(null);
      setTorSocksPortDraft(null);
      setTorExitCountryDraft(null);
      setTorUseBridgesDraft(null);
      setTorRoutedAppsDraft(null);
    } finally {
      setSavingTor(false);
    }
  };

  const passedChecksCount = lastLeakAudit
    ? lastLeakAudit.checks.filter((c) => c.passed).length
    : 0;

  const showAuditAndLeaks = activeView === "all" || activeView === "leaks";
  const showDns = activeView === "all" || activeView === "dns";
  const showTunnels = activeView === "all" || activeView === "tunnels";

  const viewTabs: { id: PrivacyViewFilter; label: string }[] = [
    {
      id: "all",
      label: t("privacy.subtabs.all", { defaultValue: "All" }),
    },
    {
      id: "dns",
      label: t("privacy.subtabs.dns", { defaultValue: "DNS & Filter" }),
    },
    {
      id: "tunnels",
      label: t("privacy.subtabs.tunnels", { defaultValue: "WireGuard & Tor" }),
    },
    {
      id: "leaks",
      label: t("privacy.subtabs.leaks", { defaultValue: "Leak Audit & Rules" }),
    },
  ];

  return (
    <div className="flex flex-col gap-4" data-testid="privacy-tab">
      {/* Compact Sub-View Segmented Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#12161f] px-3.5 py-2.5">
        <div
          role="tablist"
          aria-label={t("privacy.title")}
          className="inline-flex flex-wrap items-center gap-1 rounded-md border border-[#222938] bg-[#0e1117] p-1"
        >
          {viewTabs.map((tab) => {
            const active = activeView === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                data-testid={`privacy-subtab-${tab.id}`}
                onClick={() => setActiveView(tab.id)}
                className={`cursor-pointer rounded px-2.5 py-1 text-xs font-semibold transition ${
                  active
                    ? "bg-[#1c2230] text-sky-200"
                    : "text-slate-400 hover:bg-[#171c26] hover:text-slate-200"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <span
          data-testid="privacy-enforcement-badge"
          title={runtime.elevationHint}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${getEnforcementStyle(runtime.enforcementMode)}`}
        >
          {runtime.enforcementMode === "enforced" ? (
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {t(`firewall.capabilities.${runtime.enforcementMode}`)}
        </span>
      </div>

      {/* 1. Privacy Score & Leak Audit Hero Card */}
      {showAuditAndLeaks && (
        <section
          data-testid="privacy-audit-card"
          className={`flex flex-col gap-3 rounded-md border bg-[#12161f] p-4 ${
            lastLeakAudit
              ? scoreRisk === "safe"
                ? "border-emerald-500/35"
                : scoreRisk === "suspicious"
                  ? "border-amber-500/35"
                  : "border-rose-500/40"
              : "border-[#222938]"
          }`}
        >
          <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex items-start gap-2.5">
              <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-slate-100 sm:text-base">
                  {t("privacy.audit.title")}
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  {t("privacy.audit.subtitle")}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {lastLeakAudit && (
                <span className="font-mono text-[11px] text-slate-400">
                  {t("privacy.audit.auditedAt", {
                    time: formatTimestamp(lastLeakAudit.auditedAtUnixMs, locale),
                  })}
                </span>
              )}
              <button
                type="button"
                disabled={busy || auditing}
                data-testid="run-leak-audit-button"
                onClick={() => void onRunLeakAudit()}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-bold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Radar
                  className={`h-3.5 w-3.5 ${auditing ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {auditing
                  ? t("privacy.audit.runningButton")
                  : t("privacy.audit.runButton")}
              </button>
            </div>
          </div>

          {/* Score Gauge + 3 Key Posture Indicators */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t("privacy.audit.scoreLabel")}
                </span>
                {lastLeakAudit && (
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${scoreStyle.chip}`}
                  >
                    {t(`risk.levels.${lastLeakAudit.overallRisk}.label`)}
                  </span>
                )}
              </div>
              <div className="mt-1.5 flex items-baseline gap-1">
                <span
                  data-testid="privacy-score-value"
                  className="font-mono text-2xl font-extrabold tabular-nums text-white"
                >
                  {lastLeakAudit ? lastLeakAudit.privacyScore : "—"}
                </span>
                {lastLeakAudit && (
                  <span className="font-mono text-xs text-slate-400">
                    {t("privacy.audit.scoreOutOf")}
                  </span>
                )}
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1c2230]">
                <div
                  className={`h-full rounded-full transition-all ${
                    scoreRisk === "safe"
                      ? "bg-emerald-500"
                      : scoreRisk === "suspicious"
                        ? "bg-amber-500"
                        : "bg-rose-500"
                  }`}
                  style={{
                    width: `${lastLeakAudit ? Math.min(100, Math.max(0, lastLeakAudit.privacyScore)) : 0}%`,
                  }}
                />
              </div>
            </div>

            {/* Active Tunnel */}
            <div className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.audit.activeTunnel")}
              </span>
              <div className="mt-1.5">
                <span
                  data-testid="active-tunnel-badge"
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold ${getTunnelBadgeStyle(activeTunnelKind)}`}
                >
                  <Lock className="h-3 w-3" aria-hidden="true" />
                  {t(`privacy.audit.tunnels.${activeTunnelKind}`)}
                </span>
              </div>
              <span className="mt-1.5 font-mono text-[11px] text-slate-400">
                {runtime.dnsProxyRunning && runtime.dnsProxyAddress
                  ? `DNS: ${runtime.dnsProxyAddress}`
                  : t("privacy.dns.proxyStopped")}
              </span>
            </div>

            {/* DNS Leak Risk */}
            <div className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.audit.dnsLeakRisk")}
              </span>
              <div className="mt-1.5">
                {lastLeakAudit ? (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold ${RISK_STYLES[lastLeakAudit.dnsLeakRisk].chip}`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${RISK_STYLES[lastLeakAudit.dnsLeakRisk].dot}`}
                      aria-hidden="true"
                    />
                    {t(`risk.levels.${lastLeakAudit.dnsLeakRisk}.label`)}
                  </span>
                ) : (
                  <span className="text-xs text-slate-400">
                    {t("privacy.audit.notAudited")}
                  </span>
                )}
              </div>
              <span className="mt-1.5 font-mono text-[11px] text-slate-400">
                {runtime.upstreamTransport
                  ? `${runtime.upstreamTransport} · ${dns.provider}`
                  : `${dns.protocol.toUpperCase()} · ${dns.provider}`}
                {typeof runtime.dnsCacheEntries === "number" && (
                  <span className="ml-1.5 text-sky-300/90">
                    ({t("enrichment.dnsCacheCount")}: {runtime.dnsCacheEntries})
                  </span>
                )}
              </span>
            </div>

            {/* IPv6 Leak Risk */}
            <div className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#0e1117] p-3">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {t("privacy.audit.ipv6LeakRisk")}
              </span>
              <div className="mt-1.5">
                {lastLeakAudit ? (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold ${RISK_STYLES[lastLeakAudit.ipv6LeakRisk].chip}`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${RISK_STYLES[lastLeakAudit.ipv6LeakRisk].dot}`}
                      aria-hidden="true"
                    />
                    {t(`risk.levels.${lastLeakAudit.ipv6LeakRisk}.label`)}
                  </span>
                ) : (
                  <span className="text-xs text-slate-400">
                    {t("privacy.audit.notAudited")}
                  </span>
                )}
              </div>
              <span className="mt-1.5 text-[11px] text-slate-400">
                {leakProtection.blockIpv6Leaks
                  ? t("privacy.leakProtection.blockIpv6Leaks")
                  : t("status.none")}
              </span>
            </div>
          </div>

          {/* 6-Check Audit List */}
          {lastLeakAudit ? (
            <div className="border-t border-[#222938] pt-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                  {t("privacy.audit.checksTitle", {
                    passed: passedChecksCount,
                    total: lastLeakAudit.checks.length,
                  })}
                </h3>
                <button
                  type="button"
                  data-testid="toggle-audit-checks"
                  onClick={() => setShowAuditChecks((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:bg-[#1c2230] hover:text-white"
                >
                  {showAuditChecks ? (
                    <>
                      <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("privacy.audit.hideChecks")}
                    </>
                  ) : (
                    <>
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("privacy.audit.showChecks")}
                    </>
                  )}
                </button>
              </div>

              {showAuditChecks && (
                <ul
                  data-testid="leak-audit-checks"
                  className="mt-2.5 grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3"
                >
                  {lastLeakAudit.checks.map((check) => (
                    <li
                      key={check.id}
                      className={`flex items-start gap-2 rounded-md border px-3 py-2 ${
                        check.passed
                          ? "border-emerald-500/30 bg-[#101918]"
                          : check.severity === "danger"
                            ? "border-rose-500/35 bg-[#1b1218]"
                            : "border-amber-500/35 bg-[#1a1712]"
                      }`}
                    >
                      {check.passed ? (
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400"
                          aria-hidden="true"
                        />
                      ) : check.severity === "danger" ? (
                        <ShieldAlert
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <AlertTriangle
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
                          aria-hidden="true"
                        />
                      )}
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-slate-100">
                          {check.summary}
                        </p>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                          {check.detail}
                        </p>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <p className="border-t border-[#222938] pt-2.5 text-xs text-slate-400">
              {t("privacy.audit.notAuditedHint")}
            </p>
          )}
        </section>
      )}

      {/* 2. Encrypted DNS (DoH / DoT) & Tracker Blocker Section */}
      {showDns && (
        <section
          data-testid="privacy-dns-section"
          className="flex flex-col gap-3.5 rounded-md border border-[#222938] bg-[#12161f] p-4"
        >
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex items-start gap-2.5">
              <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
                <Globe className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {t("privacy.dns.title")}
                </h3>
                <p className="text-xs text-slate-400">
                  {t("privacy.dns.subtitle")}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {/* Local DNS Proxy Switch + Running Address */}
              <div className="flex items-center gap-2 rounded-md border border-[#222938] bg-[#0e1117] px-3 py-1.5">
                <span
                  className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                    runtime.dnsProxyRunning
                      ? "text-emerald-300"
                      : "text-slate-400"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      runtime.dnsProxyRunning ? "bg-emerald-400" : "bg-slate-600"
                    }`}
                    aria-hidden="true"
                  />
                  {runtime.dnsProxyRunning
                    ? t("privacy.dns.proxyRunning")
                    : t("privacy.dns.proxyStopped")}
                </span>
                {runtime.dnsProxyRunning && runtime.dnsProxyAddress && (
                  <span
                    data-testid="dns-proxy-address"
                    className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-200"
                  >
                    {runtime.dnsProxyAddress}
                  </span>
                )}
                <button
                  type="button"
                  role="switch"
                  aria-checked={runtime.dnsProxyRunning}
                  aria-label={t("privacy.dns.proxyToggleLabel")}
                  data-testid="dns-proxy-toggle"
                  disabled={busy}
                  onClick={() =>
                    void onSetDnsProxyRunning(!runtime.dnsProxyRunning)
                  }
                  className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    runtime.dnsProxyRunning
                      ? "border-emerald-400/60 bg-emerald-500/35"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                      runtime.dnsProxyRunning
                        ? "translate-x-5 bg-emerald-300"
                        : "translate-x-0.5 bg-slate-400"
                    }`}
                  />
                </button>
              </div>
            </div>
          </div>

          {/* DNS Counters Strip */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="flex items-center justify-between rounded-md border border-[#222938] border-l-2 border-l-rose-500 bg-[#0e1117] px-3.5 py-2">
              <span className="text-xs font-semibold text-rose-200">
                {t("privacy.dns.blockedQueries")}
              </span>
              <span
                data-testid="dns-blocked-count"
                className="font-mono text-base font-bold tabular-nums text-rose-300"
              >
                {formatNumber(privacy.blockedQueriesCount, locale)}
              </span>
            </div>
            <div className="flex items-center justify-between rounded-md border border-[#222938] border-l-2 border-l-emerald-500 bg-[#0e1117] px-3.5 py-2">
              <span className="text-xs font-semibold text-emerald-200">
                {t("privacy.dns.allowedQueries")}
              </span>
              <span
                data-testid="dns-allowed-count"
                className="font-mono text-base font-bold tabular-nums text-emerald-300"
              >
                {formatNumber(privacy.allowedQueriesCount, locale)}
              </span>
            </div>
            <div className="flex items-center justify-between rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2">
              <span className="text-xs font-semibold text-slate-300">
                {t("privacy.dns.categoriesTitle")}
              </span>
              <span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-200">
                {t("privacy.dns.blocklistEntries", {
                  count: formatNumber(privacy.totalBlocklistEntries, locale),
                })}
              </span>
            </div>
          </div>

          {/* 2-Column DNS Body: Resolver Settings (Left) + Domain Tester & Custom Lists (Right) */}
          <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-12">
            {/* DNS Resolver Settings Form */}
            <form
              onSubmit={(e) => void handleSaveDnsSettings(e)}
              className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#0e1117] p-3.5 xl:col-span-7"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222938] pb-2.5">
                <div>
                  <p className="text-xs font-semibold text-slate-100">
                    {t("privacy.dns.filterEnabled")}
                  </p>
                  <p className="text-[11px] text-slate-400">
                    {t("privacy.dns.filterEnabledHint")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={dns.enabled}
                  aria-label={t("privacy.dns.filterEnabled")}
                  data-testid="dns-filter-enabled-toggle"
                  disabled={busy || savingDns}
                  onClick={() => void handleToggleDnsEnabled()}
                  className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    dns.enabled
                      ? "border-sky-400/60 bg-sky-500/35"
                      : "border-[#2d3548] bg-[#171c26]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                      dns.enabled
                        ? "translate-x-5 bg-sky-300"
                        : "translate-x-0.5 bg-slate-400"
                    }`}
                  />
                </button>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="dns-protocol-select"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.dns.protocolLabel")}
                  </label>
                  <select
                    id="dns-protocol-select"
                    data-testid="dns-protocol-select"
                    value={displayedProtocol}
                    onChange={(e) =>
                      setDnsProtocolDraft(e.target.value as DnsProtocol)
                    }
                    className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    {DNS_PROTOCOLS.map((proto) => (
                      <option key={proto} value={proto}>
                        {t(`privacy.dns.protocols.${proto}`)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="dns-provider-select"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.dns.providerLabel")}
                  </label>
                  <select
                    id="dns-provider-select"
                    data-testid="dns-provider-select"
                    value={displayedProvider}
                    onChange={(e) =>
                      setDnsProviderDraft(e.target.value as DnsProviderPreset)
                    }
                    className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    {DNS_PROVIDERS.map((prov) => (
                      <option key={prov} value={prov}>
                        {t(`privacy.dns.providers.${prov}`)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="dns-listen-port-input"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.dns.listenPortLabel")}
                  </label>
                  <input
                    id="dns-listen-port-input"
                    data-testid="dns-listen-port-input"
                    type="number"
                    min={1024}
                    max={65535}
                    value={displayedListenPort}
                    onChange={(e) => setDnsPortDraft(e.target.value)}
                    className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>

                <div className="flex items-end">
                  <button
                    type="submit"
                    disabled={busy || savingDns}
                    data-testid="save-dns-settings-button"
                    className="w-full cursor-pointer rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {savingDns
                      ? t("privacy.dns.savingSettings")
                      : t("privacy.dns.saveSettings")}
                  </button>
                </div>
              </div>

              {displayedProvider === "custom" && (
                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="dns-custom-endpoint-input"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.dns.customEndpointLabel")}
                  </label>
                  <input
                    id="dns-custom-endpoint-input"
                    data-testid="dns-custom-endpoint-input"
                    type="text"
                    value={displayedCustomEndpoint}
                    onChange={(e) => setDnsCustomEndpointDraft(e.target.value)}
                    placeholder={t("privacy.dns.customEndpointPlaceholder")}
                    className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              )}

              {/* 5 Blocklist Category Toggles */}
              <div className="border-t border-[#222938] pt-2.5">
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t("privacy.dns.categoriesTitle")}
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {ALL_CATEGORIES.map((category) => {
                    const active = dns.enabledCategories.includes(category);
                    return (
                      <button
                        key={category}
                        type="button"
                        aria-pressed={active}
                        disabled={busy || savingDns}
                        data-testid={`dns-category-${category}`}
                        onClick={() => void handleToggleCategory(category)}
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          active
                            ? "border-sky-500/45 bg-sky-500/15 text-sky-100"
                            : "border-[#222938] bg-[#171c26] text-slate-400 hover:border-[#2d3548] hover:text-slate-200"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            active ? "bg-sky-300" : "bg-slate-600"
                          }`}
                          aria-hidden="true"
                        />
                        {t(`privacy.dns.categories.${category}`)}
                      </button>
                    );
                  })}
                </div>
              </div>
            </form>

            {/* Right Column: Live Domain Test + Custom Lists */}
            <div className="flex flex-col gap-3 xl:col-span-5">
              {/* Live Domain Test Box */}
              <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3.5">
                <div className="mb-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
                    {t("privacy.dns.tester.title")}
                  </h4>
                  <p className="text-[11px] text-slate-400">
                    {t("privacy.dns.tester.subtitle")}
                  </p>
                </div>
                <form
                  data-testid="dns-domain-test-form"
                  onSubmit={(e) => void handleTestDomainSubmit(e)}
                  className="flex flex-col gap-2 sm:flex-row"
                >
                  <div className="relative flex-1">
                    <Search
                      className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                      aria-hidden="true"
                    />
                    <input
                      type="text"
                      aria-label={t("privacy.dns.tester.inputLabel")}
                      data-testid="dns-test-input"
                      value={testDomainInput}
                      onChange={(e) => setTestDomainInput(e.target.value)}
                      placeholder={t("privacy.dns.tester.placeholder")}
                      className="w-full rounded-md border border-[#2d3548] bg-[#171c26] py-1.5 pr-2.5 pl-8 font-mono text-xs text-white placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={testingDomain}
                    data-testid="dns-test-submit"
                    className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {testingDomain
                      ? t("privacy.dns.tester.testingButton")
                      : t("privacy.dns.tester.submitButton")}
                  </button>
                </form>

                {testError && (
                  <p className="mt-2 text-xs text-rose-300" role="alert">
                    {testError}
                  </p>
                )}

                {testResult && (
                  <div
                    data-testid="dns-test-result"
                    className={`mt-2.5 flex flex-col gap-1.5 rounded-md border px-3 py-2 ${
                      testResult.blocked
                        ? "border-rose-500/40 bg-[#1b1218]"
                        : "border-emerald-500/40 bg-[#101918]"
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      {testResult.blocked ? (
                        <ShieldBan
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400"
                          aria-hidden="true"
                        />
                      ) : (
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400"
                          aria-hidden="true"
                        />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-xs font-bold text-white">
                            {testResult.domain}
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                              testResult.blocked
                                ? "border-rose-500/45 bg-rose-500/20 text-rose-200"
                                : "border-emerald-500/45 bg-emerald-500/20 text-emerald-200"
                            }`}
                          >
                            {testResult.blocked
                              ? `${t("privacy.dns.tester.blockedBadge")}${
                                  testResult.category
                                    ? ` — ${testResult.category}`
                                    : ""
                                }`
                              : t("privacy.dns.tester.allowedBadge")}
                          </span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-slate-300">
                          {testResult.reason}
                        </p>
                      </div>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      <span>{t("privacy.dns.tester.upstreamLabel")}: </span>
                      <span className="break-all text-slate-300">
                        {testResult.upstreamEndpoint}
                      </span>
                    </div>
                  </div>
                )}
              </div>

              {/* Custom Blocked & Allowed Domain Lists */}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {/* Custom Blocked */}
                <div className="flex flex-col gap-2 rounded-md border border-[#222938] bg-[#0e1117] p-3">
                  <h4 className="text-[11px] font-semibold text-rose-200">
                    {t("privacy.dns.customLists.blockedTitle")} (
                    {dns.customBlockedDomains.length})
                  </h4>
                  <form
                    onSubmit={(e) => void handleAddCustomDomainSubmit(e, true)}
                    className="flex gap-1.5"
                  >
                    <input
                      type="text"
                      data-testid="custom-blocked-input"
                      value={customBlockedInput}
                      onChange={(e) => setCustomBlockedInput(e.target.value)}
                      placeholder={t(
                        "privacy.dns.customLists.blockedPlaceholder",
                      )}
                      className="min-w-0 flex-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1 font-mono text-xs text-white placeholder:text-slate-500 focus:border-rose-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={busy}
                      data-testid="custom-blocked-add"
                      aria-label={t("privacy.dns.customLists.addBlocked")}
                      className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      <Plus className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </form>
                  {dns.customBlockedDomains.length === 0 ? (
                    <p className="text-[11px] text-slate-500">
                      {t("privacy.dns.customLists.emptyBlocked")}
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {dns.customBlockedDomains.map((domain) => (
                        <span
                          key={domain}
                          className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-200"
                        >
                          {domain}
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={t(
                              "privacy.dns.customLists.removeLabel",
                              { domain },
                            )}
                            onClick={() =>
                              void onRemoveDnsCustomDomain(domain, true)
                            }
                            className="cursor-pointer rounded p-0.5 text-rose-300 hover:bg-rose-500/25"
                          >
                            <X className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {/* Custom Allowed */}
                <div className="flex flex-col gap-2 rounded-md border border-[#222938] bg-[#0e1117] p-3">
                  <h4 className="text-[11px] font-semibold text-emerald-200">
                    {t("privacy.dns.customLists.allowedTitle")} (
                    {dns.customAllowedDomains.length})
                  </h4>
                  <form
                    onSubmit={(e) => void handleAddCustomDomainSubmit(e, false)}
                    className="flex gap-1.5"
                  >
                    <input
                      type="text"
                      data-testid="custom-allowed-input"
                      value={customAllowedInput}
                      onChange={(e) => setCustomAllowedInput(e.target.value)}
                      placeholder={t(
                        "privacy.dns.customLists.allowedPlaceholder",
                      )}
                      className="min-w-0 flex-1 rounded-md border border-[#2d3548] bg-[#171c26] px-2 py-1 font-mono text-xs text-white placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={busy}
                      data-testid="custom-allowed-add"
                      aria-label={t("privacy.dns.customLists.addAllowed")}
                      className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-1 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
                    >
                      <Plus className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </form>
                  {dns.customAllowedDomains.length === 0 ? (
                    <p className="text-[11px] text-slate-500">
                      {t("privacy.dns.customLists.emptyAllowed")}
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {dns.customAllowedDomains.map((domain) => (
                        <span
                          key={domain}
                          className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-200"
                        >
                          {domain}
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={t(
                              "privacy.dns.customLists.removeLabel",
                              { domain },
                            )}
                            onClick={() =>
                              void onRemoveDnsCustomDomain(domain, false)
                            }
                            className="cursor-pointer rounded p-0.5 text-emerald-300 hover:bg-emerald-500/25"
                          >
                            <X className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Bulk Community Blocklist Import (Hosts / AdGuard / Plain) */}
              {onImportDnsBlocklist && (
                <div className="rounded-md border border-[#222938] bg-[#0e1117] p-3">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-200">
                    {t("enrichment.bulkImportTitle")}
                  </h4>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {t("enrichment.bulkImportSubtitle")}
                  </p>
                  <form
                    data-testid="dns-bulk-import-form"
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!bulkBlocklistText.trim()) return;
                      setImportingBlocklist(true);
                      setBulkImportError(null);
                      void onImportDnsBlocklist(bulkBlocklistText)
                        .then(() => setBulkBlocklistText(""))
                        .catch((err: unknown) => {
                          setBulkImportError(
                            err instanceof Error ? err.message : String(err),
                          );
                        })
                        .finally(() => setImportingBlocklist(false));
                    }}
                    className="mt-2 flex flex-col gap-2"
                  >
                    <textarea
                      rows={3}
                      data-testid="dns-bulk-import-textarea"
                      value={bulkBlocklistText}
                      onChange={(e) => setBulkBlocklistText(e.target.value)}
                      placeholder={t("enrichment.bulkImportPlaceholder")}
                      className="w-full rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                    {bulkImportError && (
                      <p className="text-[11px] text-rose-300">
                        {bulkImportError}
                      </p>
                    )}
                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={
                          busy ||
                          importingBlocklist ||
                          bulkBlocklistText.trim().length === 0
                        }
                        data-testid="dns-bulk-import-submit"
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <Upload className="h-3 w-3" aria-hidden="true" />
                        {importingBlocklist
                          ? t("enrichment.bulkImporting")
                          : t("enrichment.bulkImportButton")}
                      </button>
                    </div>
                  </form>
                </div>
              )}
            </div>
          </div>

          {/* One-Click System DNS Redirect + Curated Opt-In Community Blocklists */}
          {(privacy.systemDns ||
            (privacy.blocklistFeeds && privacy.blocklistFeeds.length > 0)) && (
            <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
              {privacy.systemDns && (
                <div
                  data-testid="system-dns-panel"
                  className="flex flex-col justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] p-3.5 xl:col-span-5"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
                        {t("enrichment.systemDns.title")}
                      </h4>
                      <span
                        data-testid="system-dns-state-badge"
                        className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                          privacy.systemDns.redirectedToNeteye
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                            : "border-[#2d3548] bg-[#171c26] text-slate-300"
                        }`}
                      >
                        {privacy.systemDns.redirectedToNeteye
                          ? t("enrichment.systemDns.redirected")
                          : t("enrichment.systemDns.notRedirected")}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      {t("enrichment.systemDns.subtitle")}
                    </p>
                    <div className="mt-2.5 flex flex-wrap gap-2 font-mono text-[11px] text-slate-300">
                      <span className="rounded border border-[#222938] bg-[#171c26] px-2 py-0.5">
                        {t("enrichment.systemDns.backend")}:{" "}
                        <span className="text-sky-300">
                          {privacy.systemDns.backend}
                        </span>
                      </span>
                      {privacy.systemDns.activeInterface && (
                        <span className="rounded border border-[#222938] bg-[#171c26] px-2 py-0.5">
                          {t("enrichment.systemDns.interface")}:{" "}
                          <span className="text-slate-100">
                            {privacy.systemDns.activeInterface}
                          </span>
                        </span>
                      )}
                      {privacy.systemDns.backupPresent && (
                        <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-emerald-200">
                          {t("enrichment.systemDns.backupSaved")}
                        </span>
                      )}
                    </div>
                    <pre className="mt-2 overflow-x-auto rounded border border-[#222938] bg-[#090c12] px-2.5 py-1.5 font-mono text-[10px] text-slate-300">
                      {privacy.systemDns.commandPreview}
                    </pre>
                    <p className="mt-1.5 text-[11px] text-slate-400">
                      {privacy.systemDns.hint}
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {onApplySystemDnsRedirect && (
                      <button
                        type="button"
                        disabled={busy || systemDnsBusy}
                        data-testid="system-dns-apply-button"
                        onClick={() => {
                          setSystemDnsBusy(true);
                          void onApplySystemDnsRedirect().finally(() =>
                            setSystemDnsBusy(false),
                          );
                        }}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        {systemDnsBusy
                          ? t("enrichment.systemDns.applying")
                          : t("enrichment.systemDns.applyButton")}
                      </button>
                    )}
                    {onRestoreSystemDns && (
                      <button
                        type="button"
                        disabled={busy || systemDnsBusy}
                        data-testid="system-dns-restore-button"
                        onClick={() => {
                          setSystemDnsBusy(true);
                          void onRestoreSystemDns().finally(() =>
                            setSystemDnsBusy(false),
                          );
                        }}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-[#1c2230] disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {systemDnsBusy
                          ? t("enrichment.systemDns.restoring")
                          : t("enrichment.systemDns.restoreButton")}
                      </button>
                    )}
                  </div>
                </div>
              )}

              {privacy.blocklistFeeds && privacy.blocklistFeeds.length > 0 && (
                <div
                  data-testid="community-feeds-panel"
                  className="flex flex-col gap-2.5 rounded-md border border-[#222938] bg-[#0e1117] p-3.5 xl:col-span-7"
                >
                  <div>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
                      {t("enrichment.feeds.title")}
                    </h4>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      {t("enrichment.feeds.subtitle")}
                    </p>
                  </div>
                  <div className="flex flex-col gap-2">
                    {privacy.blocklistFeeds.map((feed) => {
                      const isRefreshing = refreshingFeedId === feed.id;
                      return (
                        <div
                          key={feed.id}
                          data-testid={`blocklist-feed-${feed.id}`}
                          className="flex flex-col justify-between gap-2 rounded-md border border-[#222938] bg-[#12161f] p-2.5 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-semibold text-slate-100">
                                {feed.name}
                              </span>
                              <span className="rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                {feed.license}
                              </span>
                              <span
                                className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                                  feed.cached
                                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                                    : "border-[#222938] bg-[#0b0d11] text-slate-400"
                                }`}
                              >
                                {feed.cached
                                  ? t("enrichment.feeds.cached")
                                  : t("enrichment.feeds.notCached")}
                              </span>
                            </div>
                            <p className="mt-0.5 text-[11px] text-slate-400">
                              {feed.description}
                            </p>
                            {feed.cached && (
                              <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-slate-400">
                                <span className="text-sky-300">
                                  {t("enrichment.feeds.domainsCount", {
                                    count: feed.domainCount,
                                  })}
                                </span>
                                {feed.sha256Preview && (
                                  <span>SHA-256: {feed.sha256Preview}…</span>
                                )}
                              </div>
                            )}
                          </div>
                          {onRefreshBlocklistFeed && (
                            <button
                              type="button"
                              disabled={busy || refreshingFeedId !== null}
                              data-testid={`refresh-feed-${feed.id}`}
                              onClick={() => {
                                setRefreshingFeedId(feed.id);
                                void onRefreshBlocklistFeed(feed.id).finally(
                                  () => setRefreshingFeedId(null),
                                );
                              }}
                              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-2.5 py-1 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              <Globe className="h-3 w-3" aria-hidden="true" />
                              {isRefreshing
                                ? t("enrichment.feeds.updating")
                                : t("enrichment.feeds.updateButton")}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Collapsible Recent DNS Query Log Table */}
          <div className="overflow-hidden rounded-md border border-[#222938] bg-[#0e1117]">
            <button
              type="button"
              aria-expanded={showRecentDnsLog}
              onClick={() => setShowRecentDnsLog((prev) => !prev)}
              className="flex w-full cursor-pointer items-center justify-between gap-2 bg-[#171c26] px-3.5 py-2 text-left transition hover:bg-[#1c2230]"
            >
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                {t("privacy.dns.recentLog.title")} (
                {privacy.recentDnsQueries.length})
              </span>
              {showRecentDnsLog ? (
                <ChevronUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              )}
            </button>

            {showRecentDnsLog && (
              <div className="border-t border-[#222938]">
                {privacy.recentDnsQueries.length === 0 ? (
                  <p className="px-4 py-5 text-center text-xs text-slate-500">
                    {t("privacy.dns.recentLog.empty")}
                  </p>
                ) : (
                  <div className="max-h-56 overflow-auto">
                    <table className="w-full min-w-[580px] border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#222938] bg-[#141923] text-[10px] uppercase tracking-wider text-slate-400">
                          <th className="px-3.5 py-2">
                            {t("privacy.dns.recentLog.columns.domain")}
                          </th>
                          <th className="px-3 py-2">
                            {t("privacy.dns.recentLog.columns.verdict")}
                          </th>
                          <th className="px-3 py-2">
                            {t("privacy.dns.recentLog.columns.category")}
                          </th>
                          <th className="px-3 py-2">
                            {t("privacy.dns.recentLog.columns.reason")}
                          </th>
                          <th className="px-3.5 py-2 text-right">
                            {t("privacy.dns.recentLog.columns.time")}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#222938]">
                        {privacy.recentDnsQueries.map((entry, idx) => (
                          <tr
                            key={`${entry.domain}-${entry.timestampUnixMs}-${idx}`}
                            className="hover:bg-[#1c2230]"
                          >
                            <td className="px-3.5 py-2 font-mono font-semibold text-slate-100">
                              {entry.domain}
                            </td>
                            <td className="px-3 py-2">
                              <span
                                className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                                  entry.blocked
                                    ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                                    : "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                                }`}
                              >
                                {entry.blocked
                                  ? t("privacy.dns.tester.blockedBadge")
                                  : t("privacy.dns.tester.allowedBadge")}
                              </span>
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-300">
                              {entry.category ?? "—"}
                            </td>
                            <td className="px-3 py-2 text-slate-300">
                              {entry.reason}
                            </td>
                            <td className="px-3.5 py-2 text-right font-mono text-[11px] tabular-nums text-slate-400">
                              {formatTimestamp(entry.timestampUnixMs, locale)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      )}

      {/* 3 & 4. Side-by-Side Tunnels Grid: WireGuard Profile Manager + Built-in Tor Mode */}
      {showTunnels && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {/* 3. WireGuard Profile Manager & Split Tunneling */}
          <section
            data-testid="privacy-wireguard-section"
            className="flex flex-col gap-3.5 rounded-md border border-[#222938] bg-[#12161f] p-4"
          >
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-2.5">
                <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-emerald-400">
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">
                    {t("privacy.wireguard.title")}
                  </h3>
                  <p className="text-xs text-slate-400">
                    {t("privacy.wireguard.subtitle")}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  data-testid="wg-vault-badge"
                  className="inline-flex items-center gap-1 rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-200"
                >
                  {t("labs.wgVaultBadge")}
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                    runtime.wireguardToolAvailable
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                      : "border-amber-500/35 bg-amber-500/10 text-amber-200"
                  }`}
                >
                  {runtime.wireguardBackend} ·{" "}
                  {runtime.wireguardQuickAvailable
                    ? "wg-quick"
                    : runtime.wireguardToolAvailable
                      ? t("privacy.wireguard.toolAvailable")
                      : t("privacy.wireguard.toolMissing")}
                </span>

                <button
                  type="button"
                  onClick={() => setShowWgImport((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/45 hover:bg-[#1c2230] hover:text-emerald-200"
                >
                  <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                  {showWgImport
                    ? t("privacy.wireguard.importToggleHide")
                    : t("privacy.wireguard.importToggleShow")}
                </button>
              </div>
            </div>

            {/* Inline Import .conf Form (compact 2-column header + textarea) */}
            {showWgImport && (
              <form
                data-testid="wireguard-import-form"
                onSubmit={(e) => void handleImportWireguardSubmit(e)}
                className="flex flex-col gap-2 rounded-md border border-[#222938] bg-[#0e1117] p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-100">
                    {t("privacy.wireguard.importTitle")}
                  </h4>
                  <span className="inline-flex items-center gap-1 text-[11px] text-emerald-300/90">
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    {t("privacy.wireguard.privateKeyNote")}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                  <div className="flex flex-col gap-1 sm:col-span-8">
                    <label
                      htmlFor="wg-profile-name-input"
                      className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                    >
                      {t("privacy.wireguard.nameLabel")}
                    </label>
                    <input
                      id="wg-profile-name-input"
                      data-testid="wg-profile-name-input"
                      type="text"
                      value={wgName}
                      onChange={(e) => setWgName(e.target.value)}
                      placeholder={t("privacy.wireguard.namePlaceholder")}
                      className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                  </div>

                  <div className="flex items-end sm:col-span-4">
                    <button
                      type="submit"
                      disabled={busy || importingWg}
                      data-testid="wg-import-submit"
                      className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-emerald-500/45 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-100 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                      {importingWg
                        ? t("privacy.wireguard.importingButton")
                        : t("privacy.wireguard.importButton")}
                    </button>
                  </div>
                </div>

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="wg-config-textarea"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.wireguard.configLabel")}
                  </label>
                  <textarea
                    id="wg-config-textarea"
                    data-testid="wg-config-textarea"
                    rows={3}
                    value={wgConfigText}
                    onChange={(e) => setWgConfigText(e.target.value)}
                    placeholder={t("privacy.wireguard.configPlaceholder")}
                    className="rounded-md border border-[#2d3548] bg-[#171c26] p-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                </div>

                {wgImportError && (
                  <p className="text-xs text-rose-300" role="alert">
                    {wgImportError}
                  </p>
                )}
              </form>
            )}

            {/* Imported WireGuard Profiles */}
            <div
              data-testid="wireguard-profiles-list"
              className="flex flex-col gap-2.5"
            >
              {wireguardProfiles.length === 0 ? (
                <p className="rounded-md border border-[#222938] bg-[#0e1117] px-4 py-5 text-center text-xs text-slate-400">
                  {t("privacy.wireguard.empty")}
                </p>
              ) : (
                wireguardProfiles.map((profile) => (
                  <WireGuardProfileCard
                    key={profile.id}
                    profile={profile}
                    busy={busy}
                    onToggleActive={onSetWireguardProfileActive}
                    onUpdateSplitTunnel={onUpdateWireguardSplitTunnel}
                    onRemove={onRemoveWireguardProfile}
                  />
                ))
              )}
            </div>
            {runtime.wireguardCommandPreview && (
              <pre
                data-testid="wg-command-preview"
                className="overflow-x-auto rounded border border-[#222938] bg-[#090c12] px-2.5 py-1.5 font-mono text-[11px] text-slate-300"
              >
                {runtime.wireguardCommandPreview}
              </pre>
            )}
          </section>

          {/* 4. Built-in Tor Mode Section */}
          <section
            data-testid="privacy-tor-section"
            className="flex flex-col gap-3.5 rounded-md border border-[#222938] bg-[#12161f] p-4"
          >
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-2.5">
                <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-violet-400">
                  <Shield className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold text-slate-100">
                      {t("privacy.tor.title")}
                    </h3>
                    <span
                      data-testid="tor-labs-badge"
                      className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-violet-200"
                    >
                      {t("labs.betaBadge")}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">
                    {t("privacy.tor.subtitle")}
                  </p>
                  <p className="mt-0.5 text-[11px] text-violet-300/80">
                    {t("labs.torExternalNotice")}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span
                  data-testid="tor-reachability-badge"
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold ${
                    runtime.torSocksReachable
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      runtime.torSocksReachable
                        ? "bg-emerald-400"
                        : "bg-amber-400"
                    }`}
                    aria-hidden="true"
                  />
                  {runtime.torSocksReachable
                    ? t("privacy.tor.reachable")
                    : t("privacy.tor.notDetected")}
                  <span className="font-mono text-[10px] opacity-80">
                    ({runtime.torBackend})
                  </span>
                </span>

                <div className="flex items-center gap-2 rounded-md border border-[#222938] bg-[#0e1117] px-2.5 py-1">
                  <span className="text-xs font-semibold text-slate-100">
                    {t("privacy.tor.enableLabel")}
                  </span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={tor.enabled}
                    aria-label={t("privacy.tor.enableLabel")}
                    data-testid="tor-mode-toggle"
                    disabled={busy || savingTor}
                    onClick={() => void handleToggleTorEnabled()}
                    className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                      tor.enabled
                        ? "border-violet-400/60 bg-violet-500/35"
                        : "border-[#2d3548] bg-[#171c26]"
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                        tor.enabled
                          ? "translate-x-5 bg-violet-300"
                          : "translate-x-0.5 bg-slate-400"
                      }`}
                    />
                  </button>
                </div>
              </div>
            </div>

            <form
              onSubmit={(e) => void handleSaveTorConfig(e)}
              className="flex flex-1 flex-col justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] p-3.5"
            >
              <div className="flex flex-col gap-3">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="tor-routing-mode-select"
                      className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                    >
                      {t("privacy.tor.routingModeLabel")}
                    </label>
                    <select
                      id="tor-routing-mode-select"
                      data-testid="tor-routing-mode-select"
                      value={displayedTorRoutingMode}
                      onChange={(e) =>
                        setTorRoutingModeDraft(e.target.value as TorRoutingMode)
                      }
                      className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 text-xs text-slate-100 focus:border-violet-500 focus:outline-none"
                    >
                      <option value="selected_apps">
                        {t("privacy.tor.modes.selected_apps")}
                      </option>
                      <option value="system_wide">
                        {t("privacy.tor.modes.system_wide")}
                      </option>
                    </select>
                  </div>

                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="tor-socks-port-input"
                      className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                    >
                      {t("privacy.tor.socksPortLabel")}
                    </label>
                    <input
                      id="tor-socks-port-input"
                      data-testid="tor-socks-port-input"
                      type="number"
                      min={1024}
                      max={65535}
                      value={displayedTorSocksPort}
                      onChange={(e) => setTorSocksPortDraft(e.target.value)}
                      className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-violet-500 focus:outline-none"
                    />
                  </div>

                  <div className="flex flex-col gap-1">
                    <label
                      htmlFor="tor-exit-country-input"
                      className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                    >
                      {t("privacy.tor.exitCountryLabel")}
                    </label>
                    <input
                      id="tor-exit-country-input"
                      data-testid="tor-exit-country-input"
                      type="text"
                      maxLength={2}
                      value={displayedTorExitCountry}
                      onChange={(e) => setTorExitCountryDraft(e.target.value)}
                      placeholder={t("privacy.tor.exitCountryPlaceholder")}
                      className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs uppercase text-slate-100 placeholder:normal-case placeholder:text-slate-500 focus:border-violet-500 focus:outline-none"
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-md border border-[#222938] bg-[#171c26] px-2.5 py-2">
                    <div>
                      <p className="text-xs font-semibold text-slate-100">
                        {t("privacy.tor.useBridgesLabel")}
                      </p>
                      <p className="text-[10px] text-slate-400">
                        {t("privacy.tor.useBridgesHint")}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={displayedTorUseBridges}
                      aria-label={t("privacy.tor.useBridgesLabel")}
                      data-testid="tor-bridges-toggle"
                      onClick={() =>
                        setTorUseBridgesDraft(!displayedTorUseBridges)
                      }
                      className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition ${
                        displayedTorUseBridges
                          ? "border-violet-400/60 bg-violet-500/35"
                          : "border-[#2d3548] bg-[#12161f]"
                      }`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                          displayedTorUseBridges
                            ? "translate-x-5 bg-violet-300"
                            : "translate-x-0.5 bg-slate-400"
                        }`}
                      />
                    </button>
                  </div>
                </div>

                <div className="flex flex-col gap-1">
                  <label
                    htmlFor="tor-routed-apps-input"
                    className="text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    {t("privacy.tor.routedAppsLabel")}
                  </label>
                  <input
                    id="tor-routed-apps-input"
                    data-testid="tor-routed-apps-input"
                    type="text"
                    disabled={displayedTorRoutingMode === "system_wide"}
                    value={displayedTorRoutedApps}
                    onChange={(e) => setTorRoutedAppsDraft(e.target.value)}
                    placeholder={t("privacy.tor.routedAppsPlaceholder")}
                    className="rounded-md border border-[#2d3548] bg-[#171c26] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-violet-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
                  />
                </div>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={busy || savingTor}
                  data-testid="save-tor-config-button"
                  className="inline-flex cursor-pointer items-center justify-center rounded-md border border-violet-500/45 bg-violet-500/15 px-3.5 py-1.5 text-xs font-semibold text-violet-100 transition hover:bg-violet-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {savingTor
                    ? t("privacy.tor.savingButton")
                    : t("privacy.tor.saveButton")}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {/* 5. Strict Leak Protection & Atomic nftables Preview */}
      {showAuditAndLeaks && (
        <section
          data-testid="privacy-leak-section"
          className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4"
        >
          <div className="flex items-start gap-2.5">
            <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-amber-400">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                {t("privacy.leakProtection.title")}
              </h3>
              <p className="text-xs text-slate-400">
                {t("privacy.leakProtection.subtitle")}
              </p>
            </div>
          </div>

          {runtime.enforcementMode !== "enforced" && runtime.elevationHint && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/30 border-l-2 border-l-amber-500 bg-[#1a1712] px-3 py-2 text-xs text-amber-200">
              <Info
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
                aria-hidden="true"
              />
              <div>
                <span className="font-semibold">
                  {t("firewall.capabilities.elevationHintTitle")}:{" "}
                </span>
                <span className="text-amber-100/85">{runtime.elevationHint}</span>
              </div>
            </div>
          )}

          {/* 3 Leak Protection Switches */}
          <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-3">
            {/* Strict Tunnel Kill-Switch */}
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
              <div>
                <p className="text-xs font-semibold text-slate-100">
                  {t("privacy.leakProtection.strictKillSwitch")}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {t("privacy.leakProtection.strictKillSwitchHint")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={leakProtection.strictTunnelKillSwitch}
                aria-label={t("privacy.leakProtection.strictKillSwitch")}
                data-testid="leak-toggle-kill-switch"
                disabled={busy}
                onClick={() =>
                  void onUpdateLeakProtection({
                    strictTunnelKillSwitch:
                      !leakProtection.strictTunnelKillSwitch,
                    blockPlainDns: leakProtection.blockPlainDns,
                    blockIpv6Leaks: leakProtection.blockIpv6Leaks,
                  })
                }
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  leakProtection.strictTunnelKillSwitch
                    ? "border-rose-400/60 bg-rose-500/35"
                    : "border-[#2d3548] bg-[#171c26]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                    leakProtection.strictTunnelKillSwitch
                      ? "translate-x-5 bg-rose-300"
                      : "translate-x-0.5 bg-slate-400"
                  }`}
                />
              </button>
            </div>

            {/* Block Plain DNS (Port 53) */}
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
              <div>
                <p className="text-xs font-semibold text-slate-100">
                  {t("privacy.leakProtection.blockPlainDns")}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {t("privacy.leakProtection.blockPlainDnsHint")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={leakProtection.blockPlainDns}
                aria-label={t("privacy.leakProtection.blockPlainDns")}
                data-testid="leak-toggle-plain-dns"
                disabled={busy}
                onClick={() =>
                  void onUpdateLeakProtection({
                    strictTunnelKillSwitch: leakProtection.strictTunnelKillSwitch,
                    blockPlainDns: !leakProtection.blockPlainDns,
                    blockIpv6Leaks: leakProtection.blockIpv6Leaks,
                  })
                }
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  leakProtection.blockPlainDns
                    ? "border-sky-400/60 bg-sky-500/35"
                    : "border-[#2d3548] bg-[#171c26]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                    leakProtection.blockPlainDns
                      ? "translate-x-5 bg-sky-300"
                      : "translate-x-0.5 bg-slate-400"
                  }`}
                />
              </button>
            </div>

            {/* Block IPv6 Leaks */}
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
              <div>
                <p className="text-xs font-semibold text-slate-100">
                  {t("privacy.leakProtection.blockIpv6Leaks")}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {t("privacy.leakProtection.blockIpv6LeaksHint")}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={leakProtection.blockIpv6Leaks}
                aria-label={t("privacy.leakProtection.blockIpv6Leaks")}
                data-testid="leak-toggle-ipv6"
                disabled={busy}
                onClick={() =>
                  void onUpdateLeakProtection({
                    strictTunnelKillSwitch: leakProtection.strictTunnelKillSwitch,
                    blockPlainDns: leakProtection.blockPlainDns,
                    blockIpv6Leaks: !leakProtection.blockIpv6Leaks,
                  })
                }
                className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  leakProtection.blockIpv6Leaks
                    ? "border-emerald-400/60 bg-emerald-500/35"
                    : "border-[#2d3548] bg-[#171c26]"
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                    leakProtection.blockIpv6Leaks
                      ? "translate-x-5 bg-emerald-300"
                      : "translate-x-0.5 bg-slate-400"
                  }`}
                />
              </button>
            </div>
          </div>

          {leakProtection.webrtcGuardPlanned && (
            <p className="text-[11px] text-slate-400">
              · {t("privacy.leakProtection.webrtcPlanned")}
            </p>
          )}

          {/* Collapsible Atomic Privacy nftables Preview */}
          <div className="overflow-hidden rounded-md border border-[#222938] bg-[#0e1117]">
            <div className="flex flex-wrap items-center justify-between gap-2 bg-[#171c26] px-3.5 py-2.5">
              <div className="flex items-center gap-2">
                <Code2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                <span className="text-xs font-semibold text-slate-200">
                  {t("privacy.leakProtection.nftablesTitle")}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  data-testid="copy-privacy-nftables"
                  onClick={() =>
                    handleCopyNftables(privacy.privacyNftablesPreview)
                  }
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1 text-xs font-semibold text-slate-200 transition hover:border-sky-500/45 hover:bg-[#1c2230] hover:text-sky-200"
                >
                  {copiedNftables ? (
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
                  data-testid="toggle-privacy-nftables"
                  onClick={() => setShowNftables((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1 text-xs font-semibold text-slate-200 transition hover:border-sky-500/45 hover:bg-[#1c2230] hover:text-sky-200"
                >
                  {showNftables ? (
                    <>
                      <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("privacy.leakProtection.hideNftables")}
                    </>
                  ) : (
                    <>
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("privacy.leakProtection.showNftables")}
                    </>
                  )}
                </button>
              </div>
            </div>

            {showNftables && (
              <pre
                data-testid="privacy-nftables-code"
                className="max-h-72 overflow-auto border-t border-[#222938] bg-[#0a0d12] p-3 font-mono text-xs leading-relaxed text-sky-200"
              >
                {privacy.privacyNftablesPreview}
              </pre>
            )}
          </div>
        </section>
      )}
    </div>
  );
});
