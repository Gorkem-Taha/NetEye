import { memo, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  BellRing,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Fingerprint,
  Info,
  Plus,
  ScanSearch,
  Search,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Skull,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  FirewallEnforcementMode,
  FirewallStateSnapshot,
  RiskLevel,
  RuleAction,
  RuleTargetType,
} from "../types/network";
import { formatNumber, formatTimestamp, truncateHash } from "../utils/format";
import { RISK_STYLES } from "../utils/risk";

interface FirewallTabProps {
  firewall: FirewallStateSnapshot | null;
  busy: boolean;
  scanning: boolean;
  locale: string;
  onAddRule: (
    targetType: RuleTargetType,
    targetValue: string,
    action: RuleAction,
    note: string | null,
  ) => Promise<void>;
  onToggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  onRemoveRule: (ruleId: string) => Promise<void>;
  onUpdateSettings: (
    interactiveModeEnabled: boolean,
    exfiltrationThresholdKbps: number,
  ) => Promise<void>;
  onScanPrompts: () => Promise<void>;
  onRemoveTrustedProcess: (processName: string) => Promise<void>;
  onOpenPromptModal: (index: number) => void;
  onTerminateProcess: (pid: number, processName: string) => Promise<void>;
}

const RULE_ACTION_BADGES: Record<RuleAction, string> = {
  block: "border-rose-500/40 bg-rose-500/15 text-rose-200",
  allow: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  ask: "border-amber-500/40 bg-amber-500/15 text-amber-200",
};

const TARGET_TYPE_BADGES: Record<RuleTargetType, string> = {
  app: "border-sky-500/35 bg-sky-500/10 text-sky-200",
  domain: "border-violet-500/35 bg-violet-500/10 text-violet-200",
  ip: "border-indigo-500/35 bg-indigo-500/10 text-indigo-200",
  port: "border-amber-500/35 bg-amber-500/10 text-amber-200",
};

type RuleSortKey = "default" | "target" | "action" | "status";
type SortDir = "asc" | "desc";
type TargetTypeFilter = "all" | RuleTargetType;
type ActionFilter = "all" | RuleAction;
type SeverityFilter = "all" | RiskLevel;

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

export const FirewallTab = memo(function FirewallTab({
  firewall,
  busy,
  scanning,
  locale,
  onAddRule,
  onToggleRule,
  onRemoveRule,
  onUpdateSettings,
  onScanPrompts,
  onRemoveTrustedProcess,
  onOpenPromptModal,
  onTerminateProcess,
}: FirewallTabProps) {
  const { t } = useTranslation();

  // Threshold input draft (null = follow server state)
  const [thresholdDraft, setThresholdDraft] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState<boolean>(false);

  // Quick Add Rule form state
  const [targetType, setTargetType] = useState<RuleTargetType>("ip");
  const [targetValue, setTargetValue] = useState<string>("");
  const [action, setAction] = useState<RuleAction>("block");
  const [note, setNote] = useState<string>("");
  const [formError, setFormError] = useState<string | null>(null);
  const [submittingRule, setSubmittingRule] = useState<boolean>(false);

  // Collapsible nftables rule plan preview
  const [showNftables, setShowNftables] = useState<boolean>(false);

  // Active Rules table search, filters & sorting
  const [ruleSearch, setRuleSearch] = useState<string>("");
  const [ruleTypeFilter, setRuleTypeFilter] = useState<TargetTypeFilter>("all");
  const [ruleActionFilter, setRuleActionFilter] = useState<ActionFilter>("all");
  const [ruleSortKey, setRuleSortKey] = useState<RuleSortKey>("default");
  const [ruleSortDir, setRuleSortDir] = useState<SortDir>("asc");

  // Security Event Log search & severity filter
  const [eventSearch, setEventSearch] = useState<string>("");
  const [eventSeverityFilter, setEventSeverityFilter] =
    useState<SeverityFilter>("all");

  // Clipboard copy feedback
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedKey(null);
    }, 1500);
  };

  const handleSortColumn = (key: Exclude<RuleSortKey, "default">) => {
    if (ruleSortKey === key) {
      setRuleSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setRuleSortKey(key);
      setRuleSortDir("asc");
    }
  };

  const filteredRules = useMemo(() => {
    const rules = firewall?.rules ?? [];
    const q = ruleSearch.trim().toLowerCase();
    const matched = rules.filter((rule) => {
      if (ruleTypeFilter !== "all" && rule.targetType !== ruleTypeFilter) {
        return false;
      }
      if (ruleActionFilter !== "all" && rule.action !== ruleActionFilter) {
        return false;
      }
      if (q.length > 0) {
        const hay =
          `${rule.targetType} ${rule.targetValue} ${rule.action} ${rule.note ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (ruleSortKey === "default") {
      return matched;
    }

    const dir = ruleSortDir === "asc" ? 1 : -1;
    return [...matched].sort((a, b) => {
      if (ruleSortKey === "target") {
        return a.targetValue.localeCompare(b.targetValue) * dir;
      }
      if (ruleSortKey === "action") {
        return a.action.localeCompare(b.action) * dir;
      }
      // status: enabled first on asc
      const statusDiff = Number(b.enabled) - Number(a.enabled);
      return statusDiff * dir;
    });
  }, [
    firewall?.rules,
    ruleSearch,
    ruleTypeFilter,
    ruleActionFilter,
    ruleSortKey,
    ruleSortDir,
  ]);

  const filteredEvents = useMemo(() => {
    const events = firewall?.recentEvents ?? [];
    const q = eventSearch.trim().toLowerCase();
    return events.filter((evt) => {
      if (
        eventSeverityFilter !== "all" &&
        evt.severity !== eventSeverityFilter
      ) {
        return false;
      }
      if (q.length > 0) {
        const hay = `${evt.kind} ${evt.summary} ${evt.detail ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [firewall?.recentEvents, eventSearch, eventSeverityFilter]);

  if (!firewall) {
    return (
      <section className="rounded-md border border-[#222938] bg-[#12161f] px-4 py-10 text-center text-xs text-slate-400">
        {t("states.loading")}
      </section>
    );
  }

  const displayedThreshold =
    thresholdDraft ?? String(firewall.exfiltrationThresholdKbps);

  const handleToggleInteractiveMode = async () => {
    setSavingSettings(true);
    try {
      await onUpdateSettings(
        !firewall.interactiveModeEnabled,
        firewall.exfiltrationThresholdKbps,
      );
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSaveThreshold = async (event: FormEvent) => {
    event.preventDefault();
    const parsed = Number.parseInt(displayedThreshold, 10);
    if (!Number.isFinite(parsed) || parsed < 1) {
      return;
    }
    setSavingSettings(true);
    try {
      await onUpdateSettings(firewall.interactiveModeEnabled, parsed);
      setThresholdDraft(null);
    } finally {
      setSavingSettings(false);
    }
  };

  const handleRuleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = targetValue.trim();
    if (!trimmed) {
      setFormError(t("firewall.addRule.validation.emptyTarget"));
      return;
    }
    if (/\s/.test(trimmed)) {
      setFormError(t("firewall.addRule.validation.invalidTarget"));
      return;
    }
    if (targetType === "port") {
      if (!/^\d+$/.test(trimmed)) {
        setFormError(t("firewall.addRule.validation.invalidPort"));
        return;
      }
      const portNum = Number.parseInt(trimmed, 10);
      if (portNum < 1 || portNum > 65535) {
        setFormError(t("firewall.addRule.validation.invalidPort"));
        return;
      }
    }

    setFormError(null);
    setSubmittingRule(true);
    try {
      await onAddRule(
        targetType,
        trimmed,
        action,
        note.trim().length > 0 ? note.trim() : null,
      );
      setTargetValue("");
      setNote("");
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setFormError(message);
    } finally {
      setSubmittingRule(false);
    }
  };

  const { capabilities } = firewall;

  return (
    <div className="flex flex-col gap-4" data-testid="firewall-tab">
      {/* Status & Protection Controls Bar */}
      <section className="flex flex-col gap-3 rounded-md border border-[#222938] bg-[#12161f] p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-2.5">
            <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                {t("firewall.title")}
              </h2>
              <p className="text-xs text-slate-400">{t("firewall.subtitle")}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* OS Firewall Capabilities Badge */}
            <span
              data-testid="firewall-capabilities-badge"
              title={capabilities.elevationHint}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${getEnforcementStyle(capabilities.enforcementMode)}`}
            >
              {capabilities.enforcementMode === "enforced" ? (
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>
                {t(`firewall.capabilities.${capabilities.enforcementMode}`)}
              </span>
              <span className="font-mono text-[11px] opacity-80">
                ({capabilities.backendName})
              </span>
            </span>

            {/* Scan Now Button */}
            <button
              type="button"
              onClick={() => void onScanPrompts()}
              disabled={busy || scanning}
              data-testid="firewall-scan-now"
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
              {scanning ? t("firewall.scanningNow") : t("firewall.scanNow")}
            </button>
          </div>
        </div>

        {/* Elevation hint banner when not fully enforced */}
        {capabilities.enforcementMode !== "enforced" &&
          capabilities.elevationHint && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/30 border-l-2 border-l-amber-500 bg-[#1a1712] px-3 py-2 text-xs text-amber-200">
              <Info
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
                aria-hidden="true"
              />
              <div>
                <span className="font-semibold">
                  {t("firewall.capabilities.elevationHintTitle")}:{" "}
                </span>
                <span className="text-amber-100/85">
                  {capabilities.elevationHint}
                </span>
              </div>
            </div>
          )}

        {/* Interactive Mode & Exfiltration Threshold Controls */}
        <div className="grid grid-cols-1 gap-3 border-t border-[#222938] pt-3 lg:grid-cols-2">
          {/* Interactive Mode Toggle */}
          <div className="flex items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
            <div>
              <p className="text-xs font-semibold text-slate-100">
                {t("firewall.interactiveMode")}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {t("firewall.interactiveModeHint")}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={firewall.interactiveModeEnabled}
              aria-label={t("firewall.interactiveMode")}
              data-testid="interactive-mode-toggle"
              disabled={busy || savingSettings}
              onClick={() => void handleToggleInteractiveMode()}
              className={`relative inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full border transition disabled:cursor-not-allowed disabled:opacity-50 ${
                firewall.interactiveModeEnabled
                  ? "border-sky-400/60 bg-sky-500/35"
                  : "border-[#2d3548] bg-[#171c26]"
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full transition ${
                  firewall.interactiveModeEnabled
                    ? "translate-x-5 bg-sky-300"
                    : "translate-x-0.5 bg-slate-400"
                }`}
              />
            </button>
          </div>

          {/* Exfiltration Threshold Form */}
          <form
            onSubmit={(e) => void handleSaveThreshold(e)}
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5"
          >
            <label
              htmlFor="exfiltration-threshold-input"
              className="flex items-center gap-2 text-xs font-semibold text-slate-100"
            >
              <Upload className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
              {t("firewall.exfiltrationThreshold")}
            </label>
            <div className="flex items-center gap-2">
              <div className="flex items-center rounded-md border border-[#2d3548] bg-[#12161f] px-2.5 py-1">
                <input
                  id="exfiltration-threshold-input"
                  type="number"
                  min={1}
                  max={1_000_000}
                  value={displayedThreshold}
                  onChange={(e) => setThresholdDraft(e.target.value)}
                  className="w-20 bg-transparent font-mono text-xs text-white focus:outline-none"
                />
                <span className="ml-1 font-mono text-[11px] text-slate-400">
                  {t("firewall.exfiltrationThresholdUnit")}
                </span>
              </div>
              <button
                type="submit"
                disabled={busy || savingSettings}
                className="cursor-pointer rounded-md border border-[#2d3548] bg-[#171c26] px-3 py-1 text-xs font-semibold text-slate-100 transition hover:border-sky-500/50 hover:bg-[#1c2230] hover:text-sky-200 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {savingSettings
                  ? t("firewall.savingSettings")
                  : t("firewall.saveSettings")}
              </button>
            </div>
          </form>
        </div>
      </section>

      {/* Pending Interactive Prompts Banner/List */}
      {firewall.pendingPrompts.length > 0 && (
        <section
          data-testid="firewall-pending-prompts"
          className="flex flex-col gap-3 rounded-md border border-rose-500/40 border-l-2 border-l-rose-500 bg-[#1b1218] p-4"
        >
          <div className="flex items-center gap-2.5">
            <div className="rounded-md border border-rose-500/35 bg-rose-500/15 p-1.5 text-rose-300">
              <BellRing className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-rose-100">
                {t("firewall.pendingSection.title")} (
                {firewall.pendingPrompts.length})
              </h3>
              <p className="text-xs text-rose-200/80">
                {t("firewall.pendingSection.subtitle")}
              </p>
            </div>
          </div>

          <ul className="flex flex-col gap-2">
            {firewall.pendingPrompts.map((prompt, index) => (
              <li
                key={prompt.id}
                className="flex flex-col justify-between gap-2.5 rounded-md border border-rose-500/30 bg-[#0e1117] px-3.5 py-2.5 sm:flex-row sm:items-center"
              >
                <div className="flex flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-rose-200">
                      {t(`prompt.triggers.${prompt.trigger}`)}
                    </span>
                    <span className="font-mono text-xs font-bold text-white">
                      {prompt.processName ?? t("traffic.unknownProcess")}
                    </span>
                    <span className="font-mono text-xs text-slate-300">
                      → {prompt.remoteAddress}:{prompt.remotePort}
                    </span>
                    {prompt.estimatedUploadKbps !== null && (
                      <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
                        {t("prompt.uploadRateValue", {
                          kbps: formatNumber(prompt.estimatedUploadKbps, locale),
                        })}
                      </span>
                    )}
                  </div>
                  {prompt.processPath && (
                    <span className="font-mono text-[11px] text-slate-400">
                      {prompt.processPath}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenPromptModal(index)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-500/45 bg-amber-500/15 px-2.5 py-1.5 text-xs font-semibold text-amber-100 transition hover:bg-amber-500/25"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                    {t("firewall.pendingSection.reviewButton")}
                  </button>
                  {prompt.pid !== null && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void onTerminateProcess(
                          prompt.pid!,
                          prompt.processName ?? "unknown",
                        )
                      }
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-rose-500/50 bg-rose-600/20 px-2.5 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-600/35 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Skull className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("firewall.pendingSection.killProcessButton", {
                        pid: prompt.pid,
                      })}
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Quick Add Rule Form */}
      <section className="rounded-md border border-[#222938] bg-[#12161f] p-4">
        <div className="flex items-center gap-2">
          <Plus className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-100">
            {t("firewall.addRule.title")}
          </h3>
        </div>
        <p className="mt-0.5 text-xs text-slate-400">
          {t("firewall.addRule.subtitle")}
        </p>

        <form
          onSubmit={(e) => void handleRuleSubmit(e)}
          data-testid="add-rule-form"
          className="mt-3 grid grid-cols-1 gap-2.5 md:grid-cols-12"
        >
          {/* Target Type */}
          <div className="md:col-span-2">
            <label
              htmlFor="rule-target-type"
              className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400"
            >
              {t("firewall.addRule.targetType")}
            </label>
            <select
              id="rule-target-type"
              value={targetType}
              onChange={(e) => {
                setTargetType(e.target.value as RuleTargetType);
                setFormError(null);
              }}
              className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500/60 focus:outline-none"
            >
              <option value="app">{t("firewall.targetTypes.app")}</option>
              <option value="domain">{t("firewall.targetTypes.domain")}</option>
              <option value="ip">{t("firewall.targetTypes.ip")}</option>
              <option value="port">{t("firewall.targetTypes.port")}</option>
            </select>
          </div>

          {/* Target Value */}
          <div className="md:col-span-4">
            <label
              htmlFor="rule-target-value"
              className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400"
            >
              {t("firewall.addRule.targetValue")}
            </label>
            <input
              id="rule-target-value"
              type="text"
              value={targetValue}
              onChange={(e) => {
                setTargetValue(e.target.value);
                if (formError) setFormError(null);
              }}
              placeholder={t(`firewall.addRule.placeholders.${targetType}`)}
              className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>

          {/* Action */}
          <div className="md:col-span-2">
            <label
              htmlFor="rule-action"
              className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400"
            >
              {t("firewall.addRule.action")}
            </label>
            <select
              id="rule-action"
              value={action}
              onChange={(e) => setAction(e.target.value as RuleAction)}
              className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500/60 focus:outline-none"
            >
              <option value="block">{t("firewall.actions.block")}</option>
              <option value="allow">{t("firewall.actions.allow")}</option>
              <option value="ask">{t("firewall.actions.ask")}</option>
            </select>
          </div>

          {/* Note */}
          <div className="md:col-span-2">
            <label
              htmlFor="rule-note"
              className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400"
            >
              {t("firewall.addRule.note")}
            </label>
            <input
              id="rule-note"
              type="text"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder={t("firewall.addRule.notePlaceholder")}
              className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>

          {/* Submit */}
          <div className="flex items-end md:col-span-2">
            <button
              type="submit"
              disabled={busy || submittingRule}
              data-testid="add-rule-submit"
              className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              {submittingRule
                ? t("firewall.addRule.submitting")
                : t("firewall.addRule.submitButton")}
            </button>
          </div>
        </form>

        {formError && (
          <p
            data-testid="add-rule-error"
            aria-live="polite"
            className="mt-2 text-xs font-medium text-rose-300"
          >
            {formError}
          </p>
        )}
      </section>

      {/* Active Rules Table */}
      <section className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
        <div className="flex flex-col gap-2 border-b border-[#222938] bg-[#171c26] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <ShieldBan className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-100">
                {t("firewall.rulesTable.title")} ({firewall.rules.length})
              </h3>
              {(ruleSearch.trim().length > 0 ||
                ruleTypeFilter !== "all" ||
                ruleActionFilter !== "all") && (
                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-sky-200">
                  {filteredRules.length}/{firewall.rules.length}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("firewall.rulesTable.subtitle")}
            </p>
          </div>

          {firewall.rules.length > 0 && (
            <div className="relative w-full sm:w-60">
              <Search
                className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                type="text"
                data-testid="firewall-rules-search"
                aria-label={t("firewall.rulesTable.searchLabel", {
                  defaultValue: "Search firewall rules",
                })}
                value={ruleSearch}
                onChange={(e) => setRuleSearch(e.target.value)}
                placeholder={t("firewall.rulesTable.searchPlaceholder", {
                  defaultValue: "Search target or note...",
                })}
                className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] py-1 pr-7 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
              {ruleSearch && (
                <button
                  type="button"
                  onClick={() => setRuleSearch("")}
                  aria-label={t("common.clearSearch", {
                    defaultValue: "Clear search",
                  })}
                  className="absolute top-1/2 right-2 -translate-y-1/2 cursor-pointer text-slate-400 hover:text-slate-200"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              )}
            </div>
          )}
        </div>

        {/* Rule Type & Action Filter Bar */}
        {firewall.rules.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222938] bg-[#141923] px-4 py-2">
            <div
              role="group"
              aria-label={t("firewall.rulesTable.filterByType", {
                defaultValue: "Filter rules by type",
              })}
              className="flex flex-wrap items-center gap-1"
            >
              {(["all", "app", "domain", "ip", "port"] as const).map((kind) => {
                const active = ruleTypeFilter === kind;
                return (
                  <button
                    key={kind}
                    type="button"
                    aria-pressed={active}
                    data-testid={`firewall-filter-type-${kind}`}
                    onClick={() => setRuleTypeFilter(kind)}
                    className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-semibold transition ${
                      active
                        ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                        : "border-[#222938] bg-[#0e1117] text-slate-400 hover:border-[#2d3548] hover:text-slate-200"
                    }`}
                  >
                    {kind === "all"
                      ? t("traffic.filters.all", { defaultValue: "All" })
                      : t(`firewall.targetTypes.${kind}`)}
                  </button>
                );
              })}
            </div>

            <div
              role="group"
              aria-label={t("firewall.rulesTable.filterByAction", {
                defaultValue: "Filter rules by action",
              })}
              className="flex flex-wrap items-center gap-1"
            >
              {(["all", "block", "allow", "ask"] as const).map((act) => {
                const active = ruleActionFilter === act;
                return (
                  <button
                    key={act}
                    type="button"
                    aria-pressed={active}
                    data-testid={`firewall-filter-action-${act}`}
                    onClick={() => setRuleActionFilter(act)}
                    className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-semibold transition ${
                      active
                        ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                        : "border-[#222938] bg-[#0e1117] text-slate-400 hover:border-[#2d3548] hover:text-slate-200"
                    }`}
                  >
                    {act === "all"
                      ? t("traffic.filters.all", { defaultValue: "All" })
                      : t(`firewall.actions.${act}`)}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {firewall.rules.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-400">
            {t("firewall.rulesTable.empty")}
          </div>
        ) : filteredRules.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-400">
            {t("firewall.rulesTable.noMatch", {
              defaultValue: "No firewall rules match the active filters.",
            })}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="firewall-rules-table"
              className="w-full min-w-[680px] border-collapse text-left text-xs"
            >
              <thead>
                <tr className="border-b border-[#222938] bg-[#141923] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-3.5 py-2.5">
                    {t("firewall.rulesTable.columns.type")}
                  </th>
                  <th
                    className="px-3.5 py-2.5"
                    aria-sort={
                      ruleSortKey === "target"
                        ? ruleSortDir === "asc"
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      data-testid="firewall-sort-target"
                      onClick={() => handleSortColumn("target")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase tracking-wider text-slate-400 transition hover:text-sky-300"
                    >
                      <span>{t("firewall.rulesTable.columns.target")}</span>
                      {ruleSortKey === "target" ? (
                        ruleSortDir === "asc" ? (
                          <ArrowUp className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        ) : (
                          <ArrowDown className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        )
                      ) : (
                        <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                      )}
                    </button>
                  </th>
                  <th
                    className="px-3.5 py-2.5"
                    aria-sort={
                      ruleSortKey === "action"
                        ? ruleSortDir === "asc"
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      data-testid="firewall-sort-action"
                      onClick={() => handleSortColumn("action")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase tracking-wider text-slate-400 transition hover:text-sky-300"
                    >
                      <span>{t("firewall.rulesTable.columns.action")}</span>
                      {ruleSortKey === "action" ? (
                        ruleSortDir === "asc" ? (
                          <ArrowUp className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        ) : (
                          <ArrowDown className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        )
                      ) : (
                        <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                      )}
                    </button>
                  </th>
                  <th
                    className="px-3.5 py-2.5"
                    aria-sort={
                      ruleSortKey === "status"
                        ? ruleSortDir === "asc"
                          ? "ascending"
                          : "descending"
                        : "none"
                    }
                  >
                    <button
                      type="button"
                      data-testid="firewall-sort-status"
                      onClick={() => handleSortColumn("status")}
                      className="inline-flex cursor-pointer items-center gap-1 uppercase tracking-wider text-slate-400 transition hover:text-sky-300"
                    >
                      <span>{t("firewall.rulesTable.columns.status")}</span>
                      {ruleSortKey === "status" ? (
                        ruleSortDir === "asc" ? (
                          <ArrowUp className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        ) : (
                          <ArrowDown className="h-3 w-3 text-sky-400" aria-hidden="true" />
                        )
                      ) : (
                        <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                      )}
                    </button>
                  </th>
                  <th className="px-3.5 py-2.5">
                    {t("firewall.rulesTable.columns.note")}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("firewall.rulesTable.columns.manage")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#222938]">
                {filteredRules.map((rule) => {
                  const enforcementDetail = firewall.enforcementDetails?.find(
                    (d) => d.ruleId === rule.id,
                  );
                  return (
                  <tr
                    key={rule.id}
                    className={`transition hover:bg-[#1c2230] ${
                      rule.enabled ? "" : "opacity-60"
                    }`}
                  >
                    <td className="px-3.5 py-2.5 align-middle">
                      <span
                        className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-semibold ${TARGET_TYPE_BADGES[rule.targetType]}`}
                      >
                        {t(`firewall.targetTypes.${rule.targetType}`)}
                      </span>
                    </td>
                    <td className="px-3.5 py-2.5 align-middle font-mono text-xs font-semibold text-slate-100">
                      <div className="flex flex-col gap-0.5">
                        <span>{rule.targetValue}</span>
                        {enforcementDetail && (
                          <span
                            data-testid={`rule-enforcement-${rule.id}`}
                            title={enforcementDetail.resolvedTargets.join(", ")}
                            className={`inline-flex w-fit items-center gap-1 rounded border px-1.5 py-0.5 font-sans text-[10px] font-medium ${
                              enforcementDetail.mechanism === "policy_watch"
                                ? "border-amber-500/35 bg-amber-500/10 text-amber-200"
                                : "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                            }`}
                          >
                            {t(`enrichment.mechanisms.${enforcementDetail.mechanism}`, {
                              defaultValue: enforcementDetail.mechanism,
                            })}
                            {enforcementDetail.resolvedTargets.length > 0 && (
                              <span className="font-mono text-[9px] opacity-80">
                                ({enforcementDetail.resolvedTargets.length})
                              </span>
                            )}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3.5 py-2.5 align-middle">
                      <span
                        className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-semibold ${RULE_ACTION_BADGES[rule.action]}`}
                      >
                        {t(`firewall.actions.${rule.action}`)}
                      </span>
                    </td>
                    <td className="px-3.5 py-2.5 align-middle">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={rule.enabled}
                        aria-label={t("firewall.rulesTable.toggleLabel", {
                          target: rule.targetValue,
                        })}
                        data-testid={`toggle-rule-${rule.id}`}
                        disabled={busy}
                        onClick={() => void onToggleRule(rule.id, !rule.enabled)}
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          rule.enabled
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
                            : "border-[#2d3548] bg-[#171c26] text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            rule.enabled ? "bg-emerald-400" : "bg-slate-500"
                          }`}
                          aria-hidden="true"
                        />
                        {rule.enabled
                          ? t("firewall.rulesTable.enabled")
                          : t("firewall.rulesTable.disabled")}
                      </button>
                    </td>
                    <td className="px-3.5 py-2.5 align-middle text-xs text-slate-300">
                      {rule.note ?? <span className="text-slate-500">—</span>}
                    </td>
                    <td className="px-3.5 py-2.5 text-right align-middle">
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={t("firewall.rulesTable.deleteLabel", {
                          target: rule.targetValue,
                        })}
                        data-testid={`delete-rule-${rule.id}`}
                        onClick={() => void onRemoveRule(rule.id)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-rose-500/35 bg-rose-500/10 px-2 py-1 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Side-by-Side: Process Integrity Registry + Security Event Log */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Process Integrity Registry (SHA-256) */}
        <section className="flex flex-col overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
          <div className="border-b border-[#222938] bg-[#171c26] px-4 py-3">
            <div className="flex items-center gap-2">
              <Fingerprint
                className="h-4 w-4 text-emerald-400"
                aria-hidden="true"
              />
              <h3 className="text-sm font-semibold text-slate-100">
                {t("firewall.integrity.title")} (
                {firewall.trustedProcesses.length})
              </h3>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("firewall.integrity.subtitle")}
            </p>
          </div>

          {firewall.trustedProcesses.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("firewall.integrity.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table
                data-testid="trusted-processes-table"
                className="w-full min-w-[520px] border-collapse text-left text-xs"
              >
                <thead>
                  <tr className="border-b border-[#222938] bg-[#141923] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">
                      {t("firewall.integrity.columns.process")}
                    </th>
                    <th className="px-3.5 py-2.5">
                      {t("firewall.integrity.columns.path")}
                    </th>
                    <th className="px-3.5 py-2.5">
                      {t("firewall.integrity.columns.sha256")}
                    </th>
                    <th className="px-3.5 py-2.5">
                      {t("firewall.integrity.columns.approvedAt")}
                    </th>
                    <th className="px-3.5 py-2.5 text-right">
                      {t("firewall.integrity.columns.manage")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#222938]">
                  {firewall.trustedProcesses.map((proc) => {
                    const hashKey = `sha256-${proc.processName}-${proc.executablePath}`;
                    return (
                      <tr
                        key={`${proc.processName}-${proc.executablePath}`}
                        className="transition hover:bg-[#1c2230]"
                      >
                        <td className="px-3.5 py-2.5 align-middle font-mono text-xs font-semibold text-slate-100">
                          {proc.processName}
                        </td>
                        <td className="px-3.5 py-2.5 align-middle break-all font-mono text-[11px] text-slate-300">
                          {proc.executablePath}
                        </td>
                        <td
                          className="px-3.5 py-2.5 align-middle font-mono text-[11px] text-sky-300"
                          title={proc.trustedSha256}
                        >
                          <div className="inline-flex items-center gap-1.5">
                            <span>{truncateHash(proc.trustedSha256, 14)}</span>
                            <button
                              type="button"
                              onClick={() =>
                                handleCopy(hashKey, proc.trustedSha256)
                              }
                              aria-label={t("common.copySha256", {
                                defaultValue: "Copy SHA-256",
                              })}
                              className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 font-sans text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
                            >
                              {copiedKey === hashKey ? (
                                <>
                                  <Check
                                    className="h-2.5 w-2.5 text-emerald-400"
                                    aria-hidden="true"
                                  />
                                  <span className="text-emerald-300">
                                    {t("common.copied", {
                                      defaultValue: "Copied",
                                    })}
                                  </span>
                                </>
                              ) : (
                                <Copy
                                  className="h-2.5 w-2.5"
                                  aria-hidden="true"
                                />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 align-middle font-mono text-[11px] text-slate-400">
                          {formatTimestamp(proc.approvedAtUnixMs, locale)}
                        </td>
                        <td className="px-3.5 py-2.5 text-right align-middle">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void onRemoveTrustedProcess(proc.processName)
                            }
                            className="cursor-pointer rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-semibold text-amber-200 transition hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            {t("firewall.integrity.revokeTrust")}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Security Event Log */}
        <section className="flex flex-col overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
          <div className="border-b border-[#222938] bg-[#171c26] px-4 py-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {t("firewall.events.title")} ({firewall.recentEvents.length})
                </h3>
                {(eventSearch.trim().length > 0 ||
                  eventSeverityFilter !== "all") && (
                  <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-sky-200">
                    {filteredEvents.length}/{firewall.recentEvents.length}
                  </span>
                )}
              </div>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("firewall.events.subtitle")}
            </p>
          </div>

          {firewall.recentEvents.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222938] bg-[#141923] px-4 py-2">
              <div
                role="group"
                aria-label={t("firewall.events.filterBySeverity", {
                  defaultValue: "Filter events by severity",
                })}
                className="flex flex-wrap items-center gap-1"
              >
                {(["all", "danger", "suspicious", "safe"] as const).map(
                  (sev) => {
                    const active = eventSeverityFilter === sev;
                    return (
                      <button
                        key={sev}
                        type="button"
                        aria-pressed={active}
                        data-testid={`firewall-event-severity-${sev}`}
                        onClick={() => setEventSeverityFilter(sev)}
                        className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-semibold transition ${
                          active
                            ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                            : "border-[#222938] bg-[#0e1117] text-slate-400 hover:border-[#2d3548] hover:text-slate-200"
                        }`}
                      >
                        {sev === "all"
                          ? t("traffic.filters.all", { defaultValue: "All" })
                          : t(`risk.levels.${sev}.label`)}
                      </button>
                    );
                  },
                )}
              </div>

              <div className="relative w-full sm:w-44">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3 w-3 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  data-testid="firewall-events-search"
                  aria-label={t("firewall.events.searchLabel", {
                    defaultValue: "Search security events",
                  })}
                  value={eventSearch}
                  onChange={(e) => setEventSearch(e.target.value)}
                  placeholder={t("firewall.events.searchPlaceholder", {
                    defaultValue: "Filter events...",
                  })}
                  className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] py-1 pr-6 pl-7 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
                {eventSearch && (
                  <button
                    type="button"
                    onClick={() => setEventSearch("")}
                    aria-label={t("common.clearSearch", {
                      defaultValue: "Clear search",
                    })}
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 cursor-pointer text-slate-400 hover:text-slate-200"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          )}

          {firewall.recentEvents.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("firewall.events.empty")}
            </div>
          ) : filteredEvents.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("firewall.events.noMatch", {
                defaultValue: "No security events match your filter.",
              })}
            </div>
          ) : (
            <ul
              data-testid="security-events-log"
              className="max-h-80 divide-y divide-[#222938] overflow-y-auto"
            >
              {filteredEvents.map((evt) => {
                const style = RISK_STYLES[evt.severity];
                return (
                  <li
                    key={evt.id}
                    className="flex flex-col justify-between gap-1.5 px-4 py-2.5 transition hover:bg-[#1c2230] sm:flex-row sm:items-center"
                  >
                    <div className="flex items-start gap-2">
                      <span
                        className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${style.dot}`}
                        aria-hidden="true"
                      />
                      <div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${style.chip}`}
                          >
                            {t(`firewall.events.kinds.${evt.kind}`)}
                          </span>
                          <span className="text-xs font-medium text-slate-100">
                            {evt.summary}
                          </span>
                        </div>
                        {evt.detail && (
                          <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                            {evt.detail}
                          </p>
                        )}
                      </div>
                    </div>

                    <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-500">
                      {formatTimestamp(evt.timestampUnixMs, locale)}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>

      {/* Collapsible Atomic nftables Rule Plan Preview */}
      <section className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]">
        <div className="flex flex-col gap-2.5 bg-[#171c26] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Code2 className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-100">
                {t("firewall.nftables.title")}
              </h3>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("firewall.nftables.subtitle")}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {firewall.lastSyncedAtUnixMs && (
              <span className="font-mono text-[11px] text-slate-400">
                {t("firewall.nftables.lastSynced", {
                  time: formatTimestamp(firewall.lastSyncedAtUnixMs, locale),
                })}
              </span>
            )}
            <button
              type="button"
              data-testid="copy-firewall-nftables"
              onClick={() =>
                handleCopy("firewall-nftables", firewall.nftablesPreview)
              }
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#0e1117] px-2.5 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-sky-200"
            >
              {copiedKey === "firewall-nftables" ? (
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
              aria-expanded={showNftables}
              data-testid="toggle-nftables-preview"
              onClick={() => setShowNftables((prev) => !prev)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#2d3548] bg-[#0e1117] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-sky-500/40 hover:bg-[#1c2230] hover:text-sky-200"
            >
              {showNftables ? (
                <>
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                  {t("firewall.nftables.hidePlan")}
                </>
              ) : (
                <>
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  {t("firewall.nftables.showPlan")}
                </>
              )}
            </button>
          </div>
        </div>

        {showNftables && (
          <div className="border-t border-[#222938] bg-[#0e1117] p-3.5">
            <pre
              data-testid="nftables-preview-code"
              className="max-h-72 overflow-auto rounded-md border border-[#222938] bg-[#0a0d12] p-3 font-mono text-xs leading-relaxed text-sky-200"
            >
              <code>{firewall.nftablesPreview}</code>
            </pre>
          </div>
        )}
      </section>
    </div>
  );
});
