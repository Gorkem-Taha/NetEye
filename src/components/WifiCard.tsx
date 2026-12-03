import { useTranslation } from "react-i18next";
import { Radio, Shield, Wifi } from "lucide-react";
import type { WifiDetails } from "../types/network";
import { RISK_STYLES } from "../utils/risk";
import { RiskIcon } from "./RiskIcons";

interface WifiCardProps {
  wifi: WifiDetails | null;
  showEmpty?: boolean;
  compact?: boolean;
}

function getSignalPercent(wifi: WifiDetails): number {
  if (wifi.linkQualityPercent !== null) {
    return Math.max(0, Math.min(100, Math.round(wifi.linkQualityPercent)));
  }
  if (wifi.signalDbm !== null) {
    // Map -90 dBm (0%) .. -40 dBm (100%)
    const normalized = ((wifi.signalDbm + 90) / 50) * 100;
    return Math.max(0, Math.min(100, Math.round(normalized)));
  }
  return 0;
}

function getSignalBarColor(percent: number): string {
  if (percent >= 70) return "bg-emerald-400";
  if (percent >= 40) return "bg-amber-400";
  return "bg-rose-400";
}

export function WifiCard({
  wifi,
  showEmpty = false,
  compact = false,
}: WifiCardProps) {
  const { t } = useTranslation();

  if (!wifi) {
    if (!showEmpty) {
      return null;
    }
    return (
      <section
        aria-label={t("wifi.title")}
        className="rounded-2xl border border-slate-800/80 bg-slate-900/75 p-5"
      >
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-sky-500/20 bg-sky-500/10 p-2 text-sky-400">
            <Wifi className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white sm:text-base">
              {t("wifi.title")}
            </h2>
            <p className="text-xs text-slate-400">{t("wifi.subtitle")}</p>
          </div>
        </div>
        <p className="mt-4 rounded-xl border border-slate-800 bg-slate-950/50 px-4 py-3 text-xs text-slate-400">
          {t("wifi.noWifi")}
        </p>
      </section>
    );
  }

  const securityStyle = RISK_STYLES[wifi.securityRisk];
  const signalPercent = getSignalPercent(wifi);
  const channelFreqText =
    wifi.channel !== null && wifi.frequencyMhz !== null
      ? t("wifi.channelValue", {
          channel: wifi.channel,
          freq: wifi.frequencyMhz,
        })
      : wifi.frequencyMhz !== null
        ? t("wifi.freqOnly", { freq: wifi.frequencyMhz })
        : wifi.channel !== null
          ? t("wifi.channelOnly", { channel: wifi.channel })
          : "—";

  return (
    <section
      aria-label={t("wifi.title")}
      data-testid="wifi-card"
      className="flex flex-col justify-between rounded-2xl border border-slate-800/80 bg-slate-900/75 p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg border border-sky-500/25 bg-sky-500/10 p-2 text-sky-400">
            <Wifi className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-white sm:text-base">
                {t("wifi.title")}
              </h2>
              <span className="rounded-md border border-slate-700 bg-slate-950/70 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                {wifi.interface}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">{t("wifi.subtitle")}</p>
          </div>
        </div>

        <span
          data-testid="wifi-security-badge"
          data-risk={wifi.securityRisk}
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${securityStyle.chip}`}
        >
          <RiskIcon level={wifi.securityRisk} className="h-3.5 w-3.5" />
          <span>{wifi.security}</span>
        </span>
      </div>

      <div
        className={`mt-4 grid gap-3 ${
          compact ? "grid-cols-2" : "grid-cols-2 sm:grid-cols-4"
        }`}
      >
        <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("wifi.ssid")}
          </span>
          <p className="mt-1 truncate font-semibold text-white">
            {wifi.ssid ?? t("wifi.hiddenSsid")}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {t("wifi.bssid")}
          </span>
          <p className="mt-1 truncate font-mono text-xs text-slate-200">
            {wifi.bssid ?? "—"}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
          <span className="inline-flex items-center gap-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
            <Radio className="h-3 w-3 text-cyan-400" aria-hidden="true" />
            {t("wifi.channelFreq")}
          </span>
          <p className="mt-1 font-mono text-xs text-cyan-200">
            {channelFreqText}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
          <span className="inline-flex items-center gap-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
            <Shield className="h-3 w-3 text-slate-400" aria-hidden="true" />
            {t("wifi.security")}
          </span>
          <p className="mt-1 text-xs font-semibold text-slate-100">
            {t(`risk.levels.${wifi.securityRisk}.label`)} ·{" "}
            {t(`risk.levels.${wifi.securityRisk}.color`)}
          </p>
        </div>
      </div>

      {/* Signal Strength Bar */}
      <div className="mt-4 rounded-xl border border-slate-800/80 bg-slate-950/50 p-3">
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-slate-300">{t("wifi.signal")}</span>
          <div className="flex items-center gap-3 font-mono tabular-nums text-slate-200">
            {wifi.signalDbm !== null && <span>{wifi.signalDbm} dBm</span>}
            {wifi.linkQualityPercent !== null && (
              <span className="text-cyan-300">
                {t("wifi.linkQuality")}: {wifi.linkQualityPercent}%
              </span>
            )}
          </div>
        </div>
        <div
          className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800"
          role="progressbar"
          aria-valuenow={signalPercent}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t("wifi.signal")}
        >
          <div
            className={`h-full rounded-full transition-all ${getSignalBarColor(signalPercent)}`}
            style={{ width: `${signalPercent}%` }}
          />
        </div>
      </div>
    </section>
  );
}
