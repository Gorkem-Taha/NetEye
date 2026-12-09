import { memo, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Radio, Shield, Wifi } from "lucide-react";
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
  if (percent >= 70) return "bg-emerald-500";
  if (percent >= 40) return "bg-amber-500";
  return "bg-rose-500";
}

export const WifiCard = memo(function WifiCard({
  wifi,
  showEmpty = false,
  compact = false,
}: WifiCardProps) {
  const { t } = useTranslation();
  const [copiedBssid, setCopiedBssid] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyBssid = (bssid: string) => {
    void navigator.clipboard?.writeText(bssid);
    setCopiedBssid(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedBssid(false);
    }, 1500);
  };

  if (!wifi) {
    if (!showEmpty) {
      return null;
    }
    return (
      <section
        aria-label={t("wifi.title")}
        className="rounded-md border border-[#222938] bg-[#12161f] p-4"
      >
        <div className="flex items-center gap-2.5">
          <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
            <Wifi className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {t("wifi.title")}
            </h2>
            <p className="text-xs text-slate-400">{t("wifi.subtitle")}</p>
          </div>
        </div>
        <p className="mt-3 rounded-md border border-[#222938] bg-[#0e1117] px-3.5 py-2.5 text-xs text-slate-400">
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
      className="flex flex-col justify-between rounded-md border border-[#222938] bg-[#12161f] p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2.5">
        <div className="flex items-center gap-2.5">
          <div className="rounded-md border border-[#222938] bg-[#171c26] p-2 text-sky-400">
            <Wifi className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-slate-100">
                {t("wifi.title")}
              </h2>
              <span className="rounded border border-[#222938] bg-[#0e1117] px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                {wifi.interface}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">{t("wifi.subtitle")}</p>
          </div>
        </div>

        <span
          data-testid="wifi-security-badge"
          data-risk={wifi.securityRisk}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold ${securityStyle.chip}`}
        >
          <RiskIcon level={wifi.securityRisk} className="h-3.5 w-3.5" />
          <span>{wifi.security}</span>
        </span>
      </div>

      <div
        className={`mt-3 grid gap-2.5 ${
          compact ? "grid-cols-2" : "grid-cols-2 sm:grid-cols-4"
        }`}
      >
        <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            {t("wifi.ssid")}
          </span>
          <p className="mt-1 truncate text-xs font-semibold text-slate-100">
            {wifi.ssid ?? t("wifi.hiddenSsid")}
          </p>
        </div>

        <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
          <div className="flex items-center justify-between gap-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {t("wifi.bssid")}
            </span>
            {wifi.bssid && (
              <button
                type="button"
                data-testid="copy-wifi-bssid"
                onClick={() => handleCopyBssid(wifi.bssid!)}
                aria-label={t("common.copyBssid", {
                  defaultValue: "Copy BSSID",
                })}
                className="inline-flex cursor-pointer items-center gap-1 rounded border border-[#2d3548] bg-[#171c26] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/45 hover:text-sky-200"
              >
                {copiedBssid ? (
                  <>
                    <Check
                      className="h-2.5 w-2.5 text-emerald-400"
                      aria-hidden="true"
                    />
                    <span className="text-emerald-300">
                      {t("common.copied", { defaultValue: "Copied" })}
                    </span>
                  </>
                ) : (
                  <Copy className="h-2.5 w-2.5" aria-hidden="true" />
                )}
              </button>
            )}
          </div>
          <p className="mt-1 truncate font-mono text-xs text-slate-200">
            {wifi.bssid ?? "—"}
          </p>
        </div>

        <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
          <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            <Radio className="h-3 w-3 text-sky-400" aria-hidden="true" />
            {t("wifi.channelFreq")}
          </span>
          <p className="mt-1 font-mono text-xs text-sky-300">
            {channelFreqText}
          </p>
        </div>

        <div className="rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
          <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            <Shield className="h-3 w-3 text-slate-400" aria-hidden="true" />
            {t("wifi.security")}
          </span>
          <p className="mt-1 text-xs font-semibold text-slate-200">
            {t(`risk.levels.${wifi.securityRisk}.label`)} ·{" "}
            {t(`risk.levels.${wifi.securityRisk}.color`)}
          </p>
        </div>
      </div>

      {/* Signal Strength Bar */}
      <div className="mt-3 rounded-md border border-[#222938] bg-[#0e1117] p-2.5">
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-slate-300">{t("wifi.signal")}</span>
          <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-slate-200">
            {wifi.signalDbm !== null && <span>{wifi.signalDbm} dBm</span>}
            {wifi.linkQualityPercent !== null && (
              <span className="text-sky-300">
                {t("wifi.linkQuality")}: {wifi.linkQualityPercent}%
              </span>
            )}
          </div>
        </div>
        <div
          className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1c2230]"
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
});
