import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Network,
  Route,
  Router,
} from "lucide-react";
import type { DeepNetworkInventory } from "../types/network";
import { formatBytes, formatNumber } from "../utils/format";
import { getInterfaceKindStyle } from "../utils/risk";
import { InterfaceKindIcon } from "./RiskIcons";
import { WifiCard } from "./WifiCard";

interface DeepInventoryTabProps {
  inventory: DeepNetworkInventory | null;
  locale: string;
}

export function DeepInventoryTab({ inventory, locale }: DeepInventoryTabProps) {
  const { t } = useTranslation();

  const interfaces = inventory?.interfaces ?? [];
  const routes = inventory?.routes ?? [];
  const arpNeighbors = inventory?.arpNeighbors ?? [];
  const wifi = inventory?.wifi ?? null;
  const arpSpoofSuspected = inventory?.arpSpoofSuspected ?? false;

  return (
    <div className="flex flex-col gap-6">
      {/* ARP Spoof Alert Banner */}
      {arpSpoofSuspected && (
        <section
          role="alert"
          data-testid="arp-spoof-banner"
          className="flex items-start gap-3 rounded-2xl border border-rose-500/45 bg-rose-950/40 p-4 sm:p-5"
        >
          <div className="mt-0.5 rounded-lg border border-rose-500/35 bg-rose-500/15 p-2 text-rose-300">
            <AlertOctagon className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-rose-200 sm:text-base">
              {t("inventory.arpSpoofTitle")}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-rose-200/85">
              {t("inventory.arpSpoofDescription")}
            </p>
          </div>
        </section>
      )}

      {/* Wi-Fi Radio & Security Detail Panel */}
      <WifiCard wifi={wifi} showEmpty />

      {/* Extended Interface Stats Table */}
      <section
        aria-labelledby="extended-interfaces-heading"
        className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
      >
        <div className="border-b border-slate-800/80 p-4 sm:px-5">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2
              id="extended-interfaces-heading"
              className="text-base font-semibold text-white"
            >
              {t("inventory.interfacesTitle")}
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            {t("inventory.interfacesSubtitle")}
          </p>
        </div>

        {interfaces.length === 0 ? (
          <div className="px-5 py-10 text-center text-sm text-slate-400">
            {t("inventory.emptyInterfaces")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="extended-interfaces-table"
              className="w-full min-w-[920px] border-collapse text-left text-sm"
            >
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-950/60 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">{t("inventory.columns.interface")}</th>
                  <th className="px-4 py-3">{t("inventory.columns.type")}</th>
                  <th className="px-4 py-3">{t("inventory.columns.status")}</th>
                  <th className="px-4 py-3 text-right">
                    {t("inventory.columns.linkSpeed")}
                  </th>
                  <th className="px-4 py-3 text-right">
                    {t("inventory.columns.mtu")}
                  </th>
                  <th className="px-4 py-3 text-right">
                    {t("inventory.columns.bytes")}
                  </th>
                  <th className="px-4 py-3 text-right">
                    {t("inventory.columns.packets")}
                  </th>
                  <th className="px-4 py-3 text-right">
                    {t("inventory.columns.errorsDropped")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {interfaces.map((iface) => {
                  const totalErrors = iface.rxErrors + iface.txErrors;
                  const totalDropped = iface.rxDropped + iface.txDropped;
                  return (
                    <tr
                      key={iface.name}
                      className="transition hover:bg-slate-800/35"
                    >
                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-col gap-0.5">
                          <span className="font-mono font-semibold text-white">
                            {iface.name}
                          </span>
                          {iface.macAddress && (
                            <span className="font-mono text-[11px] text-slate-400">
                              {iface.macAddress}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${getInterfaceKindStyle(iface.kind)}`}
                        >
                          <InterfaceKindIcon
                            kind={iface.kind}
                            className="h-3.5 w-3.5"
                          />
                          {t(`interfaces.kinds.${iface.kind}`)}
                        </span>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                            iface.isUp
                              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                              : "border-slate-700 bg-slate-800/80 text-slate-400"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              iface.isUp ? "bg-emerald-400" : "bg-slate-500"
                            }`}
                            aria-hidden="true"
                          />
                          {iface.isUp ? t("status.up") : t("status.down")}
                        </span>
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums text-cyan-200">
                        {iface.speedMbps !== null ? (
                          t("inventory.speedUnit", {
                            speed: formatNumber(iface.speedMbps, locale),
                          })
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                        {iface.mtu !== null ? (
                          iface.mtu
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ArrowDownLeft
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            {formatBytes(iface.rxBytes)}
                          </span>
                          <span className="inline-flex items-center gap-1 text-sky-300">
                            <ArrowUpRight
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            {formatBytes(iface.txBytes)}
                          </span>
                        </div>
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span>{formatNumber(iface.rxPackets, locale)}</span>
                          <span className="text-slate-400">
                            {formatNumber(iface.txPackets, locale)}
                          </span>
                        </div>
                      </td>

                      <td className="px-4 py-3.5 text-right align-top font-mono text-xs tabular-nums">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span
                            className={
                              totalErrors > 0 ? "text-rose-300" : "text-slate-400"
                            }
                          >
                            {t("inventory.errorsLabel")}:{" "}
                            {formatNumber(totalErrors, locale)}
                          </span>
                          <span
                            className={
                              totalDropped > 0
                                ? "text-amber-300"
                                : "text-slate-500"
                            }
                          >
                            {t("inventory.droppedLabel")}:{" "}
                            {formatNumber(totalDropped, locale)}
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Routing Table + ARP Neighbor Table */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Routing Table */}
        <section
          aria-labelledby="routes-heading"
          className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
        >
          <div className="border-b border-slate-800/80 p-4 sm:px-5">
            <div className="flex items-center gap-2">
              <Route className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2
                id="routes-heading"
                className="text-base font-semibold text-white"
              >
                {t("inventory.routesTitle")}
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("inventory.routesSubtitle")}
            </p>
          </div>

          {routes.length === 0 ? (
            <div className="px-5 py-10 text-center text-sm text-slate-400">
              {t("inventory.emptyRoutes")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table
                data-testid="routing-table"
                className="w-full min-w-[540px] border-collapse text-left text-xs"
              >
                <thead>
                  <tr className="border-b border-slate-800/80 bg-slate-950/60 font-semibold uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-3">
                      {t("inventory.columns.destination")}
                    </th>
                    <th className="px-4 py-3">{t("inventory.columns.gateway")}</th>
                    <th className="px-4 py-3">{t("inventory.columns.netmask")}</th>
                    <th className="px-4 py-3">
                      {t("inventory.columns.interface")}
                    </th>
                    <th className="px-4 py-3 text-right">
                      {t("inventory.columns.metric")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {routes.map((route, idx) => (
                    <tr
                      key={`${route.interface}-${route.destination}-${route.gateway}-${idx}`}
                      className="transition hover:bg-slate-800/35"
                    >
                      <td className="px-4 py-3 text-white">
                        <div className="flex items-center gap-1.5">
                          <span>{route.destination}</span>
                          {route.isDefault && (
                            <span className="rounded-full border border-cyan-500/35 bg-cyan-500/15 px-2 py-0.5 font-sans text-[10px] font-semibold uppercase text-cyan-300">
                              {t("inventory.defaultRouteBadge")}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-200">
                        {route.gateway}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        {route.netmask}
                      </td>
                      <td className="px-4 py-3 text-cyan-200">
                        {route.interface}
                      </td>
                      <td className="px-4 py-3 text-right tabular-nums text-slate-300">
                        {route.metric}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* ARP Neighbor Table */}
        <section
          aria-labelledby="arp-heading"
          className="overflow-hidden rounded-2xl border border-slate-800/80 bg-slate-900/75"
        >
          <div className="border-b border-slate-800/80 p-4 sm:px-5">
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h2 id="arp-heading" className="text-base font-semibold text-white">
                {t("inventory.arpTitle")}
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t("inventory.arpSubtitle")}
            </p>
          </div>

          {arpNeighbors.length === 0 ? (
            <div className="px-5 py-10 text-center text-sm text-slate-400">
              {t("inventory.emptyArp")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table
                data-testid="arp-table"
                className="w-full min-w-[540px] border-collapse text-left text-xs"
              >
                <thead>
                  <tr className="border-b border-slate-800/80 bg-slate-950/60 font-semibold uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-3">
                      {t("inventory.columns.ipAddress")}
                    </th>
                    <th className="px-4 py-3">
                      {t("inventory.columns.macAddress")}
                    </th>
                    <th className="px-4 py-3">
                      {t("inventory.columns.interface")}
                    </th>
                    <th className="px-4 py-3">{t("inventory.columns.state")}</th>
                    <th className="px-4 py-3">{t("inventory.columns.flags")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {arpNeighbors.map((neighbor) => (
                    <tr
                      key={`${neighbor.interface}-${neighbor.ipAddress}-${neighbor.macAddress}`}
                      className={`transition ${
                        neighbor.duplicateMacWarning
                          ? "border-l-2 border-l-rose-500 bg-rose-950/25 hover:bg-rose-950/35"
                          : "hover:bg-slate-800/35"
                      }`}
                    >
                      <td className="px-4 py-3 font-mono font-semibold text-white">
                        {neighbor.ipAddress}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {neighbor.macAddress}
                      </td>
                      <td className="px-4 py-3 font-mono text-cyan-200">
                        {neighbor.interface}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {neighbor.state}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {neighbor.isGateway && (
                            <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/35 bg-sky-500/15 px-2 py-0.5 text-[10px] font-semibold text-sky-200">
                              <Router className="h-3 w-3" aria-hidden="true" />
                              {t("inventory.gatewayBadge")}
                            </span>
                          )}
                          {neighbor.duplicateMacWarning && (
                            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                              <AlertTriangle
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              {t("inventory.duplicateMacBadge")}
                            </span>
                          )}
                          {!neighbor.isGateway && !neighbor.duplicateMacWarning && (
                            <span className="text-[11px] text-slate-500">
                              {t("inventory.normalPeer")}
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
