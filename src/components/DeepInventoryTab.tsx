import { memo, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Network,
  Route,
  Router,
  Search,
  X,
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

export const DeepInventoryTab = memo(function DeepInventoryTab({
  inventory,
  locale,
}: DeepInventoryTabProps) {
  const { t } = useTranslation();
  const [routeQuery, setRouteQuery] = useState("");
  const [arpQuery, setArpQuery] = useState("");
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

  const interfaces = inventory?.interfaces ?? [];
  const routes = useMemo(() => inventory?.routes ?? [], [inventory?.routes]);
  const arpNeighbors = useMemo(
    () => inventory?.arpNeighbors ?? [],
    [inventory?.arpNeighbors],
  );
  const wifi = inventory?.wifi ?? null;
  const arpSpoofSuspected = inventory?.arpSpoofSuspected ?? false;

  const filteredRoutes = useMemo(() => {
    const q = routeQuery.trim().toLowerCase();
    if (!q) return routes;
    return routes.filter(
      (r) =>
        r.destination.toLowerCase().includes(q) ||
        r.gateway.toLowerCase().includes(q) ||
        r.netmask.toLowerCase().includes(q) ||
        r.interface.toLowerCase().includes(q),
    );
  }, [routes, routeQuery]);

  const filteredArpNeighbors = useMemo(() => {
    const q = arpQuery.trim().toLowerCase();
    if (!q) return arpNeighbors;
    return arpNeighbors.filter(
      (n) =>
        n.ipAddress.toLowerCase().includes(q) ||
        n.macAddress.toLowerCase().includes(q) ||
        n.interface.toLowerCase().includes(q) ||
        n.state.toLowerCase().includes(q),
    );
  }, [arpNeighbors, arpQuery]);

  return (
    <div className="flex flex-col gap-4">
      {/* ARP Spoof Alert Banner */}
      {arpSpoofSuspected && (
        <section
          role="alert"
          data-testid="arp-spoof-banner"
          className="flex items-start gap-3 rounded-md border border-rose-500/40 border-l-2 border-l-rose-500 bg-[#1b1218] p-3.5"
        >
          <div className="mt-0.5 rounded-md border border-rose-500/35 bg-rose-500/15 p-1.5 text-rose-300">
            <AlertOctagon className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-rose-200">
              {t("inventory.arpSpoofTitle")}
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-rose-200/85">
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
        className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
      >
        <div className="border-b border-[#222938] bg-[#171c26] px-4 py-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h2
              id="extended-interfaces-heading"
              className="text-sm font-semibold text-slate-100"
            >
              {t("inventory.interfacesTitle")}
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            {t("inventory.interfacesSubtitle")}
          </p>
        </div>

        {interfaces.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-400">
            {t("inventory.emptyInterfaces")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table
              data-testid="extended-interfaces-table"
              className="w-full min-w-[880px] border-collapse text-left text-xs"
            >
              <thead>
                <tr className="border-b border-[#222938] bg-[#141923] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-3.5 py-2.5">{t("inventory.columns.interface")}</th>
                  <th className="px-3.5 py-2.5">{t("inventory.columns.type")}</th>
                  <th className="px-3.5 py-2.5">{t("inventory.columns.status")}</th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("inventory.columns.linkSpeed")}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("inventory.columns.mtu")}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("inventory.columns.bytes")}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("inventory.columns.packets")}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {t("inventory.columns.errorsDropped")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#222938]">
                {interfaces.map((iface) => {
                  const totalErrors = iface.rxErrors + iface.txErrors;
                  const totalDropped = iface.rxDropped + iface.txDropped;
                  return (
                    <tr
                      key={iface.name}
                      className="transition hover:bg-[#1c2230]"
                    >
                      <td className="px-3.5 py-2.5 align-top">
                        <div className="flex flex-col gap-0.5">
                          <span className="font-mono text-xs font-semibold text-slate-100">
                            {iface.name}
                          </span>
                          {iface.macAddress && (
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-[11px] text-slate-400">
                                {iface.macAddress}
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  handleCopy(
                                    `iface-mac-${iface.name}`,
                                    iface.macAddress!,
                                  )
                                }
                                aria-label={t("common.copyMac", {
                                  defaultValue: "Copy MAC address",
                                })}
                                className="inline-flex cursor-pointer items-center rounded p-0.5 text-slate-500 transition hover:bg-[#171c26] hover:text-sky-300"
                              >
                                {copiedKey === `iface-mac-${iface.name}` ? (
                                  <Check
                                    className="h-3 w-3 text-emerald-400"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <Copy
                                    className="h-3 w-3"
                                    aria-hidden="true"
                                  />
                                )}
                              </button>
                            </div>
                          )}
                        </div>
                      </td>

                      <td className="px-3.5 py-2.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium ${getInterfaceKindStyle(iface.kind)}`}
                        >
                          <InterfaceKindIcon
                            kind={iface.kind}
                            className="h-3 w-3"
                          />
                          {t(`interfaces.kinds.${iface.kind}`)}
                        </span>
                      </td>

                      <td className="px-3.5 py-2.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                            iface.isUp
                              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                              : "border-[#2d3548] bg-[#171c26] text-slate-400"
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

                      <td className="px-3.5 py-2.5 text-right align-top font-mono text-xs tabular-nums text-sky-300">
                        {iface.speedMbps !== null ? (
                          t("inventory.speedUnit", {
                            speed: formatNumber(iface.speedMbps, locale),
                          })
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-3.5 py-2.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                        {iface.mtu !== null ? (
                          iface.mtu
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>

                      <td className="px-3.5 py-2.5 text-right align-top font-mono text-xs tabular-nums">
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

                      <td className="px-3.5 py-2.5 text-right align-top font-mono text-xs tabular-nums text-slate-300">
                        <div className="inline-flex flex-col items-end gap-0.5">
                          <span>{formatNumber(iface.rxPackets, locale)}</span>
                          <span className="text-slate-400">
                            {formatNumber(iface.txPackets, locale)}
                          </span>
                        </div>
                      </td>

                      <td className="px-3.5 py-2.5 text-right align-top font-mono text-xs tabular-nums">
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
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Routing Table */}
        <section
          aria-labelledby="routes-heading"
          className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
        >
          <div className="flex flex-col gap-2.5 border-b border-[#222938] bg-[#171c26] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex items-center gap-2">
                <Route className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <h2
                  id="routes-heading"
                  className="text-sm font-semibold text-slate-100"
                >
                  {t("inventory.routesTitle")}
                </h2>
                <span className="rounded border border-[#222938] bg-[#0e1117] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-slate-300">
                  {filteredRoutes.length}/{routes.length}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("inventory.routesSubtitle")}
              </p>
            </div>

            {routes.length > 0 && (
              <div className="relative w-full sm:w-52">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  data-testid="routes-search-input"
                  aria-label={t("inventory.searchRoutes", {
                    defaultValue: "Filter routes",
                  })}
                  value={routeQuery}
                  onChange={(e) => setRouteQuery(e.target.value)}
                  placeholder={t("inventory.searchRoutesPlaceholder", {
                    defaultValue: "Filter routes...",
                  })}
                  className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] py-1 pr-7 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
                {routeQuery && (
                  <button
                    type="button"
                    onClick={() => setRouteQuery("")}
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

          {routes.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("inventory.emptyRoutes")}
            </div>
          ) : filteredRoutes.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("inventory.noMatchingRoutes", {
                defaultValue: "No routes match your filter.",
              })}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table
                data-testid="routing-table"
                className="w-full min-w-[520px] border-collapse text-left text-xs"
              >
                <thead>
                  <tr className="border-b border-[#222938] bg-[#141923] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">
                      {t("inventory.columns.destination")}
                    </th>
                    <th className="px-3.5 py-2.5">{t("inventory.columns.gateway")}</th>
                    <th className="px-3.5 py-2.5">{t("inventory.columns.netmask")}</th>
                    <th className="px-3.5 py-2.5">
                      {t("inventory.columns.interface")}
                    </th>
                    <th className="px-3.5 py-2.5 text-right">
                      {t("inventory.columns.metric")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#222938] font-mono">
                  {filteredRoutes.map((route, idx) => (
                    <tr
                      key={`${route.interface}-${route.destination}-${route.gateway}-${idx}`}
                      className="transition hover:bg-[#1c2230]"
                    >
                      <td className="px-3.5 py-2.5 text-slate-100">
                        <div className="flex items-center gap-1.5">
                          <span>{route.destination}</span>
                          {route.isDefault && (
                            <span className="rounded border border-sky-500/35 bg-sky-500/15 px-1.5 py-0.5 font-sans text-[10px] font-semibold uppercase text-sky-300">
                              {t("inventory.defaultRouteBadge")}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-200">
                        {route.gateway}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-400">
                        {route.netmask}
                      </td>
                      <td className="px-3.5 py-2.5 text-sky-300">
                        {route.interface}
                      </td>
                      <td className="px-3.5 py-2.5 text-right tabular-nums text-slate-300">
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
          className="overflow-hidden rounded-md border border-[#222938] bg-[#12161f]"
        >
          <div className="flex flex-col gap-2.5 border-b border-[#222938] bg-[#171c26] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex items-center gap-2">
                <Network className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <h2 id="arp-heading" className="text-sm font-semibold text-slate-100">
                  {t("inventory.arpTitle")}
                </h2>
                <span className="rounded border border-[#222938] bg-[#0e1117] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-slate-300">
                  {filteredArpNeighbors.length}/{arpNeighbors.length}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                {t("inventory.arpSubtitle")}
              </p>
            </div>

            {arpNeighbors.length > 0 && (
              <div className="relative w-full sm:w-52">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  data-testid="arp-search-input"
                  aria-label={t("inventory.searchArp", {
                    defaultValue: "Filter ARP neighbors",
                  })}
                  value={arpQuery}
                  onChange={(e) => setArpQuery(e.target.value)}
                  placeholder={t("inventory.searchArpPlaceholder", {
                    defaultValue: "Filter IP, MAC, state...",
                  })}
                  className="w-full rounded-md border border-[#2d3548] bg-[#0e1117] py-1 pr-7 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
                {arpQuery && (
                  <button
                    type="button"
                    onClick={() => setArpQuery("")}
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

          {arpNeighbors.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("inventory.emptyArp")}
            </div>
          ) : filteredArpNeighbors.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-400">
              {t("inventory.noMatchingArp", {
                defaultValue: "No ARP neighbors match your filter.",
              })}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table
                data-testid="arp-table"
                className="w-full min-w-[520px] border-collapse text-left text-xs"
              >
                <thead>
                  <tr className="border-b border-[#222938] bg-[#141923] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">
                      {t("inventory.columns.ipAddress")}
                    </th>
                    <th className="px-3.5 py-2.5">
                      {t("inventory.columns.macAddress")}
                    </th>
                    <th className="px-3.5 py-2.5">
                      {t("inventory.columns.interface")}
                    </th>
                    <th className="px-3.5 py-2.5">{t("inventory.columns.state")}</th>
                    <th className="px-3.5 py-2.5">{t("inventory.columns.flags")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#222938]">
                  {filteredArpNeighbors.map((neighbor) => {
                    const rowKey = `${neighbor.interface}-${neighbor.ipAddress}-${neighbor.macAddress}`;
                    return (
                      <tr
                        key={rowKey}
                        className={`transition ${
                          neighbor.duplicateMacWarning
                            ? "border-l-2 border-l-rose-500 bg-[#1b1218] hover:bg-[#241620]"
                            : "hover:bg-[#1c2230]"
                        }`}
                      >
                        <td className="px-3.5 py-2.5 font-mono font-semibold text-slate-100">
                          <div className="inline-flex items-center gap-1.5">
                            <span>{neighbor.ipAddress}</span>
                            <button
                              type="button"
                              onClick={() =>
                                handleCopy(
                                  `arp-ip-${rowKey}`,
                                  neighbor.ipAddress,
                                )
                              }
                              aria-label={t("common.copyIp", {
                                defaultValue: "Copy IP address",
                              })}
                              className="inline-flex cursor-pointer items-center rounded p-0.5 text-slate-500 transition hover:bg-[#171c26] hover:text-sky-300"
                            >
                              {copiedKey === `arp-ip-${rowKey}` ? (
                                <Check
                                  className="h-3 w-3 text-emerald-400"
                                  aria-hidden="true"
                                />
                              ) : (
                                <Copy className="h-3 w-3" aria-hidden="true" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-300">
                          <div className="inline-flex items-center gap-1.5">
                            <span>{neighbor.macAddress}</span>
                            <button
                              type="button"
                              onClick={() =>
                                handleCopy(
                                  `arp-mac-${rowKey}`,
                                  neighbor.macAddress,
                                )
                              }
                              aria-label={t("common.copyMac", {
                                defaultValue: "Copy MAC address",
                              })}
                              className="inline-flex cursor-pointer items-center rounded p-0.5 text-slate-500 transition hover:bg-[#171c26] hover:text-sky-300"
                            >
                              {copiedKey === `arp-mac-${rowKey}` ? (
                                <Check
                                  className="h-3 w-3 text-emerald-400"
                                  aria-hidden="true"
                                />
                              ) : (
                                <Copy className="h-3 w-3" aria-hidden="true" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-sky-300">
                          {neighbor.interface}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-300">
                          {neighbor.state}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {neighbor.isGateway && (
                              <span className="inline-flex items-center gap-1 rounded border border-sky-500/35 bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-sky-200">
                                <Router className="h-3 w-3" aria-hidden="true" />
                                {t("inventory.gatewayBadge")}
                              </span>
                            )}
                            {neighbor.duplicateMacWarning && (
                              <span className="inline-flex items-center gap-1 rounded border border-rose-500/45 bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-200">
                                <AlertTriangle
                                  className="h-3 w-3"
                                  aria-hidden="true"
                                />
                                {t("inventory.duplicateMacBadge")}
                              </span>
                            )}
                            {!neighbor.isGateway &&
                              !neighbor.duplicateMacWarning && (
                                <span className="text-[11px] text-slate-500">
                                  {t("inventory.normalPeer")}
                                </span>
                              )}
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
      </div>
    </div>
  );
});
