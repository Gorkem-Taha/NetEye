/**
 * NetEye Browser Shield — MV3 Background Service Worker / Script
 *
 * Manages:
 * - WebRTC IP leak policy (`disable_non_proxied_udp` / `default`)
 * - Static & dynamic declarativeNetRequest rules (`tracking_params` + site exemptions)
 * - Local telemetry counters in `storage.local`
 * - Native Messaging coordination with NetEye desktop daemon (`com.owog.neteye.companion`)
 * - Popup & content-script message routing
 */

import { cleanTrackingUrl, isDomainExempt, normalizeDomain } from "./url_cleaner.js";
import { NativeBridge } from "./native_bridge.js";

const api = globalThis.browser ?? globalThis.chrome;

export const RULESET_ID = "tracking_params";
const EXEMPT_DYNAMIC_RULE_ID = 10001;
const SYNC_INTERVAL_MS = 30_000;

export const DEFAULT_SETTINGS = Object.freeze({
  webrtcLeakBlock: true,
  fingerprintHardening: true,
  trackingParamStripping: true,
  gpcEnabled: true,
  language: detectDefaultLanguage(),
  exemptDomains: [],
});

export const DEFAULT_TELEMETRY = Object.freeze({
  trackingParamsStripped: 0,
  fingerprintsMitigated: 0,
  webrtcLeaksBlocked: 0,
  mitigatedBySurface: {
    canvas: 0,
    webgl: 0,
    audio: 0,
    navigator: 0,
  },
  lastUpdatedAt: null,
});

function detectDefaultLanguage() {
  try {
    const lang = (globalThis.navigator?.language || "en").toLowerCase();
    return lang.startsWith("tr") ? "tr" : "en";
  } catch {
    return "en";
  }
}

function generateSessionSeed() {
  try {
    const bytes = new Uint32Array(2);
    globalThis.crypto.getRandomValues(bytes);
    return `${bytes[0].toString(16)}-${bytes[1].toString(16)}`;
  } catch {
    return `neteye-${Date.now().toString(16)}`;
  }
}

function createEmptyTelemetry() {
  return {
    ...DEFAULT_TELEMETRY,
    mitigatedBySurface: { ...DEFAULT_TELEMETRY.mitigatedBySurface },
  };
}

let cachedSettings = { ...DEFAULT_SETTINGS, exemptDomains: [] };
let cachedTelemetry = createEmptyTelemetry();
let sessionSeed = generateSessionSeed();
let initialized = false;

const nativeBridge = new NativeBridge({
  runtimeApi: api?.runtime,
  onStateChange: (nativeState) => {
    void persistNativeState(nativeState);
    void updateActionBadge(nativeState);
  },
});

async function storageGet(keys) {
  if (!api?.storage?.local) {
    return {};
  }
  try {
    return await api.storage.local.get(keys);
  } catch {
    return {};
  }
}

async function storageSet(items) {
  if (!api?.storage?.local) {
    return;
  }
  try {
    await api.storage.local.set(items);
  } catch {
    // Keep worker resilient if storage quota or context fails.
  }
}

async function persistNativeState(nativeState) {
  await storageSet({ nativeStatus: nativeState });
}

async function updateActionBadge(nativeState) {
  if (!api?.action) {
    return;
  }
  try {
    if (nativeState.killSwitchActive) {
      await api.action.setBadgeText({ text: "KILL" });
      await api.action.setBadgeBackgroundColor({ color: "#ef4444" });
    } else {
      await api.action.setBadgeText({ text: "" });
    }
  } catch {
    // Badge API may be restricted in certain contexts.
  }
}

/**
 * Apply WebRTC IP handling policy via browser privacy API.
 *
 * @param {boolean} enabled
 * @returns {Promise<boolean>}
 */
export async function applyWebRTCPolicy(enabled) {
  const setting = api?.privacy?.network?.webRTCIPHandlingPolicy;
  if (!setting || typeof setting.set !== "function") {
    return false;
  }

  const value = enabled ? "disable_non_proxied_udp" : "default";
  try {
    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          void api.runtime?.lastError;
          resolve();
        }
      };
      const maybePromise = setting.set({ value }, done);
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(done).catch(done);
      }
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Enable or disable the static `tracking_params` DNR ruleset and sync per-site exemptions.
 *
 * @param {typeof cachedSettings} settings
 */
export async function applyDnrPolicies(settings) {
  const dnr = api?.declarativeNetRequest;
  if (!dnr) {
    return;
  }

  if (typeof dnr.updateEnabledRulesets === "function") {
    try {
      await dnr.updateEnabledRulesets({
        enableRulesetIds: settings.trackingParamStripping ? [RULESET_ID] : [],
        disableRulesetIds: settings.trackingParamStripping ? [] : [RULESET_ID],
      });
    } catch {
      // Ignore if ruleset state already matches or API unavailable.
    }
  }

  if (typeof dnr.updateDynamicRules === "function") {
    const exemptList = (settings.exemptDomains || [])
      .map(normalizeDomain)
      .filter(Boolean);

    const addRules =
      exemptList.length > 0
        ? [
            {
              id: EXEMPT_DYNAMIC_RULE_ID,
              priority: 100,
              action: { type: "allow" },
              condition: {
                requestDomains: exemptList,
                resourceTypes: ["main_frame", "sub_frame"],
              },
            },
          ]
        : [];

    try {
      await dnr.updateDynamicRules({
        removeRuleIds: [EXEMPT_DYNAMIC_RULE_ID],
        addRules,
      });
    } catch {
      // Ignore dynamic rule errors on unsupported platforms.
    }
  }
}

async function ensureInitialized() {
  if (initialized) {
    return;
  }
  initialized = true;

  const stored = await storageGet(["settings", "telemetry", "sessionSeed"]);
  cachedSettings = {
    ...DEFAULT_SETTINGS,
    ...(stored.settings ?? {}),
    exemptDomains: Array.isArray(stored.settings?.exemptDomains)
      ? stored.settings.exemptDomains.map(normalizeDomain).filter(Boolean)
      : [],
  };

  cachedTelemetry = {
    ...createEmptyTelemetry(),
    ...(stored.telemetry ?? {}),
    mitigatedBySurface: {
      ...DEFAULT_TELEMETRY.mitigatedBySurface,
      ...(stored.telemetry?.mitigatedBySurface ?? {}),
    },
  };

  if (typeof stored.sessionSeed === "string" && stored.sessionSeed) {
    sessionSeed = stored.sessionSeed;
  } else {
    await storageSet({ sessionSeed });
  }

  await storageSet({
    settings: cachedSettings,
    telemetry: cachedTelemetry,
  });

  const policyApplied = await applyWebRTCPolicy(cachedSettings.webrtcLeakBlock);
  if (policyApplied && cachedSettings.webrtcLeakBlock && cachedTelemetry.webrtcLeaksBlocked === 0) {
    cachedTelemetry.webrtcLeaksBlocked = 1;
    cachedTelemetry.lastUpdatedAt = new Date().toISOString();
    await storageSet({ telemetry: cachedTelemetry });
  }
  await applyDnrPolicies(cachedSettings);

  // Attempt initial handshake with desktop daemon (non-fatal if daemon is offline).
  nativeBridge.syncNow(cachedTelemetry, cachedSettings);
}

async function getActiveTabInfo() {
  if (!api?.tabs?.query) {
    return { hostname: "", url: "", isHttp: false, isExempt: false };
  }
  try {
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    const tab = tabs?.[0];
    const rawUrl = tab?.url || "";
    try {
      const parsed = new URL(rawUrl);
      const isHttp = parsed.protocol === "http:" || parsed.protocol === "https:";
      const hostname = isHttp ? normalizeDomain(parsed.hostname) : "";
      return {
        hostname,
        url: rawUrl,
        isHttp,
        isExempt: isHttp && isDomainExempt(hostname, cachedSettings.exemptDomains),
      };
    } catch {
      return { hostname: "", url: rawUrl, isHttp: false, isExempt: false };
    }
  } catch {
    return { hostname: "", url: "", isHttp: false, isExempt: false };
  }
}

async function buildFullState() {
  await ensureInitialized();
  const activeTab = await getActiveTabInfo();
  return {
    settings: { ...cachedSettings, exemptDomains: [...cachedSettings.exemptDomains] },
    telemetry: {
      ...cachedTelemetry,
      mitigatedBySurface: { ...cachedTelemetry.mitigatedBySurface },
    },
    nativeStatus: nativeBridge.getState(),
    activeTab,
  };
}

async function handleMessage(message) {
  await ensureInitialized();

  if (!message || typeof message !== "object") {
    return { ok: false, error: "Invalid message" };
  }

  switch (message.type) {
    case "GET_STATE": {
      return { ok: true, ...(await buildFullState()) };
    }

    case "GET_PAGE_CONFIG": {
      const host = normalizeDomain(message.hostname || "");
      return {
        enabled: cachedSettings.fingerprintHardening,
        gpcEnabled: cachedSettings.gpcEnabled,
        exempt: isDomainExempt(host, cachedSettings.exemptDomains),
        seed: sessionSeed,
      };
    }

    case "UPDATE_SETTINGS": {
      const patch = message.settings && typeof message.settings === "object"
        ? message.settings
        : {};
      const prevWebrtc = cachedSettings.webrtcLeakBlock;

      cachedSettings = {
        ...cachedSettings,
        ...patch,
        exemptDomains: Array.isArray(patch.exemptDomains)
          ? Array.from(new Set(patch.exemptDomains.map(normalizeDomain).filter(Boolean)))
          : cachedSettings.exemptDomains,
      };

      await storageSet({ settings: cachedSettings });
      const webrtcApplied = await applyWebRTCPolicy(cachedSettings.webrtcLeakBlock);
      if (webrtcApplied && cachedSettings.webrtcLeakBlock && !prevWebrtc) {
        cachedTelemetry.webrtcLeaksBlocked += 1;
        cachedTelemetry.lastUpdatedAt = new Date().toISOString();
        await storageSet({ telemetry: cachedTelemetry });
      }
      await applyDnrPolicies(cachedSettings);
      nativeBridge.syncTelemetry(cachedTelemetry, cachedSettings);

      return { ok: true, ...(await buildFullState()) };
    }

    case "TOGGLE_EXEMPT_DOMAIN": {
      const domain = normalizeDomain(message.domain || "");
      if (!domain) {
        return { ok: false, error: "Invalid domain" };
      }

      const nextSet = new Set(cachedSettings.exemptDomains.map(normalizeDomain).filter(Boolean));
      if (nextSet.has(domain)) {
        nextSet.delete(domain);
      } else {
        nextSet.add(domain);
      }

      cachedSettings = {
        ...cachedSettings,
        exemptDomains: Array.from(nextSet).sort(),
      };

      await storageSet({ settings: cachedSettings });
      await applyDnrPolicies(cachedSettings);
      nativeBridge.syncTelemetry(cachedTelemetry, cachedSettings);

      return { ok: true, ...(await buildFullState()) };
    }

    case "SYNC_NATIVE": {
      const nativeStatus = nativeBridge.syncNow(cachedTelemetry, cachedSettings);
      await persistNativeState(nativeStatus);
      return { ok: true, nativeStatus, ...(await buildFullState()) };
    }

    case "FINGERPRINT_MITIGATED": {
      const count = Math.max(1, Number(message.count) || 1);
      const surface =
        typeof message.surface === "string" &&
        Object.prototype.hasOwnProperty.call(cachedTelemetry.mitigatedBySurface, message.surface)
          ? message.surface
          : "canvas";

      cachedTelemetry.fingerprintsMitigated += count;
      cachedTelemetry.mitigatedBySurface[surface] += count;
      cachedTelemetry.lastUpdatedAt = new Date().toISOString();

      await storageSet({ telemetry: cachedTelemetry });
      return { ok: true, telemetry: cachedTelemetry };
    }

    default:
      return { ok: false, error: `Unknown message type: ${String(message.type)}` };
  }
}

// Register extension lifecycle & event listeners when running in a browser context.
if (api?.runtime) {
  api.runtime.onInstalled?.addListener(() => {
    void ensureInitialized();
  });

  api.runtime.onStartup?.addListener(() => {
    void ensureInitialized();
  });

  api.runtime.onMessage?.addListener((message, _sender, sendResponse) => {
    handleMessage(message)
      .then((result) => sendResponse(result))
      .catch((error) =>
        sendResponse({
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        })
      );
    return true; // Keep message channel open for async response.
  });

  // Track stripped parameters in dev/unpacked mode when DNR debug callback is available.
  api.declarativeNetRequest?.onRuleMatchedDebug?.addListener((info) => {
    if (info?.rule?.rulesetId === RULESET_ID && info?.rule?.ruleId === 1) {
      cachedTelemetry.trackingParamsStripped += 1;
      cachedTelemetry.lastUpdatedAt = new Date().toISOString();
      void storageSet({ telemetry: cachedTelemetry });
    }
  });

  // Fallback URL cleaner observation for client-side SPA route transitions with tracking params.
  api.tabs?.onUpdated?.addListener((tabId, changeInfo) => {
    if (!changeInfo?.url || !cachedSettings.trackingParamStripping) {
      return;
    }
    const result = cleanTrackingUrl(changeInfo.url, cachedSettings.exemptDomains);
    if (result.changed) {
      cachedTelemetry.trackingParamsStripped += result.removedParams.length;
      cachedTelemetry.lastUpdatedAt = new Date().toISOString();
      void storageSet({ telemetry: cachedTelemetry });
      try {
        void api.tabs.update(tabId, { url: result.cleanedUrl });
      } catch {
        // Ignore tab navigation update failures on closed/protected tabs.
      }
    }
  });

  // Periodic background telemetry sync while service worker is active.
  globalThis.setInterval(() => {
    if (initialized) {
      nativeBridge.syncTelemetry(cachedTelemetry, cachedSettings);
    }
  }, SYNC_INTERVAL_MS);

  void ensureInitialized();
}
