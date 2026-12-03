/**
 * NetEye Browser Shield — Isolated World Content Bridge
 *
 * Runs at `document_start` in the `ISOLATED` content script world.
 * Syncs active shield settings, site exemptions, and session seed to the
 * `MAIN`-world fingerprint guard via DOM dataset + CustomEvent, and relays
 * mitigated fingerprint events back to `background.js`.
 */

(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  if (!api || !api.runtime) {
    return;
  }

  const CONFIG_EVENT = "neteye:config-sync";
  const MITIGATED_EVENT = "neteye:fingerprint-mitigated";
  const DATASET_KEY = "neteyeShieldConfig";
  const VALID_SURFACES = new Set(["canvas", "webgl", "audio", "navigator"]);

  const hostname = (globalThis.location?.hostname || "").toLowerCase();

  function normalizeDomain(domain) {
    if (typeof domain !== "string") {
      return "";
    }
    return domain
      .trim()
      .toLowerCase()
      .replace(/^\*\./, "")
      .replace(/^\.+/, "")
      .replace(/\.+$/, "");
  }

  function isDomainExempt(host, exemptDomains) {
    const cleanHost = normalizeDomain(host);
    if (!cleanHost || !Array.isArray(exemptDomains)) {
      return false;
    }
    return exemptDomains.some((raw) => {
      const entry = normalizeDomain(raw);
      return entry !== "" && (cleanHost === entry || cleanHost.endsWith(`.${entry}`));
    });
  }

  function pushConfigToMainWorld(config) {
    const payload = {
      enabled: config.enabled !== false,
      gpcEnabled: config.gpcEnabled !== false,
      exempt: Boolean(config.exempt),
      hostname,
      seed: typeof config.seed === "string" && config.seed ? config.seed : "neteye-session",
    };

    try {
      const root = globalThis.document?.documentElement;
      if (root && root.dataset) {
        root.dataset[DATASET_KEY] = JSON.stringify(payload);
      }
    } catch {
      // Ignore DOM dataset access errors on restricted documents.
    }

    try {
      globalThis.dispatchEvent(
        new CustomEvent(CONFIG_EVENT, {
          detail: payload,
        })
      );
    } catch {
      // Ignore CustomEvent errors in non-standard contexts.
    }
  }

  function sendMessageSafe(message) {
    return new Promise((resolve) => {
      try {
        const result = api.runtime.sendMessage(message, (response) => {
          // Consume chrome.runtime.lastError so it never logs unchecked errors.
          void api.runtime.lastError;
          resolve(response ?? null);
        });
        if (result && typeof result.then === "function") {
          result.then(resolve).catch(() => resolve(null));
        }
      } catch {
        resolve(null);
      }
    });
  }

  async function syncFromBackground() {
    const response = await sendMessageSafe({
      type: "GET_PAGE_CONFIG",
      hostname,
    });

    if (response && typeof response === "object") {
      pushConfigToMainWorld(response);
      return;
    }

    // Fallback to direct storage.local read if background worker was still waking up.
    if (api.storage?.local) {
      try {
        const stored = await api.storage.local.get(["settings", "sessionSeed"]);
        const settings = stored?.settings ?? {};
        pushConfigToMainWorld({
          enabled: settings.fingerprintHardening !== false,
          gpcEnabled: settings.gpcEnabled !== false,
          exempt: isDomainExempt(hostname, settings.exemptDomains),
          seed: stored?.sessionSeed || "neteye-session",
        });
      } catch {
        // Keep guard defaults active.
      }
    }
  }

  // Relay fingerprint mitigation events from MAIN world to background service worker.
  globalThis.addEventListener(MITIGATED_EVENT, (event) => {
    const detail = event?.detail;
    if (!detail || typeof detail !== "object") {
      return;
    }
    const surface = VALID_SURFACES.has(detail.surface) ? detail.surface : "canvas";
    void sendMessageSafe({
      type: "FINGERPRINT_MITIGATED",
      surface,
      hostname,
      api: typeof detail.api === "string" ? detail.api : undefined,
      count: 1,
    });
  });

  // React immediately when user updates shield toggles or site exemptions in the popup.
  if (api.storage?.onChanged) {
    api.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local" || !changes.settings) {
        return;
      }
      const next = changes.settings.newValue ?? {};
      pushConfigToMainWorld({
        enabled: next.fingerprintHardening !== false,
        gpcEnabled: next.gpcEnabled !== false,
        exempt: isDomainExempt(hostname, next.exemptDomains),
        seed: changes.sessionSeed?.newValue,
      });
    });
  }

  void syncFromBackground();
})();
