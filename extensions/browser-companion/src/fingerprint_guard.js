/**
 * NetEye Browser Shield — Main World Fingerprint Guard
 *
 * Runs synchronously at `document_start` in the `MAIN` page world.
 * Mirrors the deterministic hardening logic in `src/fingerprint_core.js` for
 * Navigator (GPC, DNT, hardwareConcurrency, deviceMemory), Canvas, WebGL/WebGL2,
 * and AudioBuffer, while communicating with `src/content_bridge.js` over safe
 * CustomEvents and DOM dataset handoff.
 */

(() => {
  const GUARD_FLAG = "__neteyeFingerprintGuardInstalled";
  if (globalThis[GUARD_FLAG]) {
    return;
  }

  const CONFIG_EVENT = "neteye:config-sync";
  const MITIGATED_EVENT = "neteye:fingerprint-mitigated";
  const DATASET_KEY = "neteyeShieldConfig";

  const WEBGL_UNMASKED_VENDOR = 0x9245;
  const WEBGL_UNMASKED_RENDERER = 0x9246;
  const MASKED_WEBGL_VENDOR = "NetEye Generic GPU";
  const MASKED_WEBGL_RENDERER = "NetEye Masked WebGL Renderer";

  function generateFallbackSeed() {
    try {
      const bytes = new Uint32Array(2);
      globalThis.crypto.getRandomValues(bytes);
      return `${bytes[0].toString(16)}-${bytes[1].toString(16)}`;
    } catch {
      return `neteye-${Date.now().toString(16)}`;
    }
  }

  function readInitialConfig() {
    const defaults = {
      enabled: true,
      gpcEnabled: true,
      exempt: false,
      hostname: (globalThis.location?.hostname || "").toLowerCase(),
      seed: generateFallbackSeed(),
    };

    try {
      const root = globalThis.document?.documentElement;
      const raw = root?.dataset?.[DATASET_KEY];
      if (raw) {
        delete root.dataset[DATASET_KEY];
        const parsed = JSON.parse(raw);
        return { ...defaults, ...parsed };
      }
    } catch {
      // Ignore malformed dataset payloads.
    }
    return defaults;
  }

  function hashSeed(seed) {
    if (typeof seed === "number" && Number.isFinite(seed)) {
      return (seed >>> 0) || 0x9e3779b9;
    }
    const text = String(seed ?? "neteye-session");
    let hash = 0x811c9dc5;
    for (let i = 0; i < text.length; i += 1) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return (hash >>> 0) || 0x9e3779b9;
  }

  function deterministicNoise(seed, index) {
    let x = (hashSeed(seed) + Math.imul((index | 0) + 1, 0x9e3779b9)) >>> 0;
    x ^= x >>> 16;
    x = Math.imul(x, 0x85ebca6b) >>> 0;
    x ^= x >>> 13;
    x = Math.imul(x, 0xc2b2ae35) >>> 0;
    x = (x ^ (x >>> 16)) >>> 0;
    return (x % 3) - 1;
  }

  function perturbPixelData(data, seed) {
    if (!data || typeof data.length !== "number" || data.length < 4) {
      return false;
    }
    const pixelCount = Math.floor(data.length / 4);
    const step = Math.max(1, Math.floor(pixelCount / 64));
    let modified = false;

    for (let pixel = 0; pixel < pixelCount; pixel += step) {
      const base = pixel * 4;
      for (let channel = 0; channel < 3; channel += 1) {
        const idx = base + channel;
        const delta = deterministicNoise(seed, idx);
        if (delta !== 0) {
          const current = data[idx];
          const next = Math.max(0, Math.min(255, current + delta));
          if (next !== current) {
            data[idx] = next;
            modified = true;
          }
        }
      }
    }

    if (!modified && data.length >= 4) {
      data[0] = data[0] === 255 ? 254 : data[0] + 1;
      modified = true;
    }
    return modified;
  }

  function perturbAudioSamples(channelData, seed) {
    if (!channelData || typeof channelData.length !== "number" || channelData.length === 0) {
      return false;
    }
    const scale = 1e-7;
    const step = Math.max(1, Math.floor(channelData.length / 128));
    let modified = false;

    for (let i = 0; i < channelData.length; i += step) {
      const delta = deterministicNoise(seed, i);
      if (delta !== 0) {
        channelData[i] = channelData[i] + delta * scale;
        modified = true;
      }
    }
    if (!modified) {
      channelData[0] = channelData[0] + scale;
      modified = true;
    }
    return modified;
  }

  const state = {
    config: readInitialConfig(),
    perturbedAudioBuffers: new WeakSet(),
    lastReportBySurface: Object.create(null),
  };

  function isActive() {
    return state.config.enabled !== false && !state.config.exempt;
  }

  function reportMitigation(surface, apiName) {
    if (!isActive()) {
      return;
    }
    const now = Date.now();
    const last = state.lastReportBySurface[surface] || 0;
    // Throttle high-frequency animation frame reads to avoid message spam.
    if (now - last < 500) {
      return;
    }
    state.lastReportBySurface[surface] = now;

    try {
      globalThis.dispatchEvent(
        new CustomEvent(MITIGATED_EVENT, {
          detail: {
            surface,
            api: apiName,
            hostname: state.config.hostname,
          },
        })
      );
    } catch {
      // Never break page scripts on event dispatch failure.
    }
  }

  function safeDefineGetter(target, prop, getter) {
    if (!target || typeof target !== "object") {
      return;
    }
    try {
      Object.defineProperty(target, prop, {
        configurable: true,
        enumerable: true,
        get: getter,
      });
    } catch {
      // Ignore non-configurable properties.
    }
  }

  // 1. Navigator hardening (GPC, DNT, hardwareConcurrency, deviceMemory)
  const nav = globalThis.navigator;
  if (nav && typeof nav === "object") {
    const origGpc = nav.globalPrivacyControl;
    const origDnt = nav.doNotTrack;
    const origCores = nav.hardwareConcurrency;
    const origMemory = nav.deviceMemory;

    safeDefineGetter(nav, "globalPrivacyControl", () =>
      isActive() && state.config.gpcEnabled !== false ? true : origGpc
    );
    safeDefineGetter(nav, "doNotTrack", () =>
      isActive() && state.config.gpcEnabled !== false ? "1" : origDnt
    );
    safeDefineGetter(nav, "hardwareConcurrency", () => {
      if (!isActive()) {
        return origCores;
      }
      return typeof origCores === "number" && origCores > 0
        ? Math.min(origCores, 4)
        : 4;
    });
    safeDefineGetter(nav, "deviceMemory", () => {
      if (!isActive()) {
        return origMemory;
      }
      return typeof origMemory === "number" && origMemory > 0
        ? Math.min(origMemory, 8)
        : 8;
    });
  }

  // 2. Canvas 2D getImageData & HTMLCanvasElement.toDataURL
  const ctx2dProto = globalThis.CanvasRenderingContext2D?.prototype;
  const origGetImageData =
    ctx2dProto && typeof ctx2dProto.getImageData === "function"
      ? ctx2dProto.getImageData
      : null;

  if (ctx2dProto && origGetImageData) {
    ctx2dProto.getImageData = function neteyeGetImageData(...args) {
      const imageData = origGetImageData.apply(this, args);
      if (isActive() && imageData && imageData.data) {
        perturbPixelData(imageData.data, state.config.seed);
        reportMitigation("canvas", "getImageData");
      }
      return imageData;
    };
  }

  const canvasProto = globalThis.HTMLCanvasElement?.prototype;
  const origToDataURL =
    canvasProto && typeof canvasProto.toDataURL === "function"
      ? canvasProto.toDataURL
      : null;

  if (canvasProto && origToDataURL) {
    canvasProto.toDataURL = function neteyeToDataURL(...args) {
      if (!isActive()) {
        return origToDataURL.apply(this, args);
      }

      try {
        const width = Number(this.width) || 0;
        const height = Number(this.height) || 0;
        if (width > 0 && height > 0 && typeof globalThis.document?.createElement === "function") {
          const clone = globalThis.document.createElement("canvas");
          clone.width = width;
          clone.height = height;
          const cloneCtx = clone.getContext?.("2d");
          if (cloneCtx && typeof cloneCtx.drawImage === "function") {
            cloneCtx.drawImage(this, 0, 0);
            const rawGet = origGetImageData || cloneCtx.getImageData;
            if (typeof rawGet === "function" && typeof cloneCtx.putImageData === "function") {
              const imgData = rawGet.call(
                cloneCtx,
                0,
                0,
                Math.min(width, 16),
                Math.min(height, 16)
              );
              if (imgData?.data) {
                perturbPixelData(imgData.data, state.config.seed);
                cloneCtx.putImageData(imgData, 0, 0);
              }
            }
            reportMitigation("canvas", "toDataURL");
            return origToDataURL.apply(clone, args);
          }
        }
      } catch {
        // Avoid throwing on cross-origin/tainted canvases.
      }

      reportMitigation("canvas", "toDataURL");
      return origToDataURL.apply(this, args);
    };
  }

  // 3. WebGL & WebGL2 unmasked vendor/renderer spoofing
  function patchWebGL(proto) {
    if (!proto || typeof proto.getParameter !== "function") {
      return;
    }
    const origGetParameter = proto.getParameter;
    proto.getParameter = function neteyeGetParameter(param) {
      if (isActive()) {
        if (param === WEBGL_UNMASKED_VENDOR) {
          reportMitigation("webgl", "getParameter");
          return MASKED_WEBGL_VENDOR;
        }
        if (param === WEBGL_UNMASKED_RENDERER) {
          reportMitigation("webgl", "getParameter");
          return MASKED_WEBGL_RENDERER;
        }
      }
      return origGetParameter.apply(this, arguments);
    };
  }

  patchWebGL(globalThis.WebGLRenderingContext?.prototype);
  patchWebGL(globalThis.WebGL2RenderingContext?.prototype);

  // 4. AudioBuffer.prototype.getChannelData inaudible micro-noise
  const audioProto = globalThis.AudioBuffer?.prototype;
  if (audioProto && typeof audioProto.getChannelData === "function") {
    const origGetChannelData = audioProto.getChannelData;
    audioProto.getChannelData = function neteyeGetChannelData(...args) {
      const channelData = origGetChannelData.apply(this, args);
      if (isActive() && channelData && typeof channelData === "object") {
        if (!state.perturbedAudioBuffers.has(channelData)) {
          perturbAudioSamples(channelData, state.config.seed);
          state.perturbedAudioBuffers.add(channelData);
        }
        reportMitigation("audio", "getChannelData");
      }
      return channelData;
    };
  }

  // Live config updates pushed from content_bridge.js (ISOLATED world)
  if (typeof globalThis.addEventListener === "function") {
    globalThis.addEventListener(CONFIG_EVENT, (event) => {
      const detail = event?.detail;
      if (!detail || typeof detail !== "object") {
        return;
      }
      state.config = {
        ...state.config,
        ...detail,
      };
      try {
        const root = globalThis.document?.documentElement;
        if (root?.dataset?.[DATASET_KEY]) {
          delete root.dataset[DATASET_KEY];
        }
      } catch {
        // Ignore cleanup errors.
      }
    });
  }

  try {
    Object.defineProperty(globalThis, GUARD_FLAG, {
      configurable: false,
      enumerable: false,
      value: true,
    });
  } catch {
    globalThis[GUARD_FLAG] = true;
  }
})();
