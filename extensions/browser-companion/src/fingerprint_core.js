/**
 * NetEye Browser Shield — Fingerprint Hardening Core
 *
 * Pure ES module exporting deterministic noise and safe prototype hardening
 * helpers for Navigator, Canvas, WebGL, AudioBuffer, and Global Privacy Control.
 * Designed for direct unit testing and programmatic reuse.
 */

import { isDomainExempt } from "./url_cleaner.js";

export const WEBGL_UNMASKED_VENDOR = 0x9245;
export const WEBGL_UNMASKED_RENDERER = 0x9246;

export const MASKED_WEBGL_VENDOR = "NetEye Generic GPU";
export const MASKED_WEBGL_RENDERER = "NetEye Masked WebGL Renderer";

export const DEFAULT_FINGERPRINT_CONFIG = Object.freeze({
  enabled: true,
  gpcEnabled: true,
  hardwareConcurrencyCap: 4,
  deviceMemoryCap: 8,
  webglVendor: MASKED_WEBGL_VENDOR,
  webglRenderer: MASKED_WEBGL_RENDERER,
  audioNoiseScale: 1e-7,
  seed: "neteye-session",
  hostname: "",
  exemptDomains: [],
  onMitigated: null,
});

const PATCH_STATE_KEY = Symbol.for("neteye.fingerprintHardeningState");

/**
 * Hash a string or numeric session seed into a non-zero 32-bit unsigned integer.
 *
 * @param {string | number} seed
 * @returns {number}
 */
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

/**
 * Produce a stable per-session integer delta in [-1, 0, 1] for a given seed and index.
 *
 * @param {string | number} seed
 * @param {number} index
 * @returns {-1 | 0 | 1}
 */
export function deterministicNoise(seed, index) {
  let x = (hashSeed(seed) + Math.imul((index | 0) + 1, 0x9e3779b9)) >>> 0;
  x ^= x >>> 16;
  x = Math.imul(x, 0x85ebca6b) >>> 0;
  x ^= x >>> 13;
  x = Math.imul(x, 0xc2b2ae35) >>> 0;
  x = (x ^ (x >>> 16)) >>> 0;
  const bucket = x % 3;
  return /** @type {-1 | 0 | 1} */ (bucket - 1);
}

/**
 * Perturb an RGBA pixel buffer deterministically in place without breaking alpha.
 *
 * @param {Uint8ClampedArray | number[]} data
 * @param {string | number} seed
 * @returns {boolean} True if at least one channel was modified
 */
export function perturbPixelData(data, seed) {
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

  // Guarantee subtle deterministic perturbation on tiny canvases where sampled deltas hit 0
  if (!modified && data.length >= 4) {
    const current = data[0];
    data[0] = current === 255 ? 254 : current + 1;
    modified = true;
  }

  return modified;
}

/**
 * Perturb an AudioBuffer channel sample array with inaudible deterministic micro-noise.
 *
 * @param {Float32Array | number[]} channelData
 * @param {string | number} seed
 * @param {number} [scale=1e-7]
 * @returns {boolean}
 */
export function perturbAudioSamples(channelData, seed, scale = 1e-7) {
  if (!channelData || typeof channelData.length !== "number" || channelData.length === 0) {
    return false;
  }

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

/**
 * Define a getter property safely on an object without throwing on non-configurable targets.
 *
 * @param {object} target
 * @param {string} prop
 * @param {() => unknown} getter
 * @returns {boolean}
 */
function safeDefineGetter(target, prop, getter) {
  if (!target || typeof target !== "object") {
    return false;
  }
  try {
    Object.defineProperty(target, prop, {
      configurable: true,
      enumerable: true,
      get: getter,
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Safely apply browser fingerprint hardening patches to `targetGlobal` (e.g. `window`).
 *
 * Gracefully skips when `config.enabled === false` or when the active hostname is
 * matched by `config.exemptDomains`.
 *
 * @param {Record<string, any>} targetGlobal
 * @param {Partial<typeof DEFAULT_FINGERPRINT_CONFIG>} [rawConfig={}]
 * @returns {{ applied: boolean, reason: string, patchedSurfaces: string[] }}
 */
export function applyFingerprintHardening(targetGlobal, rawConfig = {}) {
  const config = {
    ...DEFAULT_FINGERPRINT_CONFIG,
    ...rawConfig,
  };

  if (!targetGlobal || typeof targetGlobal !== "object") {
    return { applied: false, reason: "invalid_target", patchedSurfaces: [] };
  }

  const hostname = config.hostname || targetGlobal.location?.hostname || "";
  const exempt = isDomainExempt(hostname, config.exemptDomains);

  // If already patched on this global, update its live state dynamically.
  if (targetGlobal[PATCH_STATE_KEY]) {
    const existing = targetGlobal[PATCH_STATE_KEY];
    existing.config = config;
    existing.exempt = exempt;
    existing.active = config.enabled !== false && !exempt;
    return {
      applied: existing.active,
      reason: existing.active ? "updated" : exempt ? "exempt" : "disabled",
      patchedSurfaces: existing.patchedSurfaces,
    };
  }

  if (config.enabled === false) {
    return { applied: false, reason: "disabled", patchedSurfaces: [] };
  }

  if (exempt) {
    return { applied: false, reason: "exempt", patchedSurfaces: [] };
  }

  const patchedSurfaces = [];
  const state = {
    config,
    exempt: false,
    active: true,
    patchedSurfaces,
    perturbedAudioBuffers: new WeakSet(),
  };

  const notifyMitigated = (surface, detail = {}) => {
    if (!state.active) {
      return;
    }
    const cb = state.config.onMitigated;
    if (typeof cb === "function") {
      try {
        cb({ surface, hostname, ...detail });
      } catch {
        // Never allow telemetry callback errors to break page scripts.
      }
    }
  };

  // 1. Navigator GPC, DNT, hardwareConcurrency, deviceMemory
  const nav = targetGlobal.navigator;
  if (nav && typeof nav === "object") {
    const origGpc = nav.globalPrivacyControl;
    const origDnt = nav.doNotTrack;
    const origCores = nav.hardwareConcurrency;
    const origMemory = nav.deviceMemory;

    const gpcPatched = safeDefineGetter(nav, "globalPrivacyControl", () =>
      state.active && state.config.gpcEnabled !== false ? true : origGpc
    );
    const dntPatched = safeDefineGetter(nav, "doNotTrack", () =>
      state.active && state.config.gpcEnabled !== false ? "1" : origDnt
    );
    const coresPatched = safeDefineGetter(nav, "hardwareConcurrency", () => {
      if (!state.active) {
        return origCores;
      }
      const cap = state.config.hardwareConcurrencyCap ?? 4;
      if (typeof origCores === "number" && Number.isFinite(origCores) && origCores > 0) {
        return Math.min(origCores, cap);
      }
      return cap;
    });
    const memoryPatched = safeDefineGetter(nav, "deviceMemory", () => {
      if (!state.active) {
        return origMemory;
      }
      const cap = state.config.deviceMemoryCap ?? 8;
      if (typeof origMemory === "number" && Number.isFinite(origMemory) && origMemory > 0) {
        return Math.min(origMemory, cap);
      }
      return cap;
    });

    if (gpcPatched || dntPatched || coresPatched || memoryPatched) {
      patchedSurfaces.push("navigator");
    }
  }

  // 2. Canvas 2D getImageData & HTMLCanvasElement.toDataURL
  const ctx2dProto = targetGlobal.CanvasRenderingContext2D?.prototype;
  const origGetImageData =
    ctx2dProto && typeof ctx2dProto.getImageData === "function"
      ? ctx2dProto.getImageData
      : null;

  if (ctx2dProto && origGetImageData) {
    ctx2dProto.getImageData = function neteyeGetImageData(...args) {
      const imageData = origGetImageData.apply(this, args);
      if (state.active && imageData && imageData.data) {
        perturbPixelData(imageData.data, state.config.seed);
        notifyMitigated("canvas", { api: "getImageData" });
      }
      return imageData;
    };
    patchedSurfaces.push("canvas.getImageData");
  }

  const canvasProto = targetGlobal.HTMLCanvasElement?.prototype;
  const origToDataURL =
    canvasProto && typeof canvasProto.toDataURL === "function"
      ? canvasProto.toDataURL
      : null;

  if (canvasProto && origToDataURL) {
    canvasProto.toDataURL = function neteyeToDataURL(...args) {
      if (!state.active) {
        return origToDataURL.apply(this, args);
      }

      try {
        const width = Number(this.width) || 0;
        const height = Number(this.height) || 0;
        const canClone =
          width > 0 &&
          height > 0 &&
          typeof targetGlobal.document?.createElement === "function";

        if (canClone) {
          const clone = targetGlobal.document.createElement("canvas");
          clone.width = width;
          clone.height = height;
          const cloneCtx = clone.getContext?.("2d");
          if (cloneCtx && typeof cloneCtx.drawImage === "function") {
            cloneCtx.drawImage(this, 0, 0);
            const rawGet = origGetImageData || cloneCtx.getImageData;
            if (typeof rawGet === "function" && typeof cloneCtx.putImageData === "function") {
              const sampleW = Math.min(width, 16);
              const sampleH = Math.min(height, 16);
              const imgData = rawGet.call(cloneCtx, 0, 0, sampleW, sampleH);
              if (imgData?.data) {
                perturbPixelData(imgData.data, state.config.seed);
                cloneCtx.putImageData(imgData, 0, 0);
              }
            }
            notifyMitigated("canvas", { api: "toDataURL" });
            return origToDataURL.apply(clone, args);
          }
        }

        // Fallback for lightweight mocks or offscreen canvases without clone support
        const ctx = typeof this.getContext === "function" ? this.getContext("2d") : null;
        if (ctx && typeof ctx.putImageData === "function") {
          const rawGet = origGetImageData || ctx.getImageData;
          if (typeof rawGet === "function") {
            const sampleW = Math.max(1, Math.min(Number(this.width) || 1, 16));
            const sampleH = Math.max(1, Math.min(Number(this.height) || 1, 16));
            const imgData = rawGet.call(ctx, 0, 0, sampleW, sampleH);
            if (imgData?.data) {
              perturbPixelData(imgData.data, state.config.seed);
              ctx.putImageData(imgData, 0, 0);
            }
          }
        }
      } catch {
        // Avoid throwing on tainted or cross-origin canvases.
      }

      notifyMitigated("canvas", { api: "toDataURL" });
      return origToDataURL.apply(this, args);
    };
    patchedSurfaces.push("canvas.toDataURL");
  }

  // 3. WebGL & WebGL2 unmasked vendor/renderer spoofing
  const patchWebGLProto = (proto, surfaceLabel) => {
    if (!proto || typeof proto.getParameter !== "function") {
      return;
    }
    const origGetParameter = proto.getParameter;
    proto.getParameter = function neteyeGetParameter(param) {
      if (state.active) {
        if (param === WEBGL_UNMASKED_VENDOR) {
          notifyMitigated("webgl", { api: "getParameter", param });
          return state.config.webglVendor ?? MASKED_WEBGL_VENDOR;
        }
        if (param === WEBGL_UNMASKED_RENDERER) {
          notifyMitigated("webgl", { api: "getParameter", param });
          return state.config.webglRenderer ?? MASKED_WEBGL_RENDERER;
        }
      }
      return origGetParameter.apply(this, arguments);
    };
    patchedSurfaces.push(surfaceLabel);
  };

  patchWebGLProto(targetGlobal.WebGLRenderingContext?.prototype, "webgl");
  patchWebGLProto(targetGlobal.WebGL2RenderingContext?.prototype, "webgl2");

  // 4. AudioBuffer.prototype.getChannelData micro-noise
  const audioBufferProto = targetGlobal.AudioBuffer?.prototype;
  if (audioBufferProto && typeof audioBufferProto.getChannelData === "function") {
    const origGetChannelData = audioBufferProto.getChannelData;
    audioBufferProto.getChannelData = function neteyeGetChannelData(...args) {
      const channelData = origGetChannelData.apply(this, args);
      if (state.active && channelData && typeof channelData === "object") {
        if (!state.perturbedAudioBuffers.has(channelData)) {
          perturbAudioSamples(
            channelData,
            state.config.seed,
            state.config.audioNoiseScale ?? 1e-7
          );
          state.perturbedAudioBuffers.add(channelData);
        }
        notifyMitigated("audio", { api: "getChannelData" });
      }
      return channelData;
    };
    patchedSurfaces.push("audio");
  }

  try {
    Object.defineProperty(targetGlobal, PATCH_STATE_KEY, {
      configurable: true,
      enumerable: false,
      value: state,
    });
  } catch {
    targetGlobal[PATCH_STATE_KEY] = state;
  }

  return {
    applied: true,
    reason: "applied",
    patchedSurfaces,
  };
}
