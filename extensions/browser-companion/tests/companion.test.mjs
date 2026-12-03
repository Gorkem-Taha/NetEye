import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  TRACKING_PARAMS,
  TRACKING_PARAMS_LIST,
  cleanTrackingUrl,
  isDomainExempt,
} from "../src/url_cleaner.js";
import {
  MASKED_WEBGL_RENDERER,
  MASKED_WEBGL_VENDOR,
  WEBGL_UNMASKED_RENDERER,
  WEBGL_UNMASKED_VENDOR,
  applyFingerprintHardening,
  deterministicNoise,
} from "../src/fingerprint_core.js";
import { NATIVE_HOST_NAME, NativeBridge } from "../src/native_bridge.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..", "..");

function createMockBrowserGlobal(overrides = {}) {
  class MockCanvasRenderingContext2D {
    getImageData(_x, _y, w, h) {
      const len = Math.max(4, w * h * 4);
      const data = new Uint8ClampedArray(len);
      for (let i = 0; i < len; i += 4) {
        data[i] = 120;
        data[i + 1] = 140;
        data[i + 2] = 160;
        data[i + 3] = 255;
      }
      return { width: w, height: h, data };
    }
    putImageData() {}
  }

  class MockHTMLCanvasElement {
    constructor(width = 16, height = 16) {
      this.width = width;
      this.height = height;
      this._ctx = new MockCanvasRenderingContext2D();
    }
    getContext(kind) {
      return kind === "2d" ? this._ctx : null;
    }
    toDataURL() {
      return "data:image/png;base64,MOCKDATA";
    }
  }

  class MockWebGLRenderingContext {
    getParameter(param) {
      if (param === WEBGL_UNMASKED_VENDOR) return "NVIDIA Corporation";
      if (param === WEBGL_UNMASKED_RENDERER) return "NVIDIA GeForce RTX 4090";
      if (param === 0x1f02) return "WebGL 1.0";
      return null;
    }
  }

  class MockWebGL2RenderingContext {
    getParameter(param) {
      if (param === WEBGL_UNMASKED_VENDOR) return "AMD";
      if (param === WEBGL_UNMASKED_RENDERER) return "Radeon RX 7900 XTX";
      if (param === 0x1f02) return "WebGL 2.0";
      return null;
    }
  }

  class MockAudioBuffer {
    constructor(length = 64) {
      this._channel = new Float32Array(length);
      for (let i = 0; i < length; i += 1) {
        this._channel[i] = 0.25;
      }
    }
    getChannelData() {
      return this._channel;
    }
  }

  return {
    location: { hostname: "tracker.example.org" },
    navigator: {
      globalPrivacyControl: false,
      doNotTrack: null,
      hardwareConcurrency: 16,
      deviceMemory: 32,
    },
    CanvasRenderingContext2D: MockCanvasRenderingContext2D,
    HTMLCanvasElement: MockHTMLCanvasElement,
    WebGLRenderingContext: MockWebGLRenderingContext,
    WebGL2RenderingContext: MockWebGL2RenderingContext,
    AudioBuffer: MockAudioBuffer,
    ...overrides,
  };
}

describe("url_cleaner", () => {
  it("exports all 26 required tracking parameters", () => {
    assert.equal(TRACKING_PARAMS.size, 26);
    assert.equal(TRACKING_PARAMS_LIST.length, 26);

    const expected = [
      "utm_source",
      "utm_medium",
      "utm_campaign",
      "utm_term",
      "utm_content",
      "utm_id",
      "fbclid",
      "gclid",
      "dclid",
      "gbraid",
      "wbraid",
      "yclid",
      "mc_eid",
      "mc_cid",
      "msclkid",
      "igshid",
      "si",
      "ref_src",
      "_hsenc",
      "_hsmi",
      "mkt_tok",
      "vero_id",
      "oly_enc_id",
      "oly_anon_id",
      "spm",
      "wickedid",
    ];

    for (const param of expected) {
      assert.equal(TRACKING_PARAMS.has(param), true, `Missing tracking param: ${param}`);
    }
  });

  it("strips tracking parameters while preserving real query params and hash fragment", () => {
    const input =
      "https://example.com/article?id=42&utm_source=newsletter&fbclid=IwAR123&gclid=abc&si=xyz&page=2#comments";
    const result = cleanTrackingUrl(input);

    assert.equal(result.changed, true);
    assert.deepEqual(result.removedParams, ["utm_source", "fbclid", "gclid", "si"]);
    assert.equal(result.cleanedUrl, "https://example.com/article?id=42&page=2#comments");
  });

  it("strips every single parameter in TRACKING_PARAMS_LIST cleanly", () => {
    const query = TRACKING_PARAMS_LIST.map((p, idx) => `${p}=val${idx}`).join("&");
    const input = `https://news.example.net/story?keep=yes&${query}#top`;
    const result = cleanTrackingUrl(input);

    assert.equal(result.changed, true);
    assert.equal(result.removedParams.length, 26);
    assert.equal(result.cleanedUrl, "https://news.example.net/story?keep=yes#top");
  });

  it("strips mixed-case tracking params and removes trailing question mark when all params stripped", () => {
    const input = "https://example.com/page?UTM_MEDIUM=social&FbClid=999";
    const result = cleanTrackingUrl(input);

    assert.equal(result.changed, true);
    assert.deepEqual(result.removedParams, ["UTM_MEDIUM", "FbClid"]);
    assert.equal(result.cleanedUrl, "https://example.com/page");
  });

  it("returns unchanged for clean URLs with no tracking params", () => {
    const input = "https://example.com/search?q=neteye&sort=date#results";
    const result = cleanTrackingUrl(input);

    assert.equal(result.changed, false);
    assert.deepEqual(result.removedParams, []);
    assert.equal(result.cleanedUrl, input);
  });

  it("respects exemptDomains for exact matches and subdomains without false positives", () => {
    const exemptions = ["trusted.example.com", "*.partner.org"];

    assert.equal(isDomainExempt("trusted.example.com", exemptions), true);
    assert.equal(isDomainExempt("shop.trusted.example.com", exemptions), true);
    assert.equal(isDomainExempt("api.partner.org", exemptions), true);
    assert.equal(isDomainExempt("nottrusted.example.com", exemptions), false);

    const exemptUrl = "https://shop.trusted.example.com/item?utm_source=email&id=7";
    const result = cleanTrackingUrl(exemptUrl, exemptions);
    assert.equal(result.changed, false);
    assert.deepEqual(result.removedParams, []);
    assert.equal(result.cleanedUrl, exemptUrl);
  });

  it("handles invalid and non-HTTP(S) URLs safely without throwing", () => {
    const cases = [
      "",
      "not a valid url",
      "chrome://extensions/?utm_source=test",
      "about:debugging#/runtime/this-firefox",
      "file:///tmp/test.html?fbclid=123",
      "javascript:alert(1)",
    ];

    for (const raw of cases) {
      const result = cleanTrackingUrl(raw);
      assert.equal(result.changed, false);
      assert.deepEqual(result.removedParams, []);
      assert.equal(result.cleanedUrl, raw);
    }

    const nullResult = cleanTrackingUrl(/** @type {any} */ (null));
    assert.equal(nullResult.changed, false);
    assert.equal(nullResult.cleanedUrl, "");
  });
});

describe("fingerprint_core", () => {
  it("deterministicNoise returns stable values in [-1, 0, 1] with full range distribution", () => {
    const seen = new Set();
    for (let i = 0; i < 100; i += 1) {
      const a = deterministicNoise("session-seed-alpha", i);
      const b = deterministicNoise("session-seed-alpha", i);
      assert.equal(a, b);
      assert.ok(a === -1 || a === 0 || a === 1, `Unexpected noise value: ${a}`);
      seen.add(a);
    }
    assert.equal(seen.has(-1), true);
    assert.equal(seen.has(0), true);
    assert.equal(seen.has(1), true);
  });

  it("hardens navigator, WebGL/WebGL2, Canvas, and AudioBuffer and reports mitigations", () => {
    const mockGlobal = createMockBrowserGlobal();
    const mitigations = [];

    const outcome = applyFingerprintHardening(mockGlobal, {
      enabled: true,
      gpcEnabled: true,
      seed: "unit-test-seed-42",
      onMitigated: (event) => mitigations.push(event),
    });

    assert.equal(outcome.applied, true);
    assert.ok(outcome.patchedSurfaces.includes("navigator"));
    assert.ok(outcome.patchedSurfaces.includes("canvas.getImageData"));
    assert.ok(outcome.patchedSurfaces.includes("canvas.toDataURL"));
    assert.ok(outcome.patchedSurfaces.includes("webgl"));
    assert.ok(outcome.patchedSurfaces.includes("webgl2"));
    assert.ok(outcome.patchedSurfaces.includes("audio"));

    // Navigator GPC, DNT & hardware clamping
    assert.equal(mockGlobal.navigator.globalPrivacyControl, true);
    assert.equal(mockGlobal.navigator.doNotTrack, "1");
    assert.equal(mockGlobal.navigator.hardwareConcurrency, 4);
    assert.equal(mockGlobal.navigator.deviceMemory, 8);

    // WebGL & WebGL2 spoofing (and pass-through for non-sensitive params)
    const gl = new mockGlobal.WebGLRenderingContext();
    assert.equal(gl.getParameter(WEBGL_UNMASKED_VENDOR), MASKED_WEBGL_VENDOR);
    assert.equal(gl.getParameter(WEBGL_UNMASKED_RENDERER), MASKED_WEBGL_RENDERER);
    assert.equal(gl.getParameter(0x1f02), "WebGL 1.0");

    const gl2 = new mockGlobal.WebGL2RenderingContext();
    assert.equal(gl2.getParameter(WEBGL_UNMASKED_VENDOR), MASKED_WEBGL_VENDOR);
    assert.equal(gl2.getParameter(WEBGL_UNMASKED_RENDERER), MASKED_WEBGL_RENDERER);
    assert.equal(gl2.getParameter(0x1f02), "WebGL 2.0");

    // Canvas deterministic pixel perturbation (alpha channel preserved)
    const ctx = new mockGlobal.CanvasRenderingContext2D();
    const img1 = ctx.getImageData(0, 0, 8, 8);
    const img2 = ctx.getImageData(0, 0, 8, 8);
    assert.deepEqual(Array.from(img1.data), Array.from(img2.data));

    let pixelDiffs = 0;
    for (let i = 0; i < img1.data.length; i += 4) {
      assert.equal(img1.data[i + 3], 255, "Alpha channel must remain untouched");
      if (img1.data[i] !== 120 || img1.data[i + 1] !== 140 || img1.data[i + 2] !== 160) {
        pixelDiffs += 1;
      }
      assert.ok(Math.abs(img1.data[i] - 120) <= 1);
    }
    assert.ok(pixelDiffs > 0, "Canvas getImageData should apply subtle deterministic noise");

    // Canvas toDataURL triggers mitigation callback
    const canvas = new mockGlobal.HTMLCanvasElement(8, 8);
    const dataUrl = canvas.toDataURL();
    assert.equal(dataUrl, "data:image/png;base64,MOCKDATA");

    // AudioBuffer inaudible deterministic micro-noise (without double-noising same buffer)
    const audio = new mockGlobal.AudioBuffer(64);
    const samplesFirst = audio.getChannelData(0);
    const snapshotAfterFirst = Float32Array.from(samplesFirst);
    const samplesSecond = audio.getChannelData(0);
    assert.deepEqual(Array.from(samplesSecond), Array.from(snapshotAfterFirst));

    let maxDelta = 0;
    let nonZeroDeltas = 0;
    for (let i = 0; i < samplesFirst.length; i += 1) {
      const diff = Math.abs(samplesFirst[i] - 0.25);
      if (diff > 0) nonZeroDeltas += 1;
      if (diff > maxDelta) maxDelta = diff;
    }
    assert.ok(nonZeroDeltas > 0, "AudioBuffer channel should contain deterministic micro-noise");
    assert.ok(maxDelta <= 2e-7, `Audio noise must stay inaudible (got ${maxDelta})`);

    // Mitigation callback invoked across all surfaces
    const surfaces = new Set(mitigations.map((m) => m.surface));
    assert.equal(surfaces.has("webgl"), true);
    assert.equal(surfaces.has("canvas"), true);
    assert.equal(surfaces.has("audio"), true);
  });

  it("does nothing when enabled is false", () => {
    const mockGlobal = createMockBrowserGlobal();
    const mitigations = [];

    const outcome = applyFingerprintHardening(mockGlobal, {
      enabled: false,
      onMitigated: (e) => mitigations.push(e),
    });

    assert.equal(outcome.applied, false);
    assert.equal(outcome.reason, "disabled");
    assert.equal(mockGlobal.navigator.globalPrivacyControl, false);
    assert.equal(mockGlobal.navigator.hardwareConcurrency, 16);
    assert.equal(mockGlobal.navigator.deviceMemory, 32);

    const gl = new mockGlobal.WebGLRenderingContext();
    assert.equal(gl.getParameter(WEBGL_UNMASKED_VENDOR), "NVIDIA Corporation");
    assert.equal(gl.getParameter(WEBGL_UNMASKED_RENDERER), "NVIDIA GeForce RTX 4090");

    const ctx = new mockGlobal.CanvasRenderingContext2D();
    const img = ctx.getImageData(0, 0, 4, 4);
    assert.equal(img.data[0], 120);
    assert.equal(mitigations.length, 0);
  });

  it("skips hardening when domain is exempt", () => {
    const mockGlobal = createMockBrowserGlobal({
      location: { hostname: "app.exempt.example" },
    });

    const outcome = applyFingerprintHardening(mockGlobal, {
      enabled: true,
      exemptDomains: ["exempt.example"],
    });

    assert.equal(outcome.applied, false);
    assert.equal(outcome.reason, "exempt");
    assert.equal(mockGlobal.navigator.hardwareConcurrency, 16);
  });
});

describe("fingerprint_guard MAIN-world script", () => {
  it("runs cleanly as a classic script, hardens APIs, emits events, and reacts to config-sync", () => {
    const guardSource = readFileSync(
      path.join(EXT_ROOT, "src", "fingerprint_guard.js"),
      "utf8"
    );

    const listeners = new Map();
    const emittedEvents = [];

    class MockCustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    }

    const mockEnv = createMockBrowserGlobal({
      CustomEvent: MockCustomEvent,
      document: {
        documentElement: {
          dataset: {
            neteyeShieldConfig: JSON.stringify({
              enabled: true,
              gpcEnabled: true,
              exempt: false,
              hostname: "demo.example.com",
              seed: "sandbox-seed",
            }),
          },
        },
      },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      dispatchEvent(evt) {
        emittedEvents.push(evt);
        const handler = listeners.get(evt.type);
        if (handler) handler(evt);
      },
    });
    mockEnv.globalThis = mockEnv;

    vm.runInNewContext(guardSource, mockEnv);

    // Dataset entry should be cleaned up immediately after reading
    assert.equal(mockEnv.document.documentElement.dataset.neteyeShieldConfig, undefined);
    assert.equal(mockEnv.navigator.globalPrivacyControl, true);
    assert.equal(mockEnv.navigator.hardwareConcurrency, 4);

    const gl = new mockEnv.WebGLRenderingContext();
    assert.equal(gl.getParameter(WEBGL_UNMASKED_VENDOR), MASKED_WEBGL_VENDOR);
    assert.ok(
      emittedEvents.some(
        (e) => e.type === "neteye:fingerprint-mitigated" && e.detail.surface === "webgl"
      )
    );

    // Simulate live site exemption pushed from content_bridge.js
    mockEnv.dispatchEvent(
      new MockCustomEvent("neteye:config-sync", {
        detail: { enabled: true, gpcEnabled: true, exempt: true },
      })
    );
    assert.equal(mockEnv.navigator.hardwareConcurrency, 16);
    assert.equal(gl.getParameter(WEBGL_UNMASKED_VENDOR), "NVIDIA Corporation");
  });
});

describe("native_bridge", () => {
  it("connects to com.owog.neteye.companion, mirrors Kill-Switch, and handles disconnects gracefully", () => {
    assert.equal(NATIVE_HOST_NAME, "com.owog.neteye.companion");

    const posted = [];
    let messageHandler = null;
    let disconnectHandler = null;
    const mockRuntime = {
      lastError: null,
      connectNative(hostName) {
        assert.equal(hostName, "com.owog.neteye.companion");
        return {
          postMessage(msg) {
            posted.push(msg);
          },
          disconnect() {},
          onMessage: {
            addListener(fn) {
              messageHandler = fn;
            },
          },
          onDisconnect: {
            addListener(fn) {
              disconnectHandler = fn;
            },
          },
        };
      },
    };

    const transitions = [];
    const bridge = new NativeBridge({
      runtimeApi: mockRuntime,
      onStateChange: (s) => transitions.push(s),
    });

    bridge.syncNow(
      { trackingParamsStripped: 5, fingerprintsMitigated: 3, webrtcLeaksBlocked: 1 },
      { webrtcLeakBlock: true, fingerprintHardening: true, trackingParamStripping: true, gpcEnabled: true }
    );

    assert.deepEqual(
      posted.map((m) => m.type),
      ["ping", "get_status", "sync_telemetry"]
    );

    // Simulate desktop daemon replying with active Kill-Switch (snake_case from Rust)
    messageHandler({
      type: "status",
      daemon_version: "0.1.0",
      kill_switch_active: true,
      privacy_mode: "tor",
    });

    const connectedState = bridge.getState();
    assert.equal(connectedState.connected, true);
    assert.equal(connectedState.daemonVersion, "0.1.0");
    assert.equal(connectedState.killSwitchActive, true);
    assert.equal(connectedState.privacyMode, "tor");

    // Simulate desktop daemon stopping
    mockRuntime.lastError = { message: "Specified native messaging host not found." };
    disconnectHandler();

    const offlineState = bridge.getState();
    assert.equal(offlineState.connected, false);
    assert.equal(offlineState.lastError, "Specified native messaging host not found.");
    assert.ok(transitions.length >= 2);
  });
});

describe("MV3 manifests and DNR ruleset validation", () => {
  const expectedPermissions = [
    "privacy",
    "declarativeNetRequest",
    "storage",
    "tabs",
    "nativeMessaging",
  ];

  it("manifest.json (Chrome MV3) is valid and references existing files", () => {
    const manifest = JSON.parse(readFileSync(path.join(EXT_ROOT, "manifest.json"), "utf8"));

    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.name, "NetEye Browser Shield");
    assert.equal(manifest.version, "0.1.0");
    assert.deepEqual(manifest.permissions, expectedPermissions);
    assert.equal(manifest.background.service_worker, "src/background.js");
    assert.equal(manifest.background.type, "module");
    assert.equal(manifest.action.default_popup, "popup/popup.html");

    const rulesets = manifest.declarative_net_request.rule_resources;
    assert.equal(rulesets.length, 1);
    assert.equal(rulesets[0].id, "tracking_params");
    assert.equal(rulesets[0].enabled, true);
    assert.equal(rulesets[0].path, "rules/tracking_params.json");

    assert.equal(manifest.content_scripts.length, 2);
    const isolated = manifest.content_scripts.find((c) => c.world === "ISOLATED");
    const main = manifest.content_scripts.find((c) => c.world === "MAIN");
    assert.ok(isolated);
    assert.ok(main);
    assert.equal(isolated.run_at, "document_start");
    assert.equal(main.run_at, "document_start");
    assert.deepEqual(isolated.js, ["src/content_bridge.js"]);
    assert.deepEqual(main.js, ["src/fingerprint_guard.js"]);

    // Verify all referenced asset paths exist on disk
    const referencedFiles = [
      manifest.background.service_worker,
      manifest.action.default_popup,
      rulesets[0].path,
      ...isolated.js,
      ...main.js,
    ];
    for (const relPath of referencedFiles) {
      assert.equal(
        existsSync(path.join(EXT_ROOT, relPath)),
        true,
        `Referenced file does not exist: ${relPath}`
      );
    }
  });

  it("manifest.firefox.json (Firefox MV3) is valid and mirrors Chrome permissions/rules", () => {
    const firefox = JSON.parse(
      readFileSync(path.join(EXT_ROOT, "manifest.firefox.json"), "utf8")
    );

    assert.equal(firefox.manifest_version, 3);
    assert.equal(firefox.name, "NetEye Browser Shield");
    assert.equal(firefox.version, "0.1.0");
    assert.deepEqual(firefox.permissions, expectedPermissions);
    assert.deepEqual(firefox.background.scripts, ["src/background.js"]);
    assert.equal(firefox.background.type, "module");
    assert.equal(firefox.browser_specific_settings.gecko.id, "neteye-companion@owog.dev");
    assert.equal(firefox.browser_specific_settings.gecko.strict_min_version, "128.0");
    assert.equal(firefox.declarative_net_request.rule_resources[0].id, "tracking_params");
    assert.equal(firefox.content_scripts.length, 2);
  });

  it("rules/tracking_params.json contains valid DNR rules for all 26 params and Sec-GPC: 1", () => {
    const rules = JSON.parse(
      readFileSync(path.join(EXT_ROOT, "rules", "tracking_params.json"), "utf8")
    );

    assert.ok(Array.isArray(rules));
    assert.equal(rules.length, 2);

    const ids = new Set(rules.map((r) => r.id));
    assert.equal(ids.size, rules.length, "DNR rule IDs must be unique");
    for (const rule of rules) {
      assert.ok(Number.isInteger(rule.id) && rule.id >= 1, "DNR rule ID must be positive integer");
    }

    const redirectRule = rules.find((r) => r.action?.type === "redirect");
    assert.ok(redirectRule, "Missing tracking param redirect rule");
    const removedParams = redirectRule.action.redirect.transform.queryTransform.removeParams;
    assert.deepEqual(removedParams, [...TRACKING_PARAMS_LIST]);

    const gpcRule = rules.find((r) => r.action?.type === "modifyHeaders");
    assert.ok(gpcRule, "Missing Sec-GPC modifyHeaders rule");
    const gpcHeader = gpcRule.action.requestHeaders.find((h) => h.header === "Sec-GPC");
    assert.deepEqual(gpcHeader, {
      header: "Sec-GPC",
      operation: "set",
      value: "1",
    });
  });

  it("keeps native messaging host name consistent with docs/BROWSER_EXTENSION.md", () => {
    const docPath = path.join(REPO_ROOT, "docs", "BROWSER_EXTENSION.md");
    assert.equal(existsSync(docPath), true, "docs/BROWSER_EXTENSION.md must exist");
    const docText = readFileSync(docPath, "utf8");
    assert.ok(
      docText.includes(NATIVE_HOST_NAME),
      `docs/BROWSER_EXTENSION.md should document ${NATIVE_HOST_NAME}`
    );
  });
});
