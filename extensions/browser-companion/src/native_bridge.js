/**
 * NetEye Browser Shield — Native Messaging Bridge
 *
 * Connects the browser companion extension to the local NetEye desktop daemon
 * via WebExtensions Native Messaging (`com.owog.neteye.companion`).
 * Gracefully degrades to standalone mode when the desktop daemon is not running.
 */

export const NATIVE_HOST_NAME = "com.owog.neteye.companion";
export const CLIENT_NAME = "neteye-browser-companion";
export const CLIENT_VERSION = "0.1.0";

/**
 * Create a clean default desktop connection state object.
 */
export function createInitialNativeState() {
  return {
    connected: false,
    hostName: NATIVE_HOST_NAME,
    daemonVersion: null,
    killSwitchActive: false,
    privacyMode: null,
    lastSyncAt: null,
    lastError: null,
  };
}

export class NativeBridge {
  /**
   * @param {{ runtimeApi?: any, onStateChange?: (state: ReturnType<typeof createInitialNativeState>) => void }} [options]
   */
  constructor(options = {}) {
    this.runtimeApi =
      options.runtimeApi ??
      (globalThis.browser ?? globalThis.chrome)?.runtime ??
      null;
    this.onStateChange =
      typeof options.onStateChange === "function" ? options.onStateChange : null;
    this.port = null;
    this.state = createInitialNativeState();
  }

  /**
   * Return a shallow copy of the current native messaging state.
   */
  getState() {
    return { ...this.state };
  }

  /**
   * Update state and notify any registered listener.
   *
   * @param {Partial<ReturnType<typeof createInitialNativeState>>} patch
   */
  #updateState(patch) {
    this.state = { ...this.state, ...patch };
    if (this.onStateChange) {
      try {
        this.onStateChange(this.getState());
      } catch {
        // Keep bridge resilient even if a listener throws.
      }
    }
  }

  /**
   * Establish a Native Messaging port to `com.owog.neteye.companion` if not already open.
   *
   * @returns {boolean} True if a port is ready
   */
  connect() {
    if (this.port) {
      return true;
    }

    if (!this.runtimeApi || typeof this.runtimeApi.connectNative !== "function") {
      this.#updateState({
        connected: false,
        lastError: "Native Messaging API unavailable",
      });
      return false;
    }

    try {
      const port = this.runtimeApi.connectNative(NATIVE_HOST_NAME);
      if (!port) {
        this.#updateState({
          connected: false,
          lastError: "Desktop host unavailable",
        });
        return false;
      }

      this.port = port;

      if (port.onMessage && typeof port.onMessage.addListener === "function") {
        port.onMessage.addListener((message) => this.#handleMessage(message));
      }

      if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
        port.onDisconnect.addListener(() => this.#handleDisconnect());
      }

      return true;
    } catch (error) {
      this.port = null;
      this.#updateState({
        connected: false,
        lastError: error instanceof Error ? error.message : String(error),
      });
      return false;
    }
  }

  /**
   * Disconnect cleanly from the native host.
   */
  disconnect() {
    if (this.port) {
      try {
        this.port.disconnect?.();
      } catch {
        // Ignore already-closed port errors.
      }
      this.port = null;
    }
    this.#updateState({ connected: false });
  }

  /**
   * Send a typed JSON message to the desktop native messaging host.
   *
   * @param {Record<string, unknown>} payload
   * @returns {boolean}
   */
  send(payload) {
    if (!this.connect() || !this.port) {
      return false;
    }

    try {
      this.port.postMessage(payload);
      return true;
    } catch (error) {
      this.port = null;
      this.#updateState({
        connected: false,
        lastError: error instanceof Error ? error.message : String(error),
      });
      return false;
    }
  }

  /**
   * Send a `"ping"` handshake to verify desktop daemon availability.
   */
  ping() {
    return this.send({
      type: "ping",
      client: CLIENT_NAME,
      version: CLIENT_VERSION,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Request the latest desktop Kill-Switch and privacy stack status.
   */
  getStatus() {
    return this.send({
      type: "get_status",
      client: CLIENT_NAME,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Sync browser shield counters and active shield toggles to the local desktop daemon.
   *
   * @param {Record<string, unknown>} telemetry
   * @param {Record<string, unknown>} [settings]
   */
  syncTelemetry(telemetry, settings = {}) {
    return this.send({
      type: "sync_telemetry",
      client: CLIENT_NAME,
      version: CLIENT_VERSION,
      telemetry,
      settings: {
        webrtcLeakBlock: Boolean(settings.webrtcLeakBlock),
        fingerprintHardening: Boolean(settings.fingerprintHardening),
        trackingParamStripping: Boolean(settings.trackingParamStripping),
        gpcEnabled: Boolean(settings.gpcEnabled),
        exemptDomainCount: Array.isArray(settings.exemptDomains)
          ? settings.exemptDomains.length
          : 0,
      },
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Perform a full sync cycle (`ping` + `get_status` + `sync_telemetry`).
   *
   * @param {Record<string, unknown>} telemetry
   * @param {Record<string, unknown>} [settings]
   * @returns {ReturnType<typeof createInitialNativeState>}
   */
  syncNow(telemetry, settings = {}) {
    const pingOk = this.ping();
    if (pingOk) {
      this.getStatus();
      this.syncTelemetry(telemetry, settings);
    }
    return this.getState();
  }

  /**
   * Handle inbound JSON responses from `neteye-daemon --native-messaging`.
   * Accepts both camelCase and snake_case fields for Rust/JS interoperability.
   *
   * @param {any} message
   */
  #handleMessage(message) {
    if (!message || typeof message !== "object") {
      return;
    }

    const now = new Date().toISOString();
    const patch = {
      connected: true,
      lastSyncAt: now,
      lastError: null,
    };

    const daemonVersion = message.daemonVersion ?? message.daemon_version ?? message.version;
    if (typeof daemonVersion === "string" && daemonVersion.length > 0) {
      patch.daemonVersion = daemonVersion;
    }

    const killSwitch =
      message.killSwitchActive ??
      message.kill_switch_active ??
      message.killSwitch ??
      message.kill_switch;
    if (typeof killSwitch === "boolean") {
      patch.killSwitchActive = killSwitch;
    }

    const privacyMode = message.privacyMode ?? message.privacy_mode;
    if (typeof privacyMode === "string") {
      patch.privacyMode = privacyMode;
    }

    this.#updateState(patch);
  }

  /**
   * Gracefully handle host disconnect (e.g. desktop daemon not installed or stopped).
   */
  #handleDisconnect() {
    const errorMessage =
      this.runtimeApi?.lastError?.message ?? "NetEye desktop daemon is not running";
    this.port = null;
    this.#updateState({
      connected: false,
      lastError: errorMessage,
    });
  }
}
