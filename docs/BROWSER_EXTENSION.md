# NetEye Browser Shield — Companion Extension Guide

**NetEye Browser Shield** (`extensions/browser-companion/`) is the Phase 5 Manifest V3 companion extension for **Chrome / Chromium / Brave** and **Firefox (128+)**.

It extends NetEye's OS-level network privacy controls into the browser layer with:

- **WebRTC IP Leak Protection** — Forces `disable_non_proxied_udp` via the WebExtensions `privacy` API so WebRTC cannot expose local/real IP addresses outside a WireGuard or Tor tunnel.
- **Browser Fingerprint Hardening** — Hardens Canvas (`toDataURL`, `getImageData`), WebGL/WebGL2 (`UNMASKED_VENDOR_WEBGL`, `UNMASKED_RENDERER_WEBGL`), AudioBuffer (`getChannelData`), and Navigator (`hardwareConcurrency`, `deviceMemory`, `globalPrivacyControl`, `doNotTrack`) at `document_start`.
- **Tracking Parameter Stripping** — Removes 26 common tracking parameters (`utm_*`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `yclid`, `mc_eid`, `mc_cid`, `msclkid`, `igshid`, `si`, `ref_src`, `_hsenc`, `_hsmi`, `mkt_tok`, `vero_id`, `oly_enc_id`, `oly_anon_id`, `spm`, `wickedid`) via MV3 `declarativeNetRequest` and SPA fallback logic.
- **Global Privacy Control (GPC)** — Injects the `Sec-GPC: 1` HTTP header and `navigator.globalPrivacyControl = true`.
- **Local Desktop Coordination** — Connects to the local `neteye-daemon` over WebExtensions Native Messaging (`com.owog.neteye.companion`) to mirror desktop Kill-Switch state and sync local shield counters without sending any data to external servers.

> **License & Dependency Policy:** Pure vanilla ES modules with **zero external npm dependencies** and **zero GPL/AGPL code**.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    Page["Web Page (MAIN World)<br/>src/fingerprint_guard.js"] <-->|"CustomEvent + dataset"| Bridge["Content Bridge (ISOLATED World)<br/>src/content_bridge.js"]
    Bridge <-->|"runtime.sendMessage"| BG["Background Worker<br/>src/background.js"]
    Popup["Popup UI (TR / EN)<br/>popup/popup.html"] <-->|"runtime.sendMessage"| BG
    BG --> DNR["declarativeNetRequest<br/>rules/tracking_params.json"]
    BG --> WebRTC["privacy.network<br/>webRTCIPHandlingPolicy"]
    BG <-->|"Native Messaging<br/>com.owog.neteye.companion"| Daemon["neteye-daemon --native-messaging"]
```

### Least-Privilege Permissions

Both `manifest.json` (Chromium) and `manifest.firefox.json` (Firefox) request only 5 minimal permissions:

| Permission | Purpose |
|---|---|
| `privacy` | Configure `webRTCIPHandlingPolicy` (`disable_non_proxied_udp` / `default`) |
| `declarativeNetRequest` | Strip tracking query parameters and set `Sec-GPC: 1` with zero host-permission scraping |
| `storage` | Persist local settings, per-site exemptions, and offline counters |
| `tabs` | Read the active tab hostname for one-click Site Exemption and clean SPA tracking URLs |
| `nativeMessaging` | Communicate locally with `com.owog.neteye.companion` (`neteye-daemon`) |

---

## 2. Installing Unpacked in Chrome / Chromium / Brave

1. Open your Chromium-based browser and navigate to:
   - Chrome / Chromium: `chrome://extensions`
   - Brave: `brave://extensions`
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the directory:
   ```text
   <repo-root>/extensions/browser-companion
   ```
5. Pin **NetEye Browser Shield** to the toolbar and click the icon to verify the popup (instant **TR / EN** switcher, 4 shield toggles, active site exemption, and live counters).

---

## 3. Installing Temporarily in Firefox (128+)

Firefox MV3 uses `background.scripts` and `browser_specific_settings.gecko`, which are defined in `extensions/browser-companion/manifest.firefox.json`.

Create a clean temporary staging folder with the Firefox manifest before loading into `about:debugging`:

### Linux / macOS

```bash
mkdir -p /tmp/neteye-firefox-ext
cp -r extensions/browser-companion/* /tmp/neteye-firefox-ext/
cp extensions/browser-companion/manifest.firefox.json /tmp/neteye-firefox-ext/manifest.json
```

### Windows (PowerShell)

```powershell
$dest = "$env:TEMP\neteye-firefox-ext"
Remove-Item -Recurse -Force $dest -ErrorAction SilentlyContinue
Copy-Item -Recurse extensions\browser-companion $dest
Copy-Item extensions\browser-companion\manifest.firefox.json "$dest\manifest.json" -Force
```

Then in Firefox:

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...**.
3. Select `manifest.json` inside `/tmp/neteye-firefox-ext` (or `%TEMP%\neteye-firefox-ext`).

---

## 4. Native Messaging Host Setup (`com.owog.neteye.companion`)

The extension operates cleanly in **Standalone** mode even when `neteye-daemon` is not running. To enable live Kill-Switch mirroring and telemetry synchronization with the NetEye desktop app, register the Native Messaging host manifest pointing to `neteye-daemon --native-messaging`.

### Wrapper Script (Linux)

Native Messaging host manifests execute a single binary path without CLI arguments, so create a tiny executable launcher (for example `/usr/local/bin/neteye-native-host`):

```bash
#!/usr/bin/env sh
exec /usr/local/bin/neteye-daemon --native-messaging
```

```bash
chmod +x /usr/local/bin/neteye-native-host
```

### Host Manifest — Chromium / Chrome / Brave

Save as `com.owog.neteye.companion.json`:

```json
{
  "name": "com.owog.neteye.companion",
  "description": "NetEye Desktop Native Messaging Host",
  "path": "/usr/local/bin/neteye-native-host",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://<YOUR_UNPACKED_EXTENSION_ID>/"
  ]
}
```

Install paths on **Linux**:
- Chrome: `~/.config/google-chrome/NativeMessagingHosts/com.owog.neteye.companion.json`
- Chromium: `~/.config/chromium/NativeMessagingHosts/com.owog.neteye.companion.json`
- Brave: `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.owog.neteye.companion.json`

### Host Manifest — Firefox

Save as `com.owog.neteye.companion.json` (note `allowed_extensions` instead of `allowed_origins`):

```json
{
  "name": "com.owog.neteye.companion",
  "description": "NetEye Desktop Native Messaging Host",
  "path": "/usr/local/bin/neteye-native-host",
  "type": "stdio",
  "allowed_extensions": [
    "neteye-companion@owog.dev"
  ]
}
```

Install path on **Linux**:
- Firefox: `~/.mozilla/native-messaging-hosts/com.owog.neteye.companion.json`

### Windows Registry Registration

On Windows, save the JSON manifest (pointing `"path"` to a `.cmd` wrapper such as `C:\\Program Files\\NetEye\\neteye-native-host.cmd` running `neteye-daemon.exe --native-messaging`) and register its absolute path as the `(Default)` string value under:

- Chrome: `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.owog.neteye.companion`
- Chromium: `HKCU\Software\Chromium\NativeMessagingHosts\com.owog.neteye.companion`
- Firefox: `HKCU\Software\Mozilla\NativeMessagingHosts\com.owog.neteye.companion`

### Native Messaging Protocol

Standard WebExtensions Native Messaging framing (4-byte little-endian unsigned length prefix + UTF-8 JSON payload):

| Direction | `type` | Key Fields |
|---|---|---|
| Extension → Daemon | `ping` | `client`, `version`, `timestamp` |
| Extension → Daemon | `get_status` | `client`, `timestamp` |
| Extension → Daemon | `sync_telemetry` | `telemetry` (`trackingParamsStripped`, `fingerprintsMitigated`, `webrtcLeaksBlocked`), `settings` |
| Daemon → Extension | `pong` / `status` / `kill_switch_changed` | `daemon_version`, `kill_switch_active`, `privacy_mode` |

When `kill_switch_active` is `true`, the extension highlights the desktop status pill in red and displays a `KILL` badge on the toolbar icon.

---

## 5. Verification & Testing

### Automated Unit Tests (Zero npm dependencies)

Run the built-in Node test suite from the repository root:

```bash
node --test extensions/browser-companion/tests/companion.test.mjs
```

Verify syntax across all JavaScript files:

```bash
node --check extensions/browser-companion/src/*.js extensions/browser-companion/popup/popup.js
```

### Manual Browser Verification

1. **Tracking Parameter Stripping:**
   Navigate to:
   ```text
   https://example.com/?q=neteye&utm_source=test&fbclid=abc123&gclid=xyz#section
   ```
   Confirm the address bar resolves cleanly to `https://example.com/?q=neteye#section`.

2. **Global Privacy Control & Navigator Hardening:**
   Open DevTools Console on any `https://` page and evaluate:
   ```js
   ({
     gpc: navigator.globalPrivacyControl,
     dnt: navigator.doNotTrack,
     cores: navigator.hardwareConcurrency,
     memory: navigator.deviceMemory,
   })
   ```
   Expected: `gpc: true`, `dnt: "1"`, `cores <= 4`, `memory <= 8`.

3. **WebGL Vendor/Renderer Masking:**
   In DevTools Console:
   ```js
   const gl = document.createElement("canvas").getContext("webgl");
   const ext = gl?.getExtension("WEBGL_debug_renderer_info");
   [gl?.getParameter(ext.UNMASKED_VENDOR_WEBGL), gl?.getParameter(ext.UNMASKED_RENDERER_WEBGL)]
   ```
   Expected: `["NetEye Generic GPU", "NetEye Masked WebGL Renderer"]` and the popup **Fingerprints Masked** counter increments.

4. **WebRTC Leak Protection:**
   Visit a WebRTC diagnostic test page (e.g., `https://browserleaks.com/webrtc`) while **WebRTC Leak Block** is enabled and verify local/non-proxied UDP IP candidates are suppressed.

5. **Per-Site Exemption:**
   Click **Exempt This Site** in the popup, reload the tab, and confirm the site's original Navigator/WebGL values and query parameters pass through untouched.
