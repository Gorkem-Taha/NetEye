# NetEye

Cross-platform (**Linux**, **Windows**, **Android APK**, and **Chrome/Firefox MV3 Companion Extension**) network intelligence, live traffic monitor, interactive firewall, data exfiltration shield, and privacy/anonymity manager built with **Tauri v2**, **Rust**, **React**, **TypeScript**, and **Tailwind CSS v4** (TR / EN).

## Features (Phases 0–5 Complete)
- **Deep Network Inventory:** Interface RX/TX/packet/error/drop telemetry, link speed, routing table, ARP neighbor table with spoof/duplicate-MAC detection, Wi-Fi signal/channel/security audit, and opt-in latency/jitter/external-IP diagnostics.
- **Live Traffic & Listening Ports:** Outbound/inbound connection inspection with PID, binary path, cached SHA-256 hash, open-port exposure detection (`0.0.0.0`/`::`), offline threat database, and **Green / Yellow / Red** risk scoring.
- **Interactive Firewall & Kill-Switch:** Persistent `app`/`domain`/`ip` (CIDR)/`port` rules, SHA-256 binary integrity checks, *"Was This Action Initiated By You?"* live prompt modal, abnormal upload exfiltration shield, atomic Linux `nftables` (`table inet neteye`), and Emergency Kill-Switch (`Ctrl+Shift+K`).
- **Privacy & Anonymity Shield:** Encrypted DNS (DoH/DoT) + live local loopback UDP DNS filter proxy (60 curated offline ad/tracker/telemetry/malware/phishing domains), WireGuard `.conf` profile manager (masked keys) + split tunneling, Tor SOCKS5 mode, atomic `table inet neteye_privacy` leak protection, and 0–100 Leak Audit.
- **Android APK (`mobile/android-plugin/`):** Rootless Kotlin `NetEyeVpnService` + Tauri v2 `NetEyeAndroidPlugin`, unified single-tunnel WireGuard/Tor exit, per-app internet blocking, opt-in read-only root diagnostics, ADB bridge, and GitHub Actions APK workflow ([docs/ANDROID_BUILD.md](./docs/ANDROID_BUILD.md)).
- **Browser Companion (`extensions/browser-companion/`):** Chrome & Firefox Manifest V3 extension for WebRTC IP leak blocking, Canvas/WebGL/Audio/GPC fingerprint hardening, 26-param URL tracking stripper, and 4-byte LE Native Messaging sync (`neteye-daemon --native-messaging`, [docs/BROWSER_EXTENSION.md](./docs/BROWSER_EXTENSION.md)).

## Quick Start
```bash
pnpm install
pnpm tauri dev
```

## Verification
```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck && pnpm lint && pnpm test && pnpm build
node --test extensions/browser-companion/tests/companion.test.mjs
```

See [SPEC.md](./SPEC.md) for the full technical specification.
