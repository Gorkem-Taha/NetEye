# NetEye

**Cross-platform, offline-first network visibility, live traffic monitor, interactive firewall, encrypted DNS shield, and privacy control center** built with **Tauri v2**, **Rust**, **React**, **TypeScript**, and **Tailwind CSS** (English & Turkish).

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Zero GPL](https://img.shields.io/badge/copyleft-0%20GPL%2FAGPL-brightgreen.svg)](./scripts/verify-licenses.mjs)
[![Offline First](https://img.shields.io/badge/telemetry-zero%20%2F%20offline--first-0ea5e9.svg)](./SECURITY.md)

---

## Why NetEye?

Most desktop network monitors are either closed-source paid subscriptions, single-OS only, or leak telemetry to cloud backends. **NetEye** combines the clarity of **GlassWire**, the sensor depth of **HWiNFO**, and the control of **Little Snitch** in a fast, open, privilege-separated Rust + Tauri application:

- **Everyday Simple Mode + Expert Mode:** Switch between a clean plain-language Protection Center (with a 3-step Setup Wizard) and full network engineering depth (`Ctrl+K` command palette, routing/ARP tables, listening ports, raw sockets, SHA-256 binary integrity).
- **Human-Readable Live Traffic:** See resolved domains (from NetEye's local encrypted DNS snooping cache) and offline provider/organization attribution (*Cloudflare, GitHub, Google, Microsoft, AWS, Meta, OpenAI, LAN*, etc.) instead of opaque IP addresses.
- **30-Day Offline Traffic History:** Track 24h / 7d / 30d totals and per-application estimated RX/TX usage strictly on-device with one-click *Cut Internet* and *Clear History*.
- **Privileged Background Daemon + System Tray:** Keep the desktop UI unprivileged while delegating kernel enforcement (`nftables`, `cgroup v2`, OS DNS redirection, `wg-quick`) to `neteye-daemon --serve` over a local Unix socket, with minimize-to-tray and failsafe recovery on shutdown.
- **Real Encrypted DNS (DoH / DoT) & Curated Blocklists:** Pure-Rust `rustls` RFC 8484 DoH & RFC 7858 DoT local filter proxy, one-click OS DNS redirection with backup/restore, bulk hosts/AdGuard import, and opt-in HTTPS community feeds (*HaGeZi Light, StevenBlack, Abuse.ch URLhaus*).

---

## Platform & Enforcement Matrix

NetEye is transparent about what is kernel-enforced versus what uses an external bridge or Labs preview:

| Capability | Linux | Windows | Android (APK) | Browser (Chrome / Firefox) |
|---|---|---|---|---|
| **Network Inventory, Live Traffic & Ports** | Native (`/proc/net`, `sysinfo`) | Native (`ipconfig`, `netstat`, `arp`, `route`) | Rootless (`ConnectivityManager`) | — |
| **Domain & Provider Enrichment + 30d History** | Full (DNS cache + offline CIDR) | Full (DNS cache + offline CIDR) | — | — |
| **IP / Port / Kill-Switch Firewall** | Enforced (`nftables` via `neteye-daemon`) | Enforced (`netsh advfirewall` as Admin) | Rootless `VpnService` lockdown | Kill-Switch sync via Native Messaging |
| **Per-App & Domain Firewall** | Enforced (`cgroup v2` + DNS + Domain→IP) | Enforced (`.exe` + DNS + Domain→IP) | Rootless per-app `VpnService` | — |
| **Encrypted DNS (DoH / DoT) & Ad/Tracker Shield** | Real `rustls` DoH/DoT + `systemd-resolved` switch | Real `rustls` DoH/DoT + `netsh` preview | Real TUN DNS forwarder + instant NXDOMAIN | WebRTC / Fingerprint / 26-param URL cleaner |
| **WireGuard Tunnels** | `0600` Key Vault + `wg-quick` (daemon/root) | Profile manager + dry-run preview | Unified VPN exit plan | — |
| **Tor Routing** | Labs / External Tor SOCKS5 bridge (`127.0.0.1:9050`) | Labs / External Tor SOCKS5 bridge | Unified VPN exit plan | — |

---

## Architecture

- `crates/neteye-core` — Platform-agnostic models, Green/Yellow/Red risk scoring, threat intel, offline IP/domain enrichment, 30-day traffic history engine, DNS wire/blocklist parsers, and IPC protocol.
- `crates/neteye-platform` — OS inspectors, Linux `nftables` + `cgroup v2` & Windows firewall adapters, `rustls` DoH/DoT proxy, `SystemDnsManager`, `BlocklistFeedStore`, `WireGuardVault`, `DaemonIpcServer`/`Client`, and one-click Browser Native Messaging installer.
- `crates/neteye-daemon` — Standalone CLI & persistent privileged IPC server (`--serve`, `--status`, `--native-messaging`, `--report-md`).
- `src-tauri` — Tauri v2 desktop/mobile shell with System Tray, minimize-to-tray, strict CSP, and transparent daemon IPC delegation.
- `src/` — React 19 + TypeScript + Tailwind CSS v4 UI (`i18next` EN / TR).
- `mobile/android-plugin/` — Rootless Kotlin `NetEyeVpnService` + `NetEyeAndroidPlugin` ([docs/ANDROID_BUILD.md](./docs/ANDROID_BUILD.md)).
- `extensions/browser-companion/` — Chrome & Firefox MV3 Companion Extension ([docs/BROWSER_EXTENSION.md](./docs/BROWSER_EXTENSION.md)).
- `packaging/linux/` — Hardened `systemd` unit (`neteye-daemon.service`) and `polkit` policy (`com.owog.neteye.policy`).

---

## Quick Start

### Desktop Development

```bash
pnpm install
pnpm tauri dev
```

### Linux Privileged Background Daemon (Optional, for Kernel Enforcement)

```bash
cargo build --release -p neteye-daemon
sudo ./target/release/neteye-daemon --serve --socket /run/neteye/neteye.sock
```

For permanent service setup, inspect [packaging/linux/neteye-daemon.service](./packaging/linux/neteye-daemon.service) and [packaging/linux/com.owog.neteye.policy](./packaging/linux/com.owog.neteye.policy).

---

## Verification

```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck && pnpm lint && pnpm test && pnpm build
node --test extensions/browser-companion/tests/companion.test.mjs
node scripts/check-versions.mjs
node scripts/verify-licenses.mjs
```

---

## Security, Roadmap & License

- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Contributing:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **v1.0 Roadmap:** [docs/ROADMAP_V1.md](./docs/ROADMAP_V1.md)
- **Full Technical Specification:** [SPEC.md](./SPEC.md)
- **Releasing Guide:** [docs/RELEASING.md](./docs/RELEASING.md)
- **License:** Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE) at your option.
