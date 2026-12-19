# NetEye — v1.0 Production Roadmap

This roadmap tracks the transition of NetEye from a feature-complete beta prototype (`v0.2.0-beta`) into a reliable, everyday cross-platform network monitor, firewall, and privacy shield that both everyday users and power users can trust.

All dependencies across every phase strictly remain **MIT / Apache-2.0 / BSD / ISC / MPL-2.0 / CDLA-Permissive** (zero GPL/AGPL copyleft code).

---

## Phase 1 — Persistent Daemon, IPC, System Tray, Real DoH/DoT & Traffic Enrichment *(Completed)*
**Goal:** Make core desktop protection real instead of dry-run, keep NetEye running quietly in the system tray, encrypt DNS upstream traffic, and show human-readable domains & organizations instead of raw IPs.

- **Persistent `neteye-daemon` & Local IPC (`--serve`):**
  - Long-running daemon server over authenticated local Unix domain sockets (`/run/neteye/neteye.sock` or `$XDG_RUNTIME_DIR/neteye.sock`, configurable via `--socket`) using newline-delimited JSON RPC.
  - Transparent `DaemonClient` bridge in `src-tauri`: automatically delegates firewall rules, Kill-Switch, and privacy leak-protection sync to the running privileged daemon; falls back cleanly to local mode when the daemon is not running.
  - Linux packaging templates: `packaging/linux/neteye-daemon.service` (`systemd`) and `packaging/linux/com.owog.neteye.policy` (`polkit`), plus safe shutdown / Kill-Switch failsafe.
- **System Tray & Desktop Hardening (`src-tauri`):**
  - Native Tauri v2 System Tray icon with live menu (*Show / Hide NetEye*, *Toggle Emergency Kill-Switch*, *Refresh*, *Quit*) and minimize-to-tray on window close.
  - Strict Content-Security-Policy (CSP) in `tauri.conf.json`.
  - Upgrade on-demand external IP diagnostics from cleartext HTTP to **HTTPS (TLS)**.
  - Synchronize workspace/app versions (`0.3.0-dev` / aligned across `Cargo.toml`, `package.json`, `tauri.conf.json`).
- **Real Encrypted Upstream DNS (DoH & DoT) + DNS Snooping Cache:**
  - Real RFC 8484 **DNS-over-HTTPS** (`POST application/dns-message` over TLS) and RFC 7858 **DNS-over-TLS** (`port 853` length-prefixed TLS) forwarding in `LocalDnsProxyHandle` using pure-Rust `rustls` + `webpki-roots`.
  - Parse DNS `A`/`AAAA` answers from live proxy traffic into a thread-safe IP→Domain cache (`DnsSnoopingCache`) so live connections resolve to the exact domain name requested.
  - Support importing standard hosts / domain-list blocklist files (Hagezi, OISD, StevenBlack format) with fast suffix matching.
- **Human-Readable Live Traffic Enrichment (Domain & Organization):**
  - Offline IPv4/IPv6 CIDR→Organization intelligence (Cloudflare, Google, Microsoft, Amazon AWS, Meta, Apple, GitHub, Fastly, Akamai, Discord, Valve/Steam, Hetzner, DigitalOcean, Private/LAN) + DNS snooping cache integration.
  - Surface daemon IPC status, resolved domains, and provider organizations cleanly in `OverviewTab` and `LiveTrafficTab` (TR/EN).

---

## Phase 2 — Real Kernel App/Domain Firewall & One-Click System DNS *(Completed)*
**Goal:** Enforce per-application and per-domain rules at the OS kernel level and pause suspicious first-time connections until the user decides.

- **Linux:** cgroup v2 / `NFQUEUE` or eBPF (`aya`, MIT/Apache-2.0) per-process filtering and real connection hold for *"Was This Action Initiated By You?"* prompts.
- **Windows:** Replace `netsh advfirewall` wrapper with native **Windows Filtering Platform (WFP)** (`windows` crate, MIT/Apache-2.0) + Windows Service + Named Pipe IPC + failsafe watchdog.
- **System DNS Switcher:** One-click routing of OS DNS (`systemd-resolved`/NetworkManager on Linux, adapter DNS on Windows) to NetEye's local DoH/DoT proxy with automatic restore on exit/crash.
- **Opt-In Curated Threat & Ad Blocklists:** User-triggered download & SHA-256 verification of large community lists (OISD, Hagezi, Abuse.ch Feodo/URLhaus) cached locally offline.

---

## Phase 3 — Everyday UX, Per-App Bandwidth History & Onboarding *(Completed)*
**Goal:** Make NetEye approachable for non-technical users while preserving full power-user depth.

- **Per-App Bandwidth & SQLite History:** Track live per-process KB/s and store 24h / 7d / 30d usage totals in a local offline SQLite database.
- **Simple Mode vs. Expert Mode + 3-Step Onboarding Wizard:**
  - Simple Mode: Protection score, top bandwidth apps, one-click per-app internet switches, clear plain-language alerts.
  - Expert Mode: Full routing/ARP tables, listening ports, raw sockets, SHA-256 verification, and kernel ruleset previews.
- **Native Desktop Integration:** OS notifications (`tauri-plugin-notification`), start-at-login (`tauri-plugin-autostart`), one-click Chrome/Firefox Native Messaging host installer, and modular React state/hooks split out of `src/App.tsx`.

---

## Phase 4 — Real Tunnels (WireGuard/Tor) & Android `smoltcp` Forwarder *(Completed)*
**Goal:** Complete encrypted tunneling and make the Android APK production-usable on everyday devices.

- **WireGuard & Keyring:** Real `boringtun` / OS WireGuard tunnel lifecycle with private keys stored securely in OS Keyring (Linux Secret Service / Windows Credential Manager) instead of volatile RAM.
- **Android Full Packet Forwarder:** Integrate Rust JNI + `smoltcp` TCP/UDP/DNS forwarding into `NetEyeVpnService` so non-blocked traffic flows reliably through the unified TUN, plus release keystore signing.
- **Labs / Beta Feature Flags:** Clearly gate any incomplete experimental transport (e.g., embedded `arti` Tor) behind explicit Labs toggles so default screens only expose 100% enforced features.

---

## Phase 5 — Public Launch, Trust & Distribution *(Completed)*
**Goal:** Ship signed, auto-updating builds with strong community and commercial-ready repository hygiene.

- **Signed Auto-Updates & Packaging:** `tauri-plugin-updater`, code signing (Windows SmartScreen / SignPath), Winget, Flatpak, AUR, and macOS (`.dmg` + Homebrew) evaluation.
- **Repository & Compliance:** Root `LICENSE-MIT` + `LICENSE-APACHE`, `SECURITY.md`, `CONTRIBUTING.md`, PR/push CI workflow (`.github/workflows/ci.yml`) with automated `cargo-deny` zero-GPL verification, and a visual README with screenshots/GIFs and honest platform support matrix.
