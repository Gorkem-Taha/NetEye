# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **NetEye** (including firewall/nftables/netsh command injection, daemon IPC privilege escalation, DNS proxy parser bugs, WireGuard key leakage, or CSP/WebView bypasses), please report it responsibly:

- **Do not** open a public GitHub issue for unpatched security vulnerabilities.
- Use GitHub Private Vulnerability Reporting (Security Advisories) on `Gorkem-Taha/NetEye`, or contact the maintainer directly via email (`gorkemtaha1000@gmail.com`).
- Include reproduction steps, OS/version details, and impact assessment.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

## Security Architecture & Guarantees

- **Offline-First & Zero Telemetry:** NetEye never transmits traffic logs, connection histories, firewall rules, or telemetry to any external server. External lookups (external IP check over HTTPS, opt-in curated blocklist downloads) occur strictly on explicit user action.
- **Privilege Separation:** The Tauri desktop UI runs with standard user permissions. Kernel enforcement (`nftables`, `cgroup v2`, system DNS redirection, `wg-quick`) is isolated inside the optional privileged `neteye-daemon` over an authenticated local Unix domain socket with strict frame size limits (`1 MiB`).
- **Injection-Safe Firewall & DNS Generation:** All IP addresses, CIDR ranges, ports, Linux `cgroup v2` scopes, network interface names, and Windows `.exe` paths are strictly parsed and validated before generating OS firewall or DNS commands.
- **Key Material Protection:** WireGuard private keys are never serialized into `privacy_state.json`, audit reports, or UI snapshots. When disk storage is enabled, `.conf` files are written inside `$XDG_DATA_HOME/neteye/wireguard` (`0700` dir, `0600` owner-only file) and zero-wiped upon deletion.
- **Strict WebView CSP:** The desktop UI enforces a strict Content Security Policy in `src-tauri/tauri.conf.json`.
- **Failsafe Recovery:** Explicit daemon shutdown automatically disarms an active Kill-Switch and restores backed-up OS DNS settings so the host is never left locked out of network access.
