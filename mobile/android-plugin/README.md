# NetEye Android Native Plugin (`mobile/android-plugin`)

Native Kotlin Android module providing NetEye's rootless `VpnService` firewall, offline DNS ad/tracker inspection, unified single-tunnel WireGuard/Tor exit policy enforcement, rootless network inventory, and opt-in read-only root diagnostics for Tauri v2 Android builds.

## License Compliance

This module uses **zero GPL/AGPL dependencies**. Every library is permissive (Apache-2.0 / MIT / BSD):

- Android SDK (`android.net.VpnService`, `ConnectivityManager`, `PackageManager`, `org.json`)
- `androidx.core:core-ktx` (Apache-2.0)
- `androidx.activity:activity-ktx` (Apache-2.0)
- `:tauri-android` (Apache-2.0 / MIT)

## Components

| File | Purpose |
| --- | --- |
| `src/main/java/com/owog/neteye/NetEyeVpnService.kt` | Foreground Android `VpnService` (`NetEye Shield`) implementing `AndroidVpnIntentPlan`, self-loop exclusion, per-app firewall / single-tunnel exit routing, and an RFC 1035 IPv4/UDP DNS inspection loop. |
| `src/main/java/com/owog/neteye/NetEyeAndroidPlugin.kt` | Tauri v2 `@TauriPlugin` exposing `@Command` bridges to Rust/WebView (`listInstalledApps`, `prepareAndStartVpn`, `stopVpn`, `syncVpnPolicy`, `getAndroidNetworkInfo`, `detectRootAccess`, `collectRootDiagnostics`). |
| `src/main/AndroidManifest.xml` | Declares required network, notification, foreground-service (`specialUse`), and `QUERY_ALL_PACKAGES` permissions plus `NetEyeVpnService` (`BIND_VPN_SERVICE`). |
| `build.gradle.kts` / `settings.gradle.kts` | Gradle Kotlin DSL Android library configuration (`compileSdk = 35`, `minSdk = 26`, Java 17). |

## `AndroidVpnIntentPlan` JSON Contract

```json
{
  "tunnelIpv4": "10.89.0.2/32",
  "tunnelIpv6": "fd89::2/128",
  "mtu": 1400,
  "dnsServers": ["9.9.9.9"],
  "upstreamExit": "direct_filtered",
  "strictLockdown": false,
  "blockAdsTrackers": true,
  "blockedPackages": ["com.example.trackerapp"],
  "allowedPackages": [],
  "disallowedFromVpnPackages": ["com.example.lanapp"]
}
```

Supported `upstreamExit` values:

- `direct_filtered` — Rootless local firewall and RFC 1035 DNS ad/tracker filter.
- `wireguard` — Unified single-tunnel WireGuard exit mode (avoids Android's single-VPN slot conflict).
- `tor` — Unified single-tunnel Tor exit mode.

## Tauri v2 Plugin Commands

- `listInstalledApps()` — Lists installed user and system apps holding `android.permission.INTERNET` (`packageName`, `appName`, `uid`, `category`, `isSystemApp`, `hasInternetPermission`).
- `prepareAndStartVpn(plan)` — Requests Android VPN consent if needed (`VpnService.prepare` + `@ActivityCallback`) and starts `NetEyeVpnService` (`ACTION_START`).
- `stopVpn()` — Stops `NetEyeVpnService` (`ACTION_STOP`).
- `syncVpnPolicy(plan)` — Hot-reloads tunnel policy (`ACTION_UPDATE_POLICY`).
- `getAndroidNetworkInfo()` — Reads `ConnectivityManager`, `NetworkCapabilities`, `LinkProperties`, and live `NetEyeVpnService` counters without root.
- `detectRootAccess()` — Non-invasively checks standard `su` filesystem paths without executing `su`.
- `collectRootDiagnostics({ consented: true })` — Strictly requires `consented == true`; executes read-only `getenforce`, `uname -r`, `wc -l /proc/net/tcp`, and `which iptables nft` commands with short timeouts off the UI thread.

## Integration with `pnpm tauri android init`

See [`docs/ANDROID_BUILD.md`](../../docs/ANDROID_BUILD.md) for full local setup (Arch Linux & Windows), plugin wiring, and APK sideloading instructions.
