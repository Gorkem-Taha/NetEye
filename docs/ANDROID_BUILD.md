# NetEye Android Build & Architecture Guide

This guide covers building the NetEye Android APK with **Tauri v2**, wiring the native Kotlin plugin (`mobile/android-plugin`), sideloading onto a device via ADB, and understanding NetEye's **Rootless Mode (`VpnService`)** vs **Opt-In Root Diagnostics** architecture.

All Android dependencies in NetEye are strictly permissive (**Apache-2.0 / MIT / BSD**) with **zero GPL/AGPL** libraries.

---

## 1. Prerequisites

### Arch Linux

Install Java 17, Android platform tools, and configure the Android SDK/NDK:

```bash
# 1. JDK 17 and ADB
sudo pacman -S jdk17-openjdk android-tools

# Verify Java 17 is active (or switch via archlinux-java)
sudo archlinux-java set java-17-openjdk
java -version
```

Install Android SDK Command-line Tools (or Android Studio) into `$HOME/Android/Sdk`, then install Platform 35, Build-Tools 35.0.0, and NDK 27:

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

yes | sdkmanager --licenses
sdkmanager \
  "platform-tools" \
  "platforms;android-35" \
  "build-tools;35.0.0" \
  "ndk;27.2.12479018"
```

Add the environment variables (`JAVA_HOME=/usr/lib/jvm/java-17-openjdk`, `ANDROID_HOME`, `NDK_HOME`) to your shell profile (`~/.bashrc` or `~/.zshrc`).

Install the Rust Android cross-compilation targets:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
# Optional (only needed for x86/x86_64 Android emulators):
rustup target add i686-linux-android x86_64-linux-android
```

### Windows (PowerShell)

1. Install **Eclipse Temurin JDK 17** (`winget install EclipseAdoptium.Temurin.17.JDK`).
2. Install **Android Studio** (or Android SDK Command-line Tools) and use SDK Manager to install:
   - Android SDK Platform 35 (`platforms;android-35`)
   - Android SDK Build-Tools 35.0.0
   - Android SDK Platform-Tools (`adb`)
   - NDK (Side by side) `27.2.12479018`
3. Configure user environment variables:

```powershell
[Environment]::SetEnvironmentVariable("JAVA_HOME", "C:\Program Files\Eclipse Adoptium\jdk-17", "User")
[Environment]::SetEnvironmentVariable("ANDROID_HOME", "$env:LOCALAPPDATA\Android\Sdk", "User")
[Environment]::SetEnvironmentVariable("NDK_HOME", "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018", "User")
```

4. Open a new terminal and install Rust Android targets:

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi
```

---

## 2. Initializing Tauri v2 Android and Wiring `mobile/android-plugin`

From the repository root (`~/projects/NetEye`):

```bash
# Install frontend dependencies and build the web bundle
pnpm install --frozen-lockfile
pnpm build

# Generate the Tauri v2 Android Gradle project under src-tauri/gen/android
pnpm tauri android init
```

> **CI / Non-interactive environments:** pass `--ci` (`pnpm tauri android init --ci`).

### Wiring the Native Kotlin Plugin (`mobile/android-plugin`)

After `pnpm tauri android init` creates `src-tauri/gen/android/`, copy the Kotlin plugin and VPN service into the generated Android app package (`com.owog.neteye`):

```bash
mkdir -p src-tauri/gen/android/app/src/main/java/com/owog/neteye
cp mobile/android-plugin/src/main/java/com/owog/neteye/*.kt \
   src-tauri/gen/android/app/src/main/java/com/owog/neteye/
```

Next, ensure the permissions and service declaration from `mobile/android-plugin/src/main/AndroidManifest.xml` are present in `src-tauri/gen/android/app/src/main/AndroidManifest.xml`:

- Permissions:
  - `android.permission.INTERNET`
  - `android.permission.ACCESS_NETWORK_STATE`
  - `android.permission.FOREGROUND_SERVICE`
  - `android.permission.FOREGROUND_SERVICE_SPECIAL_USE`
  - `android.permission.POST_NOTIFICATIONS`
  - `android.permission.QUERY_ALL_PACKAGES` *(used to enumerate installed internet-capable apps for per-app firewall control)*
- Service entry inside `<application>`:
  - `com.owog.neteye.NetEyeVpnService` with `android:permission="android.permission.BIND_VPN_SERVICE"`, `android:foregroundServiceType="specialUse"`, and the `android.net.VpnService` intent filter.

*(Alternatively, `mobile/android-plugin/` is also structured as a standalone Gradle library module with `build.gradle.kts` and `settings.gradle.kts` if you prefer linking it as a Gradle subproject.)*

The GitHub Actions workflow in `.github/workflows/android-apk.yml` automates this entire initialization, source copy, manifest merge, and APK build pipeline on `ubuntu-latest`.

---

## 3. Building & Sideloading the APK

### Build a Debug APK

```bash
# Build ARM64 + ARMv7 debug APKs (recommended for physical devices)
pnpm tauri android build --apk --debug --target aarch64 armv7

# Or fast single-ABI ARM64 build for modern phones
pnpm tauri android build --apk --debug --target aarch64
```

Generated debug APKs are written under:

```text
src-tauri/gen/android/app/build/outputs/apk/
```

For example:
- `src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk`
- `src-tauri/gen/android/app/build/outputs/apk/arm64/debug/app-arm64-debug.apk`

### Sideload via ADB

1. On your Android device, enable **Developer Options** and **USB Debugging**.
2. Connect via USB and verify ADB visibility:

```bash
adb devices
```

3. Install or update the APK:

```bash
adb install -r src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

4. Monitor VPN service and plugin logs during testing:

```bash
adb logcat -s NetEyeVpnService:D Tauri:D
```

---

## 4. Rootless Mode (`VpnService`) vs Opt-In Root Diagnostics

### Rootless Mode (Default — No Root Required)

NetEye is designed to deliver its full core feature set on **stock, unrooted Android devices**:

1. **Android `VpnService` (`NetEyeVpnService`):**
   - Requests standard Android VPN consent via `VpnService.prepare(activity)` before starting.
   - Runs as a transparent, user-visible foreground service (`neteye_vpn_channel`) showing the active tunnel mode (`Direct Filtered`, `WireGuard`, `Tor`, or `Strict Lockdown`) and blocked app count.
   - Enforces per-app internet blocking and split-tunnel bypasses according to the `AndroidVpnIntentPlan` policy contract.
   - Runs an offline RFC 1035 IPv4/UDP DNS inspection loop on the TUN `FileInputStream`, inspecting UDP port 53 queries against NetEye's offline tracker/ad blocklist when `blockAdsTrackers` is enabled.
2. **Rootless Network Inventory (`getAndroidNetworkInfo`):**
   - Uses standard Android `ConnectivityManager`, `NetworkCapabilities` (Wi-Fi, Cellular, Ethernet, VPN, metered, validated, bandwidth estimates), and `LinkProperties` (interface name, IPv4/IPv6 CIDRs, DNS resolvers, routes, MTU) — requiring zero root privileges.
3. **Installed App Inventory (`listInstalledApps`):**
   - Queries `PackageManager` for user and system packages holding `android.permission.INTERNET` so users can control per-app network access.

### Why Single-Tunnel WireGuard / Tor Avoids Android's Single-VPN Limit

Android's platform networking stack allows **only one active `VpnService` at a time**. Starting a second VPN app immediately revokes the first (`onRevoke()`), making it impossible on unrooted Android to run a separate local firewall VPN alongside a separate WireGuard or Tor VPN app.

NetEye solves this by unifying all three layers inside **one `NetEyeVpnService` TUN interface**:

```text
Apps ──► Android Routing ──► NetEyeVpnService TUN (Single Active VPN Slot)
                               ├─ Per-app firewall & Strict Lockdown policy
                               ├─ Offline RFC 1035 DNS ad/tracker filter
                               └─ Upstream exit selection:
                                    • direct_filtered
                                    • wireguard (BoringTun / BSD-3)
                                    • tor (Arti / MIT+Apache-2.0)
                                        │
NetEye own package (com.owog.neteye) ───┴──► Excluded via addDisallowedApplication
                                             (prevents routing loops for upstream sockets)
```

Because `com.owog.neteye` is always excluded via `VpnService.Builder.addDisallowedApplication`, NetEye's own outbound WireGuard UDP, Tor guard TCP, and encrypted DNS sockets bypass the local TUN cleanly with zero routing loops, while every other app benefits from unified filtering + exit privacy without VPN slot conflicts.

### Opt-In Root Diagnostics (Optional & Strictly Consent-Gated)

On devices where root access exists, NetEye provides **optional, read-only** kernel/netfilter diagnostics:

- **Non-Invasive Detection (`detectRootAccess`):** Checks standard `su` binary paths on the filesystem without ever invoking `su` or triggering a Superuser popup.
- **Explicit Consent Gate (`collectRootDiagnostics`):** Rejects immediately unless the caller explicitly passes `consented: true`. Only after user opt-in does NetEye run strictly hardcoded, read-only diagnostic commands with short 2.5-second timeouts off the UI thread:
  - `getenforce` (SELinux enforcement state)
  - `uname -r` (Linux kernel version)
  - `wc -l /proc/net/tcp` (kernel TCP socket table count)
  - `which iptables nft` (netfilter binary availability)
- NetEye never modifies `iptables`/`nftables` rules silently or without explicit user action.

---

## 5. Automated CI APK Builds

Trigger an Android debug APK build anytime from GitHub Actions:

- Workflow file: `.github/workflows/android-apk.yml`
- Triggers: manual `workflow_dispatch` (with configurable target list, default `aarch64 armv7`) or Git tags matching `v*`.
- Output: downloadable `neteye-android-debug-apk` artifact containing the compiled `.apk` file(s).
