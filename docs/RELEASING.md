# NetEye Release Process & Installation Guide

This guide explains how NetEye builds and publishes multi-platform releases through `.github/workflows/release.yml`, how versioning works across platforms, how to verify release checksums, and how to install each platform bundle.

---

## 1. Automated Multi-Platform Release Workflow

Releases are built and published by [`.github/workflows/release.yml`](../.github/workflows/release.yml).

### Triggers

| Trigger | Behavior |
|---|---|
| `push` of a `v*` tag (e.g., `v0.1.0-beta`, `v0.1.0`) | Runs all 4 build jobs in parallel, then runs `publish-release` to generate `SHA256SUMS.txt` and publish the GitHub Release. |
| `workflow_dispatch` (manual run) | Runs all 4 build jobs in parallel as a **dry run** using the optional `release_tag` input (defaults to `v0.1.0-beta`) and uploads workflow artifacts for inspection. `publish-release` is **skipped** because `github.ref` does not start with `refs/tags/v`. |

### Pipeline Overview

1. **`build-linux`** (`ubuntu-22.04`) — Runs `cargo test --workspace` and `pnpm typecheck && pnpm lint && pnpm test`, builds `.AppImage`, `.deb`, and `.rpm` bundles plus the standalone `neteye-daemon-linux-x86_64` binary. Building on Ubuntu 22.04 ensures broad glibc compatibility for the AppImage.
2. **`build-windows`** (`windows-latest`) — Runs `cargo test --workspace` and `pnpm typecheck && pnpm test`, builds `.msi` and NSIS `*-setup.exe` installers plus the standalone `neteye-daemon-windows-x86_64.exe` binary.
3. **`build-android`** (`ubuntu-latest`) — Initializes the Tauri v2 Android project with SDK 35 and NDK `27.2.12479018`, wires `mobile/android-plugin` (`*.kt` sources and `AndroidManifest.xml` permissions/`NetEyeVpnService`), and builds debug APKs for `aarch64` and `armv7`, renamed to `NetEye-<tag>-android-*.apk`.
4. **`build-browser-extension`** (`ubuntu-latest`) — Runs `node --test extensions/browser-companion/tests/companion.test.mjs`, then packages two clean MV3 archives (`NetEye-browser-companion-chrome-mv3.zip` and `NetEye-browser-companion-firefox-mv3.zip`) excluding `tests/`.
5. **`publish-release`** (`ubuntu-latest`, tags only) — Downloads all 4 artifacts into `dist-release/`, generates `SHA256SUMS.txt`, detects prerelease tags (`alpha`, `beta`, `rc` in the tag name automatically set `prerelease: true`), and publishes the GitHub Release via `softprops/action-gh-release@v2`.

---

## 2. Versioning Policy & Windows MSI Compatibility

**Keep `src-tauri/tauri.conf.json` strictly numeric (`X.Y.Z`, e.g. `"0.1.0"`) — even on prerelease tags like `v0.1.0-beta`.**

Why:

- Windows Installer (**MSI / WiX**) enforces a numeric `ProductVersion` format (`major.minor.build`, where each component is an integer). Prerelease suffixes such as `0.1.0-beta` or `0.1.0-rc.1` cause WiX MSI packaging to fail or strip prerelease metadata unpredictably.
- Similarly, browser extension `manifest.json` (`version`) requires dot-separated integers (`0.1.0`).
- Therefore, repository manifests (`src-tauri/tauri.conf.json`, `Cargo.toml`, `package.json`, `extensions/browser-companion/manifest*.json`) hold the base numeric version `X.Y.Z`, while the Git tag (`v0.1.0-beta`, `v0.1.0-rc.1`, `v0.1.0`) carries the release channel label.
- Any tag containing `alpha`, `beta`, or `rc` (case-insensitive) is automatically marked as a **GitHub Prerelease** by `publish-release`.

---

## 3. Cutting a New Release

Before tagging, ensure local verification passes on `main`:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck && pnpm lint && pnpm test
node --test extensions/browser-companion/tests/companion.test.mjs
```

1. Confirm numeric version consistency (`X.Y.Z`) across:
   - `Cargo.toml` (`[workspace.package].version`)
   - `package.json` (`version`)
   - `src-tauri/tauri.conf.json` (`version`)
   - `extensions/browser-companion/manifest.json` & `manifest.firefox.json` (`version`)
2. (Optional) Trigger **Actions → Release → Run workflow** with a `release_tag` dry-run to verify all 4 platform builds pass before creating a public tag.
3. Create and push an annotated tag:

```bash
git tag -a v0.1.0-beta -m "Release v0.1.0-beta"
git push origin v0.1.0-beta
```

4. Monitor the **Release** workflow in GitHub Actions until `publish-release` completes and verify all expected assets and `SHA256SUMS.txt` appear on the GitHub Releases page.

---

## 4. Verifying `SHA256SUMS.txt`

Download both your platform artifact(s) and `SHA256SUMS.txt` from the GitHub Release into the same directory.

### Linux

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

Every downloaded file must report `: OK`.

### macOS

```bash
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

### Windows (PowerShell)

```powershell
$file = "NetEye_0.1.0_x64-setup.exe"
$actual = (Get-FileHash -Path ".\$file" -Algorithm SHA256).Hash.ToLower()
$expected = (Select-String -Path ".\SHA256SUMS.txt" -Pattern ([regex]::Escape($file))).Line.Split()[0].ToLower()
if ($actual -eq $expected) { "OK: $file" } else { throw "Checksum mismatch for $file" }
```

---

## 5. Installing Platform Bundles

### Linux (x86_64)

- **AppImage** (universal across most Linux distributions):
  ```bash
  chmod +x NetEye_*_amd64.AppImage
  ./NetEye_*_amd64.AppImage
  ```
- **Debian / Ubuntu (`.deb`)**:
  ```bash
  sudo apt install ./NetEye_*_amd64.deb
  ```
- **Fedora / RHEL / openSUSE (`.rpm`)**:
  ```bash
  sudo dnf install ./NetEye-*.x86_64.rpm
  ```
- **Standalone Daemon (`neteye-daemon-linux-x86_64`)**:
  ```bash
  chmod +x neteye-daemon-linux-x86_64
  sudo install -m 0755 neteye-daemon-linux-x86_64 /usr/local/bin/neteye-daemon
  neteye-daemon --help
  ```

### Windows (x86_64)

- **NSIS Installer (`NetEye_*_x64-setup.exe`)**: Double-click to install per-user or system-wide with Start Menu shortcuts.
- **MSI Installer (`NetEye_*_x64_en-US.msi`)**: Suitable for standard Windows Installer or enterprise deployment:
  ```powershell
  msiexec /i NetEye_0.1.0_x64_en-US.msi
  ```
- **Standalone Daemon (`neteye-daemon-windows-x86_64.exe`)**: Place in a directory on your `PATH` (for example `%LOCALAPPDATA%\NetEye\`) and run from PowerShell or register as a native messaging host / background task.

### Android (ARM64 / ARMv7)

Release APKs (`NetEye-<tag>-android-universal-debug.apk` or per-ABI variants) are currently debug-signed for sideloading and testing.

- **Via ADB** (with USB Debugging enabled):
  ```bash
  adb install -r NetEye-v0.1.0-beta-android-universal-debug.apk
  ```
- **Direct on-device install**: Transfer the APK to the device, open it from the file manager, and allow installation from that source when prompted.

See [ANDROID_BUILD.md](./ANDROID_BUILD.md) for VPN permission (`NetEyeVpnService`) details and local Android build instructions.

### Browser Extension — NetEye Browser Shield (MV3)

#### Chrome / Chromium / Brave

1. Extract `NetEye-browser-companion-chrome-mv3.zip` to a permanent folder (e.g. `~/.local/share/neteye-browser-shield` or `%LOCALAPPDATA%\NetEye\browser-shield`).
2. Open `chrome://extensions` (or `brave://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder containing `manifest.json`.

#### Firefox (128+)

1. Extract `NetEye-browser-companion-firefox-mv3.zip` to a folder (the archive already ships `manifest.firefox.json` renamed to `manifest.json`).
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and select `manifest.json` inside the extracted folder.

See [BROWSER_EXTENSION.md](./BROWSER_EXTENSION.md) for Native Messaging host registration (`com.owog.neteye.companion`) and extension feature details.
