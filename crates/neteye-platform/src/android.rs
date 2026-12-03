use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use neteye_core::{
    AdbDeviceInfo, AndroidActionResult, AndroidAppCategory, AndroidAppPolicy, AndroidPolicyState,
    AndroidRootDiagnostics, AndroidStateSnapshot, AndroidUpstreamExit, AndroidVpnMode,
    AndroidVpnTunnelConfig, NETEYE_ANDROID_PACKAGE, RiskLevel, assess_android_app_risk,
    build_android_vpn_plan, default_android_app_catalog, validate_android_package_name,
    validate_dns_server,
};

use crate::current_unix_ms;

/// Parses stdout emitted by `adb devices -l` into structured [`AdbDeviceInfo`] entries.
pub fn parse_adb_devices_output(output: &str) -> Vec<AdbDeviceInfo> {
    let mut devices = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("List of devices attached")
            || line.starts_with('*')
        {
            continue;
        }

        let mut tokens = line.split_whitespace();
        let Some(serial) = tokens.next() else {
            continue;
        };
        let Some(state) = tokens.next() else {
            continue;
        };

        let mut model = None;
        let mut device = None;
        let mut transport_id = None;

        for token in tokens {
            if let Some((key, value)) = token.split_once(':') {
                if value.is_empty() {
                    continue;
                }
                match key {
                    "model" => model = Some(value.to_string()),
                    "device" => device = Some(value.to_string()),
                    "transport_id" => transport_id = Some(value.to_string()),
                    _ => {}
                }
            }
        }

        devices.push(AdbDeviceInfo {
            serial: serial.to_string(),
            state: state.to_string(),
            model,
            device,
            transport_id,
        });
    }

    devices
}

/// Probes the local host for `adb` availability and attached Android devices via `adb devices -l`.
///
/// Returns `(false, Vec::new())` gracefully when `adb` is unavailable or on Android targets.
pub fn probe_adb_devices() -> (bool, Vec<AdbDeviceInfo>) {
    if cfg!(target_os = "android") {
        return (false, Vec::new());
    }

    let output = Command::new("adb")
        .args(["devices", "-l"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    match output {
        Ok(result) => {
            let stdout = String::from_utf8_lossy(&result.stdout);
            let devices = parse_adb_devices_output(&stdout);
            (true, devices)
        }
        Err(_) => (false, Vec::new()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_kernel_version() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|val| !val.is_empty())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_kernel_version() -> Option<String> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_tool_available(program: &str, arg: &str) -> bool {
    Command::new(program)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn check_tool_available(_program: &str, _arg: &str) -> bool {
    false
}

#[cfg(target_os = "android")]
fn detect_android_su_binary() -> Option<String> {
    const SU_CANDIDATES: &[&str] = &[
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/data/adb/magisk/su",
        "/data/adb/ksu/bin/su",
    ];
    SU_CANDIDATES
        .iter()
        .find(|candidate| std::path::Path::new(candidate).exists())
        .map(|candidate| (*candidate).to_string())
}

#[cfg(target_os = "android")]
fn run_consented_su_command(su_path: &str, shell_cmd: &str) -> Option<String> {
    let output = Command::new(su_path)
        .args(["-c", shell_cmd])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn collect_root_diagnostics(root_mode_consented: bool) -> AndroidRootDiagnostics {
    let kernel_version = read_kernel_version();
    let iptables_available = check_tool_available("iptables", "--version");
    let nft_available = check_tool_available("nft", "--version");

    #[cfg(target_os = "android")]
    {
        let su_binary_path = detect_android_su_binary();
        let root_detected = su_binary_path.is_some();
        let mut selinux_mode = fs::read_to_string("/sys/fs/selinux/enforce")
            .ok()
            .map(|raw| match raw.trim() {
                "1" => "Enforcing".to_string(),
                "0" => "Permissive".to_string(),
                other => other.to_string(),
            });
        let mut socket_count = None;
        let mut notes = Vec::new();

        // Safety invariant: NEVER invoke `su` unless running on Android AND user explicitly consented.
        if root_mode_consented {
            if let Some(ref su_path) = su_binary_path {
                if selinux_mode.is_none() {
                    selinux_mode = run_consented_su_command(su_path, "getenforce");
                }
                socket_count = run_consented_su_command(
                    su_path,
                    "cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null | wc -l",
                )
                .and_then(|raw| raw.trim().parse::<usize>().ok());
                notes.push(
                    "Root-assisted diagnostics active under explicit user consent.".to_string(),
                );
            } else {
                notes.push(
                    "Root consent enabled, but no su binary was detected; running in rootless VpnService mode."
                        .to_string(),
                );
            }
        } else {
            notes.push(
                "Root diagnostics are opt-in and disabled by default; su is never invoked without consent."
                    .to_string(),
            );
        }

        AndroidRootDiagnostics {
            root_detected,
            su_binary_path,
            root_mode_consented,
            selinux_mode,
            kernel_version,
            iptables_available,
            nft_available,
            socket_count,
            notes,
        }
    }

    #[cfg(not(target_os = "android"))]
    {
        let mut notes = vec![
            "Running on desktop host in Android APK policy-staging mode; VpnService executes on-device."
                .to_string(),
            "Root diagnostics never invoke su on non-Android hosts.".to_string(),
        ];
        if root_mode_consented {
            notes.push(
                "Root-assisted consent flag is staged for Android APK deployment.".to_string(),
            );
        } else {
            notes.push(
                "Root mode consent is disabled (recommended rootless VpnService default)."
                    .to_string(),
            );
        }

        AndroidRootDiagnostics {
            root_detected: false,
            su_binary_path: None,
            root_mode_consented,
            selinux_mode: None,
            kernel_version,
            iptables_available,
            nft_available,
            socket_count: None,
            notes,
        }
    }
}

/// Stateful controller managing Android VPN tunnel configuration, per-app policy catalog,
/// opt-in root diagnostics consent, ADB bridge probing, and disk persistence.
pub struct AndroidController {
    vpn_config: AndroidVpnTunnelConfig,
    apps: Vec<AndroidAppPolicy>,
    root_mode_consented: bool,
    adb_available: bool,
    adb_devices: Vec<AdbDeviceInfo>,
    storage_path: Option<PathBuf>,
    last_updated_unix_ms: u64,
}

impl AndroidController {
    /// Creates a controller persisted to `$XDG_DATA_HOME/neteye/android_state.json`
    /// (or `$HOME/.local/share/neteye/android_state.json`).
    pub fn with_default_storage() -> Self {
        Self::from_storage(default_android_storage_path(), true)
    }

    /// Creates a controller persisted to an explicit file path (for deterministic tests).
    pub fn with_storage_path(path: PathBuf) -> Self {
        Self::from_storage(Some(path), false)
    }

    /// Creates an isolated in-memory controller that never reads or writes user disk state.
    pub fn new_in_memory() -> Self {
        Self::from_storage(None, false)
    }

    fn from_storage(storage_path: Option<PathBuf>, probe_adb_on_init: bool) -> Self {
        let mut persisted = storage_path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|raw| serde_json::from_str::<AndroidPolicyState>(&raw).ok())
            .unwrap_or_default();

        if persisted.apps.is_empty() {
            persisted.apps = default_android_app_catalog();
        }

        // Enforce safety invariants on loaded state.
        if !persisted.root_mode_consented {
            persisted.vpn_config.root_diagnostics_enabled = false;
            if persisted.vpn_config.mode == AndroidVpnMode::RootAssisted {
                persisted.vpn_config.mode = AndroidVpnMode::RootlessVpn;
            }
        }

        for app in &mut persisted.apps {
            if app.package_name == NETEYE_ANDROID_PACKAGE {
                app.blocked = false;
                app.allow_wifi = true;
                app.allow_cellular = true;
            }
            let (risk_level, risk_reasons) = assess_android_app_risk(app);
            app.risk_level = risk_level;
            app.risk_reasons = risk_reasons;
        }

        let (adb_available, adb_devices) = if probe_adb_on_init {
            probe_adb_devices()
        } else {
            (false, Vec::new())
        };

        Self {
            vpn_config: persisted.vpn_config,
            apps: persisted.apps,
            root_mode_consented: persisted.root_mode_consented,
            adb_available,
            adb_devices,
            storage_path,
            last_updated_unix_ms: current_unix_ms(),
        }
    }

    /// Returns a complete [`AndroidStateSnapshot`] with compiled `VpnService` plan and diagnostics.
    pub fn snapshot(&self) -> AndroidStateSnapshot {
        let vpn_intent_plan = build_android_vpn_plan(&self.vpn_config, &self.apps);
        let vpn_plan_json_preview =
            serde_json::to_string_pretty(&vpn_intent_plan).unwrap_or_else(|_| "{}".to_string());
        let blocked_apps_count = self.apps.iter().filter(|app| app.blocked).count();
        let total_apps_count = self.apps.len();

        AndroidStateSnapshot {
            runtime_platform: std::env::consts::OS.to_string(),
            is_running_on_android: cfg!(target_os = "android"),
            adb_available: self.adb_available,
            adb_devices: self.adb_devices.clone(),
            vpn_config: self.vpn_config.clone(),
            apps: self.apps.clone(),
            vpn_intent_plan,
            vpn_plan_json_preview,
            root_diagnostics: collect_root_diagnostics(self.root_mode_consented),
            blocked_apps_count,
            total_apps_count,
            last_updated_unix_ms: self.last_updated_unix_ms,
        }
    }

    /// Validates and updates the Android VPN tunnel configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn update_vpn_config(
        &mut self,
        enabled: bool,
        mode: AndroidVpnMode,
        upstream_exit: AndroidUpstreamExit,
        dns_server: String,
        block_ads_trackers: bool,
        block_background_by_default: bool,
        strict_lockdown: bool,
        notify_new_app_connections: bool,
    ) -> Result<AndroidActionResult, String> {
        let validated_dns = validate_dns_server(&dns_server)?;

        if mode == AndroidVpnMode::RootAssisted && !self.root_mode_consented {
            return Err(
                "Root-assisted VPN mode requires explicit root diagnostics consent first."
                    .to_string(),
            );
        }

        self.vpn_config.enabled = enabled;
        self.vpn_config.mode = mode;
        self.vpn_config.upstream_exit = upstream_exit;
        self.vpn_config.dns_server = validated_dns;
        self.vpn_config.block_ads_trackers = block_ads_trackers;
        self.vpn_config.block_background_by_default = block_background_by_default;
        self.vpn_config.strict_lockdown = strict_lockdown;
        self.vpn_config.notify_new_app_connections = notify_new_app_connections;
        self.vpn_config.root_diagnostics_enabled =
            self.root_mode_consented && mode == AndroidVpnMode::RootAssisted;

        self.last_updated_unix_ms = current_unix_ms();
        self.persist_best_effort();

        Ok(AndroidActionResult {
            success: true,
            message: format!(
                "Updated Android VPN configuration (enabled={}, strict_lockdown={}).",
                self.vpn_config.enabled, self.vpn_config.strict_lockdown
            ),
            state: self.snapshot(),
        })
    }

    /// Updates firewall and routing permissions for an existing Android package.
    pub fn set_app_policy(
        &mut self,
        package_name: String,
        blocked: bool,
        allow_wifi: bool,
        allow_cellular: bool,
        allow_background: bool,
        route_via_exit: AndroidUpstreamExit,
    ) -> Result<AndroidActionResult, String> {
        let normalized_pkg = validate_android_package_name(&package_name)?;

        if normalized_pkg == NETEYE_ANDROID_PACKAGE
            && (blocked || (!allow_wifi && !allow_cellular))
        {
            return Err(format!(
                "Refusing to block '{NETEYE_ANDROID_PACKAGE}': NetEye must remain exempt to prevent VPN routing loops."
            ));
        }

        let Some(app) = self
            .apps
            .iter_mut()
            .find(|entry| entry.package_name == normalized_pkg)
        else {
            return Err(format!(
                "Android package '{normalized_pkg}' was not found in policy catalog."
            ));
        };

        app.blocked = blocked;
        app.allow_wifi = allow_wifi;
        app.allow_cellular = allow_cellular;
        app.allow_background = allow_background;
        app.route_via_exit = route_via_exit;

        let (risk_level, risk_reasons) = assess_android_app_risk(app);
        app.risk_level = risk_level;
        app.risk_reasons = risk_reasons;

        self.last_updated_unix_ms = current_unix_ms();
        self.persist_best_effort();

        Ok(AndroidActionResult {
            success: true,
            message: format!("Updated Android policy for '{normalized_pkg}'."),
            state: self.snapshot(),
        })
    }

    /// Validates and adds a new Android package entry to the policy catalog.
    pub fn add_app_entry(
        &mut self,
        package_name: String,
        app_name: String,
        category: AndroidAppCategory,
    ) -> Result<AndroidActionResult, String> {
        let normalized_pkg = validate_android_package_name(&package_name)?;
        let cleaned_name = app_name.trim().to_string();
        if cleaned_name.is_empty() {
            return Err("App display name cannot be empty.".to_string());
        }
        if cleaned_name.len() > 120 || cleaned_name.chars().any(char::is_control) {
            return Err("App display name contains invalid control characters or exceeds 120 chars.".to_string());
        }

        if self
            .apps
            .iter()
            .any(|entry| entry.package_name == normalized_pkg)
        {
            return Err(format!(
                "Android package '{normalized_pkg}' already exists in policy catalog."
            ));
        }

        let next_uid = self
            .apps
            .iter()
            .map(|entry| entry.uid)
            .max()
            .unwrap_or(10200)
            .saturating_add(1);

        let mut new_app = AndroidAppPolicy {
            package_name: normalized_pkg.clone(),
            app_name: cleaned_name,
            uid: next_uid,
            category,
            has_internet_permission: true,
            allow_wifi: true,
            allow_cellular: true,
            allow_background: !self.vpn_config.block_background_by_default,
            route_via_exit: self.vpn_config.upstream_exit,
            blocked: false,
            risk_level: RiskLevel::Safe,
            risk_reasons: Vec::new(),
            last_seen_rx_bytes: 0,
            last_seen_tx_bytes: 0,
        };

        let (risk_level, risk_reasons) = assess_android_app_risk(&new_app);
        new_app.risk_level = risk_level;
        new_app.risk_reasons = risk_reasons;

        self.apps.push(new_app);
        self.last_updated_unix_ms = current_unix_ms();
        self.persist_best_effort();

        Ok(AndroidActionResult {
            success: true,
            message: format!("Added Android package '{normalized_pkg}' to policy catalog."),
            state: self.snapshot(),
        })
    }

    /// Updates explicit user consent for optional root-assisted Android diagnostics.
    ///
    /// Revoking consent immediately disables root diagnostics and reverts `RootAssisted` mode
    /// back to `RootlessVpn`.
    pub fn set_root_consent(&mut self, consented: bool) -> AndroidActionResult {
        self.root_mode_consented = consented;
        if !consented {
            self.vpn_config.root_diagnostics_enabled = false;
            if self.vpn_config.mode == AndroidVpnMode::RootAssisted {
                self.vpn_config.mode = AndroidVpnMode::RootlessVpn;
            }
        } else {
            self.vpn_config.root_diagnostics_enabled = true;
        }

        self.last_updated_unix_ms = current_unix_ms();
        self.persist_best_effort();

        let message = if consented {
            "Enabled opt-in Android root diagnostics consent.".to_string()
        } else {
            "Revoked Android root diagnostics consent and enforced rootless VpnService mode."
                .to_string()
        };

        AndroidActionResult {
            success: true,
            message,
            state: self.snapshot(),
        }
    }

    /// Scans attached Android devices via `adb devices -l` and refreshes cached bridge state.
    pub fn scan_adb_devices(&mut self) -> AndroidActionResult {
        let (available, devices) = probe_adb_devices();
        self.adb_available = available;
        self.adb_devices = devices;
        self.last_updated_unix_ms = current_unix_ms();

        let message = if !self.adb_available {
            "ADB CLI ('adb') was not found in PATH; install Android Platform Tools to inspect USB/emulator devices."
                .to_string()
        } else if self.adb_devices.is_empty() {
            "ADB is available, but no Android devices or emulators are currently attached."
                .to_string()
        } else {
            format!(
                "ADB scan detected {} attached Android device(s).",
                self.adb_devices.len()
            )
        };

        AndroidActionResult {
            success: true,
            message,
            state: self.snapshot(),
        }
    }

    fn persist_best_effort(&self) {
        let Some(path) = &self.storage_path else {
            return;
        };

        if let Some(parent) = path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }

        let state = AndroidPolicyState {
            vpn_config: self.vpn_config.clone(),
            apps: self.apps.clone(),
            root_mode_consented: self.root_mode_consented,
        };

        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = fs::write(path, json);
        }
    }
}

fn default_android_storage_path() -> Option<PathBuf> {
    if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg_data_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("neteye").join("android_state.json"));
        }
    }

    std::env::var("HOME")
        .ok()
        .map(|home| home.trim().to_string())
        .filter(|home| !home.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("android_state.json")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_devices_l_output_cleanly() {
        let sample = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64 model:Pixel_8 device:emu64a transport_id:1
ABC123                 unauthorized transport_id:2
RZ8N901234X            offline usb:1-2 transport_id:3

";

        let devices = parse_adb_devices_output(sample);
        assert_eq!(devices.len(), 3);

        assert_eq!(devices[0].serial, "emulator-5554");
        assert_eq!(devices[0].state, "device");
        assert_eq!(devices[0].model.as_deref(), Some("Pixel_8"));
        assert_eq!(devices[0].device.as_deref(), Some("emu64a"));
        assert_eq!(devices[0].transport_id.as_deref(), Some("1"));

        assert_eq!(devices[1].serial, "ABC123");
        assert_eq!(devices[1].state, "unauthorized");
        assert_eq!(devices[1].model, None);
        assert_eq!(devices[1].device, None);
        assert_eq!(devices[1].transport_id.as_deref(), Some("2"));

        assert_eq!(devices[2].serial, "RZ8N901234X");
        assert_eq!(devices[2].state, "offline");
        assert_eq!(devices[2].transport_id.as_deref(), Some("3"));
    }

    #[test]
    fn controller_enforces_root_consent_and_self_block_guards() {
        let mut controller = AndroidController::new_in_memory();
        let initial = controller.snapshot();
        assert!(!initial.root_diagnostics.root_mode_consented);
        assert_eq!(initial.vpn_config.mode, AndroidVpnMode::RootlessVpn);
        assert!(initial.total_apps_count >= 6);

        // Refuses RootAssisted without consent.
        let err = controller
            .update_vpn_config(
                true,
                AndroidVpnMode::RootAssisted,
                AndroidUpstreamExit::Wireguard,
                "9.9.9.9".to_string(),
                true,
                true,
                false,
                true,
            )
            .unwrap_err();
        assert!(err.contains("consent"));

        // Grant consent -> RootAssisted now succeeds.
        let consent_res = controller.set_root_consent(true);
        assert!(consent_res.success);
        assert!(consent_res.state.root_diagnostics.root_mode_consented);

        let root_vpn = controller
            .update_vpn_config(
                true,
                AndroidVpnMode::RootAssisted,
                AndroidUpstreamExit::Tor,
                "https://dns.quad9.net/dns-query".to_string(),
                true,
                true,
                true,
                true,
            )
            .expect("root assisted with consent should succeed");
        assert_eq!(root_vpn.state.vpn_config.mode, AndroidVpnMode::RootAssisted);
        assert!(root_vpn.state.vpn_config.root_diagnostics_enabled);
        assert!(root_vpn.state.vpn_intent_plan.strict_lockdown);
        assert!(root_vpn.state.vpn_intent_plan.allowed_packages.is_empty());

        // Revoking consent automatically downgrades back to RootlessVpn.
        let revoked = controller.set_root_consent(false);
        assert!(!revoked.state.root_diagnostics.root_mode_consented);
        assert_eq!(revoked.state.vpn_config.mode, AndroidVpnMode::RootlessVpn);
        assert!(!revoked.state.vpn_config.root_diagnostics_enabled);

        // Refuses blocking NetEye itself.
        let self_block_err = controller
            .set_app_policy(
                NETEYE_ANDROID_PACKAGE.to_string(),
                true,
                true,
                true,
                true,
                AndroidUpstreamExit::DirectFiltered,
            )
            .unwrap_err();
        assert!(self_block_err.contains(NETEYE_ANDROID_PACKAGE));
    }

    #[test]
    fn controller_supports_app_crud_and_persistence_round_trip() {
        let temp_path = std::env::temp_dir().join(format!(
            "neteye_android_test_{}_{}.json",
            std::process::id(),
            current_unix_ms()
        ));

        {
            let mut controller = AndroidController::with_storage_path(temp_path.clone());

            // Reject invalid package name.
            assert!(
                controller
                    .add_app_entry(
                        "badpkg".to_string(),
                        "Bad".to_string(),
                        AndroidAppCategory::User
                    )
                    .is_err()
            );

            // Add valid custom package.
            let added = controller
                .add_app_entry(
                    "org.signal.messenger".to_string(),
                    "Signal".to_string(),
                    AndroidAppCategory::User,
                )
                .expect("add valid package");
            assert!(added.success);
            assert!(
                added
                    .state
                    .apps
                    .iter()
                    .any(|app| app.package_name == "org.signal.messenger")
            );

            // Reject duplicate package.
            assert!(
                controller
                    .add_app_entry(
                        "org.signal.messenger".to_string(),
                        "Signal Dup".to_string(),
                        AndroidAppCategory::User
                    )
                    .is_err()
            );

            // Update policy on added package.
            let updated = controller
                .set_app_policy(
                    "org.signal.messenger".to_string(),
                    true,
                    false,
                    false,
                    false,
                    AndroidUpstreamExit::Wireguard,
                )
                .expect("update policy");
            let signal = updated
                .state
                .apps
                .iter()
                .find(|app| app.package_name == "org.signal.messenger")
                .expect("signal present");
            assert!(signal.blocked);
            assert_eq!(signal.risk_level, RiskLevel::Safe);
            assert_eq!(signal.risk_reasons, vec!["blocked_by_policy"]);

            // Update VPN config with valid IPv4 DNS.
            controller
                .update_vpn_config(
                    true,
                    AndroidVpnMode::RootlessVpn,
                    AndroidUpstreamExit::Wireguard,
                    "1.1.1.1".to_string(),
                    true,
                    true,
                    false,
                    false,
                )
                .expect("update vpn config");
        }

        // Reload from disk and verify round-trip.
        {
            let reloaded = AndroidController::with_storage_path(temp_path.clone());
            let snap = reloaded.snapshot();
            assert!(snap.vpn_config.enabled);
            assert_eq!(snap.vpn_config.dns_server, "1.1.1.1");
            assert_eq!(snap.vpn_config.upstream_exit, AndroidUpstreamExit::Wireguard);
            let signal = snap
                .apps
                .iter()
                .find(|app| app.package_name == "org.signal.messenger")
                .expect("reloaded signal app");
            assert!(signal.blocked);
            assert!(
                snap.vpn_intent_plan
                    .blocked_packages
                    .contains(&"org.signal.messenger".to_string())
            );
        }

        let _ = fs::remove_file(temp_path);
    }
}
