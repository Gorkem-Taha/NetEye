use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use neteye_core::{
    BROWSER_EXTENSION_VERSION, BUILTIN_TRACKING_PARAM_COUNT, BrowserActionResult,
    BrowserCompanionPolicyState, BrowserCompanionStateSnapshot, BrowserShieldSettings,
    BrowserTelemetryCounters, FIREFOX_EXTENSION_ID, NATIVE_HOST_NAME, NativeHostBrowser,
    NativeHostTarget, NativeMessagingRequest, NativeMessagingResponse, decode_native_message,
    encode_native_message, generate_chrome_host_manifest, generate_firefox_host_manifest,
    validate_exempt_domain,
};

use crate::current_unix_ms;

/// Heartbeat freshness window (120 seconds) used to classify the companion as connected.
pub const COMPANION_HEARTBEAT_TIMEOUT_MS: u64 = 120_000;

/// Stateful controller managing Browser Companion shield policies, exempt domains,
/// live extension telemetry, Native Messaging stdio handling, and disk persistence.
pub struct BrowserCompanionController {
    settings: BrowserShieldSettings,
    telemetry: BrowserTelemetryCounters,
    last_heartbeat_unix_ms: Option<u64>,
    storage_path: Option<PathBuf>,
    native_host_binary_path: String,
}

impl BrowserCompanionController {
    /// Creates a controller persisted to `$XDG_DATA_HOME/neteye/browser_companion_state.json`
    /// (or `$HOME/.local/share/neteye/browser_companion_state.json`).
    pub fn with_default_storage() -> Self {
        Self::from_storage(default_browser_storage_path())
    }

    /// Creates a controller persisted to an explicit file path (for deterministic tests).
    pub fn with_storage_path(path: PathBuf) -> Self {
        Self::from_storage(Some(path))
    }

    /// Creates an isolated in-memory controller that never reads or writes user disk state.
    pub fn new_in_memory() -> Self {
        Self::from_storage(None)
    }

    fn from_storage(storage_path: Option<PathBuf>) -> Self {
        let mut persisted = storage_path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|raw| serde_json::from_str::<BrowserCompanionPolicyState>(&raw).ok())
            .unwrap_or_default();

        // Sanitize loaded exempt domains while preserving deterministic order.
        let mut cleaned_domains = Vec::new();
        for raw_domain in persisted.settings.exempt_domains.drain(..) {
            if let Ok(valid) = validate_exempt_domain(&raw_domain)
                && !cleaned_domains.contains(&valid)
            {
                cleaned_domains.push(valid);
            }
        }
        persisted.settings.exempt_domains = cleaned_domains;

        Self {
            settings: persisted.settings,
            telemetry: persisted.telemetry,
            last_heartbeat_unix_ms: persisted.last_heartbeat_unix_ms,
            storage_path,
            native_host_binary_path: resolve_native_host_binary_path(),
        }
    }

    /// Returns a complete [`BrowserCompanionStateSnapshot`] including host manifest previews
    /// and read-only detection of Chrome, Chromium, and Firefox Native Messaging targets.
    pub fn snapshot(&self) -> BrowserCompanionStateSnapshot {
        let now = current_unix_ms();
        let companion_connected = self.last_heartbeat_unix_ms.is_some_and(|last_seen| {
            now.saturating_sub(last_seen) <= COMPANION_HEARTBEAT_TIMEOUT_MS
        });

        let chrome_host_manifest_json =
            generate_chrome_host_manifest(&self.native_host_binary_path, None);
        let firefox_host_manifest_json =
            generate_firefox_host_manifest(&self.native_host_binary_path);

        BrowserCompanionStateSnapshot {
            native_host_name: NATIVE_HOST_NAME.to_string(),
            extension_version: BROWSER_EXTENSION_VERSION.to_string(),
            firefox_extension_id: FIREFOX_EXTENSION_ID.to_string(),
            companion_connected,
            last_heartbeat_unix_ms: self.last_heartbeat_unix_ms,
            settings: self.settings.clone(),
            telemetry: self.telemetry,
            native_host_targets: detect_native_host_targets(),
            chrome_host_manifest_json,
            firefox_host_manifest_json,
            stripped_params_count: BUILTIN_TRACKING_PARAM_COUNT,
        }
    }

    /// Updates all browser shield toggles while preserving existing exempt domains.
    #[allow(clippy::too_many_arguments)]
    pub fn update_settings(
        &mut self,
        webrtc_leak_block: bool,
        fingerprint_hardening: bool,
        canvas_noise: bool,
        webgl_masking: bool,
        audio_noise: bool,
        tracking_param_stripping: bool,
        global_privacy_control: bool,
        sync_with_desktop_kill_switch: bool,
    ) -> BrowserActionResult {
        self.settings.webrtc_leak_block = webrtc_leak_block;
        self.settings.fingerprint_hardening = fingerprint_hardening;
        self.settings.canvas_noise = canvas_noise;
        self.settings.webgl_masking = webgl_masking;
        self.settings.audio_noise = audio_noise;
        self.settings.tracking_param_stripping = tracking_param_stripping;
        self.settings.global_privacy_control = global_privacy_control;
        self.settings.sync_with_desktop_kill_switch = sync_with_desktop_kill_switch;

        self.persist_best_effort();

        BrowserActionResult {
            success: true,
            message: format!(
                "Updated Browser Shield settings (webrtc_block={}, fingerprint_hardening={}, gpc={}).",
                self.settings.webrtc_leak_block,
                self.settings.fingerprint_hardening,
                self.settings.global_privacy_control
            ),
            state: self.snapshot(),
        }
    }

    /// Validates, normalizes, and adds a domain to the browser shield exemption list.
    pub fn add_exempt_domain(&mut self, domain: String) -> Result<BrowserActionResult, String> {
        let normalized = validate_exempt_domain(&domain)?;

        let message = if self.settings.exempt_domains.contains(&normalized) {
            format!("Domain '{normalized}' is already exempt from browser shield hardening.")
        } else {
            self.settings.exempt_domains.push(normalized.clone());
            self.persist_best_effort();
            format!("Added '{normalized}' to browser shield exemptions.")
        };

        Ok(BrowserActionResult {
            success: true,
            message,
            state: self.snapshot(),
        })
    }

    /// Removes a domain from the browser shield exemption list.
    pub fn remove_exempt_domain(&mut self, domain: String) -> BrowserActionResult {
        let normalized = validate_exempt_domain(&domain)
            .unwrap_or_else(|_| domain.trim().to_ascii_lowercase());

        let before = self.settings.exempt_domains.len();
        self.settings
            .exempt_domains
            .retain(|entry| entry != &normalized);
        let removed = self.settings.exempt_domains.len() != before;

        if removed {
            self.persist_best_effort();
        }

        let message = if removed {
            format!("Removed '{normalized}' from browser shield exemptions.")
        } else {
            format!("Domain '{normalized}' was not found in browser shield exemptions.")
        };

        BrowserActionResult {
            success: removed,
            message,
            state: self.snapshot(),
        }
    }

    /// Updates live browser companion telemetry counters and records a fresh heartbeat timestamp.
    pub fn sync_telemetry(&mut self, telemetry: BrowserTelemetryCounters) -> BrowserActionResult {
        self.telemetry = telemetry;
        self.last_heartbeat_unix_ms = Some(current_unix_ms());
        self.persist_best_effort();

        BrowserActionResult {
            success: true,
            message: format!(
                "Synchronized browser telemetry ({} params stripped, {} trackers blocked, {} protected tabs).",
                self.telemetry.tracking_params_stripped,
                self.telemetry.blocked_trackers_count,
                self.telemetry.active_protected_tabs
            ),
            state: self.snapshot(),
        }
    }

    /// Handles a single decoded [`NativeMessagingRequest`] and builds a [`NativeMessagingResponse`].
    pub fn handle_native_request(
        &mut self,
        req: NativeMessagingRequest,
        kill_switch_active: bool,
        dns_proxy_running: bool,
    ) -> NativeMessagingResponse {
        let host_version = env!("CARGO_PKG_VERSION").to_string();
        self.last_heartbeat_unix_ms = Some(current_unix_ms());

        match req {
            NativeMessagingRequest::Ping => {
                self.persist_best_effort();
                NativeMessagingResponse {
                    ok: true,
                    host_version,
                    kill_switch_active,
                    dns_proxy_running,
                    settings: self.settings.clone(),
                    message: "pong".to_string(),
                }
            }
            NativeMessagingRequest::GetStatus => {
                self.persist_best_effort();
                NativeMessagingResponse {
                    ok: true,
                    host_version,
                    kill_switch_active,
                    dns_proxy_running,
                    settings: self.settings.clone(),
                    message: "Browser companion status synchronized.".to_string(),
                }
            }
            NativeMessagingRequest::SyncTelemetry { telemetry } => {
                self.telemetry = telemetry;
                self.persist_best_effort();
                NativeMessagingResponse {
                    ok: true,
                    host_version,
                    kill_switch_active,
                    dns_proxy_running,
                    settings: self.settings.clone(),
                    message: "Browser companion telemetry synchronized.".to_string(),
                }
            }
            NativeMessagingRequest::UpdateSettings { mut settings } => {
                let mut normalized_domains = Vec::with_capacity(settings.exempt_domains.len());
                for raw in settings.exempt_domains.drain(..) {
                    match validate_exempt_domain(&raw) {
                        Ok(valid) => {
                            if !normalized_domains.contains(&valid) {
                                normalized_domains.push(valid);
                            }
                        }
                        Err(err) => {
                            return NativeMessagingResponse {
                                ok: false,
                                host_version,
                                kill_switch_active,
                                dns_proxy_running,
                                settings: self.settings.clone(),
                                message: format!("Rejected invalid settings update: {err}"),
                            };
                        }
                    }
                }
                settings.exempt_domains = normalized_domains;
                self.settings = settings;
                self.persist_best_effort();
                NativeMessagingResponse {
                    ok: true,
                    host_version,
                    kill_switch_active,
                    dns_proxy_running,
                    settings: self.settings.clone(),
                    message: "Browser shield settings updated via native messaging.".to_string(),
                }
            }
        }
    }

    /// Runs a blocking Chrome/Firefox Native Messaging 4-byte LE stdio loop until clean EOF.
    ///
    /// Returns the number of requests processed before EOF.
    pub fn run_native_messaging_loop<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        kill_switch_active: bool,
        dns_proxy_running: bool,
    ) -> Result<usize, String> {
        let mut processed = 0usize;

        while let Some(request) = decode_native_message(reader)? {
            let response =
                self.handle_native_request(request, kill_switch_active, dns_proxy_running);
            let encoded = encode_native_message(&response)?;
            writer
                .write_all(&encoded)
                .map_err(|err| format!("Failed to write native messaging response frame: {err}"))?;
            writer
                .flush()
                .map_err(|err| format!("Failed to flush native messaging stdout: {err}"))?;
            processed += 1;
        }

        Ok(processed)
    }

    /// Writes the Native Messaging host manifest JSON for `browser` into the user-scoped
    /// browser manifest directory (no root required) and returns the refreshed snapshot.
    pub fn install_native_host_manifest(
        &self,
        browser: NativeHostBrowser,
        chrome_extension_id: Option<&str>,
    ) -> Result<BrowserActionResult, String> {
        let targets = detect_native_host_targets();
        let target = targets
            .into_iter()
            .find(|t| t.browser == browser)
            .ok_or_else(|| "Unsupported target browser for Native Messaging host.".to_string())?;

        let manifest_path = PathBuf::from(&target.manifest_path);
        self.install_native_host_manifest_at(browser, &manifest_path, chrome_extension_id)
    }

    /// Writes a Native Messaging host manifest to an explicit path (also used by unit tests).
    pub fn install_native_host_manifest_at(
        &self,
        browser: NativeHostBrowser,
        manifest_path: &Path,
        chrome_extension_id: Option<&str>,
    ) -> Result<BrowserActionResult, String> {
        let json = match browser {
            NativeHostBrowser::Firefox => {
                generate_firefox_host_manifest(&self.native_host_binary_path)
            }
            NativeHostBrowser::Chrome | NativeHostBrowser::Chromium => {
                let cleaned_id = chrome_extension_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(id) = cleaned_id
                    && !id.chars().all(|c| c.is_ascii_alphanumeric())
                {
                    return Err(
                        "Chrome/Chromium extension ID must contain only alphanumeric characters."
                            .to_string(),
                    );
                }
                generate_chrome_host_manifest(&self.native_host_binary_path, cleaned_id)
            }
        };

        if let Some(parent) = manifest_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "Failed creating Native Messaging directory '{}': {err}",
                    parent.display()
                )
            })?;
        }
        fs::write(manifest_path, json).map_err(|err| {
            format!(
                "Failed writing Native Messaging manifest '{}': {err}",
                manifest_path.display()
            )
        })?;

        Ok(BrowserActionResult {
            success: true,
            message: format!(
                "Installed Native Messaging host manifest at {}.",
                manifest_path.display()
            ),
            state: self.snapshot(),
        })
    }

    /// Removes the installed Native Messaging host manifest for `browser`.
    pub fn uninstall_native_host_manifest(
        &self,
        browser: NativeHostBrowser,
    ) -> Result<BrowserActionResult, String> {
        let targets = detect_native_host_targets();
        let target = targets
            .into_iter()
            .find(|t| t.browser == browser)
            .ok_or_else(|| "Unsupported target browser for Native Messaging host.".to_string())?;
        let manifest_path = PathBuf::from(&target.manifest_path);
        if manifest_path.exists() {
            fs::remove_file(&manifest_path).map_err(|err| {
                format!(
                    "Failed removing Native Messaging manifest '{}': {err}",
                    manifest_path.display()
                )
            })?;
        }

        Ok(BrowserActionResult {
            success: true,
            message: format!(
                "Removed Native Messaging host manifest at {}.",
                manifest_path.display()
            ),
            state: self.snapshot(),
        })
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

        let state = BrowserCompanionPolicyState {
            settings: self.settings.clone(),
            telemetry: self.telemetry,
            last_heartbeat_unix_ms: self.last_heartbeat_unix_ms,
        };

        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = fs::write(path, json);
        }
    }
}

/// Computes read-only Native Messaging host manifest targets for Chrome, Chromium, and Firefox.
///
/// Checks whether each manifest path currently exists on disk without creating or modifying files.
pub fn detect_native_host_targets() -> Vec<NativeHostTarget> {
    #[cfg(not(target_os = "windows"))]
    let manifest_filename = format!("{NATIVE_HOST_NAME}.json");

    #[cfg(target_os = "macos")]
    let targets = {
        let home = home_dir_path();
        let chrome_path = home
            .join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome")
            .join("NativeMessagingHosts")
            .join(&manifest_filename);
        let chromium_path = home
            .join("Library")
            .join("Application Support")
            .join("Chromium")
            .join("NativeMessagingHosts")
            .join(&manifest_filename);
        let firefox_path = home
            .join("Library")
            .join("Application Support")
            .join("Mozilla")
            .join("NativeMessagingHosts")
            .join(&manifest_filename);
        [
            (NativeHostBrowser::Chrome, chrome_path),
            (NativeHostBrowser::Chromium, chromium_path),
            (NativeHostBrowser::Firefox, firefox_path),
        ]
    };

    #[cfg(target_os = "windows")]
    let targets = {
        let base = std::env::var("APPDATA")
            .ok()
            .map(|val| val.trim().to_string())
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("NetEye")
            .join("NativeMessagingHosts");
        [
            (
                NativeHostBrowser::Chrome,
                base.join(format!("{NATIVE_HOST_NAME}.chrome.json")),
            ),
            (
                NativeHostBrowser::Chromium,
                base.join(format!("{NATIVE_HOST_NAME}.chromium.json")),
            ),
            (
                NativeHostBrowser::Firefox,
                base.join(format!("{NATIVE_HOST_NAME}.firefox.json")),
            ),
        ]
    };

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let targets = {
        let home = home_dir_path();
        let xdg_config = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .map(|val| val.trim().to_string())
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));

        let chrome_path = xdg_config
            .join("google-chrome")
            .join("NativeMessagingHosts")
            .join(&manifest_filename);
        let chromium_path = xdg_config
            .join("chromium")
            .join("NativeMessagingHosts")
            .join(&manifest_filename);
        let firefox_path = home
            .join(".mozilla")
            .join("native-messaging-hosts")
            .join(&manifest_filename);

        [
            (NativeHostBrowser::Chrome, chrome_path),
            (NativeHostBrowser::Chromium, chromium_path),
            (NativeHostBrowser::Firefox, firefox_path),
        ]
    };

    targets
        .into_iter()
        .map(|(browser, path)| {
            let installed = Path::new(&path).exists();
            NativeHostTarget {
                browser,
                manifest_path: path.to_string_lossy().into_owned(),
                installed,
            }
        })
        .collect()
}

#[cfg(not(target_os = "windows"))]
fn home_dir_path() -> PathBuf {
    std::env::var("HOME")
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

fn resolve_native_host_binary_path() -> String {
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(file_name) = exe_path.file_name().and_then(|name| name.to_str())
        && (file_name == "neteye-daemon" || file_name == "neteye-daemon.exe")
    {
        return exe_path.to_string_lossy().into_owned();
    }

    #[cfg(target_os = "windows")]
    {
        r"C:\Program Files\NetEye\neteye-daemon.exe".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        "/usr/local/bin/neteye-daemon".to_string()
    }
}

fn default_browser_storage_path() -> Option<PathBuf> {
    if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg_data_home.trim();
        if !trimmed.is_empty() {
            return Some(
                PathBuf::from(trimmed)
                    .join("neteye")
                    .join("browser_companion_state.json"),
            );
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
                .join("browser_companion_state.json")
        })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn decode_native_response<R: Read>(reader: &mut R) -> Option<NativeMessagingResponse> {
        let mut header = [0u8; 4];
        match reader.read(&mut header) {
            Ok(0) => return None,
            Ok(4) => {}
            other => panic!("unexpected header read result: {other:?}"),
        }
        let len = u32::from_le_bytes(header) as usize;
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .expect("read response payload");
        Some(serde_json::from_slice(&payload).expect("deserialize NativeMessagingResponse"))
    }

    #[test]
    fn controller_manages_settings_exempt_domains_and_telemetry_heartbeat() {
        let mut controller = BrowserCompanionController::new_in_memory();

        let initial = controller.snapshot();
        assert_eq!(initial.native_host_name, NATIVE_HOST_NAME);
        assert_eq!(initial.extension_version, BROWSER_EXTENSION_VERSION);
        assert_eq!(initial.firefox_extension_id, FIREFOX_EXTENSION_ID);
        assert_eq!(initial.stripped_params_count, BUILTIN_TRACKING_PARAM_COUNT);
        assert!(!initial.companion_connected);
        assert_eq!(initial.last_heartbeat_unix_ms, None);
        assert_eq!(initial.native_host_targets.len(), 3);
        assert!(initial.chrome_host_manifest_json.contains(NATIVE_HOST_NAME));
        assert!(
            initial
                .firefox_host_manifest_json
                .contains(FIREFOX_EXTENSION_ID)
        );

        // Update shield settings.
        let updated = controller.update_settings(true, true, false, true, false, true, true, false);
        assert!(updated.success);
        assert!(updated.state.settings.webrtc_leak_block);
        assert!(!updated.state.settings.canvas_noise);
        assert!(!updated.state.settings.audio_noise);
        assert!(!updated.state.settings.sync_with_desktop_kill_switch);

        // Add exempt domain with URL normalization.
        let added = controller
            .add_exempt_domain("https://Meet.Example.COM/".to_string())
            .expect("add valid exempt domain");
        assert!(added.success);
        assert_eq!(added.state.settings.exempt_domains, vec!["meet.example.com"]);

        // Duplicate domain is not added twice.
        let dup = controller
            .add_exempt_domain("meet.example.com".to_string())
            .expect("duplicate exempt domain handled idempotently");
        assert!(dup.success);
        assert_eq!(dup.state.settings.exempt_domains, vec!["meet.example.com"]);

        // Invalid domain is rejected.
        assert!(
            controller
                .add_exempt_domain("bad domain/path".to_string())
                .is_err()
        );

        // Remove exempt domain.
        let removed = controller.remove_exempt_domain("MEET.EXAMPLE.COM".to_string());
        assert!(removed.success);
        assert!(removed.state.settings.exempt_domains.is_empty());

        // Removing absent domain reports success = false cleanly.
        let missing = controller.remove_exempt_domain("missing.example.com".to_string());
        assert!(!missing.success);

        // Syncing telemetry marks companion as connected with fresh heartbeat.
        let synced = controller.sync_telemetry(BrowserTelemetryCounters {
            tracking_params_stripped: 31,
            fingerprint_attempts_mitigated: 6,
            webrtc_leaks_blocked: 2,
            blocked_trackers_count: 14,
            active_protected_tabs: 4,
        });
        assert!(synced.success);
        assert!(synced.state.companion_connected);
        assert!(synced.state.last_heartbeat_unix_ms.is_some());
        assert_eq!(synced.state.telemetry.tracking_params_stripped, 31);
        assert_eq!(synced.state.telemetry.active_protected_tabs, 4);

        // Stale heartbeat (>120s ago) flips companion_connected to false.
        controller.last_heartbeat_unix_ms =
            Some(current_unix_ms().saturating_sub(COMPANION_HEARTBEAT_TIMEOUT_MS + 5_000));
        assert!(!controller.snapshot().companion_connected);
    }

    #[test]
    fn controller_persists_state_round_trip() {
        let temp_path = std::env::temp_dir().join(format!(
            "neteye_browser_companion_test_{}_{}.json",
            std::process::id(),
            current_unix_ms()
        ));

        {
            let mut controller = BrowserCompanionController::with_storage_path(temp_path.clone());
            controller.update_settings(true, false, false, false, false, true, true, true);
            controller
                .add_exempt_domain("portal.bank.example".to_string())
                .expect("add exempt domain");
            controller.sync_telemetry(BrowserTelemetryCounters {
                tracking_params_stripped: 88,
                fingerprint_attempts_mitigated: 12,
                webrtc_leaks_blocked: 5,
                blocked_trackers_count: 40,
                active_protected_tabs: 7,
            });
        }

        {
            let reloaded = BrowserCompanionController::with_storage_path(temp_path.clone());
            let snap = reloaded.snapshot();
            assert!(snap.settings.webrtc_leak_block);
            assert!(!snap.settings.fingerprint_hardening);
            assert_eq!(snap.settings.exempt_domains, vec!["portal.bank.example"]);
            assert_eq!(snap.telemetry.tracking_params_stripped, 88);
            assert_eq!(snap.telemetry.blocked_trackers_count, 40);
            assert!(snap.companion_connected);
            assert!(snap.last_heartbeat_unix_ms.is_some());
        }

        let _ = fs::remove_file(temp_path);
    }

    #[test]
    fn native_messaging_loop_handles_ping_get_status_sync_telemetry_and_update_settings() {
        let mut controller = BrowserCompanionController::new_in_memory();

        let requests = vec![
            NativeMessagingRequest::Ping,
            NativeMessagingRequest::GetStatus,
            NativeMessagingRequest::SyncTelemetry {
                telemetry: BrowserTelemetryCounters {
                    tracking_params_stripped: 15,
                    fingerprint_attempts_mitigated: 3,
                    webrtc_leaks_blocked: 1,
                    blocked_trackers_count: 22,
                    active_protected_tabs: 6,
                },
            },
            NativeMessagingRequest::UpdateSettings {
                settings: BrowserShieldSettings {
                    webrtc_leak_block: true,
                    fingerprint_hardening: true,
                    canvas_noise: false,
                    webgl_masking: true,
                    audio_noise: true,
                    tracking_param_stripping: true,
                    global_privacy_control: true,
                    sync_with_desktop_kill_switch: true,
                    exempt_domains: vec!["https://Trusted.Site.Test/".to_string()],
                },
            },
        ];

        let mut input_bytes = Vec::new();
        for req in &requests {
            input_bytes.extend_from_slice(&encode_native_message(req).expect("encode request"));
        }

        let mut reader = Cursor::new(input_bytes);
        let mut output_bytes = Vec::new();

        let count = controller
            .run_native_messaging_loop(&mut reader, &mut output_bytes, true, true)
            .expect("native messaging loop should succeed");
        assert_eq!(count, 4);

        let mut resp_reader = Cursor::new(output_bytes);
        let r1 = decode_native_response(&mut resp_reader).expect("ping response");
        assert!(r1.ok);
        assert_eq!(r1.message, "pong");
        assert!(r1.kill_switch_active);
        assert!(r1.dns_proxy_running);

        let r2 = decode_native_response(&mut resp_reader).expect("status response");
        assert!(r2.ok);
        assert!(r2.kill_switch_active);
        assert!(r2.dns_proxy_running);

        let r3 = decode_native_response(&mut resp_reader).expect("telemetry response");
        assert!(r3.ok);
        assert!(r3.message.contains("telemetry"));

        let r4 = decode_native_response(&mut resp_reader).expect("update settings response");
        assert!(r4.ok);
        assert!(!r4.settings.canvas_noise);
        assert_eq!(r4.settings.exempt_domains, vec!["trusted.site.test"]);

        assert!(decode_native_response(&mut resp_reader).is_none());

        // Verify controller state was mutated by the loop.
        let snap = controller.snapshot();
        assert!(snap.companion_connected);
        assert_eq!(snap.telemetry.tracking_params_stripped, 15);
        assert_eq!(snap.telemetry.blocked_trackers_count, 22);
        assert_eq!(snap.settings.exempt_domains, vec!["trusted.site.test"]);
        assert!(!snap.settings.canvas_noise);
    }

    #[test]
    fn installs_chrome_and_firefox_native_host_manifests_safely() {
        let controller = BrowserCompanionController::new_in_memory();
        let temp_dir = std::env::temp_dir().join(format!(
            "neteye-native-host-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);

        let ff_path = temp_dir.join("firefox.json");
        let ff_res = controller
            .install_native_host_manifest_at(NativeHostBrowser::Firefox, &ff_path, None)
            .expect("install firefox manifest");
        assert!(ff_res.success);
        let ff_text = fs::read_to_string(&ff_path).expect("read firefox manifest");
        assert!(ff_text.contains(FIREFOX_EXTENSION_ID));

        let chrome_path = temp_dir.join("chrome.json");
        assert!(
            controller
                .install_native_host_manifest_at(
                    NativeHostBrowser::Chrome,
                    &chrome_path,
                    Some("bad/id;rm"),
                )
                .is_err()
        );
        let chrome_res = controller
            .install_native_host_manifest_at(
                NativeHostBrowser::Chrome,
                &chrome_path,
                Some("abcdefghijklmnopabcdefghijklmnop"),
            )
            .expect("install chrome manifest");
        assert!(chrome_res.success);
        let chrome_text = fs::read_to_string(&chrome_path).expect("read chrome manifest");
        assert!(chrome_text.contains("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
