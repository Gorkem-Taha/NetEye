use std::io::Read;

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Native Messaging host identifier registered with Chrome, Chromium, and Firefox.
pub const NATIVE_HOST_NAME: &str = "com.owog.neteye.companion";

/// Version of the bundled NetEye Browser Companion WebExtension.
pub const BROWSER_EXTENSION_VERSION: &str = "0.1.0";

/// Gecko add-on identifier used in the Firefox Native Messaging host manifest.
pub const FIREFOX_EXTENSION_ID: &str = "neteye-companion@owog.dev";

/// Number of built-in URL tracking query parameters stripped by the browser companion.
pub const BUILTIN_TRACKING_PARAM_COUNT: usize = 26;

/// Maximum single Native Messaging payload size allowed by Chrome and Firefox (1 MiB).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Default placeholder extension ID emitted when no Chrome Web Store / unpacked ID is supplied.
const DEFAULT_CHROME_EXTENSION_ID_PLACEHOLDER: &str = "REPLACE_WITH_CHROME_EXTENSION_ID";

/// User-configurable browser privacy, anti-fingerprinting, and kill-switch sync settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserShieldSettings {
    pub webrtc_leak_block: bool,
    pub fingerprint_hardening: bool,
    pub canvas_noise: bool,
    pub webgl_masking: bool,
    pub audio_noise: bool,
    pub tracking_param_stripping: bool,
    pub global_privacy_control: bool,
    pub sync_with_desktop_kill_switch: bool,
    pub exempt_domains: Vec<String>,
}

impl Default for BrowserShieldSettings {
    fn default() -> Self {
        Self {
            webrtc_leak_block: true,
            fingerprint_hardening: true,
            canvas_noise: true,
            webgl_masking: true,
            audio_noise: true,
            tracking_param_stripping: true,
            global_privacy_control: true,
            sync_with_desktop_kill_switch: true,
            exempt_domains: Vec::new(),
        }
    }
}

/// Live protection counters reported by the browser companion extension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTelemetryCounters {
    pub tracking_params_stripped: u64,
    pub fingerprint_attempts_mitigated: u64,
    pub webrtc_leaks_blocked: u64,
    pub blocked_trackers_count: u64,
    pub active_protected_tabs: u32,
}

/// Supported browser families for Native Messaging host manifest deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeHostBrowser {
    Chrome,
    Chromium,
    Firefox,
}

/// Detected native messaging host manifest location and installation state for a browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeHostTarget {
    pub browser: NativeHostBrowser,
    pub manifest_path: String,
    pub installed: bool,
}

/// Complete Browser Companion posture snapshot returned to desktop UI and daemon CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCompanionStateSnapshot {
    pub native_host_name: String,
    pub extension_version: String,
    pub firefox_extension_id: String,
    pub companion_connected: bool,
    pub last_heartbeat_unix_ms: Option<u64>,
    pub settings: BrowserShieldSettings,
    pub telemetry: BrowserTelemetryCounters,
    pub native_host_targets: Vec<NativeHostTarget>,
    pub chrome_host_manifest_json: String,
    pub firefox_host_manifest_json: String,
    pub stripped_params_count: usize,
}

/// Action envelope returned by Browser Companion mutation IPC commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserActionResult {
    pub success: bool,
    pub message: String,
    pub state: BrowserCompanionStateSnapshot,
}

/// Disk-persisted Browser Companion state stored in `$XDG_DATA_HOME/neteye/browser_companion_state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCompanionPolicyState {
    pub settings: BrowserShieldSettings,
    pub telemetry: BrowserTelemetryCounters,
    pub last_heartbeat_unix_ms: Option<u64>,
}

/// Request message sent by the WebExtension over standard stdio Native Messaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeMessagingRequest {
    Ping,
    GetStatus,
    SyncTelemetry { telemetry: BrowserTelemetryCounters },
    UpdateSettings { settings: BrowserShieldSettings },
}

/// Response message sent by the NetEye native host back to the WebExtension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeMessagingResponse {
    pub ok: bool,
    pub host_version: String,
    pub kill_switch_active: bool,
    pub dns_proxy_running: bool,
    pub settings: BrowserShieldSettings,
    pub message: String,
}

/// Encodes a serializable value into a Chrome/Firefox Native Messaging binary frame:
/// 4-byte little-endian `u32` byte length followed by UTF-8 JSON bytes.
///
/// Rejects payloads larger than [`MAX_NATIVE_MESSAGE_BYTES`] (1 MiB) per browser spec.
pub fn encode_native_message<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(msg)
        .map_err(|err| format!("Failed to serialize native message: {err}"))?;

    if payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(format!(
            "Native message exceeds maximum size of {MAX_NATIVE_MESSAGE_BYTES} bytes (got {} bytes).",
            payload.len()
        ));
    }

    let len = u32::try_from(payload.len())
        .map_err(|_| "Native message payload length overflowed u32.".to_string())?;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single [`NativeMessagingRequest`] from a 4-byte little-endian length-prefixed stream.
///
/// Returns `Ok(None)` on clean EOF before the header begins. Enforces [`MAX_NATIVE_MESSAGE_BYTES`]
/// before allocating the payload buffer to prevent OOM attacks from malformed length prefixes.
pub fn decode_native_message<R: Read>(
    reader: &mut R,
) -> Result<Option<NativeMessagingRequest>, String> {
    let mut header = [0u8; 4];
    let mut offset = 0usize;

    while offset < header.len() {
        match reader.read(&mut header[offset..]) {
            Ok(0) if offset == 0 => return Ok(None),
            Ok(0) => {
                return Err(format!(
                    "Truncated native messaging length header: expected 4 bytes, got {offset}."
                ));
            }
            Ok(bytes_read) => offset += bytes_read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "Failed to read native messaging length header: {err}"
                ));
            }
        }
    }

    let payload_len = u32::from_le_bytes(header) as usize;
    if payload_len == 0 {
        return Err("Native messaging frame payload length cannot be zero.".to_string());
    }
    if payload_len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(format!(
            "Native messaging frame exceeds maximum size of {MAX_NATIVE_MESSAGE_BYTES} bytes (got {payload_len} bytes)."
        ));
    }

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|err| format!("Failed to read native messaging payload ({payload_len} bytes): {err}"))?;

    let request = serde_json::from_slice::<NativeMessagingRequest>(&payload)
        .map_err(|err| format!("Failed to parse native messaging JSON payload: {err}"))?;

    Ok(Some(request))
}

/// Generates a pretty-printed Chrome / Chromium Native Messaging host manifest JSON document.
pub fn generate_chrome_host_manifest(
    binary_path: &str,
    chrome_extension_id: Option<&str>,
) -> String {
    let origin = match chrome_extension_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) if id.starts_with("chrome-extension://") => {
            if id.ends_with('/') {
                id.to_string()
            } else {
                format!("{id}/")
            }
        }
        Some(id) => format!("chrome-extension://{id}/"),
        None => format!("chrome-extension://{DEFAULT_CHROME_EXTENSION_ID_PLACEHOLDER}/"),
    };

    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "NetEye Browser Companion Native Messaging Host",
        "path": binary_path,
        "type": "stdio",
        "allowed_origins": [origin]
    });

    serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_string())
}

/// Generates a pretty-printed Firefox Native Messaging host manifest JSON document.
pub fn generate_firefox_host_manifest(binary_path: &str) -> String {
    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "NetEye Browser Companion Native Messaging Host",
        "path": binary_path,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID]
    });

    serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_string())
}

/// Validates and normalizes an exempt browser domain.
///
/// Trims surrounding whitespace, lowercases ASCII characters, cleanly strips pasted
/// `http://` or `https://` prefixes and trailing slashes/dots, and rejects empty strings,
/// embedded whitespace, paths, ports, or invalid DNS label characters.
pub fn validate_exempt_domain(domain: &str) -> Result<String, String> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err("Exempt domain cannot be empty.".to_string());
    }

    let lowered = trimmed.to_ascii_lowercase();
    let without_scheme = lowered
        .strip_prefix("https://")
        .or_else(|| lowered.strip_prefix("http://"))
        .unwrap_or(&lowered);

    let normalized = without_scheme
        .trim_end_matches('/')
        .trim_end_matches('.');

    if normalized.is_empty() || normalized.len() > 253 {
        return Err("Exempt domain must be between 1 and 253 characters.".to_string());
    }

    if normalized.contains(char::is_whitespace) || normalized.chars().any(char::is_control) {
        return Err(format!(
            "Exempt domain '{domain}' cannot contain whitespace or control characters."
        ));
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 && normalized != "localhost" {
        return Err(format!(
            "Exempt domain '{domain}' must be a valid domain name (e.g. example.com)."
        ));
    }

    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err(format!(
            "Exempt domain '{domain}' contains invalid domain label characters."
        ));
    }

    Ok(normalized.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn native_messaging_4byte_le_framing_round_trips_all_request_variants() {
        let requests = vec![
            NativeMessagingRequest::Ping,
            NativeMessagingRequest::GetStatus,
            NativeMessagingRequest::SyncTelemetry {
                telemetry: BrowserTelemetryCounters {
                    tracking_params_stripped: 42,
                    fingerprint_attempts_mitigated: 7,
                    webrtc_leaks_blocked: 3,
                    blocked_trackers_count: 19,
                    active_protected_tabs: 5,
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
                    sync_with_desktop_kill_switch: false,
                    exempt_domains: vec!["bank.example.com".to_string()],
                },
            },
        ];

        let mut stream = Vec::new();
        for req in &requests {
            let frame = encode_native_message(req).expect("encode native message");
            assert!(frame.len() > 4);
            let declared_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
            assert_eq!(declared_len, frame.len() - 4);
            stream.extend_from_slice(&frame);
        }

        let mut cursor = Cursor::new(stream);
        let mut decoded = Vec::new();
        while let Some(req) = decode_native_message(&mut cursor).expect("decode message") {
            decoded.push(req);
        }

        assert_eq!(decoded, requests);
        // Clean EOF returns Ok(None).
        assert_eq!(
            decode_native_message(&mut cursor).expect("clean EOF"),
            None
        );
    }

    #[test]
    fn native_messaging_rejects_oversized_and_truncated_frames() {
        // Encode rejects >1 MiB payload.
        let oversized = serde_json::json!({
            "type": "ping",
            "padding": "a".repeat(MAX_NATIVE_MESSAGE_BYTES + 16),
        });
        let encode_err = encode_native_message(&oversized).unwrap_err();
        assert!(encode_err.contains("exceeds maximum size"));

        // Decode rejects >1 MiB length header immediately without OOM.
        let too_large_len: u32 = (MAX_NATIVE_MESSAGE_BYTES as u32) + 1;
        let mut bad_stream = Cursor::new(too_large_len.to_le_bytes().to_vec());
        let decode_err = decode_native_message(&mut bad_stream).unwrap_err();
        assert!(decode_err.contains("exceeds maximum size"));

        // Decode rejects zero-length payload.
        let mut zero_stream = Cursor::new(0u32.to_le_bytes().to_vec());
        let zero_err = decode_native_message(&mut zero_stream).unwrap_err();
        assert!(zero_err.contains("zero"));

        // Decode rejects truncated 2-byte length header.
        let mut truncated_header = Cursor::new(vec![0x01, 0x02]);
        let trunc_err = decode_native_message(&mut truncated_header).unwrap_err();
        assert!(trunc_err.contains("Truncated"));
    }

    #[test]
    fn host_manifest_generators_emit_valid_chrome_and_firefox_json() {
        let chrome_default = generate_chrome_host_manifest("/usr/local/bin/neteye-daemon", None);
        let chrome_val: serde_json::Value =
            serde_json::from_str(&chrome_default).expect("valid chrome manifest json");
        assert_eq!(chrome_val["name"], NATIVE_HOST_NAME);
        assert_eq!(chrome_val["type"], "stdio");
        assert_eq!(chrome_val["path"], "/usr/local/bin/neteye-daemon");
        assert!(
            chrome_val["allowed_origins"][0]
                .as_str()
                .expect("origin string")
                .starts_with("chrome-extension://")
        );

        let chrome_custom = generate_chrome_host_manifest(
            "/opt/neteye/neteye-daemon",
            Some("abcdefghijklmnopabcdefghijklmnop"),
        );
        let chrome_custom_val: serde_json::Value =
            serde_json::from_str(&chrome_custom).expect("valid custom chrome manifest json");
        assert_eq!(
            chrome_custom_val["allowed_origins"][0],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );

        let firefox = generate_firefox_host_manifest("/usr/local/bin/neteye-daemon");
        let firefox_val: serde_json::Value =
            serde_json::from_str(&firefox).expect("valid firefox manifest json");
        assert_eq!(firefox_val["name"], NATIVE_HOST_NAME);
        assert_eq!(firefox_val["type"], "stdio");
        assert_eq!(firefox_val["path"], "/usr/local/bin/neteye-daemon");
        assert_eq!(firefox_val["allowed_extensions"][0], FIREFOX_EXTENSION_ID);
    }

    #[test]
    fn validate_exempt_domain_normalizes_and_rejects_invalid_inputs() {
        assert_eq!(
            validate_exempt_domain("  https://Sub.Example.COM/  ").expect("valid https url"),
            "sub.example.com"
        );
        assert_eq!(
            validate_exempt_domain("http://bank.example.org///").expect("valid http url"),
            "bank.example.org"
        );
        assert_eq!(
            validate_exempt_domain("meet.jit.si.").expect("valid trailing dot"),
            "meet.jit.si"
        );
        assert_eq!(
            validate_exempt_domain("localhost").expect("localhost allowed"),
            "localhost"
        );

        for invalid in [
            "",
            "   ",
            "https://",
            "bad domain.com",
            "example.com/path/here",
            "example.com:8443",
            "-leading.example.com",
            "trailing-.example.com",
            "double..dot.com",
            "bad$chars.com",
            "singleword",
        ] {
            assert!(
                validate_exempt_domain(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn serde_contract_uses_exact_camelcase_and_enum_strings() {
        let snapshot = BrowserCompanionStateSnapshot {
            native_host_name: NATIVE_HOST_NAME.to_string(),
            extension_version: BROWSER_EXTENSION_VERSION.to_string(),
            firefox_extension_id: FIREFOX_EXTENSION_ID.to_string(),
            companion_connected: true,
            last_heartbeat_unix_ms: Some(1_700_000_000_000),
            settings: BrowserShieldSettings::default(),
            telemetry: BrowserTelemetryCounters {
                tracking_params_stripped: 12,
                fingerprint_attempts_mitigated: 4,
                webrtc_leaks_blocked: 2,
                blocked_trackers_count: 9,
                active_protected_tabs: 3,
            },
            native_host_targets: vec![
                NativeHostTarget {
                    browser: NativeHostBrowser::Chrome,
                    manifest_path: "/tmp/chrome.json".to_string(),
                    installed: false,
                },
                NativeHostTarget {
                    browser: NativeHostBrowser::Chromium,
                    manifest_path: "/tmp/chromium.json".to_string(),
                    installed: false,
                },
                NativeHostTarget {
                    browser: NativeHostBrowser::Firefox,
                    manifest_path: "/tmp/firefox.json".to_string(),
                    installed: true,
                },
            ],
            chrome_host_manifest_json: generate_chrome_host_manifest("/usr/bin/neteye-daemon", None),
            firefox_host_manifest_json: generate_firefox_host_manifest("/usr/bin/neteye-daemon"),
            stripped_params_count: BUILTIN_TRACKING_PARAM_COUNT,
        };

        let val = serde_json::to_value(&snapshot).expect("serialize snapshot");
        assert_eq!(val["nativeHostName"], NATIVE_HOST_NAME);
        assert_eq!(val["extensionVersion"], BROWSER_EXTENSION_VERSION);
        assert_eq!(val["firefoxExtensionId"], FIREFOX_EXTENSION_ID);
        assert_eq!(val["companionConnected"], true);
        assert_eq!(val["lastHeartbeatUnixMs"], 1_700_000_000_000u64);
        assert_eq!(val["strippedParamsCount"], 26);
        assert_eq!(val["settings"]["webrtcLeakBlock"], true);
        assert_eq!(val["settings"]["fingerprintHardening"], true);
        assert_eq!(val["settings"]["canvasNoise"], true);
        assert_eq!(val["settings"]["webglMasking"], true);
        assert_eq!(val["settings"]["audioNoise"], true);
        assert_eq!(val["settings"]["trackingParamStripping"], true);
        assert_eq!(val["settings"]["globalPrivacyControl"], true);
        assert_eq!(val["settings"]["syncWithDesktopKillSwitch"], true);
        assert_eq!(val["settings"]["exemptDomains"], serde_json::json!([]));
        assert_eq!(val["telemetry"]["trackingParamsStripped"], 12);
        assert_eq!(val["telemetry"]["fingerprintAttemptsMitigated"], 4);
        assert_eq!(val["telemetry"]["webrtcLeaksBlocked"], 2);
        assert_eq!(val["telemetry"]["blockedTrackersCount"], 9);
        assert_eq!(val["telemetry"]["activeProtectedTabs"], 3);
        assert_eq!(val["nativeHostTargets"][0]["browser"], "chrome");
        assert_eq!(val["nativeHostTargets"][1]["browser"], "chromium");
        assert_eq!(val["nativeHostTargets"][2]["browser"], "firefox");
        assert_eq!(val["nativeHostTargets"][2]["manifestPath"], "/tmp/firefox.json");
        assert!(val["chromeHostManifestJson"].is_string());
        assert!(val["firefoxHostManifestJson"].is_string());

        // Check tagged snake_case NativeMessagingRequest serialization.
        assert_eq!(
            serde_json::to_value(NativeMessagingRequest::Ping).unwrap(),
            serde_json::json!({"type": "ping"})
        );
        assert_eq!(
            serde_json::to_value(NativeMessagingRequest::GetStatus).unwrap(),
            serde_json::json!({"type": "get_status"})
        );
        assert_eq!(
            serde_json::to_value(NativeMessagingRequest::SyncTelemetry {
                telemetry: BrowserTelemetryCounters::default(),
            })
            .unwrap()["type"],
            "sync_telemetry"
        );
        assert_eq!(
            serde_json::to_value(NativeMessagingRequest::UpdateSettings {
                settings: BrowserShieldSettings::default(),
            })
            .unwrap()["type"],
            "update_settings"
        );

        // Check NativeMessagingResponse camelCase fields.
        let resp = NativeMessagingResponse {
            ok: true,
            host_version: "0.1.0".to_string(),
            kill_switch_active: true,
            dns_proxy_running: false,
            settings: BrowserShieldSettings::default(),
            message: "pong".to_string(),
        };
        let resp_val = serde_json::to_value(&resp).expect("serialize response");
        assert_eq!(resp_val["ok"], true);
        assert_eq!(resp_val["hostVersion"], "0.1.0");
        assert_eq!(resp_val["killSwitchActive"], true);
        assert_eq!(resp_val["dnsProxyRunning"], false);
        assert_eq!(resp_val["message"], "pong");
        assert!(resp_val["settings"]["webrtcLeakBlock"].as_bool().unwrap());
    }
}
