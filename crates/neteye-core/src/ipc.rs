use serde::{Deserialize, Serialize};

use crate::firewall::{FirewallEnforcementMode, RuleTargetType};
use crate::rules::RuleAction;

/// Maximum single NDJSON IPC frame size (1 MiB) to protect the daemon from memory abuse.
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Default privileged Linux Unix domain socket path for `neteye-daemon --serve`.
pub const DEFAULT_UNIX_SOCKET_PATH: &str = "/run/neteye/neteye.sock";

/// Runtime status reported by a running `neteye-daemon` IPC server (or local fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonIpcStatus {
    pub connected: bool,
    pub version: String,
    pub pid: Option<u32>,
    pub is_privileged: bool,
    pub enforcement_mode: FirewallEnforcementMode,
    pub socket_path: String,
    pub uptime_secs: u64,
    pub kill_switch_active: bool,
    pub dns_proxy_running: bool,
    pub dns_proxy_address: Option<String>,
    pub hint: String,
}

impl DaemonIpcStatus {
    /// Constructs a clean disconnected status used when no background daemon is reachable.
    pub fn disconnected(socket_path: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            connected: false,
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: None,
            is_privileged: false,
            enforcement_mode: FirewallEnforcementMode::DryRun,
            socket_path: socket_path.into(),
            uptime_secs: 0,
            kill_switch_active: false,
            dns_proxy_running: false,
            dns_proxy_address: None,
            hint: hint.into(),
        }
    }
}

/// Request message sent over NetEye's local NDJSON IPC transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum DaemonIpcRequest {
    Ping,
    GetStatus,
    GetFirewallState,
    AddFirewallRule {
        target_type: RuleTargetType,
        target_value: String,
        action: RuleAction,
        note: Option<String>,
    },
    ToggleFirewallRule {
        rule_id: String,
        enabled: bool,
    },
    RemoveFirewallRule {
        rule_id: String,
    },
    SetKillSwitch {
        active: bool,
    },
    SetFirewallSettings {
        interactive_mode_enabled: bool,
        exfiltration_threshold_kbps: u64,
    },
    GetPrivacyState,
    SyncPrivacyLeakProtection {
        strict_tunnel_kill_switch: bool,
        block_plain_dns: bool,
        block_ipv6_leaks: bool,
        webrtc_guard_planned: Option<bool>,
    },
    GetSystemDnsStatus,
    ApplySystemDns {
        port: u16,
    },
    RestoreSystemDns,
    SetWireguardProfileActive {
        profile_id: String,
        active: bool,
    },
    Shutdown,
}

/// Response envelope returned by `neteye-daemon` over NDJSON IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonIpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonIpcResponse {
    /// Builds a successful response containing a JSON-serializable payload.
    pub fn success<T: Serialize>(value: &T) -> Self {
        match serde_json::to_value(value) {
            Ok(json) => Self {
                ok: true,
                result: Some(json),
                error: None,
            },
            Err(err) => Self::failure(format!("Failed to serialize IPC response payload: {err}")),
        }
    }

    /// Builds an error response with a human-readable message.
    pub fn failure(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(message.into()),
        }
    }
}

/// Encodes a serializable IPC message as a single newline-delimited JSON line.
pub fn encode_ipc_line<T: Serialize>(message: &T) -> Result<String, String> {
    let mut line =
        serde_json::to_string(message).map_err(|err| format!("IPC encode failed: {err}"))?;
    if line.len() >= MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "IPC frame exceeds maximum allowed size ({MAX_IPC_FRAME_BYTES} bytes)."
        ));
    }
    line.push('\n');
    Ok(line)
}

/// Decodes a single NDJSON line into the target IPC type with strict size validation.
pub fn decode_ipc_line<T: for<'de> Deserialize<'de>>(raw_line: &str) -> Result<T, String> {
    if raw_line.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "IPC frame exceeds maximum allowed size ({MAX_IPC_FRAME_BYTES} bytes)."
        ));
    }
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err("Empty IPC frame.".to_string());
    }
    serde_json::from_str(trimmed).map_err(|err| format!("IPC decode failed: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_ipc_requests_and_responses() {
        let req = DaemonIpcRequest::AddFirewallRule {
            target_type: RuleTargetType::Ip,
            target_value: "198.51.100.66".to_string(),
            action: RuleAction::Block,
            note: Some("Test block".to_string()),
        };

        let encoded = encode_ipc_line(&req).expect("encode request");
        assert!(encoded.ends_with('\n'));
        assert_eq!(encoded.matches('\n').count(), 1);

        let decoded: DaemonIpcRequest = decode_ipc_line(&encoded).expect("decode request");
        assert_eq!(decoded, req);

        let resp = DaemonIpcResponse::success(&serde_json::json!({ "pong": true }));
        let resp_line = encode_ipc_line(&resp).expect("encode response");
        let parsed_resp: DaemonIpcResponse = decode_ipc_line(&resp_line).expect("decode response");
        assert!(parsed_resp.ok);
        assert_eq!(parsed_resp.result.unwrap()["pong"], true);
    }

    #[test]
    fn rejects_empty_and_oversized_ipc_frames() {
        assert!(decode_ipc_line::<DaemonIpcRequest>("   \n").is_err());
        let huge = "a".repeat(MAX_IPC_FRAME_BYTES + 16);
        assert!(decode_ipc_line::<DaemonIpcRequest>(&huge).is_err());
    }

    #[test]
    fn disconnected_status_defaults_safely() {
        let status = DaemonIpcStatus::disconnected(DEFAULT_UNIX_SOCKET_PATH, "not running");
        assert!(!status.connected);
        assert!(!status.is_privileged);
        assert_eq!(status.enforcement_mode, FirewallEnforcementMode::DryRun);
        assert_eq!(status.socket_path, DEFAULT_UNIX_SOCKET_PATH);
    }
}
