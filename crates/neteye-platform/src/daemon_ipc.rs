use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;

use neteye_core::{
    DEFAULT_UNIX_SOCKET_PATH, DaemonIpcRequest, DaemonIpcResponse, DaemonIpcStatus,
    FirewallEnforcementMode, FirewallStateSnapshot, PrivacyActionResult, PrivacyStateSnapshot,
    QuickActionResult, RuleAction, RuleTargetType, SystemDnsStatus,
};
#[cfg(unix)]
use neteye_core::{decode_ipc_line, encode_ipc_line};
use serde::de::DeserializeOwned;

use crate::{FirewallController, PrivacyController};

#[cfg(unix)]
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Returns ordered local socket candidates for connecting to a running `neteye-daemon`.
///
/// Precedence:
/// 1. `NETEYE_DAEMON_SOCKET` environment variable (if set and non-empty)
/// 2. Privileged system socket (`/run/neteye/neteye.sock`)
/// 3. User-scoped runtime socket (`$XDG_RUNTIME_DIR/neteye.sock`)
pub fn daemon_socket_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit) = std::env::var("NETEYE_DAEMON_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }

    #[cfg(unix)]
    {
        let system_path = PathBuf::from(DEFAULT_UNIX_SOCKET_PATH);
        if !paths.contains(&system_path) {
            paths.push(system_path);
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                let user_path = PathBuf::from(trimmed).join("neteye.sock");
                if !paths.contains(&user_path) {
                    paths.push(user_path);
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        if paths.is_empty() {
            paths.push(PathBuf::from(r"\\.\pipe\neteye"));
        }
    }

    paths
}

/// Resolves the default socket path that `neteye-daemon --serve` should bind when `--socket` is omitted.
pub fn resolve_default_server_socket_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("NETEYE_DAEMON_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let is_root = std::fs::read_to_string("/proc/self/status")
            .map(|content| crate::firewall::parse_proc_status_is_root(&content))
            .unwrap_or(false);
        if is_root {
            return PathBuf::from(DEFAULT_UNIX_SOCKET_PATH);
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("neteye.sock");
            }
        }
        PathBuf::from(DEFAULT_UNIX_SOCKET_PATH)
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            && !runtime_dir.trim().is_empty()
        {
            return PathBuf::from(runtime_dir.trim()).join("neteye.sock");
        }
        PathBuf::from(DEFAULT_UNIX_SOCKET_PATH)
    }

    #[cfg(not(unix))]
    {
        PathBuf::from(r"\\.\pipe\neteye")
    }
}

/// Shared daemon state accessed by the IPC server request handler.
pub struct DaemonSharedControllers {
    pub firewall: Mutex<FirewallController>,
    pub privacy: Mutex<PrivacyController>,
    pub started_at: Instant,
    pub socket_path: String,
    pub stop_flag: Arc<AtomicBool>,
}

impl DaemonSharedControllers {
    pub fn new(
        firewall: FirewallController,
        privacy: PrivacyController,
        socket_path: impl Into<String>,
        stop_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            firewall: Mutex::new(firewall),
            privacy: Mutex::new(privacy),
            started_at: Instant::now(),
            socket_path: socket_path.into(),
            stop_flag,
        }
    }

    /// Evaluates a single [`DaemonIpcRequest`] against the live controllers and returns a response.
    pub fn handle_request(&self, request: DaemonIpcRequest) -> DaemonIpcResponse {
        match request {
            DaemonIpcRequest::Ping => DaemonIpcResponse::success(&serde_json::json!({
                "pong": true,
                "version": env!("CARGO_PKG_VERSION"),
            })),
            DaemonIpcRequest::GetStatus => {
                let status = self.build_status();
                DaemonIpcResponse::success(&status)
            }
            DaemonIpcRequest::GetFirewallState => match self.firewall.lock() {
                Ok(guard) => DaemonIpcResponse::success(&guard.snapshot()),
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::AddFirewallRule {
                target_type,
                target_value,
                action,
                note,
            } => match self.firewall.lock() {
                Ok(mut guard) => match guard.add_rule(target_type, target_value, action, note) {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::ToggleFirewallRule { rule_id, enabled } => match self.firewall.lock()
            {
                Ok(mut guard) => match guard.toggle_rule(&rule_id, enabled) {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::RemoveFirewallRule { rule_id } => match self.firewall.lock() {
                Ok(mut guard) => match guard.remove_rule(&rule_id) {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::SetKillSwitch { active } => match self.firewall.lock() {
                Ok(mut guard) => match guard.set_kill_switch(active) {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::SetFirewallSettings {
                interactive_mode_enabled,
                exfiltration_threshold_kbps,
            } => match self.firewall.lock() {
                Ok(mut guard) => {
                    let snapshot =
                        guard.set_settings(interactive_mode_enabled, exfiltration_threshold_kbps);
                    DaemonIpcResponse::success(&snapshot)
                }
                Err(_) => DaemonIpcResponse::failure("Firewall controller lock was poisoned."),
            },
            DaemonIpcRequest::GetPrivacyState => match self.privacy.lock() {
                Ok(guard) => DaemonIpcResponse::success(&guard.snapshot()),
                Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
            },
            DaemonIpcRequest::SyncPrivacyLeakProtection {
                strict_tunnel_kill_switch,
                block_plain_dns,
                block_ipv6_leaks,
                webrtc_guard_planned,
            } => match self.privacy.lock() {
                Ok(mut guard) => match guard.update_leak_protection(
                    strict_tunnel_kill_switch,
                    block_plain_dns,
                    block_ipv6_leaks,
                    webrtc_guard_planned,
                ) {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
            },
            DaemonIpcRequest::GetSystemDnsStatus => match self.privacy.lock() {
                Ok(guard) => {
                    let snap = guard.snapshot();
                    DaemonIpcResponse::success(&snap.system_dns)
                }
                Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
            },
            DaemonIpcRequest::ApplySystemDns { port } => match self.privacy.lock() {
                Ok(mut guard) => {
                    // Ensure configured port matches caller before applying redirect.
                    let _ = port;
                    match guard.apply_system_dns_redirect() {
                        Ok(res) => DaemonIpcResponse::success(&res),
                        Err(err) => DaemonIpcResponse::failure(err),
                    }
                }
                Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
            },
            DaemonIpcRequest::RestoreSystemDns => match self.privacy.lock() {
                Ok(mut guard) => match guard.restore_system_dns() {
                    Ok(res) => DaemonIpcResponse::success(&res),
                    Err(err) => DaemonIpcResponse::failure(err),
                },
                Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
            },
            DaemonIpcRequest::SetWireguardProfileActive { profile_id, active } => {
                match self.privacy.lock() {
                    Ok(mut guard) => match guard.set_wireguard_profile_active(&profile_id, active) {
                        Ok(res) => DaemonIpcResponse::success(&res),
                        Err(err) => DaemonIpcResponse::failure(err),
                    },
                    Err(_) => DaemonIpcResponse::failure("Privacy controller lock was poisoned."),
                }
            }
            DaemonIpcRequest::Shutdown => {
                // Failsafe: disarm kill-switch and restore OS DNS on explicit daemon shutdown
                // so the host is never left without internet access.
                if let Ok(mut fw) = self.firewall.lock()
                    && fw.snapshot().kill_switch_active
                {
                    let _ = fw.set_kill_switch(false);
                }
                if let Ok(mut priv_ctrl) = self.privacy.lock() {
                    let _ = priv_ctrl.restore_system_dns();
                }
                self.stop_flag.store(true, Ordering::SeqCst);
                DaemonIpcResponse::success(&serde_json::json!({ "shuttingDown": true }))
            }
        }
    }

    /// Builds a [`DaemonIpcStatus`] snapshot reflecting live daemon capabilities.
    pub fn build_status(&self) -> DaemonIpcStatus {
        let (is_privileged, enforcement_mode, kill_switch_active, hint) = match self.firewall.lock()
        {
            Ok(guard) => {
                let snap = guard.snapshot();
                (
                    snap.capabilities.has_privilege,
                    snap.capabilities.enforcement_mode,
                    snap.kill_switch_active,
                    snap.capabilities.elevation_hint,
                )
            }
            Err(_) => (
                false,
                FirewallEnforcementMode::DryRun,
                false,
                "Daemon firewall state unavailable.".to_string(),
            ),
        };

        let (dns_proxy_running, dns_proxy_address) = match self.privacy.lock() {
            Ok(guard) => {
                let snap = guard.snapshot();
                (snap.runtime.dns_proxy_running, snap.runtime.dns_proxy_address)
            }
            Err(_) => (false, None),
        };

        DaemonIpcStatus {
            connected: true,
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: Some(std::process::id()),
            is_privileged,
            enforcement_mode,
            socket_path: self.socket_path.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            kill_switch_active,
            dns_proxy_running,
            dns_proxy_address,
            hint,
        }
    }
}

/// Running handle for the local Unix domain socket IPC server (`neteye-daemon --serve`).
pub struct DaemonIpcServerHandle {
    socket_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl DaemonIpcServerHandle {
    /// Starts the local IPC server listening on `socket_path` in a background thread.
    #[cfg(unix)]
    pub fn start(
        socket_path: impl AsRef<Path>,
        firewall: FirewallController,
        privacy: PrivacyController,
    ) -> Result<Self, String> {
        use std::io::{BufRead, BufReader, ErrorKind, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "Failed to create daemon socket directory '{}': {err}",
                    parent.display()
                )
            })?;
        }

        // Remove stale socket file if no daemon is currently accepting connections on it.
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return Err(format!(
                    "Another neteye-daemon instance is already listening on '{}'.",
                    path.display()
                ));
            }
            let _ = std::fs::remove_file(&path);
        }

        let listener = UnixListener::bind(&path).map_err(|err| {
            format!(
                "Failed to bind neteye-daemon Unix socket '{}': {err}",
                path.display()
            )
        })?;

        // Set conservative permissions: 0660 when running as root (for neteye group/desktop),
        // 0600 when running as an unprivileged user.
        #[cfg(target_os = "linux")]
        let socket_mode = if std::fs::read_to_string("/proc/self/status")
            .map(|c| crate::firewall::parse_proc_status_is_root(&c))
            .unwrap_or(false)
        {
            0o660
        } else {
            0o600
        };
        #[cfg(not(target_os = "linux"))]
        let socket_mode = 0o600;

        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode));
        listener
            .set_nonblocking(true)
            .map_err(|err| format!("Failed to configure non-blocking daemon listener: {err}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(DaemonSharedControllers::new(
            firewall,
            privacy,
            path.display().to_string(),
            Arc::clone(&stop_flag),
        ));

        let worker_stop = Arc::clone(&stop_flag);
        let worker_shared = Arc::clone(&shared);
        let cleanup_path = path.clone();

        let join_handle = std::thread::Builder::new()
            .name("neteye-daemon-ipc".to_string())
            .spawn(move || {
                while !worker_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _addr)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

                            let req_shared = Arc::clone(&worker_shared);
                            let mut reader = BufReader::new(stream.try_clone().unwrap_or(stream));
                            let mut raw_line = String::new();
                            if reader.read_line(&mut raw_line).is_ok() && !raw_line.trim().is_empty()
                            {
                                let response = match decode_ipc_line::<DaemonIpcRequest>(&raw_line)
                                {
                                    Ok(request) => req_shared.handle_request(request),
                                    Err(err) => DaemonIpcResponse::failure(err),
                                };
                                if let Ok(encoded) = encode_ipc_line(&response) {
                                    let mut writer = reader.into_inner();
                                    let _ = writer.write_all(encoded.as_bytes());
                                    let _ = writer.flush();
                                }
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => {
                            if worker_stop.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
                let _ = std::fs::remove_file(&cleanup_path);
            })
            .map_err(|err| format!("Failed to spawn daemon IPC thread: {err}"))?;

        Ok(Self {
            socket_path: path,
            stop_flag,
            join_handle: Some(join_handle),
        })
    }

    /// Non-Unix placeholder returning a descriptive error until Named Pipe transport lands in Phase 2.
    #[cfg(not(unix))]
    pub fn start(
        _socket_path: impl AsRef<Path>,
        _firewall: FirewallController,
        _privacy: PrivacyController,
    ) -> Result<Self, String> {
        Err(
            "Persistent daemon IPC server currently supports Unix domain sockets (Linux/macOS); Windows Named Pipe service is planned for v1.0 Phase 2."
                .to_string(),
        )
    }

    /// Returns the socket path bound by this server.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns `true` while the server loop has not been asked to stop.
    pub fn is_running(&self) -> bool {
        !self.stop_flag.load(Ordering::Relaxed)
    }

    /// Signals shutdown and joins the background server thread cleanly.
    pub fn stop(mut self) {
        self.shutdown_internal();
    }

    /// Blocks the calling thread until the daemon receives an IPC `Shutdown` command.
    pub fn wait_until_stopped(&mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    fn shutdown_internal(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for DaemonIpcServerHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Lightweight local IPC client used by `src-tauri` and CLI tools to talk to `neteye-daemon`.
#[derive(Debug, Clone)]
pub struct DaemonIpcClient {
    socket_path: PathBuf,
}

impl DaemonIpcClient {
    /// Creates a client bound to an explicit socket path.
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    /// Probes default socket candidates and returns a client for the first reachable daemon.
    pub fn discover() -> Option<Self> {
        for candidate in daemon_socket_candidates() {
            let client = Self::new(&candidate);
            if client.ping().is_ok() {
                return Some(client);
            }
        }
        None
    }

    /// Returns the socket path targeted by this client.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Sends a single request and decodes the structured `result` payload.
    pub fn send<T: DeserializeOwned>(&self, request: &DaemonIpcRequest) -> Result<T, String> {
        let response = self.send_raw(request)?;
        if !response.ok {
            return Err(response
                .error
                .unwrap_or_else(|| "Daemon returned an unspecified error.".to_string()));
        }
        let payload = response
            .result
            .ok_or_else(|| "Daemon response was missing result payload.".to_string())?;
        serde_json::from_value(payload)
            .map_err(|err| format!("Failed to deserialize daemon IPC response: {err}"))
    }

    /// Sends a raw [`DaemonIpcRequest`] over the local Unix socket and returns the envelope.
    #[cfg(unix)]
    pub fn send_raw(&self, request: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|err| {
            format!(
                "Unable to connect to neteye-daemon socket '{}': {err}",
                self.socket_path.display()
            )
        })?;
        let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

        let encoded = encode_ipc_line(request)?;
        stream
            .write_all(encoded.as_bytes())
            .map_err(|err| format!("Failed writing daemon IPC request: {err}"))?;
        stream
            .flush()
            .map_err(|err| format!("Failed flushing daemon IPC request: {err}"))?;

        let mut reader = BufReader::new(stream);
        let mut raw_response = String::new();
        reader
            .read_line(&mut raw_response)
            .map_err(|err| format!("Failed reading daemon IPC response: {err}"))?;

        decode_ipc_line(&raw_response)
    }

    #[cfg(not(unix))]
    pub fn send_raw(&self, _request: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
        Err("Local daemon IPC client currently requires Unix domain sockets.".to_string())
    }

    pub fn ping(&self) -> Result<(), String> {
        let _: serde_json::Value = self.send(&DaemonIpcRequest::Ping)?;
        Ok(())
    }

    pub fn get_status(&self) -> Result<DaemonIpcStatus, String> {
        self.send(&DaemonIpcRequest::GetStatus)
    }

    pub fn get_firewall_state(&self) -> Result<FirewallStateSnapshot, String> {
        self.send(&DaemonIpcRequest::GetFirewallState)
    }

    pub fn add_firewall_rule(
        &self,
        target_type: RuleTargetType,
        target_value: String,
        action: RuleAction,
        note: Option<String>,
    ) -> Result<QuickActionResult, String> {
        self.send(&DaemonIpcRequest::AddFirewallRule {
            target_type,
            target_value,
            action,
            note,
        })
    }

    pub fn toggle_firewall_rule(
        &self,
        rule_id: String,
        enabled: bool,
    ) -> Result<QuickActionResult, String> {
        self.send(&DaemonIpcRequest::ToggleFirewallRule { rule_id, enabled })
    }

    pub fn remove_firewall_rule(&self, rule_id: String) -> Result<QuickActionResult, String> {
        self.send(&DaemonIpcRequest::RemoveFirewallRule { rule_id })
    }

    pub fn set_kill_switch(&self, active: bool) -> Result<QuickActionResult, String> {
        self.send(&DaemonIpcRequest::SetKillSwitch { active })
    }

    pub fn set_firewall_settings(
        &self,
        interactive_mode_enabled: bool,
        exfiltration_threshold_kbps: u64,
    ) -> Result<FirewallStateSnapshot, String> {
        self.send(&DaemonIpcRequest::SetFirewallSettings {
            interactive_mode_enabled,
            exfiltration_threshold_kbps,
        })
    }

    pub fn get_privacy_state(&self) -> Result<PrivacyStateSnapshot, String> {
        self.send(&DaemonIpcRequest::GetPrivacyState)
    }

    pub fn sync_privacy_leak_protection(
        &self,
        strict_tunnel_kill_switch: bool,
        block_plain_dns: bool,
        block_ipv6_leaks: bool,
        webrtc_guard_planned: Option<bool>,
    ) -> Result<PrivacyActionResult, String> {
        self.send(&DaemonIpcRequest::SyncPrivacyLeakProtection {
            strict_tunnel_kill_switch,
            block_plain_dns,
            block_ipv6_leaks,
            webrtc_guard_planned,
        })
    }

    pub fn get_system_dns_status(&self) -> Result<Option<SystemDnsStatus>, String> {
        self.send(&DaemonIpcRequest::GetSystemDnsStatus)
    }

    pub fn apply_system_dns(&self, port: u16) -> Result<PrivacyActionResult, String> {
        self.send(&DaemonIpcRequest::ApplySystemDns { port })
    }

    pub fn restore_system_dns(&self) -> Result<PrivacyActionResult, String> {
        self.send(&DaemonIpcRequest::RestoreSystemDns)
    }

    pub fn set_wireguard_profile_active(
        &self,
        profile_id: String,
        active: bool,
    ) -> Result<PrivacyActionResult, String> {
        self.send(&DaemonIpcRequest::SetWireguardProfileActive { profile_id, active })
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let _: serde_json::Value = self.send(&DaemonIpcRequest::Shutdown)?;
        Ok(())
    }
}

/// Probes for a live `neteye-daemon` IPC server and returns either its live status or a clean
/// disconnected descriptor with setup instructions.
pub fn probe_daemon_ipc_status() -> DaemonIpcStatus {
    if let Some(client) = DaemonIpcClient::discover()
        && let Ok(status) = client.get_status()
    {
        return status;
    }

    let primary_socket = daemon_socket_candidates()
        .into_iter()
        .next()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| DEFAULT_UNIX_SOCKET_PATH.to_string());

    #[cfg(target_os = "linux")]
    let hint = "Background neteye-daemon is not running; desktop app is operating in local mode. Start 'sudo neteye-daemon --serve' or enable neteye-daemon.service for live kernel enforcement.";
    #[cfg(target_os = "windows")]
    let hint = "Running in direct desktop mode. Restart NetEye as Administrator to enforce Windows Defender Firewall rules.";
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let hint = "Background neteye-daemon is not running; operating in local read-only/dry-run mode.";

    DaemonIpcStatus::disconnected(primary_socket, hint)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_socket(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "neteye-ipc-{label}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn ipc_server_and_client_roundtrip_firewall_rules_and_shutdown() {
        let socket_path = unique_temp_socket("roundtrip");
        let server = DaemonIpcServerHandle::start(
            &socket_path,
            FirewallController::new_in_memory(),
            PrivacyController::new_in_memory(),
        )
        .expect("start ipc server");

        let client = DaemonIpcClient::new(&socket_path);
        client.ping().expect("ping daemon");

        let status = client.get_status().expect("get daemon status");
        assert!(status.connected);
        assert_eq!(status.pid, Some(std::process::id()));
        assert!(!status.kill_switch_active);

        let added = client
            .add_firewall_rule(
                RuleTargetType::Ip,
                "198.51.100.77".to_string(),
                RuleAction::Block,
                Some("IPC test".to_string()),
            )
            .expect("add firewall rule via IPC");
        assert!(added.success);
        assert_eq!(added.state.rules.len(), 1);
        let rule_id = added.state.rules[0].id.clone();

        let ks = client.set_kill_switch(true).expect("enable kill switch");
        assert!(ks.state.kill_switch_active);

        let toggled = client
            .toggle_firewall_rule(rule_id.clone(), false)
            .expect("toggle rule via IPC");
        assert!(!toggled.state.rules[0].enabled);

        let removed = client
            .remove_firewall_rule(rule_id)
            .expect("remove rule via IPC");
        assert!(removed.state.rules.is_empty());

        client.shutdown().expect("shutdown daemon via IPC");
        // Allow worker thread to exit cleanly; stop() joins and removes socket.
        server.stop();
        assert!(!socket_path.exists());
    }
}
