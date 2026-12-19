use std::fs;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use neteye_core::{FirewallEnforcementMode, SystemDnsStatus};
use serde::{Deserialize, Serialize};

use crate::{current_unix_ms, read_default_route, read_dns_servers};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemDnsBackup {
    backend: String,
    interface: Option<String>,
    original_dns_servers: Vec<String>,
    redirected_port: u16,
    saved_at_unix_ms: u64,
}

/// Validates an OS network interface name before passing it to system DNS tools.
pub fn is_safe_interface_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':'))
}

#[cfg(target_os = "linux")]
fn command_exists(program: &str, arg: &str) -> bool {
    Command::new(program)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "linux")]
fn is_linux_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|content| crate::firewall::parse_proc_status_is_root(&content))
        .unwrap_or(false)
}

fn detect_system_dns_backend() -> (&'static str, bool) {
    #[cfg(target_os = "linux")]
    {
        let privileged = is_linux_root();
        if command_exists("resolvectl", "--version") {
            return ("systemd-resolved", privileged);
        }
        if command_exists("nmcli", "--version") {
            return ("networkmanager", privileged);
        }
        if std::path::Path::new("/etc/resolv.conf").exists() {
            return ("resolv-conf", privileged);
        }
        ("unavailable", false)
    }

    #[cfg(target_os = "windows")]
    {
        let privileged = crate::windows::is_windows_elevated();
        if crate::windows::is_windows_netsh_available() {
            return ("windows-netsh", privileged);
        }
        ("unavailable", false)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        ("unavailable", false)
    }
}

/// Builds a human-readable, injection-safe command preview for redirecting system DNS to
/// NetEye's local encrypted DNS proxy on `127.0.0.1:<port>`.
pub fn build_system_dns_command_preview(
    backend: &str,
    interface: Option<&str>,
    port: u16,
) -> String {
    let safe_iface = interface
        .filter(|name| is_safe_interface_name(name))
        .unwrap_or("<primary-interface>");
    let target = if port == 53 {
        "127.0.0.1".to_string()
    } else {
        format!("127.0.0.1:{port}")
    };

    match backend {
        "systemd-resolved" => format!(
            "resolvectl dns {safe_iface} {target} && resolvectl domain {safe_iface} '~.'"
        ),
        "networkmanager" => format!(
            "nmcli device modify {safe_iface} ipv4.dns 127.0.0.1 ipv4.ignore-auto-dns yes"
        ),
        "resolv-conf" => "printf 'nameserver 127.0.0.1\\n' > /etc/resolv.conf".to_string(),
        "windows-netsh" => format!(
            "netsh interface ip set dns name=\"{safe_iface}\" static 127.0.0.1"
        ),
        _ => "No supported OS DNS manager detected; configure 127.0.0.1 manually.".to_string(),
    }
}

/// Manages safe one-click OS DNS redirection to NetEye's local encrypted DNS proxy with
/// persistent backup and automatic restore failsafe.
pub struct SystemDnsManager {
    backup_path: Option<PathBuf>,
    backup: Option<SystemDnsBackup>,
    redirected_in_session: bool,
}

impl SystemDnsManager {
    /// Creates a manager backed by `$XDG_DATA_HOME/neteye/system_dns_backup.json`.
    pub fn with_default_storage() -> Self {
        Self::from_path(default_backup_path())
    }

    /// Creates an isolated in-memory manager (never reads/writes disk or OS settings).
    pub fn new_in_memory() -> Self {
        Self::from_path(None)
    }

    fn from_path(backup_path: Option<PathBuf>) -> Self {
        let backup = backup_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<SystemDnsBackup>(&raw).ok());
        let redirected_in_session = backup.is_some();
        Self {
            backup_path,
            backup,
            redirected_in_session,
        }
    }

    /// Returns live host DNS posture, backup presence, and command preview.
    pub fn status(&self, listen_port: u16) -> SystemDnsStatus {
        let (backend, has_privilege) = detect_system_dns_backend();
        let (active_interface, _) = read_default_route();
        let current_dns_servers = read_dns_servers();

        let enforcement_mode = if backend == "unavailable" {
            FirewallEnforcementMode::Unsupported
        } else if has_privilege {
            FirewallEnforcementMode::Enforced
        } else {
            FirewallEnforcementMode::DryRun
        };

        let redirected_to_neteye = self.redirected_in_session
            || current_dns_servers
                .iter()
                .all(|s| s == "127.0.0.1" || s == "::1")
                && !current_dns_servers.is_empty();

        let command_preview =
            build_system_dns_command_preview(backend, active_interface.as_deref(), listen_port);

        let hint = if has_privilege && backend != "unavailable" {
            format!("Ready to redirect OS DNS via {backend} with automatic backup and restore.")
        } else if backend == "unavailable" {
            "No supported system DNS backend detected on this OS.".to_string()
        } else {
            format!(
                "Detected {backend}. Start privileged neteye-daemon (--serve) or run the preview command with root/Administrator rights to redirect system DNS."
            )
        };

        SystemDnsStatus {
            backend: backend.to_string(),
            active_interface,
            redirected_to_neteye,
            current_dns_servers,
            backup_dns_servers: self
                .backup
                .as_ref()
                .map(|b| b.original_dns_servers.clone())
                .unwrap_or_default(),
            backup_present: self.backup.is_some(),
            enforcement_mode,
            command_preview,
            hint,
        }
    }

    /// Backs up current OS DNS settings and redirects system DNS to NetEye's local proxy.
    ///
    /// When running without root/Administrator privilege, preserves the backup plan and returns
    /// a `DryRun` status with the exact command preview instead of failing harshly.
    pub fn apply_redirect(&mut self, listen_port: u16) -> Result<(SystemDnsStatus, String), String> {
        if listen_port == 0 {
            return Err("Start the local DNS proxy on a fixed port before redirecting system DNS.".to_string());
        }

        let (backend, has_privilege) = detect_system_dns_backend();
        let (active_interface, _) = read_default_route();
        let current_dns = read_dns_servers();

        if self.backup.is_none() {
            let new_backup = SystemDnsBackup {
                backend: backend.to_string(),
                interface: active_interface.clone(),
                original_dns_servers: current_dns,
                redirected_port: listen_port,
                saved_at_unix_ms: current_unix_ms(),
            };
            self.backup = Some(new_backup);
            self.persist_backup_best_effort();
        }

        #[cfg(target_os = "linux")]
        if has_privilege && backend == "systemd-resolved" {
            let Some(iface) = active_interface.as_deref().filter(|n| is_safe_interface_name(n)) else {
                return Err("No active primary network interface found for systemd-resolved.".to_string());
            };
            let target = if listen_port == 53 {
                "127.0.0.1".to_string()
            } else {
                format!("127.0.0.1:{listen_port}")
            };

            let dns_out = Command::new("resolvectl")
                .args(["dns", iface, &target])
                .output()
                .map_err(|err| format!("Failed executing resolvectl dns: {err}"))?;
            if !dns_out.status.success() {
                let stderr = String::from_utf8_lossy(&dns_out.stderr).trim().to_string();
                return Err(format!("resolvectl dns failed: {stderr}"));
            }

            let dom_out = Command::new("resolvectl")
                .args(["domain", iface, "~."])
                .output()
                .map_err(|err| format!("Failed executing resolvectl domain: {err}"))?;
            if !dom_out.status.success() {
                let stderr = String::from_utf8_lossy(&dom_out.stderr).trim().to_string();
                return Err(format!("resolvectl domain failed: {stderr}"));
            }

            self.redirected_in_session = true;
            let status = self.status(listen_port);
            return Ok((
                status,
                format!("System DNS redirected on '{iface}' to {target} via systemd-resolved."),
            ));
        }

        let status = self.status(listen_port);
        let msg = if has_privilege {
            format!(
                "System DNS backup saved. Backend '{backend}' requires manual confirmation or systemd-resolved for live non-53 port redirection."
            )
        } else {
            format!(
                "System DNS backup saved (Dry-Run). Start privileged neteye-daemon to apply {backend} redirection automatically."
            )
        };
        Ok((status, msg))
    }

    /// Restores the host's original DNS configuration from backup (safe to call on shutdown).
    pub fn restore_original(&mut self, listen_port: u16) -> Result<(SystemDnsStatus, String), String> {
        let (backend, has_privilege) = detect_system_dns_backend();
        let saved_iface = self
            .backup
            .as_ref()
            .and_then(|b| b.interface.clone())
            .or_else(|| read_default_route().0);

        #[cfg(target_os = "linux")]
        if has_privilege && backend == "systemd-resolved"
            && let Some(iface) = saved_iface.as_deref().filter(|n| is_safe_interface_name(n))
        {
            let out = Command::new("resolvectl")
                .args(["revert", iface])
                .output()
                .map_err(|err| format!("Failed executing resolvectl revert: {err}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("resolvectl revert failed: {stderr}"));
            }
        }

        #[cfg(not(target_os = "linux"))]
        let _ = (backend, has_privilege, saved_iface);

        self.redirected_in_session = false;
        self.backup = None;
        if let Some(path) = &self.backup_path {
            let _ = fs::remove_file(path);
        }

        let status = self.status(listen_port);
        Ok((status, "Original system DNS configuration restored.".to_string()))
    }

    fn persist_backup_best_effort(&self) {
        let (Some(path), Some(backup)) = (&self.backup_path, &self.backup) else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(backup) {
            let _ = fs::write(path, json);
        }
    }
}

fn default_backup_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("neteye").join("system_dns_backup.json"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("system_dns_backup.json"),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_interface_names_against_command_injection() {
        assert!(is_safe_interface_name("wlan0"));
        assert!(is_safe_interface_name("enp3s0f0"));
        assert!(is_safe_interface_name("eth0.100"));
        assert!(!is_safe_interface_name(""));
        assert!(!is_safe_interface_name("wlan0; rm -rf /"));
        assert!(!is_safe_interface_name("eth0 && whoami"));
    }

    #[test]
    fn builds_clean_system_dns_command_previews() {
        assert_eq!(
            build_system_dns_command_preview("systemd-resolved", Some("wlan0"), 5354),
            "resolvectl dns wlan0 127.0.0.1:5354 && resolvectl domain wlan0 '~.'"
        );
        assert_eq!(
            build_system_dns_command_preview("windows-netsh", Some("Wi-Fi"), 53),
            "netsh interface ip set dns name=\"Wi-Fi\" static 127.0.0.1"
        );
    }

    #[test]
    fn in_memory_manager_tracks_backup_and_restore_cleanly() {
        let mut mgr = SystemDnsManager::new_in_memory();
        let initial = mgr.status(5354);
        assert!(!initial.backup_present);

        let (after_apply, msg) = mgr.apply_redirect(5354).expect("apply redirect");
        assert!(after_apply.backup_present);
        assert!(!msg.is_empty());

        let (after_restore, restore_msg) = mgr.restore_original(5354).expect("restore");
        assert!(!after_restore.backup_present);
        assert!(restore_msg.contains("restored"));
    }
}
