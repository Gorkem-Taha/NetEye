use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use neteye_core::{FirewallEnforcementMode, WireGuardProfileSummary};

/// Sanitizes a profile ID into a valid Linux WireGuard interface filename stem (<= 15 chars,
/// strictly `[a-z0-9-]`) so `wg-quick` can use it directly as an interface name.
pub fn sanitize_wg_interface_stem(profile_id: &str) -> String {
    let cleaned: String = profile_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
        .map(|ch| ch.to_ascii_lowercase())
        .take(11)
        .collect();
    if cleaned.is_empty() {
        "ne-wg0".to_string()
    } else {
        format!("ne-{cleaned}")
    }
}

/// Renders a clean, injection-free standard WireGuard `.conf` file from validated profile fields
/// and in-memory secret key material.
pub fn render_wireguard_conf(
    summary: &WireGuardProfileSummary,
    private_key: &str,
    peer_public_key: &str,
    preshared_key: Option<&str>,
) -> String {
    let mut lines = vec![
        "[Interface]".to_string(),
        format!("PrivateKey = {}", private_key.trim()),
    ];
    if !summary.interface_addresses.is_empty() {
        lines.push(format!("Address = {}", summary.interface_addresses.join(", ")));
    }
    if !summary.dns_servers.is_empty() {
        lines.push(format!("DNS = {}", summary.dns_servers.join(", ")));
    }
    if let Some(mtu) = summary.mtu {
        lines.push(format!("MTU = {mtu}"));
    }

    lines.push(String::new());
    lines.push("[Peer]".to_string());
    lines.push(format!("PublicKey = {}", peer_public_key.trim()));
    if let Some(psk) = preshared_key.filter(|s| !s.trim().is_empty()) {
        lines.push(format!("PresharedKey = {}", psk.trim()));
    }
    lines.push(format!("Endpoint = {}", summary.endpoint.trim()));
    if !summary.allowed_ips.is_empty() {
        lines.push(format!("AllowedIPs = {}", summary.allowed_ips.join(", ")));
    } else {
        lines.push("AllowedIPs = 0.0.0.0/0, ::/0".to_string());
    }
    if let Some(ka) = summary.persistent_keepalive {
        lines.push(format!("PersistentKeepalive = {ka}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Detects whether `wg-quick` is installed and executable on this host.
pub fn check_wg_quick_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        // `wg-quick` prints usage to stderr with exit code 1 when called with no args,
        // so checking `which` or `command -v` is cleaner.
        Command::new("sh")
            .args(["-c", "command -v wg-quick >/dev/null 2>&1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn is_linux_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|content| crate::firewall::parse_proc_status_is_root(&content))
        .unwrap_or(false)
}

/// Manages owner-only (`0o600`) WireGuard key-vault `.conf` files and real `wg-quick up/down`
/// tunnel lifecycle transitions.
#[derive(Debug, Clone)]
pub struct WireGuardVault {
    vault_dir: Option<PathBuf>,
}

impl WireGuardVault {
    /// Creates a vault backed by `$XDG_DATA_HOME/neteye/wireguard` (`0o700` dir, `0o600` files).
    pub fn with_default_storage() -> Self {
        Self {
            vault_dir: default_wg_vault_dir(),
        }
    }

    /// Creates a vault backed by an explicit directory (for isolated tests).
    pub fn with_dir(dir: PathBuf) -> Self {
        Self {
            vault_dir: Some(dir),
        }
    }

    /// Creates a no-disk in-memory vault (never writes key files).
    pub fn new_in_memory() -> Self {
        Self { vault_dir: None }
    }

    /// Returns the vault `.conf` path for a profile if disk storage is enabled.
    pub fn conf_path(&self, profile_id: &str) -> Option<PathBuf> {
        let dir = self.vault_dir.as_ref()?;
        Some(dir.join(format!("{}.conf", sanitize_wg_interface_stem(profile_id))))
    }

    /// Returns `true` when an owner-only `.conf` exists in the vault for `profile_id`.
    pub fn has_stored_config(&self, profile_id: &str) -> bool {
        self.conf_path(profile_id).is_some_and(|p| p.exists())
    }

    /// Securely writes a WireGuard `.conf` file with `0o600` owner-only permissions on Unix.
    pub fn store_config(&self, profile_id: &str, conf_content: &str) -> Result<Option<PathBuf>, String> {
        let Some(path) = self.conf_path(profile_id) else {
            return Ok(None);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!("Failed creating WireGuard vault directory: {err}")
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        write_owner_only_file(&path, conf_content.as_bytes())?;
        Ok(Some(path))
    }

    /// Securely overwrites with zeroes and deletes a stored WireGuard `.conf` file.
    pub fn wipe_config(&self, profile_id: &str) {
        let Some(path) = self.conf_path(profile_id) else {
            return;
        };
        if let Ok(meta) = fs::metadata(&path) {
            let zeros = vec![0u8; (meta.len() as usize).min(64 * 1024)];
            let _ = fs::write(&path, zeros);
        }
        let _ = fs::remove_file(&path);
    }

    /// Attempts to bring the WireGuard tunnel up (`active = true`) or down (`active = false`)
    /// using `wg-quick` when running with root privileges; falls back cleanly to `DryRun`
    /// with an exact command preview when unprivileged or `wg-quick` is unavailable.
    pub fn set_tunnel_state(
        &self,
        profile_id: &str,
        active: bool,
    ) -> Result<(FirewallEnforcementMode, String), String> {
        let conf_path = self.conf_path(profile_id);
        let action = if active { "up" } else { "down" };

        let Some(path) = conf_path.filter(|p| p.exists()) else {
            let stem = sanitize_wg_interface_stem(profile_id);
            return Ok((
                FirewallEnforcementMode::DryRun,
                format!("wg-quick {action} {stem} (no vaulted .conf file on disk; policy-only mode)"),
            ));
        };

        let preview = format!("wg-quick {action} {}", path.display());

        #[cfg(target_os = "linux")]
        if is_linux_root() && check_wg_quick_available() {
            let out = Command::new("wg-quick")
                .args([action, &path.to_string_lossy()])
                .output()
                .map_err(|err| format!("Failed executing wg-quick {action}: {err}"))?;
            if out.status.success() {
                return Ok((
                    FirewallEnforcementMode::Enforced,
                    format!("WireGuard tunnel {action} succeeded ({})", path.display()),
                ));
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            // Bringing down an already-down tunnel should not fail cleanup.
            if !active && stderr.contains("is not a WireGuard interface") {
                return Ok((FirewallEnforcementMode::Enforced, preview));
            }
            return Err(format!("wg-quick {action} failed: {stderr}"));
        }

        Ok((FirewallEnforcementMode::DryRun, preview))
    }
}

fn write_owner_only_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("Failed opening WireGuard vault file: {err}"))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        file.write_all(bytes)
            .map_err(|err| format!("Failed writing WireGuard vault file: {err}"))?;
        file.flush()
            .map_err(|err| format!("Failed flushing WireGuard vault file: {err}"))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::File::create(path)
            .map_err(|err| format!("Failed creating WireGuard vault file: {err}"))?;
        file.write_all(bytes)
            .map_err(|err| format!("Failed writing WireGuard vault file: {err}"))?;
        Ok(())
    }
}

fn default_wg_vault_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("neteye").join("wireguard"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("wireguard"),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use neteye_core::SplitTunnelMode;

    #[test]
    fn sanitizes_interface_stems_to_valid_linux_ifname_length() {
        let stem = sanitize_wg_interface_stem("wg-frankfurt-super-long-id;rm -rf /");
        assert!(stem.len() <= 15);
        assert!(stem.starts_with("ne-"));
        assert!(stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    }

    #[test]
    fn stores_with_0600_permissions_and_wipes_wireguard_config() {
        let dir = std::env::temp_dir().join(format!(
            "neteye-wg-vault-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let vault = WireGuardVault::with_dir(dir.clone());
        let summary = WireGuardProfileSummary {
            id: "wg-lab-1".to_string(),
            name: "Lab".to_string(),
            interface_addresses: vec!["10.90.0.2/32".to_string()],
            dns_servers: vec!["1.1.1.1".to_string()],
            mtu: Some(1420),
            endpoint: "198.51.100.77:51820".to_string(),
            peer_public_key_preview: "abcd…1234".to_string(),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            persistent_keepalive: Some(25),
            has_preshared_key: false,
            active: false,
            split_tunnel_mode: SplitTunnelMode::AllTraffic,
            split_tunnel_apps: vec![],
            imported_at_unix_ms: 1_700_000_000_000,
        };

        let conf = render_wireguard_conf(&summary, "PRIVATEKEY_TEST=", "PUBLICKEY_TEST=", None);
        assert!(conf.contains("[Interface]"));
        assert!(conf.contains("PrivateKey = PRIVATEKEY_TEST="));
        assert!(conf.contains("Endpoint = 198.51.100.77:51820"));

        let stored = vault
            .store_config(&summary.id, &conf)
            .expect("store config")
            .expect("path returned");
        assert!(stored.exists());
        assert!(vault.has_stored_config(&summary.id));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&stored).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        vault.wipe_config(&summary.id);
        assert!(!vault.has_stored_config(&summary.id));
        let _ = fs::remove_dir_all(&dir);
    }
}
