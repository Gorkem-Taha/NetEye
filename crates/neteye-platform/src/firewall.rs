use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use neteye_core::{
    DeepNetworkInventory, FirewallCapabilities, FirewallEnforcementMode, FirewallPolicyState,
    FirewallStateSnapshot, LiveTrafficSnapshot, ManagedFirewallRule, PendingPrompt,
    ProcessIntegrityRecord, PromptDecision, PromptTrigger, QuickActionResult, RiskLevel,
    RuleAction, RuleEnforcementDetail, RuleTargetType, SecurityEvent, SecurityEventKind,
    evaluate_snapshot_for_prompts, validate_rule_target,
};

use crate::tls_dns::global_dns_snooping_cache;
use crate::{NetworkInspector, current_unix_ms};

/// Parsed and strictly validated IP or CIDR target safe to emit into an nftables statement.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ValidatedIpTarget {
    V4(String),
    V6(String),
}

fn parse_validated_ip_target(raw: &str) -> Option<ValidatedIpTarget> {
    let trimmed = raw.trim();
    if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
        let addr = addr_part.trim().parse::<IpAddr>().ok()?;
        let prefix = prefix_part.trim().parse::<u8>().ok()?;
        match addr {
            IpAddr::V4(v4) if prefix <= 32 => Some(ValidatedIpTarget::V4(format!("{v4}/{prefix}"))),
            IpAddr::V6(v6) if prefix <= 128 => {
                Some(ValidatedIpTarget::V6(format!("{v6}/{prefix}")))
            }
            _ => None,
        }
    } else {
        match trimmed.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(ValidatedIpTarget::V4(v4.to_string())),
            IpAddr::V6(v6) => Some(ValidatedIpTarget::V6(v6.to_string())),
        }
    }
}

fn sanitize_nft_comment(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Resolved runtime targets (Linux cgroup v2 scopes and domain→IP mappings) used to emit
/// real kernel `nftables` rules for `app` and `domain` block rules.
#[derive(Debug, Clone, Default)]
pub struct KernelRuleContext {
    /// Map from lowercase process name (or exe basename) to unique `(level, cgroup_path)` tuples.
    pub app_cgroups: HashMap<String, Vec<(usize, String)>>,
    /// Map from lowercase domain name to resolved IPv4/IPv6 addresses (from DNS cache / OS).
    pub domain_ips: HashMap<String, Vec<IpAddr>>,
}

/// Validates and parses an isolated application cgroup v2 path from Linux `/proc/<pid>/cgroup`.
///
/// Refuses root (`/`), top-level system slices, and shared interactive login session scopes
/// (`session-*.scope`, `init.scope`) so blocking a single app can never accidentally block the
/// entire desktop session.
pub fn parse_proc_cgroup_v2_path(cgroup_content: &str) -> Option<(usize, String)> {
    for line in cgroup_content.lines() {
        let Some(raw_path) = line.strip_prefix("0::") else {
            continue;
        };
        let trimmed = raw_path.trim().trim_start_matches('/').trim_end_matches('/');
        if trimmed.is_empty() || trimmed.len() > 240 {
            return None;
        }
        if !trimmed.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '-' | '_' | '@' | ':')
        }) {
            return None;
        }
        let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        // Must be at least 2 levels deep and end in an app-specific scope/service (not a shared login session).
        if segments.len() < 2 {
            return None;
        }
        let leaf = *segments.last()?;
        if leaf == "init.scope"
            || leaf.starts_with("session-")
            || leaf == "user.slice"
            || leaf == "system.slice"
            || leaf == "app.slice"
        {
            return None;
        }
        // Only target dedicated app scopes/services (systemd desktop app scopes, snap, flatpak, services).
        let is_dedicated = trimmed.contains("app.slice/")
            || leaf.starts_with("app-")
            || leaf.starts_with("snap.")
            || leaf.ends_with(".service");
        if !is_dedicated {
            return None;
        }
        return Some((segments.len(), trimmed.to_string()));
    }
    None
}

/// Collects live Linux `cgroup v2` scopes for blocked apps and cached IPs for blocked domains.
pub fn collect_kernel_rule_context(rules: &[ManagedFirewallRule]) -> KernelRuleContext {
    let mut ctx = KernelRuleContext::default();
    let now = current_unix_ms();

    #[cfg(target_os = "linux")]
    {
        let blocked_apps: HashSet<String> = rules
            .iter()
            .filter(|r| {
                r.enabled && r.action == RuleAction::Block && r.target_type == RuleTargetType::App
            })
            .map(|r| {
                let trimmed = r.target_value.trim();
                std::path::Path::new(trimmed)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(trimmed)
                    .to_ascii_lowercase()
            })
            .collect();

        if !blocked_apps.is_empty()
            && let Ok(proc_entries) = fs::read_dir("/proc")
        {
            for entry in proc_entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if name.parse::<u32>().is_err() {
                    continue;
                }
                let proc_dir = entry.path();
                let comm = fs::read_to_string(proc_dir.join("comm"))
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let exe_name = fs::read_link(proc_dir.join("exe"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
                    .unwrap_or_default();

                let matched_key = if blocked_apps.contains(&comm) {
                    Some(comm)
                } else if blocked_apps.contains(&exe_name) {
                    Some(exe_name)
                } else {
                    None
                };

                if let Some(app_key) = matched_key
                    && let Ok(cgroup_raw) = fs::read_to_string(proc_dir.join("cgroup"))
                    && let Some(parsed) = parse_proc_cgroup_v2_path(&cgroup_raw)
                {
                    let list = ctx.app_cgroups.entry(app_key).or_default();
                    if !list.contains(&parsed) {
                        list.push(parsed);
                    }
                }
            }
        }
    }

    let dns_cache = global_dns_snooping_cache();
    for rule in rules.iter().filter(|r| {
        r.enabled && r.action == RuleAction::Block && r.target_type == RuleTargetType::Domain
    }) {
        let domain_key = rule.target_value.trim().trim_matches('.').to_ascii_lowercase();
        let ips = dns_cache.lookup_ips_for_domain(&domain_key, now);
        if !ips.is_empty() {
            ctx.domain_ips.insert(domain_key, ips);
        }
    }

    ctx
}

/// Generates an atomic `nftables` script for `table inet neteye`.
///
/// All IP addresses, CIDR ranges, port numbers, and cgroup paths are strictly validated before
/// emission so unsanitized user strings can never be injected into nftables statements.
pub fn generate_nftables_script(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
) -> String {
    let (script, _details) =
        generate_nftables_script_with_context(rules, kill_switch_active, &KernelRuleContext::default());
    script
}

/// Generates an atomic `nftables` script together with per-rule enforcement details using
/// resolved Linux `cgroup v2` scopes and cached domain→IP mappings.
pub fn generate_nftables_script_with_context(
    rules: &[ManagedFirewallRule],
    kill_switch_active: bool,
    ctx: &KernelRuleContext,
) -> (String, Vec<RuleEnforcementDetail>) {
    let mut lines = Vec::new();
    let mut details = Vec::new();
    lines.push("add table inet neteye".to_string());
    lines.push("flush table inet neteye".to_string());
    lines.push("table inet neteye {".to_string());

    if kill_switch_active {
        lines.push(
            "    # NetEye Kill-Switch ACTIVE: block all non-loopback network traffic".to_string(),
        );
        lines.push("    chain input {".to_string());
        lines.push("        type filter hook input priority 0; policy drop;".to_string());
        lines.push("        iifname \"lo\" accept".to_string());
        lines.push("    }".to_string());
        lines.push("    chain output {".to_string());
        lines.push("        type filter hook output priority 0; policy drop;".to_string());
        lines.push("        oifname \"lo\" accept".to_string());
        lines.push("    }".to_string());
        lines.push("    chain forward {".to_string());
        lines.push("        type filter hook forward priority 0; policy drop;".to_string());
        lines.push("    }".to_string());
        lines.push("}".to_string());
        return (lines.join("\n"), details);
    }

    let mut input_rules: Vec<String> = Vec::new();
    let mut output_rules: Vec<String> = Vec::new();
    let mut policy_comments: Vec<String> = Vec::new();

    for rule in rules
        .iter()
        .filter(|rule| rule.enabled && rule.action == RuleAction::Block)
    {
        match rule.target_type {
            RuleTargetType::Ip => match parse_validated_ip_target(&rule.target_value) {
                Some(ValidatedIpTarget::V4(v4)) => {
                    input_rules.push(format!("        ip saddr {v4} drop"));
                    output_rules.push(format!("        ip daddr {v4} drop"));
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "nftables_ip".to_string(),
                        resolved_targets: vec![v4],
                    });
                }
                Some(ValidatedIpTarget::V6(v6)) => {
                    input_rules.push(format!("        ip6 saddr {v6} drop"));
                    output_rules.push(format!("        ip6 daddr {v6} drop"));
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "nftables_ip".to_string(),
                        resolved_targets: vec![v6],
                    });
                }
                None => {}
            },
            RuleTargetType::Port => {
                if let Ok(port) = rule.target_value.trim().parse::<u16>()
                    && port > 0
                {
                    input_rules.push(format!("        tcp dport {port} drop"));
                    input_rules.push(format!("        udp dport {port} drop"));
                    input_rules.push(format!("        tcp sport {port} drop"));
                    input_rules.push(format!("        udp sport {port} drop"));
                    output_rules.push(format!("        tcp dport {port} drop"));
                    output_rules.push(format!("        udp dport {port} drop"));
                    output_rules.push(format!("        tcp sport {port} drop"));
                    output_rules.push(format!("        udp sport {port} drop"));
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "nftables_port".to_string(),
                        resolved_targets: vec![format!("tcp/udp:{port}")],
                    });
                }
            }
            RuleTargetType::App => {
                let safe = sanitize_nft_comment(&rule.target_value);
                let app_key = std::path::Path::new(rule.target_value.trim())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(rule.target_value.trim())
                    .to_ascii_lowercase();

                if let Some(cgroups) = ctx.app_cgroups.get(&app_key)
                    && !cgroups.is_empty()
                {
                    let mut resolved = Vec::new();
                    for (level, cg_path) in cgroups {
                        output_rules.push(format!(
                            "        socket cgroupv2 level {level} \"{cg_path}\" drop"
                        ));
                        resolved.push(cg_path.clone());
                    }
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "nftables_cgroup_v2".to_string(),
                        resolved_targets: resolved,
                    });
                } else if !safe.is_empty() {
                    policy_comments.push(format!(
                        "    # app block '{safe}' (awaiting dedicated cgroup v2 scope or active process match)"
                    ));
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "policy_watch".to_string(),
                        resolved_targets: vec![],
                    });
                }
            }
            RuleTargetType::Domain => {
                let safe = sanitize_nft_comment(&rule.target_value);
                let domain_key = rule.target_value.trim().trim_matches('.').to_ascii_lowercase();
                if let Some(ips) = ctx.domain_ips.get(&domain_key)
                    && !ips.is_empty()
                {
                    let mut resolved = Vec::new();
                    for ip in ips {
                        match ip {
                            IpAddr::V4(v4) => {
                                input_rules.push(format!("        ip saddr {v4} drop"));
                                output_rules.push(format!("        ip daddr {v4} drop"));
                            }
                            IpAddr::V6(v6) => {
                                input_rules.push(format!("        ip6 saddr {v6} drop"));
                                output_rules.push(format!("        ip6 daddr {v6} drop"));
                            }
                        }
                        resolved.push(ip.to_string());
                    }
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "dns_and_ip_kernel".to_string(),
                        resolved_targets: resolved,
                    });
                } else if !safe.is_empty() {
                    policy_comments.push(format!(
                        "    # domain block '{safe}' (enforced via local encrypted DNS proxy; kernel IPs attach automatically on resolution)"
                    ));
                    details.push(RuleEnforcementDetail {
                        rule_id: rule.id.clone(),
                        mechanism: "dns_proxy_block".to_string(),
                        resolved_targets: vec![domain_key],
                    });
                }
            }
        }
    }

    for comment in policy_comments {
        lines.push(comment);
    }

    lines.push("    chain input {".to_string());
    lines.push("        type filter hook input priority 0; policy accept;".to_string());
    if input_rules.is_empty() {
        lines.push("        # No active kernel input drop rules".to_string());
    } else {
        lines.extend(input_rules);
    }
    lines.push("    }".to_string());

    lines.push("    chain output {".to_string());
    lines.push("        type filter hook output priority 0; policy accept;".to_string());
    if output_rules.is_empty() {
        lines.push("        # No active kernel output drop rules".to_string());
    } else {
        lines.extend(output_rules);
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());

    (lines.join("\n"), details)
}

/// Platform abstraction for kernel firewall synchronization and process termination.
pub trait FirewallBackend: Send + Sync {
    fn capabilities(&self) -> FirewallCapabilities;

    fn sync_rules(
        &self,
        rules: &[ManagedFirewallRule],
        kill_switch_active: bool,
    ) -> Result<(FirewallEnforcementMode, String), String>;

    fn terminate_process(&self, pid: u32) -> Result<bool, String>;
}

/// Default OS-backed firewall backend (`nftables` on Linux, dry-run preview elsewhere).
#[derive(Debug, Default)]
pub struct SystemFirewallBackend;

/// Returns the default platform [`FirewallBackend`].
pub fn default_firewall_backend() -> Box<dyn FirewallBackend> {
    Box::new(SystemFirewallBackend)
}

/// Parses Linux `/proc/self/status` contents and returns `true` when effective UID is 0 (root).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_status_is_root(status_content: &str) -> bool {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let real_uid = fields.next().and_then(|v| v.parse::<u32>().ok());
            let effective_uid = fields.next().and_then(|v| v.parse::<u32>().ok());
            return effective_uid.or(real_uid) == Some(0);
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn check_linux_root_privilege() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|content| parse_proc_status_is_root(&content))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn check_nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn validate_terminatable_pid(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 1 {
        return Err(format!("Refusing to terminate protected system PID {pid}."));
    }
    let self_pid = std::process::id();
    if pid == self_pid {
        return Err(format!(
            "Refusing to terminate NetEye's own process (PID {self_pid})."
        ));
    }
    Ok(())
}

impl FirewallBackend for SystemFirewallBackend {
    fn capabilities(&self) -> FirewallCapabilities {
        #[cfg(target_os = "linux")]
        {
            let has_privilege = check_linux_root_privilege();
            let backend_tool_available = check_nft_available();
            let enforcement_mode = if has_privilege && backend_tool_available {
                FirewallEnforcementMode::Enforced
            } else {
                FirewallEnforcementMode::DryRun
            };

            let elevation_hint = if !backend_tool_available {
                "Install nftables ('nft') and run neteye-daemon with root/CAP_NET_ADMIN to enforce kernel rules.".to_string()
            } else if !has_privilege {
                "Running in unprivileged Dry-Run mode. Start neteye-daemon with root privileges (CAP_NET_ADMIN) to enforce nftables rules.".to_string()
            } else {
                "Kernel nftables enforcement is active.".to_string()
            };

            FirewallCapabilities {
                backend_name: "linux-nftables".to_string(),
                has_privilege,
                backend_tool_available,
                enforcement_mode,
                elevation_hint,
            }
        }

        #[cfg(target_os = "windows")]
        {
            let has_privilege = crate::windows::is_windows_elevated();
            let backend_tool_available = crate::windows::is_windows_netsh_available();
            let enforcement_mode = if has_privilege && backend_tool_available {
                FirewallEnforcementMode::Enforced
            } else {
                FirewallEnforcementMode::DryRun
            };

            let elevation_hint = if !backend_tool_available {
                "Windows Firewall CLI ('netsh') is unavailable; running in Dry-Run policy preview mode.".to_string()
            } else if !has_privilege {
                "Running in unprivileged Dry-Run mode. Restart NetEye as Administrator to enforce Windows Defender Firewall (netsh advfirewall) rules.".to_string()
            } else {
                "Windows Defender Firewall (netsh advfirewall) enforcement is active.".to_string()
            };

            FirewallCapabilities {
                backend_name: "windows-advfirewall".to_string(),
                has_privilege,
                backend_tool_available,
                enforcement_mode,
                elevation_hint,
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            FirewallCapabilities {
                backend_name: "generic-firewall".to_string(),
                has_privilege: false,
                backend_tool_available: false,
                enforcement_mode: FirewallEnforcementMode::DryRun,
                elevation_hint: "Kernel firewall enforcement is not yet native on this OS; running in Dry-Run policy preview mode.".to_string(),
            }
        }
    }

    fn sync_rules(
        &self,
        rules: &[ManagedFirewallRule],
        kill_switch_active: bool,
    ) -> Result<(FirewallEnforcementMode, String), String> {
        #[cfg(target_os = "windows")]
        {
            crate::windows::apply_windows_firewall_rules(rules, kill_switch_active)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let ctx = collect_kernel_rule_context(rules);
            let (script, _details) =
                generate_nftables_script_with_context(rules, kill_switch_active, &ctx);

            #[cfg(target_os = "linux")]
            {
                let caps = self.capabilities();
                if caps.has_privilege && caps.backend_tool_available {
                    let mut child = Command::new("nft")
                        .args(["-f", "-"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|err| format!("Failed to spawn 'nft -f -': {err}"))?;

                    if let Some(mut stdin) = child.stdin.take() {
                        stdin
                            .write_all(script.as_bytes())
                            .map_err(|err| format!("Failed to write nftables script to stdin: {err}"))?;
                    }

                    let output = child
                        .wait_with_output()
                        .map_err(|err| format!("Failed waiting for 'nft': {err}"))?;

                    if output.status.success() {
                        return Ok((FirewallEnforcementMode::Enforced, script));
                    }

                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    return Err(format!(
                        "nftables synchronization failed (exit {:?}): {stderr}",
                        output.status.code()
                    ));
                }
            }

            Ok((FirewallEnforcementMode::DryRun, script))
        }
    }

    fn terminate_process(&self, pid: u32) -> Result<bool, String> {
        validate_terminatable_pid(pid)?;

        #[cfg(target_os = "linux")]
        {
            let output = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .output()
                .map_err(|err| format!("Failed to execute kill for PID {pid}: {err}"))?;

            if output.status.success() {
                Ok(true)
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                Err(if stderr.is_empty() {
                    format!("Failed to terminate PID {pid}: process exited or permission denied.")
                } else {
                    format!("Failed to terminate PID {pid}: {stderr}")
                })
            }
        }

        #[cfg(target_os = "windows")]
        {
            let output = crate::windows::hidden_command("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .output()
                .map_err(|err| format!("Failed to execute taskkill for PID {pid}: {err}"))?;

            if output.status.success() {
                Ok(true)
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                Err(format!("Failed to terminate PID {pid}: {stderr}"))
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(format!(
                "Process termination for PID {pid} is not supported on this platform."
            ))
        }
    }
}

/// Stateful coordinator managing firewall rules, interactive prompts, binary integrity,
/// persistence, upload spike tracking, and kernel backend synchronization.
pub struct FirewallController {
    policy: FirewallPolicyState,
    pending_prompts: Vec<PendingPrompt>,
    allowed_once_keys: HashSet<String>,
    logged_alert_keys: HashSet<String>,
    storage_path: Option<PathBuf>,
    last_tx_sample: Option<(u64, u64)>,
    last_synced_at_unix_ms: Option<u64>,
    next_id_seq: u64,
    backend: Box<dyn FirewallBackend>,
}

impl FirewallController {
    /// Creates a controller backed by the default XDG user data file
    /// (`$XDG_DATA_HOME/neteye/firewall_state.json` or `$HOME/.local/share/neteye/firewall_state.json`).
    ///
    /// Missing or corrupt storage files fall back gracefully to default policy state.
    pub fn with_default_storage() -> Self {
        let storage_path = default_storage_path();
        Self::from_parts(storage_path, default_firewall_backend())
    }

    /// Creates a controller persisted to an explicit path with a custom backend.
    pub fn with_storage_path(path: PathBuf, backend: Box<dyn FirewallBackend>) -> Self {
        Self::from_parts(Some(path), backend)
    }

    /// Creates an isolated in-memory controller that never reads or writes user disk state.
    pub fn new_in_memory() -> Self {
        Self::new_in_memory_with_backend(default_firewall_backend())
    }

    /// Creates an isolated in-memory controller using a custom backend (useful for tests).
    pub fn new_in_memory_with_backend(backend: Box<dyn FirewallBackend>) -> Self {
        Self::from_parts(None, backend)
    }

    fn from_parts(storage_path: Option<PathBuf>, backend: Box<dyn FirewallBackend>) -> Self {
        let policy = storage_path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|raw| serde_json::from_str::<FirewallPolicyState>(&raw).ok())
            .unwrap_or_default();

        Self {
            policy,
            pending_prompts: Vec::new(),
            allowed_once_keys: HashSet::new(),
            logged_alert_keys: HashSet::new(),
            storage_path,
            last_tx_sample: None,
            last_synced_at_unix_ms: None,
            next_id_seq: 1,
            backend,
        }
    }

    /// Returns the complete firewall state snapshot, including live backend capabilities and
    /// generated policy script preview.
    pub fn snapshot(&self) -> FirewallStateSnapshot {
        let ctx = collect_kernel_rule_context(&self.policy.rules);
        let (linux_preview, enforcement_details) = generate_nftables_script_with_context(
            &self.policy.rules,
            self.policy.kill_switch_active,
            &ctx,
        );

        #[cfg(target_os = "windows")]
        let nftables_preview = format!(
            "{}\n\n# --- Cross-platform nftables reference ---\n{}",
            crate::windows::generate_windows_firewall_script_with_context(
                &self.policy.rules,
                self.policy.kill_switch_active,
                &ctx.domain_ips,
            ),
            linux_preview,
        );

        #[cfg(not(target_os = "windows"))]
        let nftables_preview = linux_preview;

        FirewallStateSnapshot {
            kill_switch_active: self.policy.kill_switch_active,
            interactive_mode_enabled: self.policy.interactive_mode_enabled,
            exfiltration_threshold_kbps: self.policy.exfiltration_threshold_kbps,
            rules: self.policy.rules.clone(),
            enforcement_details,
            trusted_processes: self.policy.trusted_processes.clone(),
            pending_prompts: self.pending_prompts.clone(),
            recent_events: self.policy.recent_events.clone(),
            capabilities: self.backend.capabilities(),
            nftables_preview,
            last_synced_at_unix_ms: self.last_synced_at_unix_ms,
        }
    }

    /// Validates, inserts (or updates an identical target), persists, and syncs a firewall rule.
    pub fn add_rule(
        &mut self,
        target_type: RuleTargetType,
        target_value: String,
        action: RuleAction,
        note: Option<String>,
    ) -> Result<QuickActionResult, String> {
        let normalized = validate_rule_target(target_type, &target_value)?;
        let clean_note = normalize_note(note);
        let now = current_unix_ms();

        self.upsert_rule_internal(target_type, normalized.clone(), action, clean_note, now);
        let enforcement_mode = self.sync_backend(now)?;

        let severity = match action {
            RuleAction::Block => RiskLevel::Suspicious,
            RuleAction::Allow | RuleAction::Ask => RiskLevel::Safe,
        };
        let action_label = action_as_str(action);
        self.push_event(
            SecurityEventKind::RuleAdded,
            severity,
            format!("Rule added: {action_label} {} '{normalized}'", target_type.as_str()),
            None,
            now,
        );
        self.persist_best_effort();

        Ok(QuickActionResult {
            success: true,
            message: format!(
                "Rule applied: {action_label} {} '{normalized}'.",
                target_type.as_str()
            ),
            enforcement_mode,
            process_killed: false,
            state: self.snapshot(),
        })
    }

    /// Enables or disables an existing rule by ID and synchronizes the firewall backend.
    pub fn toggle_rule(
        &mut self,
        rule_id: &str,
        enabled: bool,
    ) -> Result<QuickActionResult, String> {
        let now = current_unix_ms();
        let (target_desc, rule_found) = {
            if let Some(rule) = self.policy.rules.iter_mut().find(|r| r.id == rule_id) {
                rule.enabled = enabled;
                (
                    format!("{} '{}'", rule.target_type.as_str(), rule.target_value),
                    true,
                )
            } else {
                (String::new(), false)
            }
        };

        if !rule_found {
            return Err(format!("Firewall rule '{rule_id}' not found."));
        }

        let enforcement_mode = self.sync_backend(now)?;
        let status_word = if enabled { "enabled" } else { "disabled" };
        self.push_event(
            SecurityEventKind::RuleToggled,
            RiskLevel::Safe,
            format!("Rule {status_word}: {target_desc}"),
            Some(rule_id.to_string()),
            now,
        );
        self.persist_best_effort();

        Ok(QuickActionResult {
            success: true,
            message: format!("Rule {status_word}: {target_desc}."),
            enforcement_mode,
            process_killed: false,
            state: self.snapshot(),
        })
    }

    /// Removes a rule by ID and synchronizes the firewall backend.
    pub fn remove_rule(&mut self, rule_id: &str) -> Result<QuickActionResult, String> {
        let Some(index) = self.policy.rules.iter().position(|r| r.id == rule_id) else {
            return Err(format!("Firewall rule '{rule_id}' not found."));
        };

        let removed = self.policy.rules.remove(index);
        let now = current_unix_ms();
        let enforcement_mode = self.sync_backend(now)?;

        self.push_event(
            SecurityEventKind::RuleRemoved,
            RiskLevel::Safe,
            format!(
                "Rule removed: {} '{}'",
                removed.target_type.as_str(),
                removed.target_value
            ),
            Some(removed.id),
            now,
        );
        self.persist_best_effort();

        Ok(QuickActionResult {
            success: true,
            message: format!(
                "Removed {} rule for '{}'.",
                removed.target_type.as_str(),
                removed.target_value
            ),
            enforcement_mode,
            process_killed: false,
            state: self.snapshot(),
        })
    }

    /// Activates or deactivates the global Kill-Switch (drops all non-loopback traffic).
    pub fn set_kill_switch(&mut self, active: bool) -> Result<QuickActionResult, String> {
        let now = current_unix_ms();
        self.policy.kill_switch_active = active;
        let enforcement_mode = self.sync_backend(now)?;

        let (kind, severity, summary) = if active {
            (
                SecurityEventKind::KillSwitchEnabled,
                RiskLevel::Danger,
                "Emergency Kill-Switch ENABLED (non-loopback traffic dropped)".to_string(),
            )
        } else {
            (
                SecurityEventKind::KillSwitchDisabled,
                RiskLevel::Safe,
                "Emergency Kill-Switch disabled (normal firewall policy restored)".to_string(),
            )
        };

        self.push_event(kind, severity, summary.clone(), None, now);
        self.persist_best_effort();

        Ok(QuickActionResult {
            success: true,
            message: summary,
            enforcement_mode,
            process_killed: false,
            state: self.snapshot(),
        })
    }

    /// Updates interactive prompt mode and data exfiltration threshold settings.
    pub fn set_settings(
        &mut self,
        interactive_mode_enabled: bool,
        exfiltration_threshold_kbps: u64,
    ) -> FirewallStateSnapshot {
        self.policy.interactive_mode_enabled = interactive_mode_enabled;
        self.policy.exfiltration_threshold_kbps = exfiltration_threshold_kbps;
        self.persist_best_effort();
        self.snapshot()
    }

    /// Removes a process from the trusted binary integrity registry.
    pub fn remove_trusted_process(&mut self, process_name: &str) -> FirewallStateSnapshot {
        if self.policy.remove_trusted_process(process_name) {
            self.persist_best_effort();
        }
        self.snapshot()
    }

    /// Immediately terminates a flagged process by PID (subject to system/self-PID guards).
    pub fn terminate_flagged_process(
        &mut self,
        pid: u32,
        process_name: Option<String>,
    ) -> Result<QuickActionResult, String> {
        let killed = self.backend.terminate_process(pid)?;
        let now = current_unix_ms();
        let label = process_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or("unknown process");

        self.push_event(
            SecurityEventKind::ProcessTerminated,
            RiskLevel::Danger,
            format!("Terminated flagged process '{label}' (PID {pid})"),
            process_name.clone(),
            now,
        );
        self.persist_best_effort();

        Ok(QuickActionResult {
            success: true,
            message: format!("Terminated '{label}' (PID {pid})."),
            enforcement_mode: self.backend.capabilities().enforcement_mode,
            process_killed: killed,
            state: self.snapshot(),
        })
    }

    /// Collects fresh live traffic and deep network inventory via `inspector`, computes upload
    /// bandwidth delta, updates the pending interactive prompt queue, and logs new alerts.
    pub fn scan_and_evaluate_prompts(
        &mut self,
        inspector: &dyn NetworkInspector,
    ) -> FirewallStateSnapshot {
        let traffic = inspector.collect_live_traffic();
        let inventory = inspector.collect_deep_inventory();
        self.evaluate_collected_snapshots(&traffic, &inventory)
    }

    /// Evaluates already-collected live traffic and deep inventory snapshots, tracking upload
    /// KB/s deltas across invocations and recording newly triggered security alerts.
    pub fn evaluate_collected_snapshots(
        &mut self,
        traffic: &LiveTrafficSnapshot,
        inventory: &DeepNetworkInventory,
    ) -> FirewallStateSnapshot {
        let observed_upload_kbps = self.update_upload_rate_kbps(traffic, inventory);
        let prompts = evaluate_snapshot_for_prompts(
            traffic,
            inventory,
            observed_upload_kbps,
            &self.policy,
            &self.allowed_once_keys,
        );

        let now = traffic
            .collected_at_unix_ms
            .max(inventory.collected_at_unix_ms)
            .max(current_unix_ms());
        let mut recorded_new_event = false;

        for prompt in &prompts {
            let alert_kind = match prompt.trigger {
                PromptTrigger::BinaryHashChanged => Some((
                    SecurityEventKind::HashMismatchDetected,
                    format!(
                        "Binary SHA-256 mismatch detected for '{}'",
                        prompt.process_name.as_deref().unwrap_or("unknown")
                    ),
                )),
                PromptTrigger::ExfiltrationSpike => Some((
                    SecurityEventKind::ExfiltrationDetected,
                    format!(
                        "Upload spike ({} KB/s) on unapproved outbound connection to {}:{}",
                        prompt.estimated_upload_kbps.unwrap_or(0),
                        prompt.remote_address,
                        prompt.remote_port
                    ),
                )),
                PromptTrigger::ArpSpoof => Some((
                    SecurityEventKind::ArpSpoofAlert,
                    format!("ARP spoofing suspected near {}", prompt.remote_address),
                )),
                PromptTrigger::InsecureWifi => Some((
                    SecurityEventKind::InsecureWifiAlert,
                    format!(
                        "Insecure Wi-Fi network detected ({})",
                        prompt
                            .remote_host
                            .as_deref()
                            .unwrap_or(&prompt.remote_address)
                    ),
                )),
                PromptTrigger::NewOutbound
                | PromptTrigger::InboundConnection
                | PromptTrigger::ThreatMatch => None,
            };

            if let Some((kind, summary)) = alert_kind
                && self.logged_alert_keys.insert(prompt.id.clone())
            {
                let detail = (!prompt.reasons.is_empty()).then(|| prompt.reasons.join("; "));
                self.push_event(kind, prompt.risk_level, summary, detail, now);
                recorded_new_event = true;
            }
        }

        self.pending_prompts = prompts;
        if recorded_new_event {
            self.persist_best_effort();
        }
        self.snapshot()
    }

    /// Resolves a pending interactive security prompt with the user's chosen decision.
    pub fn resolve_prompt(
        &mut self,
        prompt_id: &str,
        decision: PromptDecision,
    ) -> Result<QuickActionResult, String> {
        let Some(index) = self.pending_prompts.iter().position(|p| p.id == prompt_id) else {
            return Err(format!("Pending prompt '{prompt_id}' not found."));
        };

        let prompt = self.pending_prompts.remove(index);
        let dedup_key = prompt.dedup_key();
        let now = current_unix_ms();

        match decision {
            PromptDecision::AllowOnce => {
                self.allowed_once_keys.insert(dedup_key);
                let label = prompt_subject_label(&prompt);
                self.push_event(
                    SecurityEventKind::PromptAllowedOnce,
                    RiskLevel::Safe,
                    format!("Allowed once: {label}"),
                    Some(prompt.id),
                    now,
                );
                self.persist_best_effort();

                Ok(QuickActionResult {
                    success: true,
                    message: format!("Allowed '{label}' for this session."),
                    enforcement_mode: self.backend.capabilities().enforcement_mode,
                    process_killed: false,
                    state: self.snapshot(),
                })
            }
            PromptDecision::AllowAlways => {
                let mut added_target = None;
                if let Some(proc_name) = prompt
                    .process_name
                    .as_deref()
                    .and_then(|name| validate_rule_target(RuleTargetType::App, name).ok())
                {
                    self.upsert_rule_internal(
                        RuleTargetType::App,
                        proc_name.clone(),
                        RuleAction::Allow,
                        Some("Approved via interactive prompt".to_string()),
                        now,
                    );
                    added_target = Some(format!("app '{proc_name}'"));

                    if let (Some(path), Some(sha256)) = (
                        prompt.process_path.as_deref(),
                        prompt.process_sha256.as_deref(),
                    ) {
                        self.policy.upsert_trusted_process(ProcessIntegrityRecord {
                            process_name: proc_name,
                            executable_path: path.to_string(),
                            trusted_sha256: sha256.to_string(),
                            approved_at_unix_ms: now,
                        });
                    }
                } else if let Ok(valid_ip) =
                    validate_rule_target(RuleTargetType::Ip, &prompt.remote_address)
                {
                    self.upsert_rule_internal(
                        RuleTargetType::Ip,
                        valid_ip.clone(),
                        RuleAction::Allow,
                        Some("Approved via interactive prompt".to_string()),
                        now,
                    );
                    added_target = Some(format!("ip '{valid_ip}'"));
                } else {
                    self.allowed_once_keys.insert(dedup_key);
                }

                let enforcement_mode = self.sync_backend(now)?;
                let label = added_target.unwrap_or_else(|| prompt_subject_label(&prompt));
                self.push_event(
                    SecurityEventKind::PromptAllowedAlways,
                    RiskLevel::Safe,
                    format!("Permanently allowed {label}"),
                    Some(prompt.id),
                    now,
                );
                self.persist_best_effort();

                Ok(QuickActionResult {
                    success: true,
                    message: format!("Permanently allowed {label}."),
                    enforcement_mode,
                    process_killed: false,
                    state: self.snapshot(),
                })
            }
            PromptDecision::BlockAlways => self.apply_block_decision(prompt, false, now),
            PromptDecision::BlockAndKill => self.apply_block_decision(prompt, true, now),
        }
    }

    fn apply_block_decision(
        &mut self,
        prompt: PendingPrompt,
        kill_process: bool,
        now: u64,
    ) -> Result<QuickActionResult, String> {
        let mut blocked_targets: Vec<String> = Vec::new();
        let has_process = prompt
            .process_name
            .as_deref()
            .and_then(|name| validate_rule_target(RuleTargetType::App, name).ok());

        if let Some(proc_name) = has_process.clone() {
            // Invalidate any prior binary trust for the blocked process.
            self.policy.remove_trusted_process(&proc_name);
            self.upsert_rule_internal(
                RuleTargetType::App,
                proc_name.clone(),
                RuleAction::Block,
                Some(format!("Blocked via {} alert", prompt.trigger.as_str())),
                now,
            );
            blocked_targets.push(format!("app '{proc_name}'"));
        }

        let should_also_block_ip = has_process.is_none()
            || matches!(
                prompt.trigger,
                PromptTrigger::ThreatMatch
                    | PromptTrigger::ExfiltrationSpike
                    | PromptTrigger::BinaryHashChanged
                    | PromptTrigger::ArpSpoof
            );

        if should_also_block_ip
            && let Ok(valid_ip) = validate_rule_target(RuleTargetType::Ip, &prompt.remote_address)
        {
            self.upsert_rule_internal(
                RuleTargetType::Ip,
                valid_ip.clone(),
                RuleAction::Block,
                Some(format!("Blocked via {} alert", prompt.trigger.as_str())),
                now,
            );
            blocked_targets.push(format!("ip '{valid_ip}'"));
        }

        let enforcement_mode = self.sync_backend(now)?;
        let target_summary = if blocked_targets.is_empty() {
            prompt_subject_label(&prompt)
        } else {
            blocked_targets.join(" + ")
        };

        self.push_event(
            SecurityEventKind::PromptBlocked,
            RiskLevel::Suspicious,
            format!("Blocked {target_summary}"),
            Some(prompt.id.clone()),
            now,
        );

        let mut process_killed = false;
        let mut kill_note: Option<String> = None;

        if kill_process {
            if let Some(pid) = prompt.pid {
                match self.backend.terminate_process(pid) {
                    Ok(true) => {
                        process_killed = true;
                        let proc_label = prompt.process_name.as_deref().unwrap_or("process");
                        self.push_event(
                            SecurityEventKind::ProcessTerminated,
                            RiskLevel::Danger,
                            format!("Terminated '{proc_label}' (PID {pid}) during block-and-kill"),
                            Some(prompt.id),
                            now,
                        );
                    }
                    Ok(false) => {
                        kill_note = Some(format!("PID {pid} was not terminated"));
                    }
                    Err(err) => {
                        kill_note = Some(err);
                    }
                }
            } else {
                kill_note = Some("no PID associated with alert".to_string());
            }
        }

        self.persist_best_effort();

        let message = match (kill_process, process_killed, kill_note) {
            (true, true, _) => format!(
                "Blocked {target_summary} and terminated PID {}.",
                prompt.pid.unwrap_or(0)
            ),
            (true, false, Some(note)) => {
                format!("Blocked {target_summary}; process termination skipped: {note}.")
            }
            _ => format!("Blocked {target_summary}."),
        };

        Ok(QuickActionResult {
            success: true,
            message,
            enforcement_mode,
            process_killed,
            state: self.snapshot(),
        })
    }

    fn upsert_rule_internal(
        &mut self,
        target_type: RuleTargetType,
        target_value: String,
        action: RuleAction,
        note: Option<String>,
        now: u64,
    ) {
        if let Some(existing) = self.policy.rules.iter_mut().find(|rule| {
            rule.target_type == target_type
                && rule.target_value.eq_ignore_ascii_case(&target_value)
        }) {
            existing.target_value = target_value;
            existing.action = action;
            existing.enabled = true;
            if note.is_some() {
                existing.note = note;
            }
            return;
        }

        let id = self.next_id("rule", now);
        self.policy.rules.push(ManagedFirewallRule {
            id,
            target_type,
            target_value,
            action,
            enabled: true,
            note,
            created_at_unix_ms: now,
        });
    }

    fn sync_backend(&mut self, now: u64) -> Result<FirewallEnforcementMode, String> {
        let (mode, _script) = self
            .backend
            .sync_rules(&self.policy.rules, self.policy.kill_switch_active)?;
        self.last_synced_at_unix_ms = Some(now);
        Ok(mode)
    }

    fn update_upload_rate_kbps(
        &mut self,
        traffic: &LiveTrafficSnapshot,
        inventory: &DeepNetworkInventory,
    ) -> Option<u64> {
        let total_tx: u64 = inventory
            .interfaces
            .iter()
            .filter(|iface| !iface.is_loopback)
            .map(|iface| iface.tx_bytes)
            .sum();
        let sample_ts = inventory
            .collected_at_unix_ms
            .max(traffic.collected_at_unix_ms);

        let computed = if let Some((prev_ts, prev_tx)) = self.last_tx_sample
            && sample_ts > prev_ts
            && total_tx >= prev_tx
        {
            let delta_bytes = u128::from(total_tx - prev_tx);
            let delta_ms = u128::from(sample_ts - prev_ts);
            let kbps = (delta_bytes * 1000) / (delta_ms * 1024);
            u64::try_from(kbps).ok()
        } else {
            None
        };

        self.last_tx_sample = Some((sample_ts, total_tx));
        computed
    }

    fn push_event(
        &mut self,
        kind: SecurityEventKind,
        severity: RiskLevel,
        summary: String,
        detail: Option<String>,
        timestamp_unix_ms: u64,
    ) {
        let id = self.next_id("evt", timestamp_unix_ms);
        self.policy.record_event(SecurityEvent {
            id,
            kind,
            severity,
            summary,
            detail,
            timestamp_unix_ms,
        });
    }

    fn next_id(&mut self, prefix: &str, now: u64) -> String {
        let seq = self.next_id_seq;
        self.next_id_seq = self.next_id_seq.wrapping_add(1);
        format!("{prefix}-{now}-{seq}")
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

        if let Ok(json) = serde_json::to_string_pretty(&self.policy) {
            let _ = fs::write(path, json);
        }
    }
}

fn default_storage_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("neteye").join("firewall_state.json"));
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
                .join("firewall_state.json")
        })
}

fn normalize_note(note: Option<String>) -> Option<String> {
    note.map(|raw| raw.trim().to_string())
        .filter(|trimmed| !trimmed.is_empty())
}

fn action_as_str(action: RuleAction) -> &'static str {
    match action {
        RuleAction::Allow => "allow",
        RuleAction::Block => "block",
        RuleAction::Ask => "ask",
    }
}

fn prompt_subject_label(prompt: &PendingPrompt) -> String {
    match prompt.process_name.as_deref() {
        Some(proc_name) if !proc_name.is_empty() => {
            format!("{proc_name} -> {}:{}", prompt.remote_address, prompt.remote_port)
        }
        _ => format!("{}:{}", prompt.remote_address, prompt.remote_port),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use neteye_core::{
        InterfaceDetailedStats, InterfaceKind, LiveConnection, NetworkDiagnostics, NetworkOverview,
        TrafficDirection, TrafficRiskSummary, TransportProtocol,
    };

    use super::*;

    type SharedPids = Arc<Mutex<Vec<u32>>>;
    type SharedScripts = Arc<Mutex<Vec<String>>>;

    struct MockBackend {
        mode: FirewallEnforcementMode,
        killed_pids: SharedPids,
        synced_scripts: SharedScripts,
    }

    impl MockBackend {
        fn new(mode: FirewallEnforcementMode) -> (Self, SharedPids, SharedScripts) {
            let killed = Arc::new(Mutex::new(Vec::new()));
            let scripts = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    mode,
                    killed_pids: Arc::clone(&killed),
                    synced_scripts: Arc::clone(&scripts),
                },
                killed,
                scripts,
            )
        }
    }

    impl FirewallBackend for MockBackend {
        fn capabilities(&self) -> FirewallCapabilities {
            FirewallCapabilities {
                backend_name: "mock-nftables".to_string(),
                has_privilege: self.mode == FirewallEnforcementMode::Enforced,
                backend_tool_available: true,
                enforcement_mode: self.mode,
                elevation_hint: "mock".to_string(),
            }
        }

        fn sync_rules(
            &self,
            rules: &[ManagedFirewallRule],
            kill_switch_active: bool,
        ) -> Result<(FirewallEnforcementMode, String), String> {
            let script = generate_nftables_script(rules, kill_switch_active);
            self.synced_scripts
                .lock()
                .expect("lock scripts")
                .push(script.clone());
            Ok((self.mode, script))
        }

        fn terminate_process(&self, pid: u32) -> Result<bool, String> {
            validate_terminatable_pid(pid)?;
            self.killed_pids.lock().expect("lock pids").push(pid);
            Ok(true)
        }
    }

    struct MockInspector {
        traffic: LiveTrafficSnapshot,
        inventory: DeepNetworkInventory,
    }

    impl NetworkInspector for MockInspector {
        fn collect_overview(&self) -> NetworkOverview {
            unreachable!("not used in firewall tests")
        }

        fn collect_deep_inventory(&self) -> DeepNetworkInventory {
            self.inventory.clone()
        }

        fn collect_live_traffic(&self) -> LiveTrafficSnapshot {
            self.traffic.clone()
        }

        fn run_diagnostics(&self, _include_external_ip: bool) -> NetworkDiagnostics {
            unreachable!("not used in firewall tests")
        }
    }

    fn rule(
        id: &str,
        target_type: RuleTargetType,
        target_value: &str,
        action: RuleAction,
        enabled: bool,
    ) -> ManagedFirewallRule {
        ManagedFirewallRule {
            id: id.to_string(),
            target_type,
            target_value: target_value.to_string(),
            action,
            enabled,
            note: None,
            created_at_unix_ms: 100,
        }
    }

    fn sample_connection(
        proc_name: Option<&str>,
        pid: Option<u32>,
        sha: Option<&str>,
        remote_ip: &str,
        remote_port: u16,
        risk: RiskLevel,
        prompt_recommended: bool,
    ) -> LiveConnection {
        LiveConnection {
            id: format!("tcp-10.0.0.2:41000-{remote_ip}:{remote_port}-1"),
            protocol: TransportProtocol::Tcp,
            direction: TrafficDirection::Outbound,
            state: "ESTABLISHED".to_string(),
            local_address: "10.0.0.2".to_string(),
            local_port: 41000,
            remote_address: remote_ip.to_string(),
            remote_port,
            remote_host: None,
            remote_org: None,
            remote_category: None,
            domain_source: None,
            pid,
            process_name: proc_name.map(str::to_string),
            process_path: proc_name.map(|n| format!("/usr/bin/{n}")),
            process_sha256: sha.map(str::to_string),
            is_encrypted_port: remote_port == 443,
            risk_level: risk,
            risk_reasons: vec!["suspicious_outbound".to_string()],
            threat_category: None,
            prompt_recommended,
        }
    }

    fn make_traffic(connections: Vec<LiveConnection>, ts: u64) -> LiveTrafficSnapshot {
        LiveTrafficSnapshot {
            summary: TrafficRiskSummary {
                total_connections: connections.len(),
                outbound_count: connections.len(),
                inbound_count: 0,
                listening_count: 0,
                safe_count: 0,
                suspicious_count: connections.len(),
                danger_count: 0,
            },
            connections,
            listening_ports: vec![],
            threat_db_entries: 23,
            collected_at_unix_ms: ts,
        }
    }

    fn make_inventory(tx_bytes: u64, ts: u64) -> DeepNetworkInventory {
        DeepNetworkInventory {
            interfaces: vec![
                InterfaceDetailedStats {
                    name: "lo".to_string(),
                    kind: InterfaceKind::Loopback,
                    is_up: true,
                    is_loopback: true,
                    mac_address: None,
                    ipv4_addresses: vec!["127.0.0.1".to_string()],
                    ipv6_addresses: vec!["::1".to_string()],
                    mtu: Some(65536),
                    speed_mbps: None,
                    rx_bytes: 0,
                    tx_bytes: 999_999_999, // Loopback must be ignored for exfiltration.
                    rx_packets: 0,
                    tx_packets: 0,
                    rx_errors: 0,
                    tx_errors: 0,
                    rx_dropped: 0,
                    tx_dropped: 0,
                },
                InterfaceDetailedStats {
                    name: "eth0".to_string(),
                    kind: InterfaceKind::Ethernet,
                    is_up: true,
                    is_loopback: false,
                    mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                    ipv4_addresses: vec!["10.0.0.2".to_string()],
                    ipv6_addresses: vec![],
                    mtu: Some(1500),
                    speed_mbps: Some(1000),
                    rx_bytes: 0,
                    tx_bytes,
                    rx_packets: 0,
                    tx_packets: 0,
                    rx_errors: 0,
                    tx_errors: 0,
                    rx_dropped: 0,
                    tx_dropped: 0,
                },
            ],
            routes: vec![],
            arp_neighbors: vec![],
            wifi: None,
            arp_spoof_suspected: false,
            collected_at_unix_ms: ts,
        }
    }

    #[test]
    fn generates_kill_switch_nftables_script_preserving_loopback() {
        let script = generate_nftables_script(&[], true);
        assert!(script.starts_with("add table inet neteye\nflush table inet neteye\ntable inet neteye {"));
        assert!(script.contains("type filter hook input priority 0; policy drop;"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("type filter hook output priority 0; policy drop;"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("type filter hook forward priority 0; policy drop;"));
    }

    #[test]
    fn generates_safe_nftables_rules_and_rejects_injection_payloads() {
        let rules = vec![
            rule("r1", RuleTargetType::Ip, "198.51.100.66", RuleAction::Block, true),
            rule("r2", RuleTargetType::Ip, "2001:db8::/32", RuleAction::Block, true),
            rule("r3", RuleTargetType::Port, "4444", RuleAction::Block, true),
            rule("r4", RuleTargetType::App, "curl", RuleAction::Block, true),
            rule("r5", RuleTargetType::Domain, "evil.example", RuleAction::Block, true),
            // Disabled and Allow rules must not emit drop statements.
            rule("r6", RuleTargetType::Ip, "203.0.113.1", RuleAction::Block, false),
            rule("r7", RuleTargetType::Ip, "1.1.1.1", RuleAction::Allow, true),
            // Malicious unsanitized payloads must NEVER be emitted as nft statements.
            rule(
                "r8",
                RuleTargetType::Ip,
                "1.2.3.4; flush ruleset",
                RuleAction::Block,
                true,
            ),
            rule(
                "r9",
                RuleTargetType::Port,
                "80\naccept",
                RuleAction::Block,
                true,
            ),
            rule(
                "r10",
                RuleTargetType::App,
                "evil\nflush ruleset",
                RuleAction::Block,
                true,
            ),
        ];

        let script = generate_nftables_script(&rules, false);
        assert!(script.contains("ip saddr 198.51.100.66 drop"));
        assert!(script.contains("ip daddr 198.51.100.66 drop"));
        assert!(script.contains("ip6 saddr 2001:db8::/32 drop"));
        assert!(script.contains("ip6 daddr 2001:db8::/32 drop"));
        assert!(script.contains("tcp dport 4444 drop"));
        assert!(script.contains("udp dport 4444 drop"));
        assert!(script.contains("tcp sport 4444 drop"));
        assert!(script.contains("udp sport 4444 drop"));
        assert!(script.contains("# app block 'curl'"));
        assert!(script.contains("# domain block 'evil.example'"));
        assert!(!script.contains("203.0.113.1"));
        assert!(!script.contains("1.1.1.1"));
        assert!(!script.contains("1.2.3.4"));
        assert!(!script.contains("\nflush ruleset"));
        assert!(!script.contains("\naccept"));
    }

    #[test]
    fn parses_linux_proc_status_root_privilege() {
        let root_status = "Name:\tneteye-daemon\nUid:\t0\t0\t0\t0\n";
        let user_status = "Name:\tneteye\nUid:\t1000\t1000\t1000\t1000\n";
        let setuid_status = "Name:\tneteye\nUid:\t1000\t0\t0\t0\n";

        assert!(parse_proc_status_is_root(root_status));
        assert!(!parse_proc_status_is_root(user_status));
        assert!(parse_proc_status_is_root(setuid_status));
    }

    #[test]
    fn controller_crud_kill_switch_and_persistence_round_trip() {
        let temp_dir = std::env::temp_dir().join(format!(
            "neteye-fw-test-{}-{}",
            std::process::id(),
            current_unix_ms()
        ));
        let storage_file = temp_dir.join("firewall_state.json");

        let (backend, _killed, scripts) = MockBackend::new(FirewallEnforcementMode::DryRun);
        let mut controller =
            FirewallController::with_storage_path(storage_file.clone(), Box::new(backend));

        let added = controller
            .add_rule(
                RuleTargetType::Ip,
                "198.51.100.66".to_string(),
                RuleAction::Block,
                Some("Test block".to_string()),
            )
            .expect("add rule");
        assert!(added.success);
        assert_eq!(added.state.rules.len(), 1);
        assert!(added.state.nftables_preview.contains("ip daddr 198.51.100.66 drop"));
        assert!(added.state.last_synced_at_unix_ms.is_some());

        let rule_id = added.state.rules[0].id.clone();

        let toggled = controller
            .toggle_rule(&rule_id, false)
            .expect("toggle rule off");
        assert!(!toggled.state.rules[0].enabled);
        assert!(!toggled.state.nftables_preview.contains("198.51.100.66"));

        let ks = controller.set_kill_switch(true).expect("enable kill switch");
        assert!(ks.state.kill_switch_active);
        assert!(ks.state.nftables_preview.contains("policy drop;"));

        let settings = controller.set_settings(false, 4096);
        assert!(!settings.interactive_mode_enabled);
        assert_eq!(settings.exfiltration_threshold_kbps, 4096);

        // Reload from disk and verify persisted state matches.
        let (backend2, _, _) = MockBackend::new(FirewallEnforcementMode::DryRun);
        let mut reloaded =
            FirewallController::with_storage_path(storage_file.clone(), Box::new(backend2));
        let snap = reloaded.snapshot();
        assert!(snap.kill_switch_active);
        assert!(!snap.interactive_mode_enabled);
        assert_eq!(snap.exfiltration_threshold_kbps, 4096);
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].id, rule_id);
        assert!(!snap.recent_events.is_empty());

        let removed = reloaded.remove_rule(&rule_id).expect("remove rule");
        assert!(removed.state.rules.is_empty());
        assert_eq!(scripts.lock().expect("lock").len(), 3);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn resolve_prompt_handles_all_four_decisions_and_hash_invalidation() {
        let (backend, killed, _) = MockBackend::new(FirewallEnforcementMode::Enforced);
        let mut controller = FirewallController::new_in_memory_with_backend(Box::new(backend));

        // 1. AllowOnce
        let conn1 = sample_connection(
            Some("nc"),
            Some(5555),
            Some("hash-nc-1"),
            "198.51.100.10",
            9000,
            RiskLevel::Suspicious,
            true,
        );
        let inspector1 = MockInspector {
            traffic: make_traffic(vec![conn1.clone()], 1_700_000_001_000),
            inventory: make_inventory(1_000, 1_700_000_001_000),
        };
        let snap1 = controller.scan_and_evaluate_prompts(&inspector1);
        assert_eq!(snap1.pending_prompts.len(), 1);
        let prompt1_id = snap1.pending_prompts[0].id.clone();

        let res1 = controller
            .resolve_prompt(&prompt1_id, PromptDecision::AllowOnce)
            .expect("allow once");
        assert!(res1.success);
        assert!(!res1.process_killed);
        assert!(res1.state.rules.is_empty());
        // Rescanning stays suppressed for this session.
        assert!(
            controller
                .scan_and_evaluate_prompts(&inspector1)
                .pending_prompts
                .is_empty()
        );

        // 2. AllowAlways records rule AND trusted process SHA-256.
        let conn2 = sample_connection(
            Some("curl"),
            Some(6666),
            Some("sha-curl-v1"),
            "93.184.216.34",
            443,
            RiskLevel::Suspicious,
            true,
        );
        let inspector2 = MockInspector {
            traffic: make_traffic(vec![conn2], 1_700_000_002_000),
            inventory: make_inventory(2_000, 1_700_000_002_000),
        };
        let snap2 = controller.scan_and_evaluate_prompts(&inspector2);
        assert_eq!(snap2.pending_prompts.len(), 1);
        let res2 = controller
            .resolve_prompt(&snap2.pending_prompts[0].id, PromptDecision::AllowAlways)
            .expect("allow always");
        assert_eq!(res2.enforcement_mode, FirewallEnforcementMode::Enforced);
        assert_eq!(res2.state.trusted_processes.len(), 1);
        assert_eq!(res2.state.trusted_processes[0].trusted_sha256, "sha-curl-v1");

        // 3. Tampered binary triggers BinaryHashChanged; BlockAndKill invalidates trust,
        // adds App + IP block rules, and terminates PID.
        let conn2_tampered = sample_connection(
            Some("curl"),
            Some(7777),
            Some("sha-curl-TAMPERED"),
            "203.0.113.99",
            4444,
            RiskLevel::Safe,
            false,
        );
        let inspector3 = MockInspector {
            traffic: make_traffic(vec![conn2_tampered], 1_700_000_003_000),
            inventory: make_inventory(3_000, 1_700_000_003_000),
        };
        let snap3 = controller.scan_and_evaluate_prompts(&inspector3);
        assert_eq!(snap3.pending_prompts.len(), 1);
        assert_eq!(
            snap3.pending_prompts[0].trigger,
            PromptTrigger::BinaryHashChanged
        );
        assert!(
            snap3
                .recent_events
                .iter()
                .any(|e| e.kind == SecurityEventKind::HashMismatchDetected)
        );

        let res3 = controller
            .resolve_prompt(&snap3.pending_prompts[0].id, PromptDecision::BlockAndKill)
            .expect("block and kill");
        assert!(res3.process_killed);
        assert!(res3.state.trusted_processes.is_empty());
        assert_eq!(*killed.lock().expect("lock killed"), vec![7777]);
        assert!(res3.state.rules.iter().any(|r| {
            r.target_type == RuleTargetType::App
                && r.target_value == "curl"
                && r.action == RuleAction::Block
        }));
        assert!(res3.state.rules.iter().any(|r| {
            r.target_type == RuleTargetType::Ip
                && r.target_value == "203.0.113.99"
                && r.action == RuleAction::Block
        }));

        // 4. BlockAlways without kill.
        let conn4 = sample_connection(
            Some("suspicious-app"),
            Some(8888),
            None,
            "198.51.100.66",
            4444,
            RiskLevel::Danger,
            true,
        );
        let inspector4 = MockInspector {
            traffic: make_traffic(vec![conn4], 1_700_000_004_000),
            inventory: make_inventory(4_000, 1_700_000_004_000),
        };
        let snap4 = controller.scan_and_evaluate_prompts(&inspector4);
        assert_eq!(snap4.pending_prompts.len(), 1);
        let res4 = controller
            .resolve_prompt(&snap4.pending_prompts[0].id, PromptDecision::BlockAlways)
            .expect("block always");
        assert!(!res4.process_killed);
        assert_eq!(*killed.lock().expect("lock killed"), vec![7777]);
    }

    #[test]
    fn detects_exfiltration_upload_spike_across_scans() {
        let mut controller = FirewallController::new_in_memory();
        controller.set_settings(false, 1024); // 1 MB/s threshold

        let conn = sample_connection(
            Some("exfil-bin"),
            Some(4321),
            None,
            "203.0.113.55",
            8443,
            RiskLevel::Suspicious,
            false,
        );

        // Baseline sample at t = 1000ms, tx = 1_000_000 bytes
        let snap_a = controller.evaluate_collected_snapshots(
            &make_traffic(vec![conn.clone()], 1_700_000_001_000),
            &make_inventory(1_000_000, 1_700_000_001_000),
        );
        assert!(snap_a.pending_prompts.is_empty());

        // 1 second later, +4 MiB uploaded (~4096 KB/s >= 1024 KB/s threshold)
        let snap_b = controller.evaluate_collected_snapshots(
            &make_traffic(vec![conn], 1_700_000_002_000),
            &make_inventory(1_000_000 + 4 * 1024 * 1024, 1_700_000_002_000),
        );
        assert_eq!(snap_b.pending_prompts.len(), 1);
        assert_eq!(
            snap_b.pending_prompts[0].trigger,
            PromptTrigger::ExfiltrationSpike
        );
        assert_eq!(snap_b.pending_prompts[0].estimated_upload_kbps, Some(4096));
        assert!(
            snap_b
                .recent_events
                .iter()
                .any(|e| e.kind == SecurityEventKind::ExfiltrationDetected)
        );
    }

    #[test]
    fn refuses_to_terminate_self_or_system_pids() {
        let backend = SystemFirewallBackend;
        assert!(backend.terminate_process(0).is_err());
        assert!(backend.terminate_process(1).is_err());
        assert!(backend.terminate_process(std::process::id()).is_err());

        let mut controller = FirewallController::new_in_memory();
        assert!(
            controller
                .terminate_flagged_process(std::process::id(), Some("neteye".to_string()))
                .is_err()
        );
    }

    #[test]
    fn parses_isolated_cgroup_v2_scopes_and_rejects_shared_sessions() {
        let valid = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\n";
        let (level, path) = parse_proc_cgroup_v2_path(valid).expect("parse app cgroup");
        assert_eq!(level, 5);
        assert_eq!(
            path,
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope"
        );

        assert!(parse_proc_cgroup_v2_path("0::/\n").is_none());
        assert!(parse_proc_cgroup_v2_path("0::/init.scope\n").is_none());
        assert!(
            parse_proc_cgroup_v2_path("0::/user.slice/user-1000.slice/session-2.scope\n").is_none()
        );
        // Reject injection characters
        assert!(
            parse_proc_cgroup_v2_path("0::/user.slice/app.slice/app-foo\";drop\n").is_none()
        );
    }

    #[test]
    fn emits_real_cgroup_v2_and_domain_ip_kernel_nftables_rules() {
        let rules = vec![
            ManagedFirewallRule {
                id: "r-app".to_string(),
                target_type: RuleTargetType::App,
                target_value: "firefox".to_string(),
                action: RuleAction::Block,
                enabled: true,
                note: None,
                created_at_unix_ms: 1,
            },
            ManagedFirewallRule {
                id: "r-dom".to_string(),
                target_type: RuleTargetType::Domain,
                target_value: "tracker.example.com".to_string(),
                action: RuleAction::Block,
                enabled: true,
                note: None,
                created_at_unix_ms: 2,
            },
        ];

        let mut ctx = KernelRuleContext::default();
        ctx.app_cgroups.insert(
            "firefox".to_string(),
            vec![(
                5,
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope"
                    .to_string(),
            )],
        );
        ctx.domain_ips.insert(
            "tracker.example.com".to_string(),
            vec!["198.51.100.44".parse().unwrap()],
        );

        let (script, details) = generate_nftables_script_with_context(&rules, false, &ctx);
        assert!(script.contains(
            "socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\" drop"
        ));
        assert!(script.contains("ip daddr 198.51.100.44 drop"));
        assert!(script.contains("ip saddr 198.51.100.44 drop"));
        assert_eq!(details.len(), 2);
        assert_eq!(details[0].mechanism, "nftables_cgroup_v2");
        assert_eq!(details[1].mechanism, "dns_and_ip_kernel");
    }
}
