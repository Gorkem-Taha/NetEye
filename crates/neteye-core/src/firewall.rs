use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::inventory::DeepNetworkInventory;
use crate::models::RiskLevel;
use crate::rules::{FirewallRule, RuleAction, RuleEngine, RuleTarget};
use crate::threat_intel::is_local_or_private_ip;
use crate::traffic::{LiveTrafficSnapshot, TrafficDirection, TransportProtocol};

/// Default upload rate threshold (in KB/s) used to flag potential data exfiltration spikes.
pub const DEFAULT_EXFILTRATION_THRESHOLD_KBPS: u64 = 2048;

/// Maximum number of recent security audit events retained in persisted policy state.
pub const MAX_RECENT_EVENTS: usize = 100;

/// Maximum number of unresolved interactive prompts retained in the active queue.
pub const MAX_PENDING_PROMPTS: usize = 25;

/// Target category for a managed firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleTargetType {
    App,
    Domain,
    Ip,
    Port,
}

impl RuleTargetType {
    /// Returns the lowercase string identifier for this target type.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Port => "port",
        }
    }
}

/// Persisted user-managed firewall rule with metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedFirewallRule {
    pub id: String,
    pub target_type: RuleTargetType,
    pub target_value: String,
    pub action: RuleAction,
    pub enabled: bool,
    pub note: Option<String>,
    pub created_at_unix_ms: u64,
}

/// Trusted executable SHA-256 fingerprint recorded when a user permanently approves an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessIntegrityRecord {
    pub process_name: String,
    pub executable_path: String,
    pub trusted_sha256: String,
    pub approved_at_unix_ms: u64,
}

/// Reason category that triggered an interactive firewall or security alert prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptTrigger {
    NewOutbound,
    InboundConnection,
    ThreatMatch,
    ExfiltrationSpike,
    BinaryHashChanged,
    ArpSpoof,
    InsecureWifi,
}

impl PromptTrigger {
    /// Returns the snake_case label for this trigger.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewOutbound => "new_outbound",
            Self::InboundConnection => "inbound_connection",
            Self::ThreatMatch => "threat_match",
            Self::ExfiltrationSpike => "exfiltration_spike",
            Self::BinaryHashChanged => "binary_hash_changed",
            Self::ArpSpoof => "arp_spoof",
            Self::InsecureWifi => "insecure_wifi",
        }
    }

    fn urgency_rank(self) -> u8 {
        match self {
            Self::BinaryHashChanged => 0,
            Self::ArpSpoof => 1,
            Self::ExfiltrationSpike => 2,
            Self::ThreatMatch => 3,
            Self::InsecureWifi => 4,
            Self::InboundConnection => 5,
            Self::NewOutbound => 6,
        }
    }
}

/// Pending interactive firewall or security alert awaiting user decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPrompt {
    pub id: String,
    pub trigger: PromptTrigger,
    pub risk_level: RiskLevel,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub process_path: Option<String>,
    pub process_sha256: Option<String>,
    pub expected_sha256: Option<String>,
    pub remote_address: String,
    pub remote_port: u16,
    pub remote_host: Option<String>,
    pub direction: TrafficDirection,
    pub protocol: TransportProtocol,
    pub estimated_upload_kbps: Option<u64>,
    pub reasons: Vec<String>,
    pub created_at_unix_ms: u64,
}

impl PendingPrompt {
    /// Returns the deterministic deduplication key for this prompt.
    pub fn dedup_key(&self) -> String {
        prompt_dedup_key(
            self.trigger,
            self.process_name.as_deref(),
            &self.remote_address,
            self.remote_port,
        )
    }
}

/// Decision chosen by the user for a pending interactive security prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDecision {
    AllowOnce,
    AllowAlways,
    BlockAlways,
    BlockAndKill,
}

/// Category of an auditable security or firewall state change event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    RuleAdded,
    RuleRemoved,
    RuleToggled,
    PromptAllowedOnce,
    PromptAllowedAlways,
    PromptBlocked,
    ProcessTerminated,
    KillSwitchEnabled,
    KillSwitchDisabled,
    HashMismatchDetected,
    ExfiltrationDetected,
    ArpSpoofAlert,
    InsecureWifiAlert,
}

/// Timestamped security audit entry surfaced to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEvent {
    pub id: String,
    pub kind: SecurityEventKind,
    pub severity: RiskLevel,
    pub summary: String,
    pub detail: Option<String>,
    pub timestamp_unix_ms: u64,
}

/// Kernel firewall enforcement mode reported by the platform backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallEnforcementMode {
    Enforced,
    DryRun,
    Unsupported,
}

/// Host capabilities and privilege posture for the active firewall backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallCapabilities {
    pub backend_name: String,
    pub has_privilege: bool,
    pub backend_tool_available: bool,
    pub enforcement_mode: FirewallEnforcementMode,
    pub elevation_hint: String,
}

/// Describes how a specific managed firewall rule is enforced at the OS/kernel level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleEnforcementDetail {
    pub rule_id: String,
    pub mechanism: String,
    pub resolved_targets: Vec<String>,
}

/// Complete firewall state snapshot returned to the UI and daemon CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStateSnapshot {
    pub kill_switch_active: bool,
    pub interactive_mode_enabled: bool,
    pub exfiltration_threshold_kbps: u64,
    pub rules: Vec<ManagedFirewallRule>,
    #[serde(default)]
    pub enforcement_details: Vec<RuleEnforcementDetail>,
    pub trusted_processes: Vec<ProcessIntegrityRecord>,
    pub pending_prompts: Vec<PendingPrompt>,
    pub recent_events: Vec<SecurityEvent>,
    pub capabilities: FirewallCapabilities,
    pub nftables_preview: String,
    pub last_synced_at_unix_ms: Option<u64>,
}

/// Result returned by quick firewall mutations (rule changes, kill-switch, prompt actions, kill).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickActionResult {
    pub success: bool,
    pub message: String,
    pub enforcement_mode: FirewallEnforcementMode,
    pub process_killed: bool,
    pub state: FirewallStateSnapshot,
}

/// Persisted firewall policy state managed across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyState {
    pub kill_switch_active: bool,
    pub interactive_mode_enabled: bool,
    pub exfiltration_threshold_kbps: u64,
    pub rules: Vec<ManagedFirewallRule>,
    pub trusted_processes: Vec<ProcessIntegrityRecord>,
    pub recent_events: Vec<SecurityEvent>,
}

impl Default for FirewallPolicyState {
    fn default() -> Self {
        Self {
            kill_switch_active: false,
            interactive_mode_enabled: true,
            exfiltration_threshold_kbps: DEFAULT_EXFILTRATION_THRESHOLD_KBPS,
            rules: Vec::new(),
            trusted_processes: Vec::new(),
            recent_events: Vec::new(),
        }
    }
}

impl FirewallPolicyState {
    /// Converts all enabled managed rules into a [`RuleEngine`] for fast evaluation.
    pub fn to_rule_engine(&self) -> RuleEngine {
        let rules = self
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .filter_map(|rule| {
                let target = match rule.target_type {
                    RuleTargetType::App => RuleTarget::App(rule.target_value.clone()),
                    RuleTargetType::Domain => RuleTarget::Domain(rule.target_value.clone()),
                    RuleTargetType::Ip => RuleTarget::Ip(rule.target_value.clone()),
                    RuleTargetType::Port => {
                        let port = rule.target_value.trim().parse::<u16>().ok()?;
                        if port == 0 {
                            return None;
                        }
                        RuleTarget::Port(port)
                    }
                };

                Some(FirewallRule {
                    id: rule.id.clone(),
                    target,
                    action: rule.action,
                    enabled: rule.enabled,
                    note: rule.note.clone(),
                })
            })
            .collect();

        RuleEngine::new(rules)
    }

    /// Checks whether `process_name` was previously trusted with a different SHA-256 fingerprint.
    ///
    /// Returns `Some(record)` only when a trusted record exists for `process_name` AND its
    /// recorded SHA-256 differs from `current_sha256` (indicating binary replacement/tampering).
    pub fn check_process_integrity(
        &self,
        process_name: &str,
        current_sha256: &str,
    ) -> Option<&ProcessIntegrityRecord> {
        let normalized_name = process_name.trim();
        let normalized_hash = current_sha256.trim();
        if normalized_name.is_empty() || normalized_hash.is_empty() {
            return None;
        }

        self.trusted_processes.iter().find(|record| {
            record.process_name.eq_ignore_ascii_case(normalized_name)
                && !record.trusted_sha256.eq_ignore_ascii_case(normalized_hash)
        })
    }

    /// Inserts or updates a trusted process integrity record by case-insensitive process name.
    pub fn upsert_trusted_process(&mut self, record: ProcessIntegrityRecord) {
        if let Some(existing) = self
            .trusted_processes
            .iter_mut()
            .find(|item| item.process_name.eq_ignore_ascii_case(&record.process_name))
        {
            *existing = record;
        } else {
            self.trusted_processes.push(record);
        }
    }

    /// Removes any trusted process record matching `process_name` (case-insensitive).
    pub fn remove_trusted_process(&mut self, process_name: &str) -> bool {
        let before = self.trusted_processes.len();
        self.trusted_processes
            .retain(|item| !item.process_name.eq_ignore_ascii_case(process_name.trim()));
        self.trusted_processes.len() != before
    }

    /// Prepends a security event and caps the audit log to [`MAX_RECENT_EVENTS`].
    pub fn record_event(&mut self, event: SecurityEvent) {
        self.recent_events.insert(0, event);
        self.recent_events.truncate(MAX_RECENT_EVENTS);
    }
}

/// Computes a stable deterministic deduplication key for a security prompt.
pub fn prompt_dedup_key(
    trigger: PromptTrigger,
    process_name: Option<&str>,
    remote_address: &str,
    remote_port: u16,
) -> String {
    let proc_key = process_name
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "unknown".to_string());
    let remote_key = remote_address.trim().to_ascii_lowercase();
    format!("{}:{proc_key}:{remote_key}:{remote_port}", trigger.as_str())
}

/// Validates and normalizes a user-supplied firewall rule target value.
pub fn validate_rule_target(
    target_type: RuleTargetType,
    target_value: &str,
) -> Result<String, String> {
    let trimmed = target_value.trim();
    if trimmed.is_empty() {
        return Err("Rule target value cannot be empty.".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Rule target value cannot contain control characters.".to_string());
    }

    match target_type {
        RuleTargetType::Ip => validate_ip_or_cidr(trimmed),
        RuleTargetType::Port => {
            let port = trimmed
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{trimmed}': expected an integer in 1..=65535."))?;
            if port == 0 {
                return Err("Port 0 is not allowed; expected a port in 1..=65535.".to_string());
            }
            Ok(port.to_string())
        }
        RuleTargetType::Domain => validate_domain(trimmed),
        RuleTargetType::App => {
            if trimmed.len() > 128 {
                return Err("Application name is too long (max 128 characters).".to_string());
            }
            let normalized = trimmed
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase();
            if normalized.is_empty() {
                return Err("Application name cannot be empty.".to_string());
            }
            Ok(normalized)
        }
    }
}

fn validate_ip_or_cidr(value: &str) -> Result<String, String> {
    if let Some((addr_part, prefix_part)) = value.split_once('/') {
        let addr = addr_part
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("Invalid IP address in CIDR '{value}'."))?;
        let prefix = prefix_part
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("Invalid CIDR prefix length in '{value}'."))?;

        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!(
                "CIDR prefix '/{prefix}' exceeds maximum '/{max_prefix}' for '{addr}'."
            ));
        }

        Ok(format!("{addr}/{prefix}"))
    } else {
        let addr = value
            .parse::<IpAddr>()
            .map_err(|_| format!("Invalid IP address '{value}'."))?;
        Ok(addr.to_string())
    }
}

fn validate_domain(value: &str) -> Result<String, String> {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err("Invalid domain name length.".to_string());
    }

    let (wildcard, host) = match normalized.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, normalized.as_str()),
    };

    if host.is_empty() || host.contains('*') || host.contains(char::is_whitespace) {
        return Err(format!("Invalid domain syntax '{value}'."));
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(format!("Invalid domain label in '{value}'."));
    }

    if wildcard {
        Ok(format!("*.{host}"))
    } else {
        Ok(host.to_string())
    }
}

/// Evaluates live traffic, deep network inventory, and upload rate against policy state to
/// produce a deduplicated, severity-sorted queue of pending interactive prompts.
pub fn evaluate_snapshot_for_prompts(
    snapshot: &LiveTrafficSnapshot,
    inventory: &DeepNetworkInventory,
    observed_upload_kbps: Option<u64>,
    policy: &FirewallPolicyState,
    allowed_once_keys: &HashSet<String>,
) -> Vec<PendingPrompt> {
    let engine = policy.to_rule_engine();
    let timestamp = snapshot
        .collected_at_unix_ms
        .max(inventory.collected_at_unix_ms);
    let mut deduped: HashMap<String, PendingPrompt> = HashMap::new();

    // 1. ARP spoofing alert from deep inventory.
    if inventory.arp_spoof_suspected {
        let flagged: Vec<_> = inventory
            .arp_neighbors
            .iter()
            .filter(|neighbor| neighbor.duplicate_mac_warning)
            .collect();

        let remote_address = flagged
            .iter()
            .find(|neighbor| neighbor.is_gateway)
            .or_else(|| flagged.first())
            .map(|neighbor| neighbor.ip_address.clone())
            .unwrap_or_else(|| "local-lan".to_string());

        let mut reasons = vec!["arp_spoof_suspected".to_string()];
        if let Some(first) = flagged.first() {
            reasons.push(format!(
                "Duplicate MAC {} observed across multiple LAN hosts",
                first.mac_address
            ));
        }

        let key = prompt_dedup_key(PromptTrigger::ArpSpoof, None, &remote_address, 0);
        if !allowed_once_keys.contains(&key) {
            insert_prompt(
                &mut deduped,
                key.clone(),
                PendingPrompt {
                    id: format!("prompt:{key}"),
                    trigger: PromptTrigger::ArpSpoof,
                    risk_level: RiskLevel::Danger,
                    process_name: None,
                    pid: None,
                    process_path: None,
                    process_sha256: None,
                    expected_sha256: None,
                    remote_address,
                    remote_port: 0,
                    remote_host: None,
                    direction: TrafficDirection::Inbound,
                    protocol: TransportProtocol::Tcp,
                    estimated_upload_kbps: None,
                    reasons,
                    created_at_unix_ms: timestamp,
                },
            );
        }
    }

    // 2. Insecure Wi-Fi posture alert.
    if let Some(wifi) = &inventory.wifi
        && wifi.security_risk == RiskLevel::Danger
    {
        let remote_address = wifi
            .bssid
            .clone()
            .or_else(|| wifi.ssid.clone())
            .unwrap_or_else(|| wifi.interface.clone());
        let key = prompt_dedup_key(PromptTrigger::InsecureWifi, None, &remote_address, 0);
        if !allowed_once_keys.contains(&key) {
            insert_prompt(
                &mut deduped,
                key.clone(),
                PendingPrompt {
                    id: format!("prompt:{key}"),
                    trigger: PromptTrigger::InsecureWifi,
                    risk_level: RiskLevel::Danger,
                    process_name: None,
                    pid: None,
                    process_path: None,
                    process_sha256: None,
                    expected_sha256: None,
                    remote_address,
                    remote_port: 0,
                    remote_host: wifi.ssid.clone(),
                    direction: TrafficDirection::Outbound,
                    protocol: TransportProtocol::Udp,
                    estimated_upload_kbps: None,
                    reasons: vec![
                        "insecure_wifi_security".to_string(),
                        format!(
                            "Wi-Fi interface {} uses insecure security mode: {}",
                            wifi.interface, wifi.security
                        ),
                    ],
                    created_at_unix_ms: timestamp,
                },
            );
        }
    }

    // 3. Per-connection integrity and rule evaluation.
    let exfiltration_spike = observed_upload_kbps.filter(|&kbps| {
        policy.exfiltration_threshold_kbps > 0 && kbps >= policy.exfiltration_threshold_kbps
    });

    for conn in &snapshot.connections {
        // Check binary hash integrity first — tampered binaries override any existing Allow rule.
        if let (Some(proc_name), Some(current_sha)) = (
            conn.process_name.as_deref(),
            conn.process_sha256.as_deref(),
        ) && let Some(trusted) = policy.check_process_integrity(proc_name, current_sha)
        {
            let key = prompt_dedup_key(
                PromptTrigger::BinaryHashChanged,
                Some(proc_name),
                &conn.remote_address,
                conn.remote_port,
            );
            if !allowed_once_keys.contains(&key) {
                let mut reasons = vec![
                    "binary_hash_mismatch".to_string(),
                    format!(
                        "Executable SHA-256 changed for trusted application '{proc_name}'"
                    ),
                ];
                reasons.extend(conn.risk_reasons.iter().cloned());

                insert_prompt(
                    &mut deduped,
                    key.clone(),
                    PendingPrompt {
                        id: format!("prompt:{key}"),
                        trigger: PromptTrigger::BinaryHashChanged,
                        risk_level: RiskLevel::Danger,
                        process_name: conn.process_name.clone(),
                        pid: conn.pid,
                        process_path: conn.process_path.clone(),
                        process_sha256: conn.process_sha256.clone(),
                        expected_sha256: Some(trusted.trusted_sha256.clone()),
                        remote_address: conn.remote_address.clone(),
                        remote_port: conn.remote_port,
                        remote_host: conn.remote_host.clone(),
                        direction: conn.direction,
                        protocol: conn.protocol,
                        estimated_upload_kbps: exfiltration_spike,
                        reasons,
                        created_at_unix_ms: timestamp,
                    },
                );
            }
            continue;
        }

        let decision = engine.evaluate(
            conn.process_name.as_deref(),
            conn.remote_host.as_deref(),
            Some(conn.remote_address.as_str()),
            Some(conn.remote_port),
        );

        if matches!(decision, RuleAction::Allow | RuleAction::Block) {
            continue;
        }

        // 4. Data exfiltration spike check on unapproved external outbound connections.
        if let Some(upload_kbps) = exfiltration_spike
            && conn.direction == TrafficDirection::Outbound
            && !is_local_or_private_ip(&conn.remote_address)
        {
            let key = prompt_dedup_key(
                PromptTrigger::ExfiltrationSpike,
                conn.process_name.as_deref(),
                &conn.remote_address,
                conn.remote_port,
            );
            if !allowed_once_keys.contains(&key) {
                let mut reasons = vec![
                    "exfiltration_upload_spike".to_string(),
                    format!(
                        "Observed upload rate {upload_kbps} KB/s exceeds threshold {} KB/s",
                        policy.exfiltration_threshold_kbps
                    ),
                ];
                reasons.extend(conn.risk_reasons.iter().cloned());

                insert_prompt(
                    &mut deduped,
                    key.clone(),
                    PendingPrompt {
                        id: format!("prompt:{key}"),
                        trigger: PromptTrigger::ExfiltrationSpike,
                        risk_level: RiskLevel::Danger,
                        process_name: conn.process_name.clone(),
                        pid: conn.pid,
                        process_path: conn.process_path.clone(),
                        process_sha256: conn.process_sha256.clone(),
                        expected_sha256: None,
                        remote_address: conn.remote_address.clone(),
                        remote_port: conn.remote_port,
                        remote_host: conn.remote_host.clone(),
                        direction: conn.direction,
                        protocol: conn.protocol,
                        estimated_upload_kbps: Some(upload_kbps),
                        reasons,
                        created_at_unix_ms: timestamp,
                    },
                );
            }
        }

        let trigger = if conn.risk_level == RiskLevel::Danger {
            if conn.direction == TrafficDirection::Inbound {
                Some(PromptTrigger::InboundConnection)
            } else {
                Some(PromptTrigger::ThreatMatch)
            }
        } else if policy.interactive_mode_enabled && conn.prompt_recommended {
            if conn.direction == TrafficDirection::Inbound {
                Some(PromptTrigger::InboundConnection)
            } else {
                Some(PromptTrigger::NewOutbound)
            }
        } else {
            None
        };

        let Some(trigger) = trigger else {
            continue;
        };

        let key = prompt_dedup_key(
            trigger,
            conn.process_name.as_deref(),
            &conn.remote_address,
            conn.remote_port,
        );
        if allowed_once_keys.contains(&key) {
            continue;
        }

        insert_prompt(
            &mut deduped,
            key.clone(),
            PendingPrompt {
                id: format!("prompt:{key}"),
                trigger,
                risk_level: conn.risk_level,
                process_name: conn.process_name.clone(),
                pid: conn.pid,
                process_path: conn.process_path.clone(),
                process_sha256: conn.process_sha256.clone(),
                expected_sha256: None,
                remote_address: conn.remote_address.clone(),
                remote_port: conn.remote_port,
                remote_host: conn.remote_host.clone(),
                direction: conn.direction,
                protocol: conn.protocol,
                estimated_upload_kbps: None,
                reasons: conn.risk_reasons.clone(),
                created_at_unix_ms: timestamp,
            },
        );
    }

    let mut prompts: Vec<PendingPrompt> = deduped.into_values().collect();
    prompts.sort_by(|a, b| {
        risk_rank(a.risk_level)
            .cmp(&risk_rank(b.risk_level))
            .then_with(|| a.trigger.urgency_rank().cmp(&b.trigger.urgency_rank()))
            .then_with(|| a.id.cmp(&b.id))
    });
    prompts.truncate(MAX_PENDING_PROMPTS);
    prompts
}

fn insert_prompt(
    deduped: &mut HashMap<String, PendingPrompt>,
    key: String,
    candidate: PendingPrompt,
) {
    match deduped.get(&key) {
        Some(existing) if risk_rank(existing.risk_level) <= risk_rank(candidate.risk_level) => {}
        _ => {
            deduped.insert(key, candidate);
        }
    }
}

fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Danger => 0,
        RiskLevel::Suspicious => 1,
        RiskLevel::Safe => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{ArpNeighbor, WifiDetails};
    use crate::traffic::{LiveConnection, TrafficRiskSummary};
    use serde_json::Value;

    fn empty_inventory() -> DeepNetworkInventory {
        DeepNetworkInventory {
            interfaces: vec![],
            routes: vec![],
            arp_neighbors: vec![],
            wifi: None,
            arp_spoof_suspected: false,
            collected_at_unix_ms: 1_700_000_000_000,
        }
    }

    fn make_connection(
        proc_name: Option<&str>,
        sha: Option<&str>,
        remote_ip: &str,
        remote_port: u16,
        direction: TrafficDirection,
        risk_level: RiskLevel,
        prompt_recommended: bool,
    ) -> LiveConnection {
        LiveConnection {
            id: format!("tcp-10.0.0.5:50000-{remote_ip}:{remote_port}-1"),
            protocol: TransportProtocol::Tcp,
            direction,
            state: "ESTABLISHED".to_string(),
            local_address: "10.0.0.5".to_string(),
            local_port: 50000,
            remote_address: remote_ip.to_string(),
            remote_port,
            remote_host: None,
            remote_org: None,
            remote_category: None,
            domain_source: None,
            pid: Some(4242),
            process_name: proc_name.map(str::to_string),
            process_path: proc_name.map(|name| format!("/usr/bin/{name}")),
            process_sha256: sha.map(str::to_string),
            is_encrypted_port: remote_port == 443,
            risk_level,
            risk_reasons: vec!["unverified_outbound".to_string()],
            threat_category: None,
            prompt_recommended,
        }
    }

    fn snapshot_with_connections(connections: Vec<LiveConnection>) -> LiveTrafficSnapshot {
        LiveTrafficSnapshot {
            summary: TrafficRiskSummary {
                total_connections: connections.len(),
                outbound_count: connections
                    .iter()
                    .filter(|c| c.direction == TrafficDirection::Outbound)
                    .count(),
                inbound_count: connections
                    .iter()
                    .filter(|c| c.direction == TrafficDirection::Inbound)
                    .count(),
                listening_count: 0,
                safe_count: connections
                    .iter()
                    .filter(|c| c.risk_level == RiskLevel::Safe)
                    .count(),
                suspicious_count: connections
                    .iter()
                    .filter(|c| c.risk_level == RiskLevel::Suspicious)
                    .count(),
                danger_count: connections
                    .iter()
                    .filter(|c| c.risk_level == RiskLevel::Danger)
                    .count(),
            },
            connections,
            listening_ports: vec![],
            threat_db_entries: 23,
            collected_at_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn serializes_phase2_contract_with_exact_camel_case_and_enum_strings() {
        let state = FirewallStateSnapshot {
            kill_switch_active: false,
            interactive_mode_enabled: true,
            exfiltration_threshold_kbps: 2048,
            rules: vec![ManagedFirewallRule {
                id: "rule-1".to_string(),
                target_type: RuleTargetType::Ip,
                target_value: "198.51.100.66".to_string(),
                action: RuleAction::Block,
                enabled: true,
                note: Some("C2 host".to_string()),
                created_at_unix_ms: 1_700_000_000_000,
            }],
            enforcement_details: vec![],
            trusted_processes: vec![ProcessIntegrityRecord {
                process_name: "firefox".to_string(),
                executable_path: "/usr/bin/firefox".to_string(),
                trusted_sha256: "deadbeef".to_string(),
                approved_at_unix_ms: 1_700_000_000_001,
            }],
            pending_prompts: vec![PendingPrompt {
                id: "prompt-1".to_string(),
                trigger: PromptTrigger::BinaryHashChanged,
                risk_level: RiskLevel::Danger,
                process_name: Some("curl".to_string()),
                pid: Some(999),
                process_path: Some("/usr/bin/curl".to_string()),
                process_sha256: Some("new_hash".to_string()),
                expected_sha256: Some("old_hash".to_string()),
                remote_address: "203.0.113.10".to_string(),
                remote_port: 4444,
                remote_host: Some("bad.example".to_string()),
                direction: TrafficDirection::Outbound,
                protocol: TransportProtocol::Tcp,
                estimated_upload_kbps: Some(4096),
                reasons: vec!["binary_hash_mismatch".to_string()],
                created_at_unix_ms: 1_700_000_000_002,
            }],
            recent_events: vec![SecurityEvent {
                id: "evt-1".to_string(),
                kind: SecurityEventKind::HashMismatchDetected,
                severity: RiskLevel::Danger,
                summary: "Binary hash mismatch".to_string(),
                detail: Some("curl".to_string()),
                timestamp_unix_ms: 1_700_000_000_003,
            }],
            capabilities: FirewallCapabilities {
                backend_name: "linux-nftables".to_string(),
                has_privilege: false,
                backend_tool_available: true,
                enforcement_mode: FirewallEnforcementMode::DryRun,
                elevation_hint: "Run with root".to_string(),
            },
            nftables_preview: "add table inet neteye".to_string(),
            last_synced_at_unix_ms: Some(1_700_000_000_004),
        };

        let result = QuickActionResult {
            success: true,
            message: "ok".to_string(),
            enforcement_mode: FirewallEnforcementMode::DryRun,
            process_killed: false,
            state: state.clone(),
        };

        let val = serde_json::to_value(&result).expect("serialize QuickActionResult");
        assert_eq!(val["enforcementMode"], "dry_run");
        assert_eq!(val["processKilled"], false);
        assert_eq!(val["state"]["killSwitchActive"], false);
        assert_eq!(val["state"]["interactiveModeEnabled"], true);
        assert_eq!(val["state"]["exfiltrationThresholdKbps"], 2048);
        assert_eq!(val["state"]["rules"][0]["targetType"], "ip");
        assert_eq!(val["state"]["rules"][0]["targetValue"], "198.51.100.66");
        assert_eq!(val["state"]["rules"][0]["action"], "block");
        assert_eq!(val["state"]["rules"][0]["createdAtUnixMs"], 1_700_000_000_000_u64);
        assert_eq!(
            val["state"]["trustedProcesses"][0]["trustedSha256"],
            "deadbeef"
        );
        assert_eq!(
            val["state"]["pendingPrompts"][0]["trigger"],
            "binary_hash_changed"
        );
        assert_eq!(
            val["state"]["pendingPrompts"][0]["expectedSha256"],
            "old_hash"
        );
        assert_eq!(
            val["state"]["pendingPrompts"][0]["estimatedUploadKbps"],
            4096
        );
        assert_eq!(
            val["state"]["recentEvents"][0]["kind"],
            "hash_mismatch_detected"
        );
        assert_eq!(
            val["state"]["capabilities"]["backendToolAvailable"],
            true
        );
        assert_eq!(val["state"]["capabilities"]["enforcementMode"], "dry_run");
        assert_eq!(val["state"]["nftablesPreview"], "add table inet neteye");
        assert_eq!(val["state"]["lastSyncedAtUnixMs"], 1_700_000_000_004_u64);

        // Verify all enum variants match exact strings.
        assert_eq!(
            serde_json::to_value(RuleTargetType::App).unwrap(),
            Value::String("app".to_string())
        );
        assert_eq!(
            serde_json::to_value(RuleTargetType::Domain).unwrap(),
            Value::String("domain".to_string())
        );
        assert_eq!(
            serde_json::to_value(RuleTargetType::Port).unwrap(),
            Value::String("port".to_string())
        );

        assert_eq!(
            serde_json::to_value(PromptTrigger::NewOutbound).unwrap(),
            Value::String("new_outbound".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptTrigger::InboundConnection).unwrap(),
            Value::String("inbound_connection".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptTrigger::ThreatMatch).unwrap(),
            Value::String("threat_match".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptTrigger::ExfiltrationSpike).unwrap(),
            Value::String("exfiltration_spike".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptTrigger::ArpSpoof).unwrap(),
            Value::String("arp_spoof".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptTrigger::InsecureWifi).unwrap(),
            Value::String("insecure_wifi".to_string())
        );

        assert_eq!(
            serde_json::to_value(PromptDecision::AllowOnce).unwrap(),
            Value::String("allow_once".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptDecision::AllowAlways).unwrap(),
            Value::String("allow_always".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptDecision::BlockAlways).unwrap(),
            Value::String("block_always".to_string())
        );
        assert_eq!(
            serde_json::to_value(PromptDecision::BlockAndKill).unwrap(),
            Value::String("block_and_kill".to_string())
        );

        assert_eq!(
            serde_json::to_value(SecurityEventKind::RuleAdded).unwrap(),
            Value::String("rule_added".to_string())
        );
        assert_eq!(
            serde_json::to_value(SecurityEventKind::KillSwitchEnabled).unwrap(),
            Value::String("kill_switch_enabled".to_string())
        );
        assert_eq!(
            serde_json::to_value(SecurityEventKind::KillSwitchDisabled).unwrap(),
            Value::String("kill_switch_disabled".to_string())
        );
        assert_eq!(
            serde_json::to_value(SecurityEventKind::ExfiltrationDetected).unwrap(),
            Value::String("exfiltration_detected".to_string())
        );
        assert_eq!(
            serde_json::to_value(SecurityEventKind::ArpSpoofAlert).unwrap(),
            Value::String("arp_spoof_alert".to_string())
        );
        assert_eq!(
            serde_json::to_value(SecurityEventKind::InsecureWifiAlert).unwrap(),
            Value::String("insecure_wifi_alert".to_string())
        );

        assert_eq!(
            serde_json::to_value(FirewallEnforcementMode::Enforced).unwrap(),
            Value::String("enforced".to_string())
        );
        assert_eq!(
            serde_json::to_value(FirewallEnforcementMode::Unsupported).unwrap(),
            Value::String("unsupported".to_string())
        );

        let round_trip: QuickActionResult =
            serde_json::from_value(val).expect("deserialize QuickActionResult");
        assert_eq!(round_trip, result);
    }

    #[test]
    fn validates_and_normalizes_rule_targets() {
        assert_eq!(
            validate_rule_target(RuleTargetType::Ip, " 198.51.100.10 ").unwrap(),
            "198.51.100.10"
        );
        assert_eq!(
            validate_rule_target(RuleTargetType::Ip, "198.51.100.0/24").unwrap(),
            "198.51.100.0/24"
        );
        assert_eq!(
            validate_rule_target(RuleTargetType::Ip, "2001:db8::/32").unwrap(),
            "2001:db8::/32"
        );
        assert!(validate_rule_target(RuleTargetType::Ip, "198.51.100.0/33").is_err());
        assert!(validate_rule_target(RuleTargetType::Ip, "1.1.1.1; drop").is_err());

        assert_eq!(
            validate_rule_target(RuleTargetType::Port, " 443 ").unwrap(),
            "443"
        );
        assert!(validate_rule_target(RuleTargetType::Port, "0").is_err());
        assert!(validate_rule_target(RuleTargetType::Port, "70000").is_err());

        assert_eq!(
            validate_rule_target(RuleTargetType::Domain, " *.Tracker.Example. ").unwrap(),
            "*.tracker.example"
        );
        assert!(validate_rule_target(RuleTargetType::Domain, "bad domain.com").is_err());
        assert!(validate_rule_target(RuleTargetType::Domain, "-bad.com").is_err());

        assert_eq!(
            validate_rule_target(RuleTargetType::App, "  FireFox  ").unwrap(),
            "firefox"
        );
        assert!(validate_rule_target(RuleTargetType::App, "   ").is_err());
        assert!(validate_rule_target(RuleTargetType::App, "app\nDROP").is_err());
    }

    #[test]
    fn detects_binary_hash_mismatch_even_when_app_is_allowed() {
        let mut policy = FirewallPolicyState::default();
        policy.rules.push(ManagedFirewallRule {
            id: "allow-curl".to_string(),
            target_type: RuleTargetType::App,
            target_value: "curl".to_string(),
            action: RuleAction::Allow,
            enabled: true,
            note: None,
            created_at_unix_ms: 100,
        });
        policy.upsert_trusted_process(ProcessIntegrityRecord {
            process_name: "curl".to_string(),
            executable_path: "/usr/bin/curl".to_string(),
            trusted_sha256: "aaaa1111".to_string(),
            approved_at_unix_ms: 100,
        });

        let snapshot = snapshot_with_connections(vec![make_connection(
            Some("curl"),
            Some("bbbb2222"),
            "93.184.216.34",
            443,
            TrafficDirection::Outbound,
            RiskLevel::Safe,
            false,
        )]);

        let prompts = evaluate_snapshot_for_prompts(
            &snapshot,
            &empty_inventory(),
            None,
            &policy,
            &HashSet::new(),
        );

        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].trigger, PromptTrigger::BinaryHashChanged);
        assert_eq!(prompts[0].risk_level, RiskLevel::Danger);
        assert_eq!(prompts[0].expected_sha256.as_deref(), Some("aaaa1111"));
        assert_eq!(prompts[0].process_sha256.as_deref(), Some("bbbb2222"));
    }

    #[test]
    fn emits_arp_spoof_and_insecure_wifi_prompts() {
        let policy = FirewallPolicyState::default();
        let mut inventory = empty_inventory();
        inventory.arp_spoof_suspected = true;
        inventory.arp_neighbors.push(ArpNeighbor {
            ip_address: "192.168.1.1".to_string(),
            mac_address: "de:ad:be:ef:00:01".to_string(),
            interface: "wlan0".to_string(),
            state: "reachable".to_string(),
            is_gateway: true,
            duplicate_mac_warning: true,
        });
        inventory.wifi = Some(WifiDetails {
            interface: "wlan0".to_string(),
            ssid: Some("AirportFree".to_string()),
            bssid: Some("00:11:22:33:44:55".to_string()),
            frequency_mhz: Some(2412),
            channel: Some(1),
            signal_dbm: Some(-60),
            link_quality_percent: Some(70),
            security: "Open".to_string(),
            security_risk: RiskLevel::Danger,
        });

        let prompts = evaluate_snapshot_for_prompts(
            &snapshot_with_connections(vec![]),
            &inventory,
            None,
            &policy,
            &HashSet::new(),
        );

        assert_eq!(prompts.len(), 2);
        assert_eq!(prompts[0].trigger, PromptTrigger::ArpSpoof);
        assert_eq!(prompts[0].remote_address, "192.168.1.1");
        assert_eq!(prompts[1].trigger, PromptTrigger::InsecureWifi);
        assert_eq!(prompts[1].remote_host.as_deref(), Some("AirportFree"));
    }

    #[test]
    fn emits_exfiltration_spike_for_unapproved_external_outbound_only() {
        let mut policy = FirewallPolicyState {
            exfiltration_threshold_kbps: 1024,
            ..FirewallPolicyState::default()
        };
        policy.rules.push(ManagedFirewallRule {
            id: "allow-backup".to_string(),
            target_type: RuleTargetType::App,
            target_value: "backup".to_string(),
            action: RuleAction::Allow,
            enabled: true,
            note: None,
            created_at_unix_ms: 100,
        });

        let snapshot = snapshot_with_connections(vec![
            make_connection(
                Some("backup"),
                None,
                "93.184.216.34",
                443,
                TrafficDirection::Outbound,
                RiskLevel::Safe,
                false,
            ),
            make_connection(
                Some("lan-sync"),
                None,
                "192.168.1.50",
                8080,
                TrafficDirection::Outbound,
                RiskLevel::Safe,
                false,
            ),
            make_connection(
                Some("unknown-uploader"),
                None,
                "203.0.113.77",
                8443,
                TrafficDirection::Outbound,
                RiskLevel::Suspicious,
                false,
            ),
        ]);

        let prompts = evaluate_snapshot_for_prompts(
            &snapshot,
            &empty_inventory(),
            Some(3072),
            &policy,
            &HashSet::new(),
        );

        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].trigger, PromptTrigger::ExfiltrationSpike);
        assert_eq!(prompts[0].process_name.as_deref(), Some("unknown-uploader"));
        assert_eq!(prompts[0].estimated_upload_kbps, Some(3072));
        assert_eq!(prompts[0].risk_level, RiskLevel::Danger);
    }

    #[test]
    fn deduplicates_identical_prompts_and_respects_rules_and_allow_once() {
        let mut policy = FirewallPolicyState::default();
        let conn_a = make_connection(
            Some("python3"),
            None,
            "198.51.100.20",
            9000,
            TrafficDirection::Outbound,
            RiskLevel::Suspicious,
            true,
        );
        let mut conn_b = conn_a.clone();
        conn_b.local_port = 50001;
        conn_b.id = "tcp-10.0.0.5:50001-198.51.100.20:9000-2".to_string();

        let snapshot = snapshot_with_connections(vec![conn_a, conn_b]);

        // Initial evaluation deduplicates the two sockets into one prompt.
        let prompts = evaluate_snapshot_for_prompts(
            &snapshot,
            &empty_inventory(),
            None,
            &policy,
            &HashSet::new(),
        );
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].trigger, PromptTrigger::NewOutbound);

        // AllowOnce suppresses the prompt.
        let mut allowed_once = HashSet::new();
        allowed_once.insert(prompts[0].dedup_key());
        let after_allow_once = evaluate_snapshot_for_prompts(
            &snapshot,
            &empty_inventory(),
            None,
            &policy,
            &allowed_once,
        );
        assert!(after_allow_once.is_empty());

        // AllowAlways rule suppresses without allow_once.
        policy.rules.push(ManagedFirewallRule {
            id: "r-allow".to_string(),
            target_type: RuleTargetType::App,
            target_value: "python3".to_string(),
            action: RuleAction::Allow,
            enabled: true,
            note: None,
            created_at_unix_ms: 100,
        });
        assert!(
            evaluate_snapshot_for_prompts(
                &snapshot,
                &empty_inventory(),
                None,
                &policy,
                &HashSet::new(),
            )
            .is_empty()
        );

        // BlockAlways rule also suppresses prompting.
        policy.rules[0].action = RuleAction::Block;
        assert!(
            evaluate_snapshot_for_prompts(
                &snapshot,
                &empty_inventory(),
                None,
                &policy,
                &HashSet::new(),
            )
            .is_empty()
        );
    }
}
