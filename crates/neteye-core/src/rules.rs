use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Action taken when a firewall rule matches a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
    Ask,
}

/// Target selector for a firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleTarget {
    App(String),
    Domain(String),
    Ip(String),
    Port(u16),
}

/// User or system firewall rule evaluated by [`RuleEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub id: String,
    pub target: RuleTarget,
    pub action: RuleAction,
    pub enabled: bool,
    pub note: Option<String>,
}

/// In-memory firewall policy evaluator.
///
/// Precedence:
/// 1. Any matching `Block` rule overrides `Allow` and `Ask`.
/// 2. Any matching `Allow` rule overrides `Ask` and the default action.
/// 3. Any matching `Ask` rule resolves to `Ask`.
/// 4. If no enabled rule matches, returns `default_action` (defaults to `RuleAction::Ask`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEngine {
    rules: Vec<FirewallRule>,
    default_action: RuleAction,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl RuleEngine {
    /// Creates a new rule engine with the default fallback action set to [`RuleAction::Ask`].
    pub fn new(rules: Vec<FirewallRule>) -> Self {
        Self {
            rules,
            default_action: RuleAction::Ask,
        }
    }

    /// Creates a new rule engine with an explicit default fallback action.
    pub fn with_default_action(rules: Vec<FirewallRule>, default_action: RuleAction) -> Self {
        Self {
            rules,
            default_action,
        }
    }

    /// Appends a rule to the engine.
    pub fn add_rule(&mut self, rule: FirewallRule) {
        self.rules.push(rule);
    }

    /// Returns the configured rules.
    pub fn rules(&self) -> &[FirewallRule] {
        &self.rules
    }

    /// Evaluates all enabled rules against the provided connection attributes.
    pub fn evaluate(
        &self,
        app: Option<&str>,
        domain: Option<&str>,
        ip: Option<&str>,
        port: Option<u16>,
    ) -> RuleAction {
        let mut saw_allow = false;
        let mut saw_ask = false;

        for rule in &self.rules {
            if !rule.enabled || !matches_target(&rule.target, app, domain, ip, port) {
                continue;
            }

            match rule.action {
                RuleAction::Block => return RuleAction::Block,
                RuleAction::Allow => saw_allow = true,
                RuleAction::Ask => saw_ask = true,
            }
        }

        if saw_allow {
            RuleAction::Allow
        } else if saw_ask {
            RuleAction::Ask
        } else {
            self.default_action
        }
    }
}

fn matches_target(
    target: &RuleTarget,
    app: Option<&str>,
    domain: Option<&str>,
    ip: Option<&str>,
    port: Option<u16>,
) -> bool {
    match target {
        RuleTarget::App(expected) => app.is_some_and(|actual| actual.eq_ignore_ascii_case(expected)),
        RuleTarget::Domain(pattern) => domain.is_some_and(|actual| matches_domain(pattern, actual)),
        RuleTarget::Ip(expected) => ip.is_some_and(|actual| matches_ip_or_cidr(expected, actual)),
        RuleTarget::Port(expected) => port == Some(*expected),
    }
}

fn matches_ip_or_cidr(expected: &str, actual: &str) -> bool {
    let expected = expected.trim();
    let actual = actual.trim();

    if expected == actual {
        return true;
    }

    let Ok(actual_ip) = actual.parse::<IpAddr>() else {
        return false;
    };

    if let Some((net_str, prefix_str)) = expected.split_once('/') {
        let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return false;
        };

        return match (net_ip, actual_ip) {
            (IpAddr::V4(net), IpAddr::V4(act)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0_u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                (u32::from(net) & mask) == (u32::from(act) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(act)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0_u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                (u128::from(net) & mask) == (u128::from(act) & mask)
            }
            _ => false,
        };
    }

    expected
        .parse::<IpAddr>()
        .is_ok_and(|expected_ip| expected_ip == actual_ip)
}

fn matches_domain(pattern: &str, actual: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let actual = actual.trim().trim_end_matches('.').to_ascii_lowercase();

    if let Some(suffix) = pattern.strip_prefix("*.") {
        actual == suffix
            || (actual.len() > suffix.len()
                && actual.ends_with(suffix)
                && actual.as_bytes()[actual.len() - suffix.len() - 1] == b'.')
    } else {
        actual == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, target: RuleTarget, action: RuleAction) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            target,
            action,
            enabled: true,
            note: None,
        }
    }

    #[test]
    fn defaults_to_ask_when_no_rule_matches() {
        let engine = RuleEngine::default();
        assert_eq!(
            engine.evaluate(Some("curl"), Some("example.com"), Some("93.184.216.34"), Some(443)),
            RuleAction::Ask
        );
    }

    #[test]
    fn specific_allow_overrides_default_ask() {
        let engine = RuleEngine::new(vec![rule(
            "r1",
            RuleTarget::App("firefox".to_string()),
            RuleAction::Allow,
        )]);

        assert_eq!(
            engine.evaluate(Some("Firefox"), Some("mozilla.org"), None, Some(443)),
            RuleAction::Allow
        );
    }

    #[test]
    fn block_overrides_allow_across_different_targets() {
        let engine = RuleEngine::new(vec![
            rule("r1", RuleTarget::App("curl".to_string()), RuleAction::Allow),
            rule(
                "r2",
                RuleTarget::Domain("*.tracker.example".to_string()),
                RuleAction::Block,
            ),
        ]);

        assert_eq!(
            engine.evaluate(
                Some("curl"),
                Some("ads.tracker.example"),
                Some("203.0.113.10"),
                Some(443),
            ),
            RuleAction::Block
        );
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let mut block_rule = rule(
            "r1",
            RuleTarget::Ip("198.51.100.5".to_string()),
            RuleAction::Block,
        );
        block_rule.enabled = false;

        let engine = RuleEngine::new(vec![
            block_rule,
            rule("r2", RuleTarget::Port(443), RuleAction::Allow),
        ]);

        assert_eq!(
            engine.evaluate(None, None, Some("198.51.100.5"), Some(443)),
            RuleAction::Allow
        );
    }

    #[test]
    fn wildcard_domain_does_not_match_unrelated_suffix() {
        let engine = RuleEngine::new(vec![rule(
            "r1",
            RuleTarget::Domain("*.example.com".to_string()),
            RuleAction::Block,
        )]);

        assert_eq!(
            engine.evaluate(None, Some("notexample.com"), None, None),
            RuleAction::Ask
        );
        assert_eq!(
            engine.evaluate(None, Some("api.example.com"), None, None),
            RuleAction::Block
        );
        assert_eq!(
            engine.evaluate(None, Some("example.com"), None, None),
            RuleAction::Block
        );
    }

    #[test]
    fn ip_rules_match_ipv4_and_ipv6_cidrs() {
        let engine = RuleEngine::new(vec![
            rule(
                "r1",
                RuleTarget::Ip("198.51.100.0/24".to_string()),
                RuleAction::Block,
            ),
            rule(
                "r2",
                RuleTarget::Ip("2001:db8::/32".to_string()),
                RuleAction::Block,
            ),
        ]);

        assert_eq!(
            engine.evaluate(None, None, Some("198.51.100.42"), None),
            RuleAction::Block
        );
        assert_eq!(
            engine.evaluate(None, None, Some("198.51.101.42"), None),
            RuleAction::Ask
        );
        assert_eq!(
            engine.evaluate(None, None, Some("2001:db8:abcd::1"), None),
            RuleAction::Block
        );
        assert_eq!(
            engine.evaluate(None, None, Some("2001:db9::1"), None),
            RuleAction::Ask
        );
    }
}
