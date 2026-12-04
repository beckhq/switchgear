use crate::{AccountConfig, AccountId, ProviderKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Live-switchable dynamic routing strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingPolicy {
    /// Drain accounts with positive weekly pacing surplus & tight deadlines first
    /// (respecting 5h caps), spilling overflow into higher-capacity accounts.
    #[default]
    DrainExpiring,
    /// Distribute traffic proportionally to each account's sustainable remaining burn rate.
    PacedBalance,
    /// Strict static priority tiers (higher integer wins), then capacity-weighted round robin.
    FillFirst,
}

/// Temporary operator override that automatically expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideKind {
    Pin,
    Pause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporaryOverride {
    pub account_id: AccountId,
    pub kind: OverrideKind,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Input to the scheduler for choosing an account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRequest {
    pub provider: ProviderKind,
    pub model: String,
    /// Stable conversation/prompt-cache key for sticky session affinity.
    pub session_key: Option<String>,
    /// Accounts already attempted during this request (for pre-stream failover retries).
    #[serde(default)]
    pub exclude: Vec<AccountId>,
    /// Accounts the calling client key may use. `None` (management key or an unrestricted
    /// client key) means every account. A scoped request never falls back to an account
    /// outside its scope: when every in-scope account is unavailable, routing fails.
    #[serde(default)]
    pub scope: Option<ClientKeyScope>,
    /// Marks background/overnight requests subject to wake-time reserve floors.
    #[serde(default)]
    pub background: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Which accounts a client key may route to, plus per-key circuit-breaker & reserve settings.
///
/// Empty on both lists means unrestricted account visibility. Otherwise an account is
/// allowed when its id is listed in `allowed_accounts` or any of its tags is listed in
/// `allowed_tags` (tags match case-insensitively). Everything else is out of scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientKeyScope {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_accounts: Vec<AccountId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tags: Vec<String>,
    /// Marks background/overnight keys subject to `wake_reserve` floors.
    #[serde(default, skip_serializing_if = "is_false")]
    pub background: bool,
    /// One-click pause/unpause circuit breaker, replicated across HA hubs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub paused: bool,
    /// Optional per-key hourly request cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_hour: Option<u64>,
    /// Optional per-key hourly token cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens_per_hour: Option<u64>,
}

impl ClientKeyScope {
    /// True when the key may use every account (account/tag visibility only).
    pub fn is_unrestricted(&self) -> bool {
        self.allowed_accounts.is_empty() && self.allowed_tags.is_empty()
    }

    /// True when any background, pause, or hourly circuit-breaker limit is configured.
    pub fn has_limits(&self) -> bool {
        self.background
            || self.paused
            || self.max_requests_per_hour.is_some()
            || self.max_tokens_per_hour.is_some()
    }

    /// Whether `account` is inside this scope.
    pub fn allows(&self, account: &AccountConfig) -> bool {
        if self.is_unrestricted() {
            return true;
        }
        if self.allowed_accounts.contains(&account.id) {
            return true;
        }
        account.tags.iter().any(|tag| {
            let tag = tag.trim();
            self.allowed_tags
                .iter()
                .any(|allowed| allowed.trim().eq_ignore_ascii_case(tag))
        })
    }

    /// Trims every entry, lowercases tags, drops blanks, then sorts and deduplicates.
    /// Account ids keep their case (they are matched exactly).
    pub fn normalized(self) -> Self {
        let mut allowed_accounts: Vec<AccountId> = self
            .allowed_accounts
            .into_iter()
            .map(|id| AccountId::new(id.as_str().trim()))
            .filter(|id| !id.as_str().is_empty())
            .collect();
        allowed_accounts.sort();
        allowed_accounts.dedup();
        Self {
            allowed_accounts,
            allowed_tags: normalize_tags(self.allowed_tags),
            background: self.background,
            paused: self.paused,
            max_requests_per_hour: self.max_requests_per_hour,
            max_tokens_per_hour: self.max_tokens_per_hour,
        }
    }

    /// One-line summary for CLI/UI listings, e.g. `accounts: acct-a; tags: work` or `all`.
    pub fn summary(&self) -> String {
        if self.is_unrestricted() && !self.has_limits() {
            return "all".to_string();
        }
        let mut parts = Vec::new();
        if self.is_unrestricted() {
            parts.push("all".to_string());
        } else {
            if !self.allowed_accounts.is_empty() {
                let ids: Vec<&str> = self
                    .allowed_accounts
                    .iter()
                    .map(AccountId::as_str)
                    .collect();
                parts.push(format!("accounts: {}", ids.join(", ")));
            }
            if !self.allowed_tags.is_empty() {
                parts.push(format!("tags: {}", self.allowed_tags.join(", ")));
            }
        }
        if self.background {
            parts.push("background".to_string());
        }
        if self.paused {
            parts.push("paused".to_string());
        }
        if let Some(limit) = self.max_requests_per_hour {
            parts.push(format!("max {limit} req/h"));
        }
        if let Some(limit) = self.max_tokens_per_hour {
            parts.push(format!("max {limit} tok/h"));
        }
        parts.join("; ")
    }
}

/// Canonical form of a tag list: trimmed, lowercase, without blanks, sorted, deduplicated.
pub fn normalize_tags<I, S>(tags: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<String> = tags
        .into_iter()
        .map(|t| t.as_ref().trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Why an account was filtered out before scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    Disabled,
    WrongProvider,
    AlreadyTried,
    PausedOverride,
    InCooldown,
    SessionCapReached,
    WeeklyCapReached,
    ModelBucketCapReached,
    OverageGuardTripped,
    /// The calling client key's scope does not include this account.
    NotInKeyScope,
    /// Quota is preserved for wake time against background/overnight traffic.
    WakeReserveProtected,
}

/// Detailed, inspectable scoring breakdown for a single account (`route explain`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountScoreBreakdown {
    pub account_id: AccountId,
    pub label: String,
    pub eligible: bool,
    pub excluded_reason: Option<ExclusionReason>,
    pub score: f64,
    pub capacity_weight: f64,
    pub priority: i32,
    pub weekly_remaining: Option<f64>,
    pub weekly_hours_left: Option<f64>,
    pub pacing_surplus: Option<f64>,
    pub session_5h_remaining: Option<f64>,
    pub bottleneck_boost: f64,
    pub pinned_by_affinity: bool,
    pub pinned_by_override: bool,
    pub rationale: String,
}

/// Result of `route explain` — full transparency into why every account ranked where it did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteExplanation {
    pub policy: RoutingPolicy,
    pub provider: ProviderKind,
    pub model: String,
    pub evaluated_at: DateTime<Utc>,
    pub selected: Option<AccountId>,
    pub selection_reason: String,
    pub candidates: Vec<AccountScoreBreakdown>,
}

/// Final routing selection returned to the proxy handler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub account_id: AccountId,
    pub policy: RoutingPolicy,
    pub via_affinity: bool,
    pub via_override: bool,
    pub reason: String,
    pub score: f64,
}

/// Audit log entry streamed to the web console's live routing feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingEvent {
    pub timestamp: DateTime<Utc>,
    pub provider: ProviderKind,
    pub model: String,
    pub selected: AccountId,
    pub label: String,
    pub policy: RoutingPolicy,
    pub via_affinity: bool,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str, tags: &[&str]) -> AccountConfig {
        AccountConfig {
            id: AccountId::new(id),
            provider: ProviderKind::Anthropic,
            label: id.to_string(),
            email: None,
            capacity_weight: 1.0,
            priority: 100,
            allow_overage: false,
            enabled: true,
            has_session_limit: None,
            tags: tags.iter().map(|t| t.to_string()).collect(),
            base_url: None,
        }
    }

    #[test]
    fn default_scope_is_unrestricted_and_allows_everything() {
        let scope = ClientKeyScope::default();
        assert!(scope.is_unrestricted());
        assert!(scope.allows(&account("acct-a", &[])));
        assert!(scope.allows(&account("personal", &["personal"])));
        assert_eq!(scope.summary(), "all");
    }

    #[test]
    fn scope_allows_listed_ids_or_matching_tags_only() {
        let scope = ClientKeyScope {
            allowed_accounts: vec![AccountId::new("acct-c")],
            allowed_tags: vec!["Work".to_string()],
            ..ClientKeyScope::default()
        };
        assert!(!scope.is_unrestricted());
        assert!(!scope.has_limits());
        assert!(scope.allows(&account("acct-a", &["work"])));
        assert!(scope.allows(&account("acct-a", &[" WORK "])));
        assert!(scope.allows(&account("acct-c", &[])));
        assert!(!scope.allows(&account("acct-b", &[])));
        assert!(!scope.allows(&account("acct-b", &["personal"])));
        assert!(!scope.allows(&account("ACCT-C", &[])), "ids match exactly");
    }

    #[test]
    fn normalized_trims_lowercases_sorts_and_dedups() {
        let scope = ClientKeyScope {
            allowed_accounts: vec![
                AccountId::new(" acct-b "),
                AccountId::new("acct-a"),
                AccountId::new("acct-b"),
                AccountId::new("  "),
            ],
            allowed_tags: vec!["Work".into(), " ci ".into(), "work".into(), "".into()],
            ..ClientKeyScope::default()
        }
        .normalized();
        assert_eq!(
            scope.allowed_accounts,
            vec![AccountId::new("acct-a"), AccountId::new("acct-b")]
        );
        assert_eq!(
            scope.allowed_tags,
            vec!["ci".to_string(), "work".to_string()]
        );
        assert_eq!(scope.summary(), "accounts: acct-a, acct-b; tags: ci, work");
    }

    #[test]
    fn scope_limits_preserve_unrestricted_and_backwards_compat() {
        let legacy: ClientKeyScope =
            toml::from_str(r#"allowed_accounts = ["acct-a"]"#).expect("parse legacy");
        assert_eq!(legacy.allowed_accounts, vec![AccountId::new("acct-a")]);
        assert!(!legacy.background);
        assert!(!legacy.paused);
        assert_eq!(legacy.max_requests_per_hour, None);
        assert_eq!(legacy.max_tokens_per_hour, None);
        assert!(!legacy.has_limits());

        let default_toml = toml::to_string(&ClientKeyScope::default()).expect("serialize");
        assert!(default_toml.trim().is_empty(), "got: {default_toml}");

        let limited = ClientKeyScope {
            background: true,
            paused: true,
            max_requests_per_hour: Some(60),
            max_tokens_per_hour: Some(250_000),
            ..ClientKeyScope::default()
        }
        .normalized();
        assert!(limited.is_unrestricted());
        assert!(limited.has_limits());
        assert_eq!(
            limited.summary(),
            "all; background; paused; max 60 req/h; max 250000 tok/h"
        );

        #[derive(Serialize, Deserialize)]
        struct ReasonWrap {
            reason: ExclusionReason,
        }
        let reason_toml = toml::to_string(&ReasonWrap {
            reason: ExclusionReason::WakeReserveProtected,
        })
        .expect("serialize");
        assert_eq!(reason_toml.trim(), r#"reason = "wake_reserve_protected""#);
    }

    #[test]
    fn legacy_account_config_without_tags_deserializes() {
        let raw = r#"
            id = "acct-a"
            provider = "anthropic"
            label = "acct-a"
        "#;
        let cfg: AccountConfig = toml::from_str(raw).expect("parse legacy config");
        assert!(cfg.tags.is_empty());
        let out = toml::to_string(&cfg).expect("serialize");
        assert!(
            !out.contains("tags"),
            "empty tags are not serialized: {out}"
        );
    }
}
