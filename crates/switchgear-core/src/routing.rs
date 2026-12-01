use crate::{AccountId, ProviderKind};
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
