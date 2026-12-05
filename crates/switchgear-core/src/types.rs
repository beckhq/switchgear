use crate::SecretString;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Supported upstream AI providers and gateways (native pass-through first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Anthropic,
    OpenAi,
    Gemini,
    Xai,
    OpenRouter,
    Vercel,
    Typesafe,
    #[serde(rename = "openai-compat")]
    OpenAiCompat,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::Xai => "xai",
            Self::OpenRouter => "openrouter",
            Self::Vercel => "vercel",
            Self::Typesafe => "typesafe",
            Self::OpenAiCompat => "openai-compat",
        }
    }

    /// CLIProxy-compatible provider identifier used by drop-in clients (e.g. `claude`).
    pub fn compat_name(self) -> &'static str {
        match self {
            Self::Anthropic => "claude",
            Self::OpenAi => "codex",
            Self::Gemini => "gemini",
            Self::Xai => "grok",
            Self::OpenRouter => "openrouter",
            Self::Vercel => "vercel",
            Self::Typesafe => "jev",
            Self::OpenAiCompat => "openai-compat",
        }
    }

    /// True when this provider speaks the OpenAI wire format (`/v1/chat/completions`, `/v1/responses`).
    pub fn is_openai_wire(self) -> bool {
        matches!(
            self,
            Self::OpenAi | Self::Xai | Self::OpenRouter | Self::Vercel | Self::OpenAiCompat
        )
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable identifier for an account in the pool (e.g. `claude-acct-a`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AccountId(pub String);

impl AccountId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic fencing version for safe single-writer credential replication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CredentialVersion {
    /// Incremented whenever a new hub takes over as Primary.
    pub generation: u64,
    /// Incremented on every credential or state mutation within a generation.
    pub seq: u64,
}

impl CredentialVersion {
    pub const fn new(generation: u64, seq: u64) -> Self {
        Self { generation, seq }
    }

    pub fn next_seq(self) -> Self {
        Self {
            generation: self.generation,
            seq: self.seq.saturating_add(1),
        }
    }

    pub fn next_generation(self) -> Self {
        Self {
            generation: self.generation.saturating_add(1),
            seq: 1,
        }
    }
}

/// OAuth token bundle for a subscription account.
#[derive(Debug, Clone)]
pub struct OAuthTokens {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
    pub token_type: String,
    pub last_refresh: Option<DateTime<Utc>>,
    /// Optional ChatGPT/Codex workspace account identifier sent as `ChatGPT-Account-Id`.
    pub chatgpt_account_id: Option<String>,
}

/// Credentials attached to an account (stored exclusively in the encrypted vault).
#[derive(Debug, Clone)]
pub enum AccountCredentials {
    OAuth(OAuthTokens),
    ApiKey(SecretString),
}

impl AccountCredentials {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::OAuth(_) => "oauth",
            Self::ApiKey(_) => "api_key",
        }
    }
}

/// Non-secret user-configurable metadata for an account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountConfig {
    pub id: AccountId,
    pub provider: ProviderKind,
    /// Human-readable label shown in CLI/UI (e.g. `acct-a` or email when user opts in).
    pub label: String,
    /// Optional account email/display string for drop-in usage dashboards.
    #[serde(default)]
    pub email: Option<String>,
    /// Relative plan capacity multiplier (e.g. `6.5` vs `20.0`).
    #[serde(default = "default_capacity_weight")]
    pub capacity_weight: f64,
    /// Static priority tier for `fill-first` mode (larger integer = higher priority).
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Whether this account may spill into paid overage once subscription quota hits 100%.
    /// Defaults to `false` to prevent accidental overage charges.
    #[serde(default)]
    pub allow_overage: bool,
    /// Whether the account is administratively enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional override for whether the account has a 5-hour session cap.
    /// `None` means auto-detect from upstream rate-limit headers.
    #[serde(default)]
    pub has_session_limit: Option<bool>,
    /// Free-form grouping tags (e.g. `work`, `personal`) that scoped client keys can be
    /// restricted to. Stored lowercase, trimmed, sorted and deduplicated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional per-account upstream base URL override (used for `openai-compat`,
    /// custom Vercel/OpenRouter gateways, Ollama/vLLM, or enterprise endpoints).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

fn default_capacity_weight() -> f64 {
    1.0
}

fn default_priority() -> i32 {
    100
}

fn default_true() -> bool {
    true
}

/// Upstream rate-limit window status reported by provider headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowStatus {
    Allowed,
    AllowedWarning,
    Rejected,
    Unknown,
}

impl WindowStatus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allowed" => Self::Allowed,
            "allowed_warning" => Self::AllowedWarning,
            "rejected" | "blocked" | "rate_limited" => Self::Rejected,
            _ => Self::Unknown,
        }
    }

    pub fn is_exhausted(self) -> bool {
        matches!(self, Self::Rejected)
    }
}

/// Quota utilization state for one rolling/fixed window (e.g. 5h session or 7d weekly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowState {
    /// Fractional utilization in `[0.0, 1.0+]` (e.g. `0.63` means 63% used, 37% left).
    pub utilization: f64,
    /// Timestamp when this window resets.
    pub reset_at: Option<DateTime<Utc>>,
    /// Raw upstream status (`allowed`, `allowed_warning`, `rejected`).
    pub status: WindowStatus,
    /// Total window duration in seconds (e.g. `18000` for 5h, `604800` for 7d).
    pub window_secs: u64,
}

impl WindowState {
    /// Fraction remaining in `[0.0, 1.0]`.
    pub fn remaining(&self) -> f64 {
        (1.0 - self.utilization).clamp(0.0, 1.0)
    }

    /// Seconds remaining until reset at `now`, if a reset time is known.
    pub fn secs_until_reset(&self, now: DateTime<Utc>) -> Option<i64> {
        self.reset_at.map(|r| (r - now).num_seconds())
    }

    /// True if `reset_at` has already passed relative to `now`.
    pub fn has_reset(&self, now: DateTime<Utc>) -> bool {
        self.reset_at.is_some_and(|r| now >= r)
    }
}

/// Overage billing status observed from provider headers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverageState {
    pub status: WindowStatus,
    pub utilization: Option<f64>,
    pub reset_at: Option<DateTime<Utc>>,
    pub disabled_reason: Option<String>,
}

/// Complete, non-secret quota snapshot observed for an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub observed_at: Option<DateTime<Utc>>,
    /// 5-hour (or short-horizon) session window, `None` if account has no session cap.
    pub session_5h: Option<WindowState>,
    /// 7-day weekly window.
    pub weekly_7d: Option<WindowState>,
    /// Model-specific weekly or bucket caps (keyed by model or model family name).
    #[serde(default)]
    pub model_buckets: BTreeMap<String, WindowState>,
    /// Overage state from upstream headers (used by overage guard).
    pub overage: Option<OverageState>,
    /// Representative claim reported by upstream (e.g. `five_hour`, `seven_day`).
    pub representative_claim: Option<String>,
    /// Raw rate-limit response headers preserved verbatim for drop-in compat dashboards.
    #[serde(default)]
    pub raw_signals: BTreeMap<String, String>,
}

impl QuotaSnapshot {
    /// Returns true if this snapshot indicates the account has a short session cap.
    pub fn inferred_has_session_limit(&self) -> bool {
        self.session_5h.is_some()
    }

    /// Merge an incoming quota observation into `self` without erasing known caps or
    /// regressing newer readings on out-of-order concurrent responses.
    ///
    /// Returns `true` if `self` changed.
    pub fn merge_observation(&mut self, incoming: QuotaSnapshot) -> bool {
        // Reject strictly older observations (concurrent in-flight request finishing late).
        if let (Some(existing_ts), Some(incoming_ts)) = (self.observed_at, incoming.observed_at)
            && incoming_ts < existing_ts
        {
            return false;
        }

        let mut changed = false;

        if incoming.observed_at.is_some() && incoming.observed_at != self.observed_at {
            self.observed_at = incoming.observed_at;
            changed = true;
        }

        const WEEKLY_WINDOW_THRESHOLD_SECS: u64 = 24 * 3600;
        if let Some(w) = incoming.session_5h {
            if merge_window(&mut self.session_5h, w, incoming.observed_at) {
                changed = true;
            }
        } else if self
            .session_5h
            .as_ref()
            .is_some_and(|w| w.window_secs >= WEEKLY_WINDOW_THRESHOLD_SECS)
        {
            // Clear legacy misclassified weekly-only caps previously stored in `session_5h`.
            self.session_5h = None;
            changed = true;
        }
        if let Some(w) = incoming.weekly_7d
            && merge_window(&mut self.weekly_7d, w, incoming.observed_at)
        {
            changed = true;
        }
        for (bucket, w) in incoming.model_buckets {
            match self.model_buckets.entry(bucket) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(w);
                    changed = true;
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let mut opt = Some(slot.get().clone());
                    if merge_window(&mut opt, w, incoming.observed_at)
                        && let Some(updated) = opt
                    {
                        *slot.get_mut() = updated;
                        changed = true;
                    }
                }
            }
        }
        if let Some(overage) = incoming.overage
            && self.overage.as_ref() != Some(&overage)
        {
            self.overage = Some(overage);
            changed = true;
        }
        if let Some(claim) = incoming.representative_claim
            && self.representative_claim.as_deref() != Some(claim.as_str())
        {
            self.representative_claim = Some(claim);
            changed = true;
        }
        let prev_raw_len = self.raw_signals.len();
        self.raw_signals
            .retain(|k, _| !k.eq_ignore_ascii_case("x-codex-turn-state"));
        if self.raw_signals.len() != prev_raw_len {
            changed = true;
        }
        for (k, v) in incoming.raw_signals {
            if k.eq_ignore_ascii_case("x-codex-turn-state") {
                continue;
            }
            if self.raw_signals.get(&k) != Some(&v) {
                self.raw_signals.insert(k, v);
                changed = true;
            }
        }

        changed
    }
}

/// Tolerance when comparing two `reset_at` timestamps for the same quota window.
///
/// Providers can report sub-second timestamps on OAuth usage polls and integer Unix
/// timestamps with ±1–2s rounding jitter on HTTP rate-limit headers (e.g. `17:59:59Z`
/// vs `18:00:00.970Z`). Genuine 5h/7d rollovers advance `reset_at` by hours or days.
pub const WINDOW_RESET_JITTER_SECS: i64 = 300;

fn merge_window(
    slot: &mut Option<WindowState>,
    incoming: WindowState,
    observed_at: Option<DateTime<Utc>>,
) -> bool {
    match slot {
        None => {
            *slot = Some(incoming);
            true
        }
        Some(existing) => {
            let jitter = chrono::Duration::seconds(WINDOW_RESET_JITTER_SECS);
            // If the incoming window has a meaningfully newer reset timestamp (beyond
            // provider clock/rounding jitter), a window rollover occurred: accept it fresh.
            let rolled_over = match (existing.reset_at, incoming.reset_at) {
                (Some(old_r), Some(new_r)) => new_r - old_r > jitter,
                _ => false,
            };
            let existing_expired = observed_at.is_some_and(|now| existing.has_reset(now));
            if rolled_over || existing_expired {
                if *existing != incoming {
                    *existing = incoming;
                    return true;
                }
                return false;
            }
            // Reject an observation from a strictly older window (beyond jitter tolerance).
            if let (Some(old_r), Some(new_r)) = (existing.reset_at, incoming.reset_at)
                && old_r - new_r > jitter
            {
                return false;
            }
            // Same window: never regress an exhausted status or lower utilization from a
            // stale concurrent response.
            let mut updated = existing.clone();
            if incoming.utilization > updated.utilization {
                updated.utilization = incoming.utilization;
            }
            if incoming.status.is_exhausted()
                || (!updated.status.is_exhausted() && incoming.status != WindowStatus::Unknown)
            {
                updated.status = incoming.status;
            }
            if updated.reset_at.is_none() {
                updated.reset_at = incoming.reset_at;
            }
            if updated != *existing {
                *existing = updated;
                true
            } else {
                false
            }
        }
    }
}

/// Canonical model-family matcher shared across providers and the scheduler so
/// model-specific quota buckets (e.g. `opus`, `sonnet`, `haiku`, `fable`, `mythos`)
/// always align.
pub fn model_family(model: &str) -> Option<&'static str> {
    let lower = model.to_ascii_lowercase();
    ["opus", "sonnet", "haiku", "fable", "mythos"]
        .into_iter()
        .find(|family| lower.contains(family))
}

/// Runtime health & cooldown status for an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountHealth {
    pub cooldown_until: Option<DateTime<Utc>>,
    pub cooldown_reason: Option<String>,
    pub consecutive_failures: u32,
    pub total_success: u64,
    pub total_failed: u64,
    pub last_error: Option<String>,
}

impl AccountHealth {
    pub fn is_in_cooldown(&self, now: DateTime<Utc>) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }
}

/// Non-secret full view of an account (config + live quota + health + version).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub config: AccountConfig,
    pub quota: QuotaSnapshot,
    pub health: AccountHealth,
    pub version: CredentialVersion,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_refresh: Option<DateTime<Utc>>,
    pub auth_type: String,
}

/// Model descriptor returned by `/v1/models`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    pub provider: ProviderKind,
    pub owned_by: String,
    #[serde(default)]
    pub created: i64,
}

/// Token usage tapped from a completed or streamed upstream response.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageTotals {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
}

/// Operating role of a switchgear node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRole {
    /// Active single-writer hub (serves locally + replicates to standby).
    Primary,
    /// Standby hub holding encrypted replica; forwards to Primary while healthy.
    Standby,
    /// Stateless thin forwarder (zero credentials on disk).
    Edge,
    /// Single-node hub with no peers configured.
    Standalone,
}

impl fmt::Display for ClusterRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Primary => "primary",
            Self::Standby => "standby",
            Self::Edge => "edge",
            Self::Standalone => "standalone",
        };
        f.write_str(s)
    }
}

/// Configured peer hub in a cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfig {
    pub id: String,
    pub url: String,
    /// Lower priority number = preferred Primary during clean failback (default `10`).
    #[serde(default = "default_peer_priority")]
    pub priority: u32,
}

fn default_peer_priority() -> u32 {
    10
}

/// Observed health & sync state of a peer hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub id: String,
    pub url: String,
    pub role: ClusterRole,
    pub reachable: bool,
    pub generation: u64,
    pub seq: u64,
    pub last_seen: Option<DateTime<Utc>>,
    pub rtt_ms: Option<u64>,
    pub sync_lag_ms: Option<u64>,
    /// Providers for which this peer has OAuth token refresh configured (non-secret capability flags).
    #[serde(default)]
    pub oauth_refresh_providers: Option<Vec<ProviderKind>>,
    /// Switchgear binary version reported by this peer (e.g. `"0.2.2"`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_observation_clears_legacy_weekly_session_and_turn_state_only() {
        let t1 = Utc::now();
        let t2 = t1 + chrono::Duration::seconds(10);

        let mut legacy = QuotaSnapshot {
            observed_at: Some(t1),
            session_5h: Some(WindowState {
                utilization: 0.03,
                reset_at: Some(t1 + chrono::Duration::days(6)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            weekly_7d: None,
            raw_signals: BTreeMap::from([
                ("X-Codex-Turn-State".into(), "opaque-token".into()),
                ("X-Codex-Plan-Type".into(), "prolite".into()),
            ]),
            ..Default::default()
        };

        let incoming = QuotaSnapshot {
            observed_at: Some(t2),
            session_5h: None,
            weekly_7d: Some(WindowState {
                utilization: 0.04,
                reset_at: Some(t1 + chrono::Duration::days(6)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            raw_signals: BTreeMap::from([("X-Codex-Turn-State".into(), "ignored".into())]),
            ..Default::default()
        };

        assert!(legacy.merge_observation(incoming));
        assert!(legacy.session_5h.is_none());
        assert_eq!(legacy.weekly_7d.as_ref().unwrap().utilization, 0.04);
        assert!(!legacy.raw_signals.contains_key("X-Codex-Turn-State"));
        assert_eq!(
            legacy
                .raw_signals
                .get("X-Codex-Plan-Type")
                .map(String::as_str),
            Some("prolite")
        );

        // Genuine 5h session caps survive partial weekly-only updates.
        let mut with_5h = QuotaSnapshot {
            observed_at: Some(t1),
            session_5h: Some(WindowState {
                utilization: 0.2,
                reset_at: Some(t1 + chrono::Duration::hours(4)),
                status: WindowStatus::Allowed,
                window_secs: 18_000,
            }),
            ..Default::default()
        };
        let partial = QuotaSnapshot {
            observed_at: Some(t2),
            weekly_7d: Some(WindowState {
                utilization: 0.5,
                reset_at: Some(t1 + chrono::Duration::days(5)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            ..Default::default()
        };
        assert!(with_5h.merge_observation(partial));
        assert_eq!(with_5h.session_5h.as_ref().unwrap().window_secs, 18_000);
    }

    #[test]
    fn merge_observation_tolerates_reset_timestamp_jitter_without_dropping_exhaustion() {
        let t1 = Utc::now();
        let t2 = t1 + chrono::Duration::seconds(30);
        let t3 = t2 + chrono::Duration::seconds(30);
        let t4 = t3 + chrono::Duration::seconds(30);
        let base_reset = t1 + chrono::Duration::hours(22);

        // Initial usage poll reports 86% with fractional-second reset timestamp.
        let mut snap = QuotaSnapshot {
            observed_at: Some(t1),
            weekly_7d: Some(WindowState {
                utilization: 0.86,
                reset_at: Some(base_reset + chrono::Duration::milliseconds(970)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            ..Default::default()
        };

        // Subsequent 429 header reports 100% / rejected with integer reset 1.97s earlier:
        // must merge as the same window rather than being rejected as an older week.
        let exhausted = QuotaSnapshot {
            observed_at: Some(t2),
            weekly_7d: Some(WindowState {
                utilization: 1.0,
                reset_at: Some(base_reset - chrono::Duration::seconds(1)),
                status: WindowStatus::Rejected,
                window_secs: 604_800,
            }),
            ..Default::default()
        };
        assert!(snap.merge_observation(exhausted));
        let w = snap.weekly_7d.as_ref().unwrap();
        assert_eq!(w.utilization, 1.0);
        assert_eq!(w.status, WindowStatus::Rejected);

        // Positive +2s jitter with lower utilization must NOT falsely trigger a window rollover.
        let jitter_plus = QuotaSnapshot {
            observed_at: Some(t3),
            weekly_7d: Some(WindowState {
                utilization: 0.88,
                reset_at: Some(base_reset + chrono::Duration::seconds(3)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            ..Default::default()
        };
        assert!(snap.merge_observation(jitter_plus));
        let w = snap.weekly_7d.as_ref().unwrap();
        assert_eq!(w.utilization, 1.0);
        assert_eq!(w.status, WindowStatus::Rejected);

        // Genuine rollover (+7 days) resets utilization and status cleanly.
        let next_week = QuotaSnapshot {
            observed_at: Some(t4),
            weekly_7d: Some(WindowState {
                utilization: 0.01,
                reset_at: Some(base_reset + chrono::Duration::days(7)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            ..Default::default()
        };
        assert!(snap.merge_observation(next_week));
        let w = snap.weekly_7d.as_ref().unwrap();
        assert_eq!(w.utilization, 0.01);
        assert_eq!(w.status, WindowStatus::Allowed);
    }
}
