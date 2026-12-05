use crate::{AccountId, ComponentVersionStatus, FleetVersionSummary, ProviderKind, RoutingPolicy};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Empirical capacity estimate derived from observed weighted token burn vs. `Δ7d_util`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibratedCapacity {
    /// Estimated relative plan multiplier normalized against the pool baseline (e.g. `6.7` vs `20.0`).
    pub observed_weight: Option<f64>,
    /// Observed weighted tokens per 1% of weekly quota (`None` until at least one 1% tick).
    pub tokens_per_pct: Option<f64>,
    /// Number of observed `>= 1%` weekly utilization ticks contributing to this estimate.
    pub confidence_ticks: u32,
}

/// Rolling usage, cache efficiency, and latency telemetry for one account or aggregate scope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageMetrics {
    pub requests_total: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
    /// Number of turns where an active session key had to switch accounts mid-TTL.
    pub cache_busts: u64,
    /// Exponentially weighted time-to-first-token (milliseconds).
    pub ttft_ms_ewma: Option<f64>,
    /// Estimated API-equivalent spend (USD) across observed tokens.
    pub estimated_api_cost_usd: f64,
    /// Estimated API-equivalent dollars saved by prompt cache reads vs. uncached input.
    pub estimated_cache_savings_usd: f64,
}

impl UsageMetrics {
    /// Prompt cache hit ratio in `[0.0, 1.0]` (`cache_read / total_prompt_input`), or `None` if zero input.
    pub fn cache_hit_rate(&self) -> Option<f64> {
        let denom = self
            .input_tokens
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(self.cache_read_input_tokens);
        if denom == 0 {
            None
        } else {
            Some(self.cache_read_input_tokens as f64 / denom as f64)
        }
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(self.cache_read_input_tokens)
    }
}

/// Per-account telemetry & empirical calibration view exposed by `/api/v1/telemetry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountTelemetry {
    pub account_id: AccountId,
    pub label: String,
    pub configured_capacity: f64,
    pub metrics: UsageMetrics,
    pub cache_hit_rate: Option<f64>,
    pub calibration: CalibratedCapacity,
}

/// Live activity summary for one client key / machine (for topology view & attribution).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientActivity {
    pub client_name: String,
    pub scope_summary: String,
    pub restricted: bool,
    pub last_seen: Option<DateTime<Utc>>,
    pub last_model: Option<String>,
    pub last_account: Option<AccountId>,
    pub requests_total: u64,
    pub tokens_total: u64,
    pub cache_hit_rate: Option<f64>,
    pub estimated_api_cost_usd: f64,
    /// Passively observed edge and agent CLI versions for this client key, with fleet drift status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<ComponentVersionStatus>,
}

/// Complete telemetry snapshot returned by `GET /api/v1/telemetry`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub generated_at: Option<DateTime<Utc>>,
    pub totals: UsageMetrics,
    pub cache_hit_rate: Option<f64>,
    pub accounts: Vec<AccountTelemetry>,
    pub clients: Vec<ClientActivity>,
    /// Token totals grouped by model ID.
    #[serde(default)]
    pub by_model: BTreeMap<String, UsageMetrics>,
    /// Rolling 24-hour hourly cache savings (USD), oldest hour first (`len == 24`).
    #[serde(default)]
    pub hourly_savings_usd: Vec<f64>,
    /// Rolling 24-hour hourly prompt-cache bust counts, oldest hour first (`len == 24`).
    #[serde(default)]
    pub hourly_cache_busts: Vec<u32>,
    /// Recent per-request prompt-cache hit percentages (`0.0..=100.0`), oldest first.
    #[serde(default)]
    pub recent_cache_hit_pct: Vec<f64>,
    /// 16-bin TTFT latency distribution counts (`0..200ms`, `200..400ms`, ..., `3000ms+`).
    #[serde(default)]
    pub ttft_histogram_ms: Vec<u32>,
    /// Observed median (p50) TTFT in milliseconds across recent samples.
    #[serde(default)]
    pub ttft_p50_ms: Option<u64>,
    /// Observed p95 TTFT in milliseconds across recent samples.
    #[serde(default)]
    pub ttft_p95_ms: Option<u64>,
    /// Fleet-relative version drift summary across observed client CLIs, edges, and hubs.
    #[serde(default)]
    pub fleet_versions: FleetVersionSummary,
}

/// Fuel-gauge health level comparing projected runway against the next quota refill.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunwayStatus {
    /// Runway exceeds the next meaningful refill (or no burn recorded yet).
    #[default]
    Healthy,
    /// Runway is within 25% of the next refill window.
    Tight,
    /// At current burn rate, the pool will hit empty before the next reset refills it.
    WillRunDry,
}

/// Per-account burn-rate & expiry-waste forecast.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountForecast {
    pub account_id: AccountId,
    pub label: String,
    pub capacity_weight: f64,
    pub weekly_remaining_pct: Option<f64>,
    pub hours_until_reset: Option<f64>,
    /// Observed weekly percentage points burned per hour (`0.0` if idle).
    pub burn_pct_per_hour: f64,
    /// Projected unused weekly percentage left at reset if current burn continues.
    pub projected_unused_at_reset_pct: Option<f64>,
    /// True when projected unused quota at reset is significant (>= 15% and reset <= 48h).
    pub expiry_waste_warning: bool,
}

/// Overall pool fuel gauge & runway forecast returned by `GET /api/v1/forecast`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PoolForecast {
    pub evaluated_at: Option<DateTime<Utc>>,
    pub provider: Option<ProviderKind>,
    /// Capacity-weighted weekly remaining percentage across enabled accounts (`0.0..=100.0`).
    pub overall_remaining_pct: Option<f64>,
    /// Total configured capacity across enabled accounts with weekly telemetry.
    pub total_capacity: f64,
    /// Account with the soonest weekly reset.
    pub next_refill_account: Option<AccountId>,
    pub next_refill_label: Option<String>,
    /// Seconds until `next_refill_account` resets.
    pub next_refill_in_secs: Option<i64>,
    /// Estimated pool-wide weekly percentage points recovered at `next_refill_account`'s reset.
    pub next_refill_gain_pct: Option<f64>,
    /// Pool-wide capacity-weighted weekly percentage points burned per hour.
    pub pool_burn_pct_per_hour: f64,
    /// Projected hours until the pool hits 0% at current burn rate (`None` when idle).
    pub runway_hours: Option<f64>,
    pub status: RunwayStatus,
    pub summary: String,
    pub accounts: Vec<AccountForecast>,
}

/// Real-time events streamed over `GET /api/v1/stream` (SSE) for the live topology UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveFlowEvent {
    RequestFlow {
        timestamp: DateTime<Utc>,
        client_name: String,
        scope_restricted: bool,
        hub_id: String,
        account_id: AccountId,
        account_label: String,
        model: String,
        policy: RoutingPolicy,
        via_affinity: bool,
        cache_bust: bool,
        ttft_ms: Option<u64>,
        cache_hit_rate: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        streaming: Option<bool>,
    },
    RequestEnd {
        timestamp: DateTime<Utc>,
        request_id: String,
        client_name: String,
        hub_id: String,
        account_id: AccountId,
    },
    TopologyChanged {
        timestamp: DateTime<Utc>,
        active_primary: String,
        role: String,
        generation: u64,
        seq: u64,
    },
    DrillResult {
        timestamp: DateTime<Utc>,
        ok: bool,
        from_hub: String,
        to_hub: String,
        elapsed_ms: u64,
        detail: String,
    },
}

/// One quota bucket parsed from a read-only external CLI sensor (e.g., `agy -p "/usage"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorBucket {
    /// Model, tier, or window name (e.g., `"Gemini 4 Neon"`, `"Claude"`, `"Weekly"`).
    pub name: String,
    /// Remaining quota percentage (`0.0..=100.0`, burndown convention).
    pub remaining_pct: f64,
    /// Optional human-readable or ISO reset hint (e.g., `"in 3h 42m"` or `"2026-12-03T12:00:00Z"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_hint: Option<String>,
    /// Optional parsed reset timestamp when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<DateTime<Utc>>,
}

/// Status of an external read-only CLI quota sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorStatus {
    Ok,
    AuthRequired,
    NotInstalled,
    Error,
    Disabled,
}

/// Snapshot of a read-only external CLI quota sensor (such as Google Antigravity `agy -p "/usage"`).
/// Read-only observability only — never holds or proxies provider credentials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalSensorReading {
    /// Stable sensor identifier (e.g., `"antigravity"`).
    pub id: String,
    /// Human-readable label (e.g., `"Antigravity (agy)"`).
    pub label: String,
    /// Command description for transparency (e.g., `"agy -p \"/usage\" --output-format json"`).
    pub source: String,
    pub status: SensorStatus,
    /// Overall remaining percentage across buckets (`0.0..=100.0`) when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_remaining_pct: Option<f64>,
    #[serde(default)]
    pub buckets: Vec<SensorBucket>,
    /// Raw sanitized summary text from the CLI response (capped in size, never contains tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
}
