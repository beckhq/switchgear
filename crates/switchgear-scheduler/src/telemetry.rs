//! Deterministic in-memory rolling telemetry, empirical plan-capacity calibration,
//! and rolling weekly burn samples for the pool fuel-gauge forecaster.

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use switchgear_core::{
    AccountId, AccountRecord, AccountTelemetry, CalibratedCapacity, ClientActivity, QuotaSnapshot,
    TelemetrySnapshot, UsageMetrics, UsageTotals,
};

/// EWMA smoothing factor for time-to-first-token latency (`ttft_ms_ewma`).
pub const TTFT_EWMA_ALPHA: f64 = 0.25;
/// EWMA smoothing factor for empirical `tokens_per_pct` calibration.
pub const CALIBRATION_EWMA_ALPHA: f64 = 0.30;
/// Minimum weekly utilization increase (1 percentage point) required to record a calibration tick.
pub const MIN_CALIBRATION_DELTA: f64 = 0.01;
/// Floating-point tolerance when comparing utilization deltas against `MIN_CALIBRATION_DELTA`.
const FLOAT_EPS: f64 = 1e-9;
/// Maximum number of rolling weekly utilization burn samples kept per account.
pub const MAX_BURN_SAMPLES: usize = 96;
/// Retention horizon for rolling weekly utilization burn samples, in hours.
pub const BURN_SAMPLE_RETENTION_HOURS: i64 = 48;

const TOKENS_PER_MTOK: f64 = 1_000_000.0;
const CACHE_READ_PRICE_MULT: f64 = 0.10;
const CACHE_WRITE_PRICE_MULT: f64 = 1.25;
const CACHE_SAVINGS_MULT: f64 = 0.90;

/// Per-request telemetry input fed into [`TelemetryTracker::record_request`].
#[derive(Debug, Clone)]
pub struct RequestTelemetryInput {
    pub timestamp: DateTime<Utc>,
    pub account_id: AccountId,
    pub client_name: String,
    pub scope_summary: String,
    pub restricted: bool,
    pub model: String,
    pub usage: UsageTotals,
    pub ttft_ms: Option<u64>,
    pub cache_bust: bool,
}

/// API-equivalent pricing in USD per million input/output tokens.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
}

/// Lookup API-equivalent model pricing in USD per million tokens.
///
/// - `opus`: $15 / $75
/// - `sonnet` / `fable`: $3 / $15
/// - `haiku`: $0.80 / $4
/// - default fallback: $3 / $15 (Sonnet-class)
pub fn model_pricing(model: &str) -> ModelPricing {
    let lower = model.to_ascii_lowercase();
    if lower.contains("opus") {
        ModelPricing {
            input_per_mtok: 15.0,
            output_per_mtok: 75.0,
        }
    } else if lower.contains("haiku") {
        ModelPricing {
            input_per_mtok: 0.80,
            output_per_mtok: 4.0,
        }
    } else {
        // Covers sonnet, fable, and the Sonnet-class default fallback.
        ModelPricing {
            input_per_mtok: 3.0,
            output_per_mtok: 15.0,
        }
    }
}

/// Estimate `(api_cost_usd, cache_savings_usd)` for a request's token usage.
///
/// Cache reads are billed at `0.10x` input price (saving `0.90x` input price vs. uncached
/// input) and cache writes are billed at `1.25x` input price.
pub fn estimate_cost_and_savings(model: &str, usage: &UsageTotals) -> (f64, f64) {
    let pricing = model_pricing(model);
    let in_mtok = usage.input_tokens as f64 / TOKENS_PER_MTOK;
    let out_mtok = usage.output_tokens as f64 / TOKENS_PER_MTOK;
    let cache_write_mtok = usage.cache_creation_input_tokens as f64 / TOKENS_PER_MTOK;
    let cache_read_mtok = usage.cache_read_input_tokens as f64 / TOKENS_PER_MTOK;

    let api_cost = in_mtok * pricing.input_per_mtok
        + out_mtok * pricing.output_per_mtok
        + cache_write_mtok * (pricing.input_per_mtok * CACHE_WRITE_PRICE_MULT)
        + cache_read_mtok * (pricing.input_per_mtok * CACHE_READ_PRICE_MULT);
    let cache_savings = cache_read_mtok * (pricing.input_per_mtok * CACHE_SAVINGS_MULT);
    (api_cost, cache_savings)
}

/// Weighted token burn used to calibrate empirical plan capacity across prompt/output mix.
pub fn weighted_tokens(usage: &UsageTotals) -> f64 {
    usage.input_tokens as f64
        + 1.25 * usage.cache_creation_input_tokens as f64
        + 0.10 * usage.cache_read_input_tokens as f64
        + 5.0 * usage.output_tokens as f64
}

/// One timestamped weekly utilization observation used for burn-rate forecasting.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BurnSample {
    pub timestamp: DateTime<Utc>,
    /// Weekly utilization in `[0.0, 1.0]`.
    pub weekly_util: f64,
    pub reset_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
struct AccountCalibrationState {
    anchor_util: Option<f64>,
    anchor_reset_at: Option<DateTime<Utc>>,
    accumulated_weighted_tokens: f64,
    tokens_per_pct: Option<f64>,
    confidence_ticks: u32,
}

#[derive(Debug, Clone)]
struct ClientState {
    client_name: String,
    scope_summary: String,
    restricted: bool,
    last_seen: Option<DateTime<Utc>>,
    last_model: Option<String>,
    last_account: Option<AccountId>,
    metrics: UsageMetrics,
}

impl ClientState {
    fn new(client_name: String, scope_summary: String, restricted: bool) -> Self {
        Self {
            client_name,
            scope_summary,
            restricted,
            last_seen: None,
            last_model: None,
            last_account: None,
            metrics: UsageMetrics::default(),
        }
    }

    fn to_activity(&self) -> ClientActivity {
        ClientActivity {
            client_name: self.client_name.clone(),
            scope_summary: self.scope_summary.clone(),
            restricted: self.restricted,
            last_seen: self.last_seen,
            last_model: self.last_model.clone(),
            last_account: self.last_account.clone(),
            requests_total: self.metrics.requests_total,
            tokens_total: self.metrics.total_tokens(),
            cache_hit_rate: self.metrics.cache_hit_rate(),
            estimated_api_cost_usd: self.metrics.estimated_api_cost_usd,
        }
    }
}

/// Deterministic in-memory tracker for rolling request telemetry, empirical plan-capacity
/// calibration, and weekly burn-rate samples.
#[derive(Debug, Clone, Default)]
pub struct TelemetryTracker {
    totals: UsageMetrics,
    by_account: BTreeMap<AccountId, UsageMetrics>,
    by_model: BTreeMap<String, UsageMetrics>,
    clients: BTreeMap<String, ClientState>,
    calibration: BTreeMap<AccountId, AccountCalibrationState>,
    burn_samples: BTreeMap<AccountId, VecDeque<BurnSample>>,
}

impl TelemetryTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one completed request's token usage, latency, cache-bust flag, and client metadata.
    pub fn record_request(&mut self, event: RequestTelemetryInput) {
        let (api_cost, cache_savings) = estimate_cost_and_savings(&event.model, &event.usage);
        let weighted = weighted_tokens(&event.usage);

        apply_request_metrics(
            &mut self.totals,
            &event.usage,
            event.ttft_ms,
            event.cache_bust,
            api_cost,
            cache_savings,
        );

        let acct_metrics = self.by_account.entry(event.account_id.clone()).or_default();
        apply_request_metrics(
            acct_metrics,
            &event.usage,
            event.ttft_ms,
            event.cache_bust,
            api_cost,
            cache_savings,
        );

        let model_metrics = self.by_model.entry(event.model.clone()).or_default();
        apply_request_metrics(
            model_metrics,
            &event.usage,
            event.ttft_ms,
            event.cache_bust,
            api_cost,
            cache_savings,
        );

        let client = self
            .clients
            .entry(event.client_name.clone())
            .or_insert_with(|| {
                ClientState::new(
                    event.client_name.clone(),
                    event.scope_summary.clone(),
                    event.restricted,
                )
            });
        apply_request_metrics(
            &mut client.metrics,
            &event.usage,
            event.ttft_ms,
            event.cache_bust,
            api_cost,
            cache_savings,
        );
        if client.last_seen.is_none_or(|prev| event.timestamp >= prev) {
            client.last_seen = Some(event.timestamp);
            client.last_model = Some(event.model);
            client.last_account = Some(event.account_id.clone());
            client.scope_summary = event.scope_summary;
            client.restricted = event.restricted;
        }

        if weighted > 0.0 {
            let cal = self.calibration.entry(event.account_id).or_default();
            if cal.anchor_util.is_some() {
                cal.accumulated_weighted_tokens += weighted;
            }
        }
    }

    /// Record a weekly quota observation for `account_id` at `now`, updating empirical capacity
    /// calibration ticks and rolling burn-rate samples.
    pub fn record_quota_observation(
        &mut self,
        account_id: &AccountId,
        quota: &QuotaSnapshot,
        now: DateTime<Utc>,
    ) {
        let Some(weekly) = quota.weekly_7d.as_ref() else {
            return;
        };
        if weekly.has_reset(now) {
            return;
        }
        let util = weekly.utilization.clamp(0.0, 1.0);
        let reset_at = weekly.reset_at;

        // 1. Update empirical capacity calibration state.
        let cal = self.calibration.entry(account_id.clone()).or_default();
        let older_window = matches!(
            (cal.anchor_reset_at, reset_at),
            (Some(prev_r), Some(new_r)) if new_r < prev_r
        );
        if older_window {
            return;
        }

        match cal.anchor_util {
            None => {
                cal.anchor_util = Some(util);
                cal.anchor_reset_at = reset_at;
                cal.accumulated_weighted_tokens = 0.0;
            }
            Some(prev_util) => {
                let rolled_over = matches!(
                    (cal.anchor_reset_at, reset_at),
                    (Some(prev_r), Some(new_r)) if new_r > prev_r
                );
                let util_dropped = util + FLOAT_EPS < prev_util;
                if rolled_over || util_dropped {
                    cal.anchor_util = Some(util);
                    cal.anchor_reset_at = reset_at;
                    cal.accumulated_weighted_tokens = 0.0;
                } else {
                    if cal.anchor_reset_at.is_none() && reset_at.is_some() {
                        cal.anchor_reset_at = reset_at;
                    }
                    let delta_util = util - prev_util;
                    if delta_util + FLOAT_EPS >= MIN_CALIBRATION_DELTA {
                        if cal.accumulated_weighted_tokens > 0.0 {
                            let sample = cal.accumulated_weighted_tokens / (delta_util * 100.0);
                            cal.tokens_per_pct = Some(match cal.tokens_per_pct {
                                Some(prev) => {
                                    prev * (1.0 - CALIBRATION_EWMA_ALPHA)
                                        + sample * CALIBRATION_EWMA_ALPHA
                                }
                                None => sample,
                            });
                            cal.confidence_ticks = cal.confidence_ticks.saturating_add(1);
                        }
                        cal.accumulated_weighted_tokens = 0.0;
                        cal.anchor_util = Some(util);
                        if reset_at.is_some() {
                            cal.anchor_reset_at = reset_at;
                        }
                    }
                }
            }
        }

        // 2. Append bounded rolling burn sample (up to MAX_BURN_SAMPLES over last 48h).
        let samples = self.burn_samples.entry(account_id.clone()).or_default();
        if samples.back().is_some_and(|last| now < last.timestamp) {
            return;
        }
        let sample = BurnSample {
            timestamp: now,
            weekly_util: util,
            reset_at,
        };
        if let Some(last) = samples.back_mut()
            && last.timestamp == now
        {
            *last = sample;
        } else {
            samples.push_back(sample);
        }

        let retention = Duration::hours(BURN_SAMPLE_RETENTION_HOURS);
        while samples
            .front()
            .is_some_and(|oldest| now - oldest.timestamp > retention)
        {
            samples.pop_front();
        }
        while samples.len() > MAX_BURN_SAMPLES {
            samples.pop_front();
        }
    }

    /// Rolling weekly utilization burn samples recorded for `account_id`, oldest first.
    pub fn burn_samples(&self, account_id: &AccountId) -> Option<&VecDeque<BurnSample>> {
        self.burn_samples.get(account_id)
    }

    /// Build a complete telemetry snapshot with normalized empirical capacity estimates.
    pub fn snapshot(&self, accounts: &[AccountRecord], now: DateTime<Utc>) -> TelemetrySnapshot {
        // Compute median `tokens_per_pct / configured_capacity` ratio across calibrated accounts
        // so `observed_weight` stays anchored to the pool's configured capacity scale.
        let mut ratios: Vec<f64> = accounts
            .iter()
            .filter_map(|acct| {
                let cal = self.calibration.get(&acct.config.id)?;
                let tpp = cal.tokens_per_pct?;
                let cap = acct.config.capacity_weight;
                (tpp > 0.0 && cap > 0.0).then_some(tpp / cap)
            })
            .collect();
        let tokens_per_unit_weight = median(&mut ratios).or_else(|| {
            // Fallback if configured capacities are non-positive: anchor min tokens_per_pct to 1.0.
            accounts
                .iter()
                .filter_map(|acct| {
                    self.calibration
                        .get(&acct.config.id)
                        .and_then(|c| c.tokens_per_pct)
                        .filter(|&tpp| tpp > 0.0)
                })
                .min_by(f64::total_cmp)
        });

        let mut account_views: Vec<AccountTelemetry> = accounts
            .iter()
            .map(|acct| {
                let metrics = self
                    .by_account
                    .get(&acct.config.id)
                    .cloned()
                    .unwrap_or_default();
                let cache_hit_rate = metrics.cache_hit_rate();
                let calibration = match self.calibration.get(&acct.config.id) {
                    Some(cal) => {
                        let observed_weight = match (cal.tokens_per_pct, tokens_per_unit_weight) {
                            (Some(tpp), Some(unit)) if tpp > 0.0 && unit > 0.0 => Some(tpp / unit),
                            _ => None,
                        };
                        CalibratedCapacity {
                            observed_weight,
                            tokens_per_pct: cal.tokens_per_pct,
                            confidence_ticks: cal.confidence_ticks,
                        }
                    }
                    None => CalibratedCapacity::default(),
                };
                AccountTelemetry {
                    account_id: acct.config.id.clone(),
                    label: acct.config.label.clone(),
                    configured_capacity: acct.config.capacity_weight,
                    metrics,
                    cache_hit_rate,
                    calibration,
                }
            })
            .collect();

        // Surface synthetic accounts recorded in telemetry (e.g. `passthrough`) that have no
        // stored vault record so per-account metrics remain visible in `/api/v1/telemetry`.
        for (id, metrics) in &self.by_account {
            if accounts.iter().any(|acct| &acct.config.id == id) {
                continue;
            }
            let calibration = match self.calibration.get(id) {
                Some(cal) => CalibratedCapacity {
                    observed_weight: None,
                    tokens_per_pct: cal.tokens_per_pct,
                    confidence_ticks: cal.confidence_ticks,
                },
                None => CalibratedCapacity::default(),
            };
            account_views.push(AccountTelemetry {
                account_id: id.clone(),
                label: id.to_string(),
                configured_capacity: 1.0,
                metrics: metrics.clone(),
                cache_hit_rate: metrics.cache_hit_rate(),
                calibration,
            });
        }

        let clients = self
            .clients
            .values()
            .map(ClientState::to_activity)
            .collect();

        TelemetrySnapshot {
            generated_at: Some(now),
            totals: self.totals.clone(),
            cache_hit_rate: self.totals.cache_hit_rate(),
            accounts: account_views,
            clients,
            by_model: self.by_model.clone(),
        }
    }
}

fn apply_request_metrics(
    metrics: &mut UsageMetrics,
    usage: &UsageTotals,
    ttft_ms: Option<u64>,
    cache_bust: bool,
    api_cost_usd: f64,
    cache_savings_usd: f64,
) {
    metrics.requests_total = metrics.requests_total.saturating_add(1);
    metrics.input_tokens = metrics.input_tokens.saturating_add(usage.input_tokens);
    metrics.output_tokens = metrics.output_tokens.saturating_add(usage.output_tokens);
    metrics.cache_creation_input_tokens = metrics
        .cache_creation_input_tokens
        .saturating_add(usage.cache_creation_input_tokens);
    metrics.cache_read_input_tokens = metrics
        .cache_read_input_tokens
        .saturating_add(usage.cache_read_input_tokens);
    if cache_bust {
        metrics.cache_busts = metrics.cache_busts.saturating_add(1);
    }
    if let Some(ms) = ttft_ms {
        let sample = ms as f64;
        metrics.ttft_ms_ewma = Some(match metrics.ttft_ms_ewma {
            Some(prev) => prev * (1.0 - TTFT_EWMA_ALPHA) + sample * TTFT_EWMA_ALPHA,
            None => sample,
        });
    }
    metrics.estimated_api_cost_usd += api_cost_usd;
    metrics.estimated_cache_savings_usd += cache_savings_usd;
}

fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}
