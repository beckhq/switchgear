//! Deterministic in-memory rolling telemetry, empirical plan-capacity calibration,
//! and rolling weekly burn samples for the pool fuel-gauge forecaster.

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use switchgear_core::{
    AccountId, AccountRecord, AccountTelemetry, CalibratedCapacity, ClientActivity,
    ComponentVersionStatus, FleetComponentSummary, FleetVersionSummary, ObservedVersion,
    ParsedVersion, PeerStatus, QuotaSnapshot, TelemetrySnapshot, UsageMetrics, UsageTotals,
    WINDOW_RESET_JITTER_SECS, sanitize_version,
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
/// Coalescing bucket width (seconds) for rolling burn samples so sustained high-RPS traffic
/// never evicts older baseline points within the forecast horizon (`96 * 5m = 8h+`).
pub const BURN_SAMPLE_BUCKET_SECS: i64 = 300;
/// Retention horizon for rolling weekly utilization burn samples, in hours.
pub const BURN_SAMPLE_RETENTION_HOURS: i64 = 48;
/// Number of hourly buckets emitted for rolling 24h telemetry micro-charts.
pub const HOURLY_BUCKET_COUNT: usize = 24;
/// Retention window for hourly telemetry buckets, in hours.
const HOURLY_BUCKET_RETENTION_HOURS: i64 = 48;
/// Maximum recent per-request cache-hit samples kept for the hero sparkline.
pub const MAX_RECENT_CACHE_HIT_SAMPLES: usize = 40;
/// Maximum recent TTFT samples kept for distribution & percentile estimation.
pub const MAX_RECENT_TTFT_SAMPLES: usize = 512;
/// Fixed bin width (ms) for the 16-bin TTFT histogram (`0..200ms` .. `3000ms+`).
pub const TTFT_HISTOGRAM_BIN_MS: u64 = 200;
/// Number of fixed TTFT histogram bins.
pub const TTFT_HISTOGRAM_BINS: usize = 16;
/// Cap on distinct passively observed components stored per client key.
const MAX_VERSIONS_PER_CLIENT: usize = 16;

const TOKENS_PER_MTOK: f64 = 1_000_000.0;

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

/// API-equivalent pricing in USD per million tokens across input, output, and prompt-cache tiers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    pub cache_read_per_mtok: f64,
    pub cache_write_per_mtok: f64,
}

impl ModelPricing {
    const fn anthropic(input_per_mtok: f64, output_per_mtok: f64) -> Self {
        Self {
            input_per_mtok,
            output_per_mtok,
            cache_read_per_mtok: input_per_mtok * 0.10,
            cache_write_per_mtok: input_per_mtok * 1.25,
        }
    }

    const fn cached(
        input_per_mtok: f64,
        output_per_mtok: f64,
        cache_read_per_mtok: f64,
        cache_write_per_mtok: f64,
    ) -> Self {
        Self {
            input_per_mtok,
            output_per_mtok,
            cache_read_per_mtok,
            cache_write_per_mtok,
        }
    }
}

/// Lookup API-equivalent model pricing in USD per million tokens across all supported providers.
///
/// Strips any gateway prefix (e.g. `openai/gpt-5`, `google/gemini-2.5-pro`, `x-ai/grok-4`,
/// `anthropic/claude-opus-4.5`, `typesafe/jev-latest`) before matching:
/// - Anthropic: `opus` ($15/$75), `haiku` ($0.80/$4), `sonnet`/`fable` ($3/$15) — 0.10x cache read, 1.25x cache write
/// - OpenAI / Codex: `gpt-5*`/`codex*` ($1.25/$10; mini/nano $0.25/$2), `o3*` ($2/$8), `o4-mini`/`o3-mini` ($1.10/$4.40), `gpt-4*` ($2.50/$10; mini/nano $0.40/$1.60)
/// - Google Gemini: `gemini-*flash-lite` ($0.10/$0.40), `gemini-*flash` ($0.30/$2.50), `gemini-*` ($1.25/$10)
/// - xAI Grok: `grok-*mini`/`grok-*fast` ($0.30/$0.50), `grok-*` ($3/$15)
/// - TypeSafe Jev: `jev*` ($2/$8)
/// - default fallback: $3 / $15 (Sonnet-class)
pub fn model_pricing(model: &str) -> ModelPricing {
    let lower = model.trim().to_ascii_lowercase();
    let id = lower.rsplit('/').next().unwrap_or(&lower);

    // Anthropic Claude models (preserved exact rates & multipliers).
    if id.contains("opus") {
        return ModelPricing::anthropic(15.0, 75.0);
    }
    if id.contains("haiku") {
        return ModelPricing::anthropic(0.80, 4.0);
    }
    if id.contains("sonnet") || id.contains("fable") || id.starts_with("claude") {
        return ModelPricing::anthropic(3.0, 15.0);
    }

    // OpenAI / Codex models.
    if id.starts_with("gpt-5") || id.contains("codex") {
        if id.contains("mini") || id.contains("nano") {
            return ModelPricing::cached(0.25, 2.0, 0.025, 0.25);
        }
        return ModelPricing::cached(1.25, 10.0, 0.125, 1.25);
    }
    if id.starts_with("o4") || (id.starts_with("o3") && id.contains("mini")) {
        return ModelPricing::cached(1.10, 4.40, 0.275, 1.10);
    }
    if id.starts_with("o3") {
        return ModelPricing::cached(2.0, 8.0, 0.50, 2.0);
    }
    if id.starts_with("gpt-") || id.starts_with("chatgpt-") {
        if id.contains("mini") || id.contains("nano") {
            return ModelPricing::cached(0.40, 1.60, 0.10, 0.40);
        }
        return ModelPricing::cached(2.50, 10.0, 1.25, 2.50);
    }

    // Google Gemini models.
    if id.starts_with("gemini") {
        if id.contains("flash-lite") || id.contains("lite") {
            return ModelPricing::cached(0.10, 0.40, 0.025, 0.10);
        }
        if id.contains("flash") {
            return ModelPricing::cached(0.30, 2.50, 0.075, 0.30);
        }
        return ModelPricing::cached(1.25, 10.0, 0.3125, 1.25);
    }

    // xAI Grok models.
    if id.starts_with("grok") {
        if id.contains("mini") || id.contains("fast") {
            return ModelPricing::cached(0.30, 0.50, 0.075, 0.30);
        }
        return ModelPricing::cached(3.0, 15.0, 0.75, 3.0);
    }

    // TypeSafe Jev models.
    if id.starts_with("jev") {
        return ModelPricing::cached(2.0, 8.0, 0.20, 2.0);
    }

    // Sonnet-class default fallback.
    ModelPricing::anthropic(3.0, 15.0)
}

/// Estimate `(api_cost_usd, cache_savings_usd)` for a request's token usage.
///
/// Cache savings compare the model's `cache_read_per_mtok` against uncached `input_per_mtok`.
pub fn estimate_cost_and_savings(model: &str, usage: &UsageTotals) -> (f64, f64) {
    let pricing = model_pricing(model);
    let in_mtok = usage.input_tokens as f64 / TOKENS_PER_MTOK;
    let out_mtok = usage.output_tokens as f64 / TOKENS_PER_MTOK;
    let cache_write_mtok = usage.cache_creation_input_tokens as f64 / TOKENS_PER_MTOK;
    let cache_read_mtok = usage.cache_read_input_tokens as f64 / TOKENS_PER_MTOK;

    let api_cost = in_mtok * pricing.input_per_mtok
        + out_mtok * pricing.output_per_mtok
        + cache_write_mtok * pricing.cache_write_per_mtok
        + cache_read_mtok * pricing.cache_read_per_mtok;
    let cache_savings =
        cache_read_mtok * (pricing.input_per_mtok - pricing.cache_read_per_mtok).max(0.0);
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
    versions: BTreeMap<String, ObservedVersion>,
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
            versions: BTreeMap::new(),
        }
    }

    fn record_version(&mut self, component: &str, version: String, now: DateTime<Utc>) {
        if let Some(existing) = self.versions.get_mut(component) {
            if now >= existing.last_seen {
                existing.version = version;
                existing.last_seen = now;
            }
            return;
        }
        if self.versions.len() >= MAX_VERSIONS_PER_CLIENT {
            return;
        }
        self.versions.insert(
            component.to_string(),
            ObservedVersion {
                component: component.to_string(),
                version,
                last_seen: now,
            },
        );
    }

    fn to_activity(&self, versions: Vec<ComponentVersionStatus>) -> ClientActivity {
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
            versions,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct HourlyBucket {
    savings_usd: f64,
    cache_busts: u32,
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
    hourly_buckets: BTreeMap<i64, HourlyBucket>,
    recent_cache_hit_pct: VecDeque<f64>,
    recent_ttft_ms: VecDeque<u64>,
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

        // Rolling hourly buckets for 24h savings & cache-bust micro-charts.
        let hour_idx = event.timestamp.timestamp().div_euclid(3600);
        let bucket = self.hourly_buckets.entry(hour_idx).or_default();
        bucket.savings_usd += cache_savings;
        if event.cache_bust {
            bucket.cache_busts = bucket.cache_busts.saturating_add(1);
        }
        let min_keep_hour = hour_idx - HOURLY_BUCKET_RETENTION_HOURS;
        self.hourly_buckets.retain(|&h, _| h >= min_keep_hour);

        // Rolling per-request prompt-cache hit percentage sparkline.
        let prompt_denom = event
            .usage
            .input_tokens
            .saturating_add(event.usage.cache_creation_input_tokens)
            .saturating_add(event.usage.cache_read_input_tokens);
        if prompt_denom > 0 {
            let hit_pct = (event.usage.cache_read_input_tokens as f64 / prompt_denom as f64)
                .clamp(0.0, 1.0)
                * 100.0;
            self.recent_cache_hit_pct.push_back(hit_pct);
            while self.recent_cache_hit_pct.len() > MAX_RECENT_CACHE_HIT_SAMPLES {
                self.recent_cache_hit_pct.pop_front();
            }
        }

        // Rolling TTFT samples for histogram + p50/p95 percentiles.
        if let Some(ms) = event.ttft_ms {
            self.recent_ttft_ms.push_back(ms);
            while self.recent_ttft_ms.len() > MAX_RECENT_TTFT_SAMPLES {
                self.recent_ttft_ms.pop_front();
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
        let jitter = Duration::seconds(WINDOW_RESET_JITTER_SECS);
        let cal = self.calibration.entry(account_id.clone()).or_default();
        let older_window = matches!(
            (cal.anchor_reset_at, reset_at),
            (Some(prev_r), Some(new_r)) if prev_r - new_r > jitter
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
                    (Some(prev_r), Some(new_r)) if new_r - prev_r > jitter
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
        // Coalesce repeated same-window samples within each 5-minute bucket (while keeping
        // the earliest anchor) so sustained high-frequency traffic never evicts the baseline
        // below MIN_BURN_SPAN_SECS.
        let samples = self.burn_samples.entry(account_id.clone()).or_default();
        if samples.back().is_some_and(|last| now < last.timestamp) {
            return;
        }
        let sample = BurnSample {
            timestamp: now,
            weekly_util: util,
            reset_at,
        };
        let same_reset = |a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>| match (a, b) {
            (None, None) => true,
            (Some(ra), Some(rb)) => (ra - rb).num_seconds().abs() <= WINDOW_RESET_JITTER_SECS,
            _ => false,
        };
        let bucket_of = |ts: DateTime<Utc>| ts.timestamp().div_euclid(BURN_SAMPLE_BUCKET_SECS);
        let coalesce_back = samples.back().is_some_and(|last| {
            last.timestamp == now
                || (samples.len() >= 2
                    && bucket_of(last.timestamp) == bucket_of(now)
                    && same_reset(last.reset_at, reset_at)
                    && util + FLOAT_EPS >= last.weekly_util)
        });
        if coalesce_back && let Some(last) = samples.back_mut() {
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

    /// Passively record observed edge and/or coding-agent CLI versions for a client key.
    ///
    /// Does not modify token or request counters so control-plane or non-2xx requests still
    /// update version visibility without skewing usage metrics.
    pub fn record_client_versions(
        &mut self,
        client_name: &str,
        scope_summary: &str,
        restricted: bool,
        edge_version: Option<&str>,
        cli: Option<(&str, &str)>,
        now: DateTime<Utc>,
    ) {
        let edge_ver = edge_version.and_then(sanitize_version);
        let cli_ver = cli.and_then(|(comp, ver)| {
            let comp = comp.trim();
            (!comp.is_empty()).then(|| sanitize_version(ver).map(|v| (comp.to_string(), v)))?
        });
        if edge_ver.is_none() && cli_ver.is_none() {
            return;
        }
        let client = self
            .clients
            .entry(client_name.to_string())
            .or_insert_with(|| {
                ClientState::new(
                    client_name.to_string(),
                    scope_summary.to_string(),
                    restricted,
                )
            });
        if client.last_seen.is_none_or(|prev| now >= prev) {
            client.scope_summary = scope_summary.to_string();
            client.restricted = restricted;
        }
        if let Some(ver) = edge_ver {
            client.record_version("edge", ver, now);
        }
        if let Some((comp, ver)) = cli_ver {
            client.record_version(&comp, ver, now);
        }
    }

    /// Computes fleet-relative version statuses for every observed client key plus an
    /// aggregate fleet drift summary across hubs, edges, and agent CLIs.
    pub fn fleet_version_statuses(
        &self,
        hub_id: &str,
        hub_version: &str,
        peers: &[PeerStatus],
    ) -> (
        BTreeMap<String, Vec<ComponentVersionStatus>>,
        FleetVersionSummary,
    ) {
        let mut best: BTreeMap<String, (ParsedVersion, String, String)> = BTreeMap::new();
        let consider = |best: &mut BTreeMap<String, (ParsedVersion, String, String)>,
                        component: &str,
                        raw_ver: &str,
                        source: &str| {
            let Some(parsed) = ParsedVersion::parse(raw_ver) else {
                return;
            };
            let normalized = parsed.as_str().to_string();
            match best.get_mut(component) {
                None => {
                    best.insert(
                        component.to_string(),
                        (parsed, normalized, source.to_string()),
                    );
                }
                Some((cur_parsed, cur_raw, cur_src)) => {
                    let cmp = parsed.cmp(cur_parsed);
                    if cmp.is_gt() || (cmp.is_eq() && source < cur_src.as_str()) {
                        *cur_parsed = parsed;
                        *cur_raw = normalized;
                        *cur_src = source.to_string();
                    }
                }
            }
        };

        // Hubs seed both "hub" and the baseline for "edge" so edges trailing a freshly
        // upgraded hub show drift immediately.
        let mut hub_versions: Vec<(&str, &str)> = Vec::new();
        if ParsedVersion::parse(hub_version).is_some() {
            hub_versions.push((hub_id, hub_version));
            consider(&mut best, "hub", hub_version, hub_id);
            consider(&mut best, "edge", hub_version, hub_id);
        }
        for peer in peers {
            if !peer.reachable {
                continue;
            }
            if let Some(ver) = peer.software_version.as_deref()
                && ParsedVersion::parse(ver).is_some()
            {
                hub_versions.push((peer.id.as_str(), ver));
                consider(&mut best, "hub", ver, &peer.id);
                consider(&mut best, "edge", ver, &peer.id);
            }
        }

        // Fold in all passively observed client versions.
        for (client_name, client) in &self.clients {
            for obs in client.versions.values() {
                consider(&mut best, &obs.component, &obs.version, client_name);
            }
        }

        // Evaluate per-client version statuses and track per-component counts.
        let mut per_client: BTreeMap<String, Vec<ComponentVersionStatus>> = BTreeMap::new();
        let mut component_counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();

        for (client_name, client) in &self.clients {
            if client.versions.is_empty() {
                continue;
            }
            let mut list: Vec<ComponentVersionStatus> = client
                .versions
                .values()
                .map(|obs| {
                    let parsed = ParsedVersion::parse(&obs.version);
                    let (behind, latest_in_fleet, latest_on) =
                        match (parsed, best.get(&obs.component)) {
                            (Some(p), Some((best_p, best_raw, best_src))) if p < *best_p => {
                                (true, Some(best_raw.clone()), Some(best_src.clone()))
                            }
                            _ => (false, None, None),
                        };
                    let counts = component_counts.entry(obs.component.clone()).or_default();
                    counts.0 += 1;
                    if behind {
                        counts.1 += 1;
                    }
                    ComponentVersionStatus {
                        component: obs.component.clone(),
                        version: obs.version.clone(),
                        last_seen: obs.last_seen,
                        latest_in_fleet,
                        latest_on,
                        behind,
                    }
                })
                .collect();
            // Show "edge" first when present, then agent CLIs alphabetically.
            list.sort_by(|a, b| {
                let a_edge = a.component == "edge";
                let b_edge = b.component == "edge";
                b_edge
                    .cmp(&a_edge)
                    .then_with(|| a.component.cmp(&b.component))
            });
            per_client.insert(client_name.clone(), list);
        }

        let mut summary_components = Vec::new();
        let mut behind_total = 0usize;

        // Include hub cluster drift summary when 2+ hubs report software versions.
        if hub_versions.len() >= 2
            && let Some((best_p, best_raw, best_src)) = best.get("hub")
        {
            let hub_behind = hub_versions
                .iter()
                .filter(|(_, ver)| ParsedVersion::parse(ver).is_some_and(|p| p < *best_p))
                .count();
            behind_total += hub_behind;
            summary_components.push(FleetComponentSummary {
                component: "hub".to_string(),
                latest_version: best_raw.clone(),
                latest_on: best_src.clone(),
                observed_count: hub_versions.len(),
                behind_count: hub_behind,
            });
        }

        // Order "edge" before CLI components for readability.
        let mut client_comp_names: Vec<String> = component_counts.keys().cloned().collect();
        client_comp_names.sort_by(|a, b| {
            let a_edge = a == "edge";
            let b_edge = b == "edge";
            b_edge.cmp(&a_edge).then_with(|| a.cmp(b))
        });
        for comp in client_comp_names {
            if let (Some(&(observed_count, behind_count)), Some((_, best_raw, best_src))) =
                (component_counts.get(&comp), best.get(&comp))
            {
                behind_total += behind_count;
                summary_components.push(FleetComponentSummary {
                    component: comp,
                    latest_version: best_raw.clone(),
                    latest_on: best_src.clone(),
                    observed_count,
                    behind_count,
                });
            }
        }

        (
            per_client,
            FleetVersionSummary {
                components: summary_components,
                behind_total,
            },
        )
    }

    /// Build a complete telemetry snapshot with normalized empirical capacity estimates.
    pub fn snapshot(&self, accounts: &[AccountRecord], now: DateTime<Utc>) -> TelemetrySnapshot {
        self.snapshot_with_fleet(accounts, "hub", env!("CARGO_PKG_VERSION"), &[], now)
    }

    /// Build a complete telemetry snapshot including fleet-relative version drift across
    /// hubs, edges, and passively observed agent CLIs.
    pub fn snapshot_with_fleet(
        &self,
        accounts: &[AccountRecord],
        hub_id: &str,
        hub_version: &str,
        peers: &[PeerStatus],
        now: DateTime<Utc>,
    ) -> TelemetrySnapshot {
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

        let (mut client_versions, fleet_versions) =
            self.fleet_version_statuses(hub_id, hub_version, peers);
        let clients = self
            .clients
            .values()
            .map(|c| {
                let versions = client_versions.remove(&c.client_name).unwrap_or_default();
                c.to_activity(versions)
            })
            .collect();

        let current_hour = now.timestamp().div_euclid(3600);
        let start_hour = current_hour - (HOURLY_BUCKET_COUNT as i64 - 1);
        let mut hourly_savings_usd = Vec::with_capacity(HOURLY_BUCKET_COUNT);
        let mut hourly_cache_busts = Vec::with_capacity(HOURLY_BUCKET_COUNT);
        for h in start_hour..=current_hour {
            if let Some(b) = self.hourly_buckets.get(&h) {
                hourly_savings_usd.push(b.savings_usd);
                hourly_cache_busts.push(b.cache_busts);
            } else {
                hourly_savings_usd.push(0.0);
                hourly_cache_busts.push(0);
            }
        }

        let mut ttft_histogram_ms = vec![0u32; TTFT_HISTOGRAM_BINS];
        for &ms in &self.recent_ttft_ms {
            let bin = ((ms / TTFT_HISTOGRAM_BIN_MS) as usize).min(TTFT_HISTOGRAM_BINS - 1);
            ttft_histogram_ms[bin] = ttft_histogram_ms[bin].saturating_add(1);
        }
        let (ttft_p50_ms, ttft_p95_ms) = if self.recent_ttft_ms.is_empty() {
            (None, None)
        } else {
            let mut sorted: Vec<u64> = self.recent_ttft_ms.iter().copied().collect();
            sorted.sort_unstable();
            (
                Some(percentile_u64(&sorted, 0.50)),
                Some(percentile_u64(&sorted, 0.95)),
            )
        };

        TelemetrySnapshot {
            generated_at: Some(now),
            totals: self.totals.clone(),
            cache_hit_rate: self.totals.cache_hit_rate(),
            accounts: account_views,
            clients,
            by_model: self.by_model.clone(),
            hourly_savings_usd,
            hourly_cache_busts,
            recent_cache_hit_pct: self.recent_cache_hit_pct.iter().copied().collect(),
            ttft_histogram_ms,
            ttft_p50_ms,
            ttft_p95_ms,
            fleet_versions,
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

fn percentile_u64(sorted: &[u64], q: f64) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let idx = (((n - 1) as f64) * q.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(n - 1)]
}

#[cfg(test)]
mod micro_chart_telemetry_tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn rolling_micro_chart_buckets_and_percentiles_track_real_requests() {
        let mut tracker = TelemetryTracker::new();
        let base = Utc.with_ymd_and_hms(2026, 12, 4, 15, 30, 0).unwrap();

        // Empty tracker produces flat 24h baselines and None percentiles.
        let empty = tracker.snapshot(&[], base);
        assert_eq!(empty.hourly_savings_usd.len(), 24);
        assert_eq!(empty.hourly_cache_busts.len(), 24);
        assert!(empty.hourly_savings_usd.iter().all(|&v| v == 0.0));
        assert!(empty.hourly_cache_busts.iter().all(|&v| v == 0));
        assert!(empty.recent_cache_hit_pct.is_empty());
        assert_eq!(empty.ttft_histogram_ms, vec![0; 16]);
        assert_eq!(empty.ttft_p50_ms, None);
        assert_eq!(empty.ttft_p95_ms, None);

        // Record requests across two hours with varying TTFT and a cache bust.
        let usage_warm = UsageTotals {
            input_tokens: 10_000,
            output_tokens: 2_000,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 90_000,
        };
        tracker.record_request(RequestTelemetryInput {
            timestamp: base - Duration::hours(2),
            account_id: AccountId::new("a1"),
            client_name: "client-a".into(),
            scope_summary: "all".into(),
            restricted: false,
            model: "claude-opus-5-5".into(),
            usage: usage_warm.clone(),
            ttft_ms: Some(450),
            cache_bust: true,
        });
        tracker.record_request(RequestTelemetryInput {
            timestamp: base,
            account_id: AccountId::new("a1"),
            client_name: "client-a".into(),
            scope_summary: "all".into(),
            restricted: false,
            model: "claude-opus-5-5".into(),
            usage: usage_warm,
            ttft_ms: Some(1_150),
            cache_bust: false,
        });
        tracker.record_request(RequestTelemetryInput {
            timestamp: base,
            account_id: AccountId::new("a1"),
            client_name: "client-a".into(),
            scope_summary: "all".into(),
            restricted: false,
            model: "claude-opus-5-5".into(),
            usage: UsageTotals {
                input_tokens: 50_000,
                output_tokens: 1_000,
                cache_creation_input_tokens: 50_000,
                cache_read_input_tokens: 0,
            },
            ttft_ms: Some(3_400),
            cache_bust: false,
        });

        let snap = tracker.snapshot(&[], base);
        assert_eq!(snap.hourly_savings_usd.len(), 24);
        assert_eq!(snap.hourly_cache_busts.len(), 24);
        // Index 23 is current hour, index 21 is 2 hours earlier.
        assert_eq!(snap.hourly_cache_busts[21], 1);
        assert_eq!(snap.hourly_cache_busts[23], 0);
        assert!(snap.hourly_savings_usd[21] > 0.0);
        assert!(snap.hourly_savings_usd[23] > 0.0);
        assert_eq!(snap.recent_cache_hit_pct.len(), 3);
        assert!((snap.recent_cache_hit_pct[0] - 90.0).abs() < 1e-6);
        assert!((snap.recent_cache_hit_pct[2] - 0.0).abs() < 1e-6);
        // TTFT bins: 450ms -> bin 2, 1150ms -> bin 5, 3400ms -> bin 15 (3000ms+)
        assert_eq!(snap.ttft_histogram_ms[2], 1);
        assert_eq!(snap.ttft_histogram_ms[5], 1);
        assert_eq!(snap.ttft_histogram_ms[15], 1);
        assert_eq!(snap.ttft_p50_ms, Some(1_150));
        assert_eq!(snap.ttft_p95_ms, Some(3_400));
    }
}

#[cfg(test)]
mod multi_provider_pricing_tests {
    use super::*;

    #[test]
    fn non_anthropic_models_and_gateway_prefixes_have_sensible_pricing() {
        let gpt5 = model_pricing("gpt-5");
        assert_eq!(gpt5, model_pricing("openai/gpt-5"));
        assert_eq!(gpt5, model_pricing("gpt-5.3-codex"));
        assert!(gpt5.input_per_mtok > 0.0 && gpt5.cache_read_per_mtok < gpt5.input_per_mtok);

        let gpt5_mini = model_pricing("gpt-5.4-mini");
        assert!(gpt5_mini.input_per_mtok < gpt5.input_per_mtok);

        let o3 = model_pricing("o3");
        let o4_mini = model_pricing("o4-mini");
        assert!(o4_mini.input_per_mtok < o3.input_per_mtok);

        let gemini_pro = model_pricing("gemini-2.5-pro");
        assert_eq!(gemini_pro, model_pricing("google/gemini-2.5-pro"));
        assert_eq!(gemini_pro, model_pricing("gemini-4-neon"));
        let gemini_flash = model_pricing("gemini-2.5-flash");
        let gemini_lite = model_pricing("gemini-2.5-flash-lite");
        assert!(gemini_lite.input_per_mtok < gemini_flash.input_per_mtok);
        assert!(gemini_flash.input_per_mtok < gemini_pro.input_per_mtok);

        let grok = model_pricing("grok-4.7");
        assert_eq!(grok, model_pricing("x-ai/grok-4"));
        let grok_fast = model_pricing("grok-4-fast");
        assert!(grok_fast.input_per_mtok < grok.input_per_mtok);

        let jev = model_pricing("jev-latest");
        assert_eq!(jev, model_pricing("typesafe/jev-latest"));
        assert!(jev.input_per_mtok > 0.0 && jev.output_per_mtok > jev.input_per_mtok);

        // Cached tokens produce positive cache savings across every non-Anthropic provider.
        let usage = UsageTotals {
            input_tokens: 100_000,
            output_tokens: 50_000,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 500_000,
        };
        for model in [
            "gpt-5",
            "o3",
            "o4-mini",
            "gpt-5.3-codex",
            "gemini-4-neon",
            "grok-4.7",
            "jev-latest",
        ] {
            let (cost, savings) = estimate_cost_and_savings(model, &usage);
            assert!(cost > 0.0, "{model}: cost={cost}");
            assert!(savings > 0.0, "{model}: savings={savings}");
        }
    }
}

#[cfg(test)]
mod fleet_version_drift_tests {
    use super::*;
    use chrono::TimeZone;
    use switchgear_core::ClusterRole;

    #[test]
    fn computes_fleet_relative_drift_across_hubs_edges_and_clis() {
        let mut tracker = TelemetryTracker::new();
        let t1 = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let t2 = t1 + Duration::minutes(5);
        let t_old = t1 - Duration::minutes(10);

        // Laptop runs older edge + older codex alpha + current claude.
        tracker.record_client_versions(
            "laptop-a",
            "all",
            false,
            Some("0.2.1"),
            Some(("codex", "0.164.0-alpha.11.1")),
            t1,
        );
        tracker.record_client_versions(
            "laptop-a",
            "all",
            false,
            None,
            Some(("claude", "2.1.12")),
            t2,
        );
        // Out-of-order older packet must not clobber newer version.
        tracker.record_client_versions(
            "laptop-a",
            "all",
            false,
            Some("0.2.0"),
            Some(("claude", "2.0.0")),
            t_old,
        );

        // Workstation runs current edge + newer codex release.
        tracker.record_client_versions(
            "workstation-b",
            "all",
            false,
            Some("0.2.2"),
            Some(("codex", "0.174.0")),
            t2,
        );

        let peers = vec![PeerStatus {
            id: "hub-standby".into(),
            url: "http://127.0.0.1:9002".into(),
            role: ClusterRole::Standby,
            reachable: true,
            generation: 1,
            seq: 1,
            last_seen: Some(t2),
            rtt_ms: Some(4),
            sync_lag_ms: Some(0),
            oauth_refresh_providers: None,
            software_version: Some("0.2.1".into()),
        }];

        let (per_client, summary) = tracker.fleet_version_statuses("hub-primary", "0.2.2", &peers);

        let laptop = &per_client["laptop-a"];
        assert_eq!(laptop.len(), 3);
        // "edge" is sorted first.
        assert_eq!(laptop[0].component, "edge");
        assert_eq!(laptop[0].version, "0.2.1");
        assert!(laptop[0].behind);
        assert_eq!(laptop[0].latest_in_fleet.as_deref(), Some("0.2.2"));
        assert_eq!(laptop[0].latest_on.as_deref(), Some("hub-primary"));

        assert_eq!(laptop[1].component, "claude");
        assert_eq!(laptop[1].version, "2.1.12");
        assert!(!laptop[1].behind);

        assert_eq!(laptop[2].component, "codex");
        assert_eq!(laptop[2].version, "0.164.0-alpha.11.1");
        assert!(laptop[2].behind);
        assert_eq!(laptop[2].latest_in_fleet.as_deref(), Some("0.174.0"));
        assert_eq!(laptop[2].latest_on.as_deref(), Some("workstation-b"));

        let ws = &per_client["workstation-b"];
        assert!(ws.iter().all(|v| !v.behind));

        // 1 behind hub + 1 behind edge + 1 behind codex = 3 total.
        assert_eq!(summary.behind_total, 3);
        let hub_comp = summary
            .components
            .iter()
            .find(|c| c.component == "hub")
            .unwrap();
        assert_eq!(hub_comp.latest_version, "0.2.2");
        assert_eq!(hub_comp.latest_on, "hub-primary");
        assert_eq!(hub_comp.behind_count, 1);
    }
}
