//! Pure, side-effect-free per-account evaluation: eligibility filters, the overage guard,
//! and the pacing metrics every routing policy scores from.

use chrono::{DateTime, Utc};
use switchgear_core::{AccountRecord, ExclusionReason, RoutingRequest, WindowState, WindowStatus};

/// Hours in a full weekly window; also the assumed horizon when a reset time is unknown.
pub const WEEK_HOURS: f64 = 168.0;
/// Below this many hours to the weekly reset, 5h session caps start to bound how much
/// of the remaining weekly quota can still be drained.
pub const BOTTLENECK_HORIZON_HOURS: f64 = 48.0;
/// Length of a short session window, in hours.
pub const SESSION_WINDOW_HOURS: f64 = 5.0;
/// Approximate share of a weekly quota that one full 5h session window can burn.
pub const WEEKLY_SHARE_PER_SESSION_WINDOW: f64 = 0.15;
/// A session window with less headroom than this gets no bottleneck boost: it is about to cap.
pub const MIN_SESSION_HEADROOM_FOR_BOOST: f64 = 0.10;
/// Model-family matcher (`opus`, `sonnet`, `haiku`, `fable`, `mythos`), shared with the
/// providers so the buckets they record and the buckets the scheduler checks always agree.
pub use switchgear_core::model_family;

/// A window's utilization and status as the scheduler should treat them at `now`.
///
/// A window whose `reset_at` has passed counts as fresh (`0.0`, `Allowed`) until the
/// next upstream observation refreshes it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EffectiveWindow {
    pub utilization: f64,
    pub status: WindowStatus,
    pub reset: bool,
}

pub fn effective_window(window: &WindowState, now: DateTime<Utc>) -> EffectiveWindow {
    if window.has_reset(now) {
        EffectiveWindow {
            utilization: 0.0,
            status: WindowStatus::Allowed,
            reset: true,
        }
    } else {
        EffectiveWindow {
            utilization: window.utilization.max(0.0),
            status: window.status,
            reset: false,
        }
    }
}

/// True if a `model_buckets` key applies to `model`: an exact (case-insensitive) match,
/// or both name the same model family (`opus` / `seven_day_opus` vs `claude-opus-4-5`).
pub fn bucket_matches(key: &str, model: &str) -> bool {
    if key.eq_ignore_ascii_case(model) {
        return true;
    }
    matches!((model_family(key), model_family(model)), (Some(a), Some(b)) if a == b)
}

/// Pre-scoring filters, in order: provider, enabled, already tried, client-key scope,
/// paused, cooldown, then the quota/overage guard.
///
/// An account outside the request's client-key scope is excluded here, before overrides
/// and session affinity are considered, so neither a Pin nor a sticky session can route a
/// scoped key to it.
pub fn exclusion(
    account: &AccountRecord,
    req: &RoutingRequest,
    paused: bool,
    overage_guard_threshold: f64,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    if account.config.provider != req.provider {
        return Some(ExclusionReason::WrongProvider);
    }
    if !account.config.enabled {
        return Some(ExclusionReason::Disabled);
    }
    if req.exclude.contains(&account.config.id) {
        return Some(ExclusionReason::AlreadyTried);
    }
    if let Some(scope) = &req.scope
        && !scope.allows(&account.config)
    {
        return Some(ExclusionReason::NotInKeyScope);
    }
    if paused {
        return Some(ExclusionReason::PausedOverride);
    }
    if account.health.is_in_cooldown(now) {
        return Some(ExclusionReason::InCooldown);
    }
    quota_exclusion(account, &req.model, overage_guard_threshold, now)
}

/// The overage guard.
///
/// With `allow_overage = false`, a window counts as exhausted when upstream rejects it
/// *or* its utilization reaches `threshold`, so the account stops before any paid overage.
/// The reason is `OverageGuardTripped` when upstream reports overage as available (the next
/// request would be billed), else the specific cap that was reached.
///
/// With `allow_overage = true`, only a hard upstream rejection excludes the account, and only
/// when overage is not available to absorb it.
pub fn quota_exclusion(
    account: &AccountRecord,
    model: &str,
    threshold: f64,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    let quota = &account.quota;
    let allow_overage = account.config.allow_overage;
    let overage_available = quota
        .overage
        .as_ref()
        .is_some_and(|o| o.status == WindowStatus::Allowed);

    let tripped = |window: &WindowState| -> bool {
        let eff = effective_window(window, now);
        let hard = eff.status.is_exhausted();
        if allow_overage {
            hard && !overage_available
        } else {
            hard || eff.utilization >= threshold
        }
    };

    let cap = if quota.session_5h.as_ref().is_some_and(tripped) {
        Some(ExclusionReason::SessionCapReached)
    } else if quota.weekly_7d.as_ref().is_some_and(tripped) {
        Some(ExclusionReason::WeeklyCapReached)
    } else if quota
        .model_buckets
        .iter()
        .any(|(key, window)| bucket_matches(key, model) && tripped(window))
    {
        Some(ExclusionReason::ModelBucketCapReached)
    } else {
        None
    };

    cap.map(|reason| {
        if !allow_overage && overage_available {
            ExclusionReason::OverageGuardTripped
        } else {
            reason
        }
    })
}

/// Pacing metrics for one account at `now`, shared by every policy and by `explain`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PacingMetrics {
    /// Effective 5h utilization (`0.0` when there is no session window or it has reset).
    pub effective_5h_util: f64,
    /// Session headroom `1.0 - effective_5h_util`, when the account has a session window.
    pub session_5h_remaining: Option<f64>,
    /// Effective weekly utilization (`0.0` when unknown or reset).
    pub effective_7d_util: f64,
    /// `1.0 - effective_7d_util`, clamped to `[0, 1]`.
    pub weekly_remaining: f64,
    /// Hours to the weekly reset, at least `1.0`; `168.0` when unknown.
    pub hours_left: f64,
    /// Fraction a perfectly linear burn would still have left: `hours_left / 168`.
    pub linear_pace_remaining: f64,
    /// `weekly_remaining - linear_pace_remaining`: positive means quota will expire unused.
    pub pacing_surplus: f64,
    /// Whether the account has a 5h session cap (config override, else inferred).
    pub has_session_limit: bool,
    /// `ceil(hours_left / 5)` when the bottleneck horizon applies.
    pub remaining_5h_windows: Option<f64>,
    /// Urgency multiplier (`>= 1.0`) for session-capped accounts close to their weekly reset.
    pub bottleneck_boost: f64,
}

pub fn pacing_metrics(account: &AccountRecord, now: DateTime<Utc>) -> PacingMetrics {
    let quota = &account.quota;
    let has_session_limit = account
        .config
        .has_session_limit
        .unwrap_or_else(|| quota.inferred_has_session_limit());

    let session = quota.session_5h.as_ref().map(|w| effective_window(w, now));
    let effective_5h_util = session.map_or(0.0, |s| s.utilization);
    let session_5h_remaining = session.map(|s| (1.0 - s.utilization).clamp(0.0, 1.0));

    let weekly = quota.weekly_7d.as_ref();
    let weekly_eff = weekly.map(|w| effective_window(w, now));
    let effective_7d_util = weekly_eff.map_or(0.0, |w| w.utilization);
    let weekly_remaining = (1.0 - effective_7d_util).clamp(0.0, 1.0);

    let hours_left = match (weekly, weekly_eff) {
        (Some(w), Some(eff)) if !eff.reset => w
            .secs_until_reset(now)
            .map_or(WEEK_HOURS, |secs| (secs as f64 / 3600.0).max(1.0)),
        _ => WEEK_HOURS,
    };
    let linear_pace_remaining = (hours_left / WEEK_HOURS).clamp(0.0, 1.0);
    let pacing_surplus = weekly_remaining - linear_pace_remaining;

    let session_headroom = if has_session_limit {
        session_5h_remaining.unwrap_or(1.0)
    } else {
        1.0
    };
    let (bottleneck_boost, remaining_5h_windows) = bottleneck_boost(
        has_session_limit,
        hours_left,
        weekly_remaining,
        session_headroom,
    );

    PacingMetrics {
        effective_5h_util,
        session_5h_remaining,
        effective_7d_util,
        weekly_remaining,
        hours_left,
        linear_pace_remaining,
        pacing_surplus,
        has_session_limit,
        remaining_5h_windows,
        bottleneck_boost,
    }
}

/// Urgency boost for a session-capped account within 48h of its weekly reset.
///
/// Each remaining 5h window can only burn a slice of the weekly quota, so as the deadline
/// approaches, the account must be drained harder. With `h = hours_left`:
///
/// * `base = 1.0 + (48 - h) / 24 * 1.5`, rising linearly from `1.0` at 48h to `4.0` at 0h
///   (`pacing_metrics` floors `h` at 1h, so `3.9375` in practice).
/// * `drainable = ceil(h / 5) * 0.15`, the weekly share the remaining 5h windows can burn.
///   When `weekly_remaining > drainable`, `base` is multiplied by
///   `1.0 + min((weekly_remaining - drainable) / weekly_remaining, 1.0)`, a factor in `(1, 2]`.
///
/// The result is clamped to at least `1.0`, so the multiplier lies in `[1.0, 8.0]`. Returns
/// `(1.0, None)` outside the 48h horizon or without a session cap, and `(1.0, Some(windows))`
/// when the current session window has `MIN_SESSION_HEADROOM_FOR_BOOST` or less headroom.
pub fn bottleneck_boost(
    has_session_limit: bool,
    hours_left: f64,
    weekly_remaining: f64,
    session_headroom: f64,
) -> (f64, Option<f64>) {
    if !has_session_limit || hours_left > BOTTLENECK_HORIZON_HOURS {
        return (1.0, None);
    }
    let windows = (hours_left / SESSION_WINDOW_HOURS).ceil();
    if session_headroom <= MIN_SESSION_HEADROOM_FOR_BOOST {
        return (1.0, Some(windows));
    }
    let mut boost = 1.0 + ((BOTTLENECK_HORIZON_HOURS - hours_left) / 24.0) * 1.5;
    let drainable = windows * WEEKLY_SHARE_PER_SESSION_WINDOW;
    if weekly_remaining > drainable {
        boost *= 1.0 + ((weekly_remaining - drainable) / weekly_remaining).min(1.0);
    }
    (boost.max(1.0), Some(windows))
}

/// Short human-readable name for an exclusion reason.
pub fn exclusion_text(reason: &ExclusionReason) -> &'static str {
    match reason {
        ExclusionReason::Disabled => "disabled",
        ExclusionReason::WrongProvider => "wrong provider",
        ExclusionReason::AlreadyTried => "already tried for this request",
        ExclusionReason::PausedOverride => "paused by operator override",
        ExclusionReason::InCooldown => "in cooldown",
        ExclusionReason::SessionCapReached => "5h session cap reached",
        ExclusionReason::WeeklyCapReached => "weekly cap reached",
        ExclusionReason::ModelBucketCapReached => "model bucket cap reached",
        ExclusionReason::OverageGuardTripped => "overage guard tripped (would bill paid overage)",
        ExclusionReason::NotInKeyScope => {
            "outside the client key's scope (not in its allowed accounts or tags)"
        }
    }
}
