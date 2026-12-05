//! Pool fuel-gauge forecaster: capacity-weighted remaining quota, rolling burn rate,
//! runway classification, refill estimation, and expiry-waste warnings.

use chrono::{DateTime, Duration, Utc};
use switchgear_core::{
    AccountForecast, AccountId, AccountRecord, PoolForecast, ProviderKind, RunwayStatus,
    WINDOW_RESET_JITTER_SECS,
};

use crate::evaluate::effective_window;
use crate::telemetry::TelemetryTracker;

/// Lookback horizon (in hours) for computing rolling weekly burn rate per account.
pub const BURN_LOOKBACK_HOURS: i64 = 24;
/// Minimum span (in seconds) between the first and last burn sample to compute a burn rate.
pub const MIN_BURN_SPAN_SECS: i64 = 300;
/// Minimum pool burn rate (percentage points / hour) considered active for runway projection.
pub const MIN_ACTIVE_BURN_PCT_PER_HOUR: f64 = 0.001;
/// Pool remaining threshold (percentage) below which the pool is classified as `WillRunDry`.
pub const CRITICAL_REMAINING_PCT: f64 = 5.0;
/// Safety margin multiplier for classifying runway as `Tight` relative to the next refill.
pub const TIGHT_RUNWAY_MULTIPLIER: f64 = 1.25;
/// Minimum projected unused percentage at reset to trigger an expiry-waste warning.
pub const EXPIRY_WASTE_MIN_PCT: f64 = 15.0;
/// Maximum hours until reset to trigger an expiry-waste warning.
pub const EXPIRY_WASTE_MAX_HOURS: f64 = 48.0;

const FLOAT_EPS: f64 = 1e-9;

/// Compute the deterministic pool fuel gauge and per-account burn/expiry forecast at `now`.
pub fn compute_pool_forecast(
    accounts: &[AccountRecord],
    tracker: &TelemetryTracker,
    provider: Option<ProviderKind>,
    now: DateTime<Utc>,
) -> PoolForecast {
    let mut account_forecasts = Vec::new();
    let mut total_capacity = 0.0;
    let mut weighted_remaining_sum = 0.0;
    let mut weighted_burn_sum = 0.0;

    // Candidate for soonest upcoming weekly reset:
    // (secs_until_reset, used_weighted, account_id, label)
    let mut soonest_refill: Option<(i64, f64, AccountId, String)> = None;

    for account in accounts {
        if !account.config.enabled {
            continue;
        }
        if let Some(target_provider) = provider
            && account.config.provider != target_provider
        {
            continue;
        }

        let cap = account.config.capacity_weight.max(0.0);
        let burn_pct_per_hour = account_burn_pct_per_hour(account, tracker, now);

        let (weekly_remaining_pct, hours_until_reset, projected_unused_at_reset_pct, expiry_waste) =
            match account.quota.weekly_7d.as_ref() {
                Some(weekly) => {
                    let eff = effective_window(weekly, now);
                    let remaining_pct = if eff.reset {
                        100.0
                    } else {
                        ((1.0 - eff.utilization).clamp(0.0, 1.0)) * 100.0
                    };

                    total_capacity += cap;
                    weighted_remaining_sum += remaining_pct * cap;
                    weighted_burn_sum += burn_pct_per_hour * cap;

                    let (hours_left, secs_left) = if eff.reset {
                        (None, None)
                    } else if let Some(reset_at) = weekly.reset_at {
                        let diff = reset_at - now;
                        let secs = diff.num_seconds();
                        if secs > 0 {
                            let hours = diff.num_milliseconds() as f64 / 3_600_000.0;
                            (Some(hours), Some(secs))
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    };

                    if let Some(secs) = secs_left {
                        let used_pct = (100.0 - remaining_pct).clamp(0.0, 100.0);
                        let used_weighted = used_pct * cap;
                        let is_sooner = match &soonest_refill {
                            None => true,
                            Some((best_secs, best_used, best_id, _)) => {
                                secs < *best_secs
                                    || (secs == *best_secs
                                        && (used_weighted > *best_used + FLOAT_EPS
                                            || ((used_weighted - *best_used).abs() <= FLOAT_EPS
                                                && account.config.id < *best_id)))
                            }
                        };
                        if is_sooner {
                            soonest_refill = Some((
                                secs,
                                used_weighted,
                                account.config.id.clone(),
                                account.config.label.clone(),
                            ));
                        }
                    }

                    let (projected_unused, waste_warning) = match hours_left {
                        Some(h) => {
                            let projected =
                                (remaining_pct - burn_pct_per_hour * h).clamp(0.0, 100.0);
                            let warn =
                                projected >= EXPIRY_WASTE_MIN_PCT && h <= EXPIRY_WASTE_MAX_HOURS;
                            (Some(projected), warn)
                        }
                        None => (None, false),
                    };

                    (
                        Some(remaining_pct),
                        hours_left,
                        projected_unused,
                        waste_warning,
                    )
                }
                None => (None, None, None, false),
            };

        account_forecasts.push(AccountForecast {
            account_id: account.config.id.clone(),
            label: account.config.label.clone(),
            capacity_weight: cap,
            weekly_remaining_pct,
            hours_until_reset,
            burn_pct_per_hour,
            projected_unused_at_reset_pct,
            expiry_waste_warning: expiry_waste,
        });
    }

    let overall_remaining_pct = if total_capacity > 0.0 {
        Some((weighted_remaining_sum / total_capacity).clamp(0.0, 100.0))
    } else {
        None
    };

    let pool_burn_pct_per_hour = if total_capacity > 0.0 {
        (weighted_burn_sum / total_capacity).max(0.0)
    } else {
        0.0
    };

    let (next_refill_account, next_refill_label, next_refill_in_secs, next_refill_gain_pct) =
        match soonest_refill {
            Some((secs, used_weighted, acct_id, label)) => {
                let gain = if total_capacity > 0.0 {
                    Some((used_weighted / total_capacity).clamp(0.0, 100.0))
                } else {
                    None
                };
                (Some(acct_id), Some(label), Some(secs), gain)
            }
            None => (None, None, None, None),
        };

    let runway_hours = match overall_remaining_pct {
        Some(rem) if pool_burn_pct_per_hour > MIN_ACTIVE_BURN_PCT_PER_HOUR => {
            Some(rem / pool_burn_pct_per_hour)
        }
        _ => None,
    };

    let next_refill_hours = next_refill_in_secs.map(|secs| secs as f64 / 3600.0);
    let status = classify_runway(overall_remaining_pct, runway_hours, next_refill_hours);
    let summary = build_summary(
        status,
        overall_remaining_pct,
        runway_hours,
        next_refill_label.as_deref(),
        next_refill_in_secs,
        next_refill_gain_pct,
    );

    PoolForecast {
        evaluated_at: Some(now),
        provider,
        overall_remaining_pct,
        total_capacity,
        next_refill_account,
        next_refill_label,
        next_refill_in_secs,
        next_refill_gain_pct,
        pool_burn_pct_per_hour,
        runway_hours,
        status,
        summary,
        accounts: account_forecasts,
    }
}

fn account_burn_pct_per_hour(
    account: &AccountRecord,
    tracker: &TelemetryTracker,
    now: DateTime<Utc>,
) -> f64 {
    let Some(weekly) = account.quota.weekly_7d.as_ref() else {
        return 0.0;
    };
    if weekly.has_reset(now) {
        return 0.0;
    }
    let Some(samples) = tracker.burn_samples(&account.config.id) else {
        return 0.0;
    };

    let cutoff = now - Duration::hours(BURN_LOOKBACK_HOURS);
    let current_reset = weekly.reset_at;

    let matching: Vec<_> = samples
        .iter()
        .filter(|s| {
            s.timestamp >= cutoff
                && s.timestamp <= now
                && same_reset_window(s.reset_at, current_reset)
        })
        .collect();

    if matching.len() < 2 {
        return 0.0;
    }

    // If utilization dropped within the matching samples (e.g. reset without a reset_at timestamp),
    // start from the latest drop so burn reflects only the current monotonic segment.
    let mut start_idx = 0;
    for i in 1..matching.len() {
        if matching[i].weekly_util + FLOAT_EPS < matching[i - 1].weekly_util {
            start_idx = i;
        }
    }
    let active = &matching[start_idx..];
    if active.len() < 2 {
        return 0.0;
    }

    let first = active[0];
    let last = active[active.len() - 1];
    let diff = last.timestamp - first.timestamp;
    if diff.num_seconds() < MIN_BURN_SPAN_SECS {
        return 0.0;
    }

    let span_hours = diff.num_milliseconds() as f64 / 3_600_000.0;
    if span_hours <= 0.0 {
        return 0.0;
    }
    let delta_pct = ((last.weekly_util - first.weekly_util) * 100.0).max(0.0);
    delta_pct / span_hours
}

fn same_reset_window(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(ra), Some(rb)) => (ra - rb).num_seconds().abs() <= WINDOW_RESET_JITTER_SECS,
        _ => false,
    }
}

fn classify_runway(
    overall_remaining_pct: Option<f64>,
    runway_hours: Option<f64>,
    next_refill_hours: Option<f64>,
) -> RunwayStatus {
    if overall_remaining_pct.is_some_and(|rem| rem < CRITICAL_REMAINING_PCT) {
        return RunwayStatus::WillRunDry;
    }
    if let (Some(runway), Some(refill)) = (runway_hours, next_refill_hours) {
        if runway < refill {
            RunwayStatus::WillRunDry
        } else if runway < refill * TIGHT_RUNWAY_MULTIPLIER {
            RunwayStatus::Tight
        } else {
            RunwayStatus::Healthy
        }
    } else {
        RunwayStatus::Healthy
    }
}

fn build_summary(
    status: RunwayStatus,
    overall_remaining_pct: Option<f64>,
    runway_hours: Option<f64>,
    next_refill_label: Option<&str>,
    next_refill_in_secs: Option<i64>,
    next_refill_gain_pct: Option<f64>,
) -> String {
    let Some(remaining) = overall_remaining_pct else {
        return "No weekly quota telemetry available yet".to_string();
    };

    let refill_clause = match (next_refill_label, next_refill_in_secs, next_refill_gain_pct) {
        (Some(label), Some(secs), Some(gain)) => Some(format!(
            "next refill +{gain:.0}% in {} ({label})",
            format_refill_duration(secs)
        )),
        (Some(label), Some(secs), None) => Some(format!(
            "next refill in {} ({label})",
            format_refill_duration(secs)
        )),
        _ => None,
    };

    match status {
        RunwayStatus::WillRunDry => match (runway_hours, next_refill_label, next_refill_in_secs) {
            (Some(r), Some(label), Some(secs)) if r < secs as f64 / 3600.0 => format!(
                "Warning: pool will run dry in {} before {label} refills in {}",
                format_runway_hours(r),
                format_refill_duration(secs)
            ),
            (Some(r), _, _) if remaining >= CRITICAL_REMAINING_PCT => {
                format!(
                    "Warning: pool will run dry in {} ({remaining:.0}% remaining)",
                    format_runway_hours(r)
                )
            }
            (_, Some(label), Some(secs)) => format!(
                "Warning: pool critically low ({remaining:.0}% left) · {label} refills in {}",
                format_refill_duration(secs)
            ),
            _ => format!("Warning: pool critically low ({remaining:.0}% left)"),
        },
        RunwayStatus::Tight => {
            let runway = format_runway_hours(runway_hours.unwrap_or(0.0));
            match refill_clause {
                Some(refill) => format!("Tight: {runway} runway at current burn · {refill}"),
                None => format!("Tight: {runway} runway at current burn"),
            }
        }
        RunwayStatus::Healthy => match (runway_hours, refill_clause) {
            (Some(r), Some(refill)) => {
                format!(
                    "{} runway at current burn · {refill}",
                    format_runway_hours(r)
                )
            }
            (Some(r), None) => {
                format!(
                    "{} runway at current burn ({remaining:.0}% remaining)",
                    format_runway_hours(r)
                )
            }
            (None, Some(refill)) => {
                format!("{remaining:.0}% pool remaining (idle) · {refill}")
            }
            (None, None) => format!("{remaining:.0}% pool remaining (idle)"),
        },
    }
}

fn format_runway_hours(hours: f64) -> String {
    let clamped = hours.max(0.0);
    if clamped >= 24.0 {
        format!("{:.1}d", clamped / 24.0)
    } else {
        format!("{clamped:.1}h")
    }
}

fn format_refill_duration(secs: i64) -> String {
    let secs = secs.max(0);
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else {
        format!("{}m", mins.max(1))
    }
}
