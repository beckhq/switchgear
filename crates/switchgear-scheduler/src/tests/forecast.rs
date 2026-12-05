use super::fixtures::*;
use crate::{RunwayStatus, TelemetryTracker, compute_pool_forecast};
use chrono::{DateTime, Utc};
use switchgear_core::{ProviderKind, QuotaSnapshot};

fn quota_weekly(util: f64, reset_at: DateTime<Utc>) -> QuotaSnapshot {
    QuotaSnapshot {
        weekly_7d: Some(window(util, reset_at, WEEK_SECS)),
        ..QuotaSnapshot::default()
    }
}

#[test]
fn forecast_healthy_when_runway_exceeds_next_refill() {
    let mut tracker = TelemetryTracker::new();
    let now = t0() + hours(4.0);
    // acct-a (cap 10): 60% used (40% remaining), resets in 24h from `now`
    // acct-b (cap 10): 20% used (80% remaining), resets in 96h from `now`
    // Overall remaining = (40*10 + 80*10)/20 = 60%
    // Next refill: acct-a in 24h, gain = (60 * 10)/20 = +30%
    let reset_a = now + hours(24.0);
    let reset_b = now + hours(96.0);

    let accounts = vec![
        account("acct-a").weight(10.0).weekly(0.60, 28.0).build(),
        account("acct-b").weight(10.0).weekly(0.20, 100.0).build(),
    ];

    // Burn rate over 4 hours:
    // acct-a: 0.56 -> 0.60 over 4h = 1.0 %/h
    // acct-b: 0.16 -> 0.20 over 4h = 1.0 %/h
    // Pool burn = 1.0 %/h -> runway = 60 / 1.0 = 60h (2.5d), well above 24h * 1.25 = 30h.
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.56, reset_a), t0());
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.60, reset_a), now);
    tracker.record_quota_observation(&id("acct-b"), &quota_weekly(0.16, reset_b), t0());
    tracker.record_quota_observation(&id("acct-b"), &quota_weekly(0.20, reset_b), now);

    let f = compute_pool_forecast(&accounts, &tracker, Some(ProviderKind::Anthropic), now);
    assert_eq!(f.evaluated_at, Some(now));
    assert_eq!(f.provider, Some(ProviderKind::Anthropic));
    assert_eq!(f.status, RunwayStatus::Healthy);
    assert!(approx(f.total_capacity, 20.0));
    assert!((f.overall_remaining_pct.unwrap() - 60.0).abs() < 1e-6);
    assert_eq!(f.next_refill_account, Some(id("acct-a")));
    assert_eq!(f.next_refill_label.as_deref(), Some("acct-a"));
    assert_eq!(f.next_refill_in_secs, Some(24 * 3600));
    assert!((f.next_refill_gain_pct.unwrap() - 30.0).abs() < 1e-6);
    assert!((f.pool_burn_pct_per_hour - 1.0).abs() < 1e-6);
    assert!((f.runway_hours.unwrap() - 60.0).abs() < 1e-6);
    assert!(
        f.summary.contains("2.5d runway") && f.summary.contains("next refill +30%"),
        "unexpected summary: {}",
        f.summary
    );
}

#[test]
fn forecast_tight_when_runway_within_25_percent_of_next_refill() {
    let mut tracker = TelemetryTracker::new();
    let now = t0() + hours(4.0);
    // Pool has 54% remaining, next refill in 24h -> 1.25 * 24h = 30h.
    // Burn rate = 2.0 %/h -> runway = 27.0h (24.0 <= 27.0 < 30.0 => Tight!).
    let reset_a = now + hours(24.0);
    let accounts = vec![account("acct-a").weight(10.0).weekly(0.46, 28.0).build()];

    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.38, reset_a), t0());
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.46, reset_a), now);

    let f = compute_pool_forecast(&accounts, &tracker, None, now);
    assert_eq!(f.status, RunwayStatus::Tight);
    assert!((f.pool_burn_pct_per_hour - 2.0).abs() < 1e-6);
    assert!((f.runway_hours.unwrap() - 27.0).abs() < 1e-6);
    assert!(
        f.summary.contains("Tight"),
        "expected tight summary, got: {}",
        f.summary
    );
}

#[test]
fn forecast_will_run_dry_when_high_burn_exhausts_pool_before_refill() {
    let mut tracker = TelemetryTracker::new();
    let now = t0() + hours(2.0);
    // acct-b has 41% remaining (59% used) and refills in 38h (1d 14h).
    // Burn rate = 5.0 %/h -> runway = 41 / 5 = 8.2h < 38h -> WillRunDry!
    let reset_b = now + hours(38.0);
    let accounts = vec![account("acct-b").weight(20.0).weekly(0.59, 40.0).build()];

    tracker.record_quota_observation(&id("acct-b"), &quota_weekly(0.49, reset_b), t0());
    tracker.record_quota_observation(&id("acct-b"), &quota_weekly(0.59, reset_b), now);

    let f = compute_pool_forecast(&accounts, &tracker, None, now);
    assert_eq!(f.status, RunwayStatus::WillRunDry);
    assert!((f.runway_hours.unwrap() - 8.2).abs() < 1e-6);
    assert!(
        f.summary.contains("Warning: pool will run dry in 8.2h")
            && f.summary.contains("before acct-b refills in 1d 14h"),
        "unexpected summary: {}",
        f.summary
    );
}

#[test]
fn forecast_will_run_dry_when_overall_remaining_below_5_percent_even_when_idle() {
    let tracker = TelemetryTracker::new();
    let accounts = vec![account("acct-a").weight(10.0).weekly(0.97, 30.0).build()];

    let f = compute_pool_forecast(&accounts, &tracker, None, t0());
    assert_eq!(f.status, RunwayStatus::WillRunDry);
    assert_eq!(f.runway_hours, None);
    assert!((f.overall_remaining_pct.unwrap() - 3.0).abs() < 1e-6);
    assert!(
        f.summary.contains("Warning"),
        "expected warning summary, got: {}",
        f.summary
    );
}

#[test]
fn expiry_waste_warning_triggers_at_40_pct_left_24h_to_reset_and_zero_burn() {
    let tracker = TelemetryTracker::new();
    // acct-waste: 40% left (60% used), 24h to reset, 0 burn -> projected_unused = 40% >= 15%, 24h <= 48h => true
    // acct-far:   40% left, 72h to reset, 0 burn -> 72h > 48h => false
    // acct-low:   10% left, 24h to reset, 0 burn -> 10% < 15% => false
    let accounts = vec![
        account("acct-waste")
            .weight(10.0)
            .weekly(0.60, 24.0)
            .build(),
        account("acct-far").weight(10.0).weekly(0.60, 72.0).build(),
        account("acct-low").weight(10.0).weekly(0.90, 24.0).build(),
    ];

    let f = compute_pool_forecast(&accounts, &tracker, None, t0());
    let waste = f
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-waste"))
        .unwrap();
    let far = f
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-far"))
        .unwrap();
    let low = f
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-low"))
        .unwrap();

    assert!(waste.expiry_waste_warning);
    assert!((waste.projected_unused_at_reset_pct.unwrap() - 40.0).abs() < 1e-6);
    assert!(!far.expiry_waste_warning);
    assert!(!low.expiry_waste_warning);
}

#[test]
fn forecast_filters_disabled_providers_and_treats_elapsed_reset_as_full() {
    let mut tracker = TelemetryTracker::new();
    let now = t0() + hours(10.0);

    // acct-elapsed had reset_at = t0 + 5h (already elapsed at t0 + 10h) -> treated as 100% remaining.
    // acct-active has 50% remaining, resets at t0 + 34h (24h from now).
    // acct-disabled is disabled -> excluded.
    // acct-openai is another provider -> excluded when filtering for Anthropic.
    let accounts = vec![
        account("acct-elapsed")
            .weight(10.0)
            .weekly(0.90, 5.0)
            .build(),
        account("acct-active")
            .weight(10.0)
            .weekly(0.50, 34.0)
            .build(),
        account("acct-disabled")
            .weight(20.0)
            .weekly(0.99, 12.0)
            .disabled()
            .build(),
        account("acct-openai")
            .provider(ProviderKind::OpenAi)
            .weight(20.0)
            .weekly(0.95, 12.0)
            .build(),
    ];

    // Record burn samples with < 5 minute span on acct-active -> must produce 0.0 burn rate.
    let reset_active = t0() + hours(34.0);
    tracker.record_quota_observation(
        &id("acct-active"),
        &quota_weekly(0.48, reset_active),
        now - minutes(3),
    );
    tracker.record_quota_observation(&id("acct-active"), &quota_weekly(0.50, reset_active), now);

    let f = compute_pool_forecast(&accounts, &tracker, Some(ProviderKind::Anthropic), now);
    assert_eq!(f.accounts.len(), 2);
    assert!(approx(f.total_capacity, 20.0));
    // (100*10 + 50*10) / 20 = 75%
    assert!((f.overall_remaining_pct.unwrap() - 75.0).abs() < 1e-6);
    assert_eq!(f.next_refill_account, Some(id("acct-active")));
    assert!(approx(f.pool_burn_pct_per_hour, 0.0));
    assert_eq!(f.runway_hours, None);
    assert_eq!(f.status, RunwayStatus::Healthy);
}

#[test]
fn sustained_high_frequency_traffic_and_reset_jitter_preserve_burn_rate() {
    let start = t0();
    let base_reset = start + hours(48.0);
    let mut tracker = TelemetryTracker::new();

    // Simulate 1 req/sec for 10 minutes (600 samples >> MAX_BURN_SAMPLES=96) burning 5%
    // weekly quota, with ±2s reset_at jitter between polls and headers.
    let total_secs = 600i64;
    for sec in 0..=total_secs {
        let ts = start + chrono::Duration::seconds(sec);
        let util = 0.20 + 0.05 * (sec as f64 / total_secs as f64);
        let jittered_reset = if sec % 2 == 0 {
            base_reset - chrono::Duration::seconds(1)
        } else {
            base_reset + chrono::Duration::milliseconds(970)
        };
        tracker.record_quota_observation(&id("acct-busy"), &quota_weekly(util, jittered_reset), ts);
    }

    let now = start + chrono::Duration::seconds(total_secs);
    // Stored account has fractional-second reset_at from OAuth poll.
    let mut rec = account("acct-busy").weight(10.0).weekly(0.25, 48.0).build();
    rec.quota.weekly_7d.as_mut().unwrap().reset_at =
        Some(base_reset + chrono::Duration::milliseconds(970));

    let f = compute_pool_forecast(&[rec], &tracker, Some(ProviderKind::Anthropic), now);
    // 5 percentage points over 10 minutes = 30%/h.
    assert!(
        (f.pool_burn_pct_per_hour - 30.0).abs() < 1.0,
        "expected ~30%/h burn rate under high-RPS traffic + jitter, got {}",
        f.pool_burn_pct_per_hour
    );
    assert!(f.runway_hours.is_some());
}
