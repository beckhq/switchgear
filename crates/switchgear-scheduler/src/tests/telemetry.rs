use super::fixtures::*;
use crate::telemetry::{MAX_BURN_SAMPLES, estimate_cost_and_savings, weighted_tokens};
use crate::{RequestTelemetryInput, TelemetryTracker};
use switchgear_core::{QuotaSnapshot, UsageTotals};

fn quota_weekly(util: f64, reset_at: chrono::DateTime<chrono::Utc>) -> QuotaSnapshot {
    QuotaSnapshot {
        weekly_7d: Some(window(util, reset_at, WEEK_SECS)),
        ..QuotaSnapshot::default()
    }
}

#[test]
fn cache_hit_rate_api_cost_and_cache_savings_math() {
    let mut tracker = TelemetryTracker::new();
    let accounts = vec![
        account("acct-a").weight(6.5).weekly(0.10, 120.0).build(),
        account("acct-b").weight(20.0).weekly(0.20, 140.0).build(),
    ];

    // Heavy prompt-cache reuse (~98.8% hit rate) on Opus:
    // input=1_000, cache_write=5_000, cache_read=500_000, output=2_000
    // Opus pricing: $15/MTok in, $75/MTok out, 1.25x cache write ($18.75), 0.10x cache read ($1.50)
    // Cost = 0.001*15 + 0.005*18.75 + 0.5*1.5 + 0.002*75 = 0.015 + 0.09375 + 0.75 + 0.15 = 1.00875
    // Savings = 0.5 * (15 * 0.90) = 6.75
    let opus_usage = UsageTotals {
        input_tokens: 1_000,
        output_tokens: 2_000,
        cache_creation_input_tokens: 5_000,
        cache_read_input_tokens: 500_000,
    };
    let (cost, savings) = estimate_cost_and_savings("claude-opus-4-5", &opus_usage);
    assert!((cost - 1.00875).abs() < 1e-9, "cost={cost}");
    assert!((savings - 6.75).abs() < 1e-9, "savings={savings}");

    // Sonnet / Fable pricing: $3/$15
    let sonnet_usage = UsageTotals {
        input_tokens: 100_000,
        output_tokens: 10_000,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 1_000_000,
    };
    let (s_cost, s_sav) = estimate_cost_and_savings("claude-sonnet-4-5", &sonnet_usage);
    // 0.1*3 + 0.01*15 + 1.0*0.30 = 0.30 + 0.15 + 0.30 = 0.75; savings = 1.0 * 2.70 = 2.70
    assert!((s_cost - 0.75).abs() < 1e-9, "s_cost={s_cost}");
    assert!((s_sav - 2.70).abs() < 1e-9, "s_sav={s_sav}");

    let (f_cost, f_sav) = estimate_cost_and_savings("claude-fable-1", &sonnet_usage);
    assert!(approx(f_cost, s_cost));
    assert!(approx(f_sav, s_sav));

    // Haiku pricing: $0.80/$4.00
    let (h_cost, h_sav) = estimate_cost_and_savings("claude-haiku-4-5", &sonnet_usage);
    // 0.1*0.80 + 0.01*4.0 + 1.0*0.08 = 0.08 + 0.04 + 0.08 = 0.20; savings = 1.0 * 0.72 = 0.72
    assert!((h_cost - 0.20).abs() < 1e-9, "h_cost={h_cost}");
    assert!((h_sav - 0.72).abs() < 1e-9, "h_sav={h_sav}");

    // Fallback model pricing matches Sonnet-class ($3/$15)
    let (u_cost, u_sav) = estimate_cost_and_savings("custom-model-v1", &sonnet_usage);
    assert!(approx(u_cost, s_cost));
    assert!(approx(u_sav, s_sav));

    tracker.record_request(RequestTelemetryInput {
        timestamp: t0(),
        account_id: id("acct-a"),
        client_name: "workstation-1".to_string(),
        scope_summary: "all accounts".to_string(),
        restricted: false,
        model: "claude-opus-4-5".to_string(),
        usage: opus_usage,
        ttft_ms: Some(400),
        cache_bust: false,
    });

    let snap = tracker.snapshot(&accounts, t0() + minutes(1));
    assert_eq!(snap.generated_at, Some(t0() + minutes(1)));
    assert_eq!(snap.totals.requests_total, 1);
    assert_eq!(snap.totals.cache_busts, 0);
    let hit_rate = snap.cache_hit_rate.expect("cache hit rate");
    assert!(hit_rate > 0.985, "expected >98.5% hit rate, got {hit_rate}");
    assert!((snap.totals.estimated_api_cost_usd - 1.00875).abs() < 1e-9);
    assert!((snap.totals.estimated_cache_savings_usd - 6.75).abs() < 1e-9);
    assert_eq!(snap.by_model.len(), 1);
    assert_eq!(snap.by_model["claude-opus-4-5"].requests_total, 1);
}

#[test]
fn ttft_ewma_cache_busts_and_per_client_activity() {
    let mut tracker = TelemetryTracker::new();
    let accounts = vec![
        account("acct-a").weight(6.5).build(),
        account("acct-b").weight(20.0).build(),
    ];

    // Turn 1: client-alpha -> acct-a, TTFT 400ms
    tracker.record_request(RequestTelemetryInput {
        timestamp: t0(),
        account_id: id("acct-a"),
        client_name: "client-alpha".to_string(),
        scope_summary: "tag:work".to_string(),
        restricted: true,
        model: "claude-sonnet-4-5".to_string(),
        usage: UsageTotals {
            input_tokens: 1_000,
            output_tokens: 500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 9_000,
        },
        ttft_ms: Some(400),
        cache_bust: false,
    });

    // Turn 2: client-alpha switched to acct-b (cache_bust = true), TTFT 800ms
    tracker.record_request(RequestTelemetryInput {
        timestamp: t0() + minutes(2),
        account_id: id("acct-b"),
        client_name: "client-alpha".to_string(),
        scope_summary: "tag:work".to_string(),
        restricted: true,
        model: "claude-opus-4-5".to_string(),
        usage: UsageTotals {
            input_tokens: 2_000,
            output_tokens: 1_000,
            cache_creation_input_tokens: 8_000,
            cache_read_input_tokens: 0,
        },
        ttft_ms: Some(800),
        cache_bust: true,
    });

    // Turn 3: client-beta -> acct-a, TTFT 600ms
    tracker.record_request(RequestTelemetryInput {
        timestamp: t0() + minutes(3),
        account_id: id("acct-a"),
        client_name: "client-beta".to_string(),
        scope_summary: "all".to_string(),
        restricted: false,
        model: "claude-sonnet-4-5".to_string(),
        usage: UsageTotals {
            input_tokens: 500,
            output_tokens: 250,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 4_500,
        },
        ttft_ms: Some(600),
        cache_bust: false,
    });

    let snap = tracker.snapshot(&accounts, t0() + minutes(5));

    // Global TTFT EWMA (alpha = 0.25):
    // 400 -> 0.75*400 + 0.25*800 = 500 -> 0.75*500 + 0.25*600 = 525.0
    assert!((snap.totals.ttft_ms_ewma.unwrap() - 525.0).abs() < 1e-9);
    assert_eq!(snap.totals.cache_busts, 1);
    assert_eq!(snap.totals.requests_total, 3);

    // Per-account TTFT EWMA:
    // acct-a: 400 -> 0.75*400 + 0.25*600 = 450.0, 0 cache busts
    // acct-b: 800.0, 1 cache bust
    let acct_a = snap
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-a"))
        .unwrap();
    let acct_b = snap
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-b"))
        .unwrap();
    assert!((acct_a.metrics.ttft_ms_ewma.unwrap() - 450.0).abs() < 1e-9);
    assert_eq!(acct_a.metrics.cache_busts, 0);
    assert!((acct_b.metrics.ttft_ms_ewma.unwrap() - 800.0).abs() < 1e-9);
    assert_eq!(acct_b.metrics.cache_busts, 1);

    // Per-client activity
    assert_eq!(snap.clients.len(), 2);
    let alpha = snap
        .clients
        .iter()
        .find(|c| c.client_name == "client-alpha")
        .unwrap();
    assert_eq!(alpha.scope_summary, "tag:work");
    assert!(alpha.restricted);
    assert_eq!(alpha.last_seen, Some(t0() + minutes(2)));
    assert_eq!(alpha.last_model.as_deref(), Some("claude-opus-4-5"));
    assert_eq!(alpha.last_account, Some(id("acct-b")));
    assert_eq!(alpha.requests_total, 2);
    assert_eq!(alpha.tokens_total, 10_500 + 11_000);
    // alpha cache hit rate: 9_000 / (1_000 + 9_000 + 2_000 + 8_000) = 9_000 / 20_000 = 0.45
    assert!((alpha.cache_hit_rate.unwrap() - 0.45).abs() < 1e-9);
    assert!(alpha.estimated_api_cost_usd > 0.0);

    let beta = snap
        .clients
        .iter()
        .find(|c| c.client_name == "client-beta")
        .unwrap();
    assert!(!beta.restricted);
    assert_eq!(beta.requests_total, 1);
    assert!((beta.cache_hit_rate.unwrap() - 0.90).abs() < 1e-9);

    // by_model tracking
    assert_eq!(snap.by_model["claude-sonnet-4-5"].requests_total, 2);
    assert_eq!(snap.by_model["claude-opus-4-5"].requests_total, 1);
    assert_eq!(snap.by_model["claude-opus-4-5"].cache_busts, 1);
}

#[test]
fn empirical_capacity_calibration_converges_and_survives_weekly_rollover() {
    let mut tracker = TelemetryTracker::new();
    let reset_a_1 = t0() + hours(100.0);
    let reset_b_1 = t0() + hours(120.0);

    let accounts = vec![
        account("acct-a").weight(6.5).weekly(0.10, 100.0).build(),
        account("acct-b").weight(20.0).weekly(0.10, 120.0).build(),
    ];

    // Establish initial anchors at 10% utilization.
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.10, reset_a_1), t0());
    tracker.record_quota_observation(&id("acct-b"), &quota_weekly(0.10, reset_b_1), t0());

    // Synthetic true capacities:
    // acct-a (6.5x): 100_000 weighted tokens per 1% tick
    // acct-b (20.0x): 307_692 weighted tokens per 1% tick (~3.077x acct-a)
    let usage_a = UsageTotals {
        input_tokens: 50_000,
        output_tokens: 10_000, // 5 * 10_000 = 50_000 -> total weighted = 100_000
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    assert!(approx(weighted_tokens(&usage_a), 100_000.0));

    let usage_b = UsageTotals {
        input_tokens: 157_692,
        output_tokens: 30_000, // 5 * 30_000 = 150_000 -> total weighted = 307_692
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    assert!(approx(weighted_tokens(&usage_b), 307_692.0));

    // Feed 5 ticks (each +1% utilization), including a sub-1% intermediate observation on tick 1.
    for tick in 1..=5_u32 {
        let ts = t0() + minutes(i64::from(tick) * 15);
        let util = 0.10 + f64::from(tick) * 0.01;

        tracker.record_request(RequestTelemetryInput {
            timestamp: ts,
            account_id: id("acct-a"),
            client_name: "bench".to_string(),
            scope_summary: "all".to_string(),
            restricted: false,
            model: MODEL.to_string(),
            usage: usage_a.clone(),
            ttft_ms: Some(300),
            cache_bust: false,
        });

        // Sub-1% intermediate tick must not trigger early calibration or wipe accumulator.
        if tick == 1 {
            tracker.record_quota_observation(
                &id("acct-a"),
                &quota_weekly(0.105, reset_a_1),
                ts + minutes(1),
            );
        }
        tracker.record_quota_observation(
            &id("acct-a"),
            &quota_weekly(util, reset_a_1),
            ts + minutes(2),
        );

        tracker.record_request(RequestTelemetryInput {
            timestamp: ts,
            account_id: id("acct-b"),
            client_name: "bench".to_string(),
            scope_summary: "all".to_string(),
            restricted: false,
            model: MODEL.to_string(),
            usage: usage_b.clone(),
            ttft_ms: Some(250),
            cache_bust: false,
        });
        tracker.record_quota_observation(
            &id("acct-b"),
            &quota_weekly(util, reset_b_1),
            ts + minutes(2),
        );
    }

    let snap_before_rollover = tracker.snapshot(&accounts, t0() + hours(2.0));
    let cal_a = &snap_before_rollover
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-a"))
        .unwrap()
        .calibration;
    let cal_b = &snap_before_rollover
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-b"))
        .unwrap()
        .calibration;

    assert_eq!(cal_a.confidence_ticks, 5);
    assert_eq!(cal_b.confidence_ticks, 5);
    assert!((cal_a.tokens_per_pct.unwrap() - 100_000.0).abs() < 1.0);
    assert!((cal_b.tokens_per_pct.unwrap() - 307_692.0).abs() < 1.0);
    assert!(
        (cal_a.observed_weight.unwrap() - 6.5).abs() < 0.05,
        "acct-a observed_weight={:?}",
        cal_a.observed_weight
    );
    assert!(
        (cal_b.observed_weight.unwrap() - 20.0).abs() < 0.05,
        "acct-b observed_weight={:?}",
        cal_b.observed_weight
    );

    // Accumulate some mid-tick tokens, then trigger a weekly rollover on acct-a
    // (new reset_at + utilization drops back to 0.00).
    let rollover_ts = reset_a_1 + minutes(5);
    let reset_a_2 = reset_a_1 + hours(168.0);
    tracker.record_request(RequestTelemetryInput {
        timestamp: rollover_ts - minutes(10),
        account_id: id("acct-a"),
        client_name: "bench".to_string(),
        scope_summary: "all".to_string(),
        restricted: false,
        model: MODEL.to_string(),
        usage: usage_a.clone(),
        ttft_ms: Some(300),
        cache_bust: false,
    });
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.0, reset_a_2), rollover_ts);

    let snap_after_rollover = tracker.snapshot(&accounts, rollover_ts + minutes(1));
    let cal_a_after = &snap_after_rollover
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-a"))
        .unwrap()
        .calibration;
    assert_eq!(
        cal_a_after.confidence_ticks, 5,
        "rollover must not add a spurious tick"
    );
    assert!(
        (cal_a_after.tokens_per_pct.unwrap() - 100_000.0).abs() < 1.0,
        "rollover must not corrupt EWMA"
    );
    assert!(
        (cal_a_after.observed_weight.unwrap() - 6.5).abs() < 0.05,
        "observed_weight must remain accurate after rollover"
    );

    // Subsequent clean 2% tick in the new weekly window still calibrates accurately.
    tracker.record_request(RequestTelemetryInput {
        timestamp: rollover_ts + minutes(5),
        account_id: id("acct-a"),
        client_name: "bench".to_string(),
        scope_summary: "all".to_string(),
        restricted: false,
        model: MODEL.to_string(),
        usage: UsageTotals {
            input_tokens: 200_000,
            ..UsageTotals::default()
        },
        ttft_ms: Some(300),
        cache_bust: false,
    });
    tracker.record_quota_observation(
        &id("acct-a"),
        &quota_weekly(0.02, reset_a_2),
        rollover_ts + minutes(10),
    );
    let snap_post_new_tick = tracker.snapshot(&accounts, rollover_ts + minutes(11));
    let cal_a_post = &snap_post_new_tick
        .accounts
        .iter()
        .find(|a| a.account_id == id("acct-a"))
        .unwrap()
        .calibration;
    assert_eq!(cal_a_post.confidence_ticks, 6);
    assert!((cal_a_post.tokens_per_pct.unwrap() - 100_000.0).abs() < 1.0);
}

#[test]
fn external_quota_jump_without_tokens_advances_anchor_without_polluting_ewma() {
    let mut tracker = TelemetryTracker::new();
    let reset = t0() + hours(100.0);
    let accounts = vec![account("acct-a").weight(6.5).weekly(0.20, 100.0).build()];

    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.20, reset), t0());
    // External client burns 5% without Switchgear seeing any request tokens.
    tracker.record_quota_observation(
        &id("acct-a"),
        &quota_weekly(0.25, reset),
        t0() + minutes(10),
    );

    let snap = tracker.snapshot(&accounts, t0() + minutes(11));
    assert_eq!(snap.accounts[0].calibration.confidence_ticks, 0);
    assert_eq!(snap.accounts[0].calibration.tokens_per_pct, None);

    // Next 1% tick from Switchgear traffic should calibrate cleanly against 0.25 -> 0.26.
    tracker.record_request(RequestTelemetryInput {
        timestamp: t0() + minutes(12),
        account_id: id("acct-a"),
        client_name: "c1".to_string(),
        scope_summary: "all".to_string(),
        restricted: false,
        model: MODEL.to_string(),
        usage: UsageTotals {
            input_tokens: 100_000,
            ..UsageTotals::default()
        },
        ttft_ms: None,
        cache_bust: false,
    });
    tracker.record_quota_observation(
        &id("acct-a"),
        &quota_weekly(0.26, reset),
        t0() + minutes(15),
    );
    let snap2 = tracker.snapshot(&accounts, t0() + minutes(16));
    assert_eq!(snap2.accounts[0].calibration.confidence_ticks, 1);
    assert!((snap2.accounts[0].calibration.tokens_per_pct.unwrap() - 100_000.0).abs() < 1.0);
}

#[test]
fn burn_samples_are_bounded_by_count_and_48h_retention() {
    let mut tracker = TelemetryTracker::new();
    let reset = t0() + hours(168.0);

    // Push 120 samples spaced 10 minutes apart (20 hours total) -> capped at MAX_BURN_SAMPLES (96).
    for i in 0..120_i64 {
        let ts = t0() + minutes(i * 10);
        let util = (i as f64 * 0.005).min(0.95);
        tracker.record_quota_observation(&id("acct-a"), &quota_weekly(util, reset), ts);
    }
    let samples = tracker.burn_samples(&id("acct-a")).unwrap();
    assert_eq!(samples.len(), MAX_BURN_SAMPLES);

    // Advance 60 hours -> all previous samples are >48h old and pruned when a new sample arrives.
    let later = t0() + hours(80.0);
    tracker.record_quota_observation(&id("acct-a"), &quota_weekly(0.70, reset), later);
    let samples_after = tracker.burn_samples(&id("acct-a")).unwrap();
    assert_eq!(samples_after.len(), 1);
    assert_eq!(samples_after[0].timestamp, later);
}
