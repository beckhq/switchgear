use super::fixtures::*;
use crate::evaluate::{bucket_matches, model_family};
use crate::{ExclusionReason, OverrideKind, RoutingPolicy, Scheduler, TemporaryOverride};
use switchgear_core::{ProviderKind, RoutingConfig, WindowStatus};

fn reason_for(
    sched: &Scheduler,
    accounts: &[switchgear_core::AccountRecord],
    req: &switchgear_core::RoutingRequest,
    name: &str,
) -> Option<ExclusionReason> {
    sched
        .explain(accounts, req, t0())
        .candidates
        .into_iter()
        .find(|c| c.account_id.as_str() == name)
        .expect("candidate present")
        .excluded_reason
}

#[test]
fn filters_apply_in_documented_order() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    sched.set_override(TemporaryOverride {
        account_id: id("paused-and-cooling"),
        kind: OverrideKind::Pause,
        expires_at: t0() + hours(1.0),
        reason: None,
    });
    let accounts = vec![
        // Wrong provider wins over disabled.
        account("other-provider")
            .provider(ProviderKind::OpenAi)
            .disabled()
            .build(),
        // Disabled wins over already tried.
        account("disabled").disabled().build(),
        account("tried").cooldown_until(t0() + hours(1.0)).build(),
        // Paused wins over cooldown.
        account("paused-and-cooling")
            .cooldown_until(t0() + hours(1.0))
            .build(),
        // Cooldown wins over the quota guard.
        account("cooling")
            .cooldown_until(t0() + hours(1.0))
            .weekly(1.0, 10.0)
            .build(),
        account("cooldown-over")
            .cooldown_until(t0() - hours(1.0))
            .weekly(0.2, 100.0)
            .build(),
    ];
    let mut req = request();
    req.exclude.push(id("disabled"));
    req.exclude.push(id("tried"));

    assert_eq!(
        reason_for(&sched, &accounts, &req, "other-provider"),
        Some(ExclusionReason::WrongProvider)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "disabled"),
        Some(ExclusionReason::Disabled)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "tried"),
        Some(ExclusionReason::AlreadyTried)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "paused-and-cooling"),
        Some(ExclusionReason::PausedOverride)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "cooling"),
        Some(ExclusionReason::InCooldown)
    );
    assert_eq!(reason_for(&sched, &accounts, &req, "cooldown-over"), None);

    let decision = sched.select(&accounts, &req, t0()).expect("one eligible");
    assert_eq!(decision.account_id, id("cooldown-over"));
}

#[test]
fn reset_window_counts_as_fresh_until_refreshed() {
    let sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    // Weekly window fully rejected, but its reset time is in the past.
    let accounts = vec![
        account("stale")
            .weekly(1.0, -2.0)
            .weekly_status(WindowStatus::Rejected)
            .session(0.99, -0.5)
            .build(),
    ];
    let exp = sched.explain(&accounts, &request(), t0());
    let c = &exp.candidates[0];
    assert!(c.eligible, "reset windows must not exclude: {c:?}");
    assert_eq!(c.weekly_remaining, Some(1.0));
    assert_eq!(c.weekly_hours_left, Some(168.0));
    assert_eq!(c.session_5h_remaining, Some(1.0));
    assert_eq!(exp.selected, Some(id("stale")));
}

#[test]
fn overage_guard_trips_before_paid_overage() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let guarded = vec![
        account("acct-a")
            .weekly(0.99, 30.0)
            .overage(WindowStatus::Allowed)
            .build(),
    ];
    assert_eq!(
        reason_for(&sched, &guarded, &request(), "acct-a"),
        Some(ExclusionReason::OverageGuardTripped)
    );
    assert!(sched.select(&guarded, &request(), t0()).is_none());
    assert!(sched.recent_events().is_empty());

    // Same quota, but the operator allows paid overage.
    let allowed = vec![
        account("acct-a")
            .allow_overage(true)
            .weekly(0.99, 30.0)
            .overage(WindowStatus::Allowed)
            .build(),
    ];
    assert_eq!(reason_for(&sched, &allowed, &request(), "acct-a"), None);
    let decision = sched.select(&allowed, &request(), t0()).expect("allowed");
    assert_eq!(decision.account_id, id("acct-a"));

    // Even a hard upstream rejection is fine when overage can absorb it.
    let rejected_but_overage = vec![
        account("acct-a")
            .allow_overage(true)
            .weekly(1.0, 30.0)
            .overage(WindowStatus::Allowed)
            .build(),
    ];
    assert_eq!(
        reason_for(&sched, &rejected_but_overage, &request(), "acct-a"),
        None
    );
}

#[test]
fn guard_reports_specific_cap_without_overage() {
    let sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("weekly").weekly(0.985, 30.0).build(),
        account("session")
            .session(0.98, 2.0)
            .weekly(0.5, 30.0)
            .build(),
        // A hard rejection trips the guard regardless of utilization.
        account("rejected")
            .weekly(0.4, 30.0)
            .weekly_status(WindowStatus::Rejected)
            .build(),
        // Overage allowed by config but unavailable upstream: hard rejection still excludes.
        account("no-overage")
            .allow_overage(true)
            .weekly(1.0, 30.0)
            .overage(WindowStatus::Rejected)
            .build(),
        // Overage allowed by config: the soft threshold doesn't apply.
        account("soft")
            .allow_overage(true)
            .weekly(0.99, 30.0)
            .build(),
        account("fine").weekly(0.97, 30.0).build(),
    ];
    let req = request();
    assert_eq!(
        reason_for(&sched, &accounts, &req, "weekly"),
        Some(ExclusionReason::WeeklyCapReached)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "session"),
        Some(ExclusionReason::SessionCapReached)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "rejected"),
        Some(ExclusionReason::WeeklyCapReached)
    );
    assert_eq!(
        reason_for(&sched, &accounts, &req, "no-overage"),
        Some(ExclusionReason::WeeklyCapReached)
    );
    assert_eq!(reason_for(&sched, &accounts, &req, "soft"), None);
    assert_eq!(reason_for(&sched, &accounts, &req, "fine"), None);
}

#[test]
fn guard_threshold_is_configurable() {
    let sched = Scheduler::new(RoutingConfig {
        overage_guard_threshold: 0.90,
        ..RoutingConfig::default()
    });
    let accounts = vec![account("acct-a").weekly(0.92, 30.0).build()];
    assert_eq!(
        reason_for(&sched, &accounts, &request(), "acct-a"),
        Some(ExclusionReason::WeeklyCapReached)
    );
}

#[test]
fn model_buckets_match_exact_model_or_family() {
    assert_eq!(model_family("claude-opus-4-5"), Some("opus"));
    assert_eq!(model_family("seven_day_sonnet"), Some("sonnet"));
    assert_eq!(model_family("claude-fable-5-2"), Some("fable"));
    assert_eq!(model_family("Claude-Haiku-4-5"), Some("haiku"));
    assert_eq!(model_family("gpt-5"), None);
    assert!(bucket_matches("opus", "claude-opus-4-5"));
    assert!(bucket_matches("seven_day_opus", "claude-opus-4-1"));
    assert!(bucket_matches("CUSTOM-MODEL", "custom-model"));
    assert!(!bucket_matches("opus", "claude-sonnet-4-5"));
    assert!(!bucket_matches("gpt-5", "gpt-5-mini"));

    let sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("acct-a")
            .weekly(0.3, 50.0)
            .bucket("seven_day_opus", 0.99, 50.0)
            .build(),
    ];
    let mut opus = request();
    opus.model = "claude-opus-4-5".to_string();
    assert_eq!(
        reason_for(&sched, &accounts, &opus, "acct-a"),
        Some(ExclusionReason::ModelBucketCapReached)
    );
    // Sonnet requests aren't limited by the opus bucket.
    assert_eq!(reason_for(&sched, &accounts, &request(), "acct-a"), None);

    // With paid overage available upstream, the guard names the overage risk instead.
    let with_overage = vec![
        account("acct-a")
            .weekly(0.3, 50.0)
            .bucket("opus", 0.99, 50.0)
            .overage(WindowStatus::Allowed)
            .build(),
    ];
    assert_eq!(
        reason_for(&sched, &with_overage, &opus, "acct-a"),
        Some(ExclusionReason::OverageGuardTripped)
    );
}

#[test]
fn no_eligible_account_yields_none_and_explains_why() {
    let mut sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("a").disabled().build(),
        account("b").disabled().build(),
    ];
    let exp = sched.explain(&accounts, &request(), t0());
    assert_eq!(exp.selected, None);
    assert!(
        exp.selection_reason.contains("2 excluded"),
        "{}",
        exp.selection_reason
    );
    assert!(exp.candidates.iter().all(|c| !c.eligible));
    assert!(sched.select(&accounts, &request(), t0()).is_none());
    assert!(sched.select(&[], &request(), t0()).is_none());
    assert!(sched.recent_events().is_empty());
}

#[test]
fn exhausted_mythos_bucket_excludes_mythos_requests() {
    assert_eq!(model_family("claude-mythos-1"), Some("mythos"));
    assert!(bucket_matches("mythos", "claude-mythos-1"));
    assert!(bucket_matches("seven_day_mythos", "claude-mythos-1"));
    assert!(!bucket_matches("mythos", "claude-opus-4-5"));

    let sched = Scheduler::new(RoutingConfig::default());
    let accounts = vec![
        account("acct-a")
            .weekly(0.3, 50.0)
            .bucket("mythos", 1.0, 50.0)
            .build(),
    ];
    let mut mythos = request();
    mythos.model = "claude-mythos-1".to_string();
    assert_eq!(
        reason_for(&sched, &accounts, &mythos, "acct-a"),
        Some(ExclusionReason::ModelBucketCapReached)
    );
    let mut sched = sched;
    assert!(sched.select(&accounts, &mythos, t0()).is_none());
    // Other families aren't limited by the mythos bucket.
    assert_eq!(reason_for(&sched, &accounts, &request(), "acct-a"), None);
}
