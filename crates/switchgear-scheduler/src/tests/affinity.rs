use super::fixtures::*;
use crate::{OverrideKind, RoutingPolicy, Scheduler, TemporaryOverride};
use switchgear_core::{AccountRecord, RoutingConfig};

/// `acct-a` wins on policy at first; `acct-b` is a healthy alternative.
fn pool() -> Vec<AccountRecord> {
    vec![
        account("acct-a")
            .weight(6.5)
            .weekly(0.6, 27.0)
            .session(0.0, 3.0)
            .build(),
        account("acct-b").weight(20.0).weekly(0.19, 80.0).build(),
    ]
}

/// Make `acct-b` clearly the better policy pick.
fn favour_b(accounts: &mut [AccountRecord]) {
    find(accounts, "acct-a")
        .quota
        .weekly_7d
        .as_mut()
        .unwrap()
        .utilization = 0.95;
}

#[test]
fn affinity_holds_across_turns_within_ttl() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    let req = session_request("conv-1");

    let first = sched.select(&accounts, &req, t0()).unwrap();
    assert_eq!(first.account_id, id("acct-a"));
    assert!(!first.via_affinity);
    assert_eq!(sched.affinity_count(t0()), 1);

    // Policy now prefers acct-b, but the conversation stays put for prompt-cache reuse.
    favour_b(&mut accounts);
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("acct-b"),
        "a request without a session key follows the policy"
    );
    for m in [10, 30, 55] {
        let d = sched.select(&accounts, &req, t0() + minutes(m)).unwrap();
        assert_eq!(d.account_id, id("acct-a"), "turn at +{m}m");
        assert!(d.via_affinity);
        assert!(d.reason.contains("session affinity"));
    }
    let exp = sched.explain(&accounts, &req, t0() + minutes(56));
    assert_eq!(exp.selected, Some(id("acct-a")));
    let a = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-a"))
        .unwrap();
    assert!(a.pinned_by_affinity);

    // An hour after the last turn the binding has expired.
    let later = t0() + minutes(55) + minutes(61);
    assert_eq!(sched.affinity_count(later), 0);
    let d = sched.select(&accounts, &req, later).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(!d.via_affinity);
}

#[test]
fn affinity_is_sliding_and_expires_after_ttl() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    let req = session_request("conv-1");
    sched.select(&accounts, &req, t0()).unwrap();
    favour_b(&mut accounts);

    // 59 minutes later: still bound, and the binding is refreshed.
    let d = sched.select(&accounts, &req, t0() + minutes(59)).unwrap();
    assert!(d.via_affinity);
    // 118 minutes after the start, but only 59 after the last turn: still bound.
    let d = sched.select(&accounts, &req, t0() + minutes(118)).unwrap();
    assert!(d.via_affinity);
    assert_eq!(d.account_id, id("acct-a"));
    // Exactly at expiry the binding is no longer live.
    assert_eq!(sched.affinity_count(t0() + minutes(178)), 0);
    let d = sched.select(&accounts, &req, t0() + minutes(178)).unwrap();
    assert!(!d.via_affinity);
    assert_eq!(d.account_id, id("acct-b"));
}

#[test]
fn affinity_breaks_immediately_on_exclude_and_rebinds() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    let req = session_request("conv-1");
    assert_eq!(
        sched.select(&accounts, &req, t0()).unwrap().account_id,
        id("acct-a")
    );

    // Pre-stream failover: acct-a was just tried and failed.
    let mut retry = req.clone();
    retry.exclude.push(id("acct-a"));
    let d = sched.select(&accounts, &retry, t0() + minutes(1)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(!d.via_affinity);

    // The conversation now sticks to where it landed.
    let d = sched.select(&accounts, &req, t0() + minutes(2)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(d.via_affinity);
}

#[test]
fn affinity_breaks_on_cooldown() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    let req = session_request("conv-1");
    sched.select(&accounts, &req, t0()).unwrap();

    find(&mut accounts, "acct-a").health.cooldown_until = Some(t0() + minutes(30));
    let d = sched.select(&accounts, &req, t0() + minutes(5)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(!d.via_affinity);
}

#[test]
fn affinity_breaks_when_overage_guard_trips() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    let req = session_request("conv-1");
    sched.select(&accounts, &req, t0()).unwrap();

    find(&mut accounts, "acct-a")
        .quota
        .weekly_7d
        .as_mut()
        .unwrap()
        .utilization = 0.99;
    let d = sched.select(&accounts, &req, t0() + minutes(5)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(!d.via_affinity);
}

#[test]
fn affinity_to_unknown_account_falls_back_to_policy() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    sched.bind_affinity("conv-9".to_string(), id("removed-account"), t0());
    assert_eq!(sched.affinity_count(t0()), 1);
    let d = sched
        .select(&pool(), &session_request("conv-9"), t0())
        .unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_affinity);
}

#[test]
fn manual_binding_clearing_and_pruning() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.bind_affinity("conv-1".to_string(), id("acct-b"), t0());
    sched.bind_affinity("conv-2".to_string(), id("acct-b"), t0() + minutes(30));
    let d = sched
        .select(&accounts, &session_request("conv-1"), t0())
        .unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(d.via_affinity);

    sched.clear_affinity("conv-1");
    let d = sched
        .select(&accounts, &session_request("conv-1"), t0())
        .unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_affinity);

    // conv-1 was rebound at t0; conv-2 at t0+30m.
    assert_eq!(sched.affinity_count(t0() + minutes(70)), 1);
    sched.prune_expired(t0() + minutes(70));
    assert_eq!(
        sched.affinity_count(t0()),
        1,
        "pruned entries are gone for good"
    );
}

#[test]
fn affinity_can_be_disabled() {
    let mut sched = Scheduler::new(RoutingConfig {
        session_affinity: false,
        ..RoutingConfig::default()
    });
    let mut accounts = pool();
    let req = session_request("conv-1");
    assert_eq!(
        sched.select(&accounts, &req, t0()).unwrap().account_id,
        id("acct-a")
    );
    assert_eq!(sched.affinity_count(t0()), 0);
    favour_b(&mut accounts);
    let d = sched.select(&accounts, &req, t0() + minutes(1)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(!d.via_affinity);
}

#[test]
fn pin_on_another_account_beats_affinity() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    let req = session_request("conv-1");
    sched.select(&accounts, &req, t0()).unwrap();
    sched.set_override(TemporaryOverride {
        account_id: id("acct-b"),
        kind: OverrideKind::Pin,
        expires_at: t0() + hours(1.0),
        reason: None,
    });
    let d = sched.select(&accounts, &req, t0() + minutes(1)).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(d.via_override);
    assert!(!d.via_affinity);
}

#[test]
fn bound_account_returns_active_binding_and_none_after_ttl_expiry() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    let req = session_request("conv-cache");

    // Unbound initially.
    assert_eq!(sched.bound_account("conv-cache", t0()), None);

    // First select binds to acct-a.
    let first = sched.select(&accounts, &req, t0()).unwrap();
    assert_eq!(first.account_id, id("acct-a"));
    assert_eq!(sched.bound_account("conv-cache", t0()), Some(id("acct-a")));
    assert_eq!(
        sched.bound_account("conv-cache", t0() + minutes(59)),
        Some(id("acct-a"))
    );

    // Non-mutating: checking at expiry does not delete the entry for earlier timestamps,
    // and returns None at/after expiry (default TTL is 60m).
    assert_eq!(sched.bound_account("conv-cache", t0() + minutes(60)), None);
    assert_eq!(sched.bound_account("conv-cache", t0() + minutes(61)), None);
    assert_eq!(
        sched.bound_account("conv-cache", t0() + minutes(30)),
        Some(id("acct-a")),
        "bound_account must not mutate affinity state"
    );

    // Failover switches away from warm session: caller can detect cache_bust by comparing
    // bound_account before select vs. selected account_id.
    let prev = sched.bound_account("conv-cache", t0() + minutes(5));
    let mut retry = req.clone();
    retry.exclude.push(id("acct-a"));
    let second = sched.select(&accounts, &retry, t0() + minutes(5)).unwrap();
    assert_eq!(prev, Some(id("acct-a")));
    assert_eq!(second.account_id, id("acct-b"));
    assert_ne!(prev, Some(second.account_id));
    assert_eq!(
        sched.bound_account("conv-cache", t0() + minutes(6)),
        Some(id("acct-b"))
    );
}
