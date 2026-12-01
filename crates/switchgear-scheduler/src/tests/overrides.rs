use super::fixtures::*;
use crate::{ExclusionReason, OverrideKind, RoutingPolicy, Scheduler, TemporaryOverride};
use switchgear_core::AccountRecord;

fn pool() -> Vec<AccountRecord> {
    vec![
        account("acct-a")
            .weight(6.5)
            .weekly(0.6, 27.0)
            .session(0.0, 3.0)
            .build(),
        account("acct-b").weight(20.0).weekly(0.19, 80.0).build(),
        account("acct-c")
            .weight(6.5)
            .weekly(0.48, 139.0)
            .session(0.0, 3.0)
            .build(),
    ]
}

fn pin(name: &str, until_hours: f64) -> TemporaryOverride {
    TemporaryOverride {
        account_id: id(name),
        kind: OverrideKind::Pin,
        expires_at: t0() + hours(until_hours),
        reason: Some("operator test".to_string()),
    }
}

fn pause(name: &str, until_hours: f64) -> TemporaryOverride {
    TemporaryOverride {
        kind: OverrideKind::Pause,
        ..pin(name, until_hours)
    }
}

#[test]
fn pin_wins_until_it_expires() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.set_override(pin("acct-c", 2.0));

    let exp = sched.explain(&accounts, &request(), t0());
    assert_eq!(exp.selected, Some(id("acct-c")));
    assert!(
        exp.selection_reason.contains("pinned"),
        "{}",
        exp.selection_reason
    );
    assert!(exp.selection_reason.contains("operator test"));
    let c = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-c"))
        .unwrap();
    assert!(c.pinned_by_override);

    let d = sched
        .select(&accounts, &request(), t0() + hours(1.0))
        .unwrap();
    assert_eq!(d.account_id, id("acct-c"));
    assert!(d.via_override);
    assert_eq!(sched.active_overrides(t0() + hours(1.0)).len(), 1);

    // Auto-expiry: no cleanup call needed.
    let later = t0() + hours(2.0);
    assert!(sched.active_overrides(later).is_empty());
    let d = sched.select(&accounts, &request(), later).unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_override);
}

#[test]
fn pin_is_skipped_when_the_account_is_excluded_or_ineligible() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    sched.set_override(pin("acct-c", 2.0));

    let mut retry = request();
    retry.exclude.push(id("acct-c"));
    let d = sched.select(&accounts, &retry, t0()).unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_override);

    find(&mut accounts, "acct-c")
        .quota
        .weekly_7d
        .as_mut()
        .unwrap()
        .utilization = 0.99;
    let d = sched.select(&accounts, &request(), t0()).unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_override);
}

#[test]
fn pause_excludes_until_it_expires() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.set_override(pause("acct-a", 1.0));

    let exp = sched.explain(&accounts, &request(), t0());
    let a = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-a"))
        .unwrap();
    assert_eq!(a.excluded_reason, Some(ExclusionReason::PausedOverride));
    assert_eq!(exp.selected, Some(id("acct-b")));
    assert_eq!(
        sched
            .select(&accounts, &request(), t0() + minutes(59))
            .unwrap()
            .account_id,
        id("acct-b")
    );
    assert_eq!(
        sched
            .select(&accounts, &request(), t0() + hours(1.0))
            .unwrap()
            .account_id,
        id("acct-a")
    );
}

#[test]
fn overrides_replace_clear_and_prune() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.set_override(pin("acct-c", 2.0));
    sched.set_override(pause("acct-b", 0.5));
    // A new override for the same account replaces the old one.
    sched.set_override(pause("acct-c", 3.0));
    let active = sched.active_overrides(t0());
    assert_eq!(active.len(), 2);
    assert_eq!(active[0].account_id, id("acct-b"));
    assert_eq!(active[1].kind, OverrideKind::Pause);
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("acct-a")
    );

    sched.clear_override(&id("acct-c"));
    assert_eq!(sched.active_overrides(t0()).len(), 1);

    sched.prune_expired(t0() + hours(1.0));
    assert!(
        sched.active_overrides(t0()).is_empty(),
        "expired overrides are removed, not just hidden"
    );
}

#[test]
fn several_pins_resolve_deterministically() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.set_override(pin("acct-c", 2.0));
    sched.set_override(pin("acct-b", 2.0));
    for i in 0..5 {
        let d = sched
            .select(&accounts, &request(), t0() + minutes(i))
            .unwrap();
        assert_eq!(d.account_id, id("acct-b"));
    }
}
