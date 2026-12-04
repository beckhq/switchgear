//! Client-key scope enforcement: a scoped request must never reach an account outside its
//! scope, whatever the policy score, a Pin override or a live session binding says.

use super::fixtures::*;
use crate::{ExclusionReason, OverrideKind, RoutingPolicy, Scheduler, TemporaryOverride};
use switchgear_core::{AccountRecord, ClientKeyScope, RoutingRequest};

/// `acct-b` (personal, 20x) has by far the highest surplus score; `acct-a` and `acct-c`
/// are the work accounts.
fn pool() -> Vec<AccountRecord> {
    vec![
        account("acct-a")
            .weight(6.5)
            .weekly(0.6, 27.0)
            .tags(&["work"])
            .build(),
        account("acct-b")
            .weight(20.0)
            .weekly(0.1, 30.0)
            .tags(&["personal"])
            .build(),
        account("acct-c")
            .weight(6.5)
            .weekly(0.48, 139.0)
            .tags(&["Work", "ci"])
            .build(),
    ]
}

fn by_accounts() -> ClientKeyScope {
    ClientKeyScope {
        allowed_accounts: vec![id("acct-a"), id("acct-c")],
        allowed_tags: Vec::new(),
        ..ClientKeyScope::default()
    }
}

fn by_tag() -> ClientKeyScope {
    ClientKeyScope {
        allowed_accounts: Vec::new(),
        allowed_tags: vec!["work".to_string()],
        ..ClientKeyScope::default()
    }
}

fn scoped(scope: ClientKeyScope) -> RoutingRequest {
    RoutingRequest {
        scope: Some(scope),
        ..request()
    }
}

fn scoped_session(scope: ClientKeyScope, key: &str) -> RoutingRequest {
    RoutingRequest {
        scope: Some(scope),
        ..session_request(key)
    }
}

fn pin(name: &str) -> TemporaryOverride {
    TemporaryOverride {
        account_id: id(name),
        kind: OverrideKind::Pin,
        expires_at: t0() + hours(4.0),
        reason: Some("operator test".to_string()),
    }
}

#[test]
fn unscoped_request_takes_the_highest_surplus_account() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    let exp = sched.explain(&accounts, &request(), t0());
    assert_eq!(exp.selected, Some(id("acct-b")), "{}", exp.selection_reason);
    let b = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-b"))
        .unwrap();
    let a = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-a"))
        .unwrap();
    assert!(
        b.score > a.score,
        "acct-b must outscore acct-a in this pool"
    );
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("acct-b")
    );
    // An explicitly unrestricted scope behaves like no scope.
    let open = scoped(ClientKeyScope::default());
    assert_eq!(
        sched.select(&accounts, &open, t0()).unwrap().account_id,
        id("acct-b")
    );
}

#[test]
fn scoped_request_excludes_out_of_scope_account_despite_highest_score() {
    for scope in [by_accounts(), by_tag()] {
        let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
        let accounts = pool();
        let req = scoped(scope.clone());

        let exp = sched.explain(&accounts, &req, t0());
        assert_eq!(exp.selected, Some(id("acct-a")), "scope {scope:?}");
        let b = exp
            .candidates
            .iter()
            .find(|c| c.account_id == id("acct-b"))
            .unwrap();
        assert!(!b.eligible);
        assert_eq!(b.excluded_reason, Some(ExclusionReason::NotInKeyScope));
        assert!(
            b.rationale.contains("outside the client key's scope"),
            "{}",
            b.rationale
        );
        for name in ["acct-a", "acct-c"] {
            let c = exp
                .candidates
                .iter()
                .find(|c| c.account_id == id(name))
                .unwrap();
            assert!(c.eligible, "{name} is in scope");
        }

        let d = sched.select(&accounts, &req, t0()).unwrap();
        assert_eq!(d.account_id, id("acct-a"));
    }
}

#[test]
fn scope_holds_under_every_policy_over_many_requests() {
    for policy in [
        RoutingPolicy::DrainExpiring,
        RoutingPolicy::PacedBalance,
        RoutingPolicy::FillFirst,
    ] {
        let mut sched = Scheduler::new(config(policy));
        let mut accounts = pool();
        // Under fill-first, make the personal account the top priority tier.
        find(&mut accounts, "acct-b").config.priority = 1000;
        let req = scoped(by_tag());
        let mut seen_c = false;
        for step in 0..60 {
            let d = sched
                .select(&accounts, &req, t0() + minutes(step))
                .expect("an in-scope account is available");
            assert_ne!(d.account_id, id("acct-b"), "{policy:?} step {step}");
            seen_c |= d.account_id == id("acct-c");
        }
        if policy != RoutingPolicy::DrainExpiring {
            assert!(seen_c, "{policy:?} balances across both work accounts");
        }
        // Unscoped traffic still reaches the personal account.
        assert!(
            (0..60).any(|step| sched
                .select(&accounts, &request(), t0() + minutes(step))
                .unwrap()
                .account_id
                == id("acct-b")),
            "{policy:?}: unscoped traffic must still use acct-b"
        );
    }
}

#[test]
fn pin_on_out_of_scope_account_is_ignored_for_scoped_requests() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    sched.set_override(pin("acct-b"));

    // Unscoped traffic honours the pin.
    let d = sched.select(&accounts, &request(), t0()).unwrap();
    assert_eq!(d.account_id, id("acct-b"));
    assert!(d.via_override);

    for scope in [by_accounts(), by_tag()] {
        let req = scoped(scope);
        let exp = sched.explain(&accounts, &req, t0());
        assert_eq!(exp.selected, Some(id("acct-a")));
        assert!(!exp.selection_reason.contains("pinned"));
        let b = exp
            .candidates
            .iter()
            .find(|c| c.account_id == id("acct-b"))
            .unwrap();
        assert!(!b.pinned_by_override);
        assert_eq!(b.excluded_reason, Some(ExclusionReason::NotInKeyScope));

        let d = sched.select(&accounts, &req, t0()).unwrap();
        assert_eq!(d.account_id, id("acct-a"));
        assert!(!d.via_override);
    }

    // A pin on an in-scope account still wins for scoped traffic.
    sched.set_override(pin("acct-c"));
    let d = sched.select(&accounts, &scoped(by_tag()), t0()).unwrap();
    assert_eq!(d.account_id, id("acct-c"));
    assert!(d.via_override);
}

#[test]
fn session_affinity_to_out_of_scope_account_is_refused() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();

    // An unscoped request binds the session to acct-b.
    let first = sched
        .select(&accounts, &session_request("conv-1"), t0())
        .unwrap();
    assert_eq!(first.account_id, id("acct-b"));
    let again = sched
        .select(&accounts, &session_request("conv-1"), t0() + minutes(1))
        .unwrap();
    assert!(again.via_affinity);

    // The same session key under a work scope must not follow the binding.
    let req = scoped_session(by_tag(), "conv-1");
    let exp = sched.explain(&accounts, &req, t0() + minutes(2));
    assert_eq!(exp.selected, Some(id("acct-a")));
    assert!(!exp.selection_reason.contains("session affinity"));
    let d = sched.select(&accounts, &req, t0() + minutes(2)).unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_affinity);

    // The scoped request re-bound the session to an in-scope account.
    let d = sched.select(&accounts, &req, t0() + minutes(3)).unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(d.via_affinity);

    // A binding made directly to acct-b is also refused.
    sched.bind_affinity("conv-2".to_string(), id("acct-b"), t0());
    let d = sched
        .select(&accounts, &scoped_session(by_accounts(), "conv-2"), t0())
        .unwrap();
    assert_eq!(d.account_id, id("acct-a"));
    assert!(!d.via_affinity);
}

#[test]
fn failover_stays_inside_the_scope() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = pool();
    let mut req = scoped(by_tag());
    req.exclude.push(id("acct-a"));
    let d = sched.select(&accounts, &req, t0()).unwrap();
    assert_eq!(d.account_id, id("acct-c"));

    req.exclude.push(id("acct-c"));
    assert!(
        sched.select(&accounts, &req, t0()).is_none(),
        "with both work accounts tried, the request fails instead of using acct-b"
    );
}

#[test]
fn exhausted_scope_fails_closed() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = pool();
    // acct-a hits its weekly cap; acct-c is cooling down after a 429.
    find(&mut accounts, "acct-a").quota.weekly_7d =
        Some(window(1.0, t0() + hours(27.0), WEEK_SECS));
    find(&mut accounts, "acct-c").health.cooldown_until = Some(t0() + hours(1.0));
    // Even with a pin and a session binding pointing at acct-b.
    sched.set_override(pin("acct-b"));
    sched.bind_affinity("conv-1".to_string(), id("acct-b"), t0());

    for req in [
        scoped(by_tag()),
        scoped(by_accounts()),
        scoped_session(by_tag(), "conv-1"),
    ] {
        let exp = sched.explain(&accounts, &req, t0());
        assert_eq!(exp.selected, None, "{}", exp.selection_reason);
        assert!(
            exp.selection_reason.contains("scope"),
            "{}",
            exp.selection_reason
        );
        assert!(sched.select(&accounts, &req, t0()).is_none());
    }

    // A scope that matches no account at all also fails closed.
    let nothing = scoped(ClientKeyScope {
        allowed_accounts: Vec::new(),
        allowed_tags: vec!["staging".to_string()],
        ..ClientKeyScope::default()
    });
    let exp = sched.explain(&accounts, &nothing, t0());
    assert_eq!(exp.selected, None);
    assert_eq!(
        exp.selection_reason,
        "no account is inside the client key's scope"
    );

    // Unscoped traffic is unaffected.
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("acct-b")
    );
}
