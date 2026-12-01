use std::collections::BTreeMap;

use super::fixtures::*;
use crate::evaluate::{bottleneck_boost, pacing_metrics};
use crate::{RoutingPolicy, SURPLUS_SCORE_OFFSET, Scheduler};
use switchgear_core::{AccountId, AccountRecord, RoutingConfig};

fn counts(sched: &mut Scheduler, accounts: &[AccountRecord], n: usize) -> BTreeMap<AccountId, u32> {
    let mut out = BTreeMap::new();
    for i in 0..n {
        let now = t0() + minutes(i as i64);
        let predicted = sched.explain(accounts, &request(), now).selected;
        let d = sched.select(accounts, &request(), now).expect("eligible");
        assert_eq!(
            predicted.as_ref(),
            Some(&d.account_id),
            "explain must predict select"
        );
        *out.entry(d.account_id).or_insert(0) += 1;
    }
    out
}

fn count(map: &BTreeMap<AccountId, u32>, name: &str) -> u32 {
    map.get(&id(name)).copied().unwrap_or(0)
}

#[test]
fn drain_expiring_scores_follow_the_formula() {
    let sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = vec![
        account("acct-a")
            .weight(6.5)
            .weekly(0.60, 27.0)
            .session(0.0, 3.0)
            .build(),
        account("acct-b").weight(20.0).weekly(0.19, 80.0).build(),
        account("acct-c")
            .weight(6.5)
            .weekly(0.48, 139.0)
            .session(0.0, 3.0)
            .build(),
    ];
    let exp = sched.explain(&accounts, &request(), t0());
    assert_eq!(exp.selected, Some(id("acct-a")));
    let order: Vec<_> = exp
        .candidates
        .iter()
        .map(|c| c.account_id.as_str())
        .collect();
    assert_eq!(order, ["acct-a", "acct-b", "acct-c"]);

    let a = &exp.candidates[0];
    let surplus_a = 0.40 - 27.0 / 168.0;
    let boost_a = 1.0 + (21.0 / 24.0) * 1.5; // 6 windows x 0.15 = 0.9 > 0.40: no extra scale
    assert!(approx(a.pacing_surplus.unwrap(), surplus_a));
    assert!(approx(a.bottleneck_boost, boost_a));
    assert!(approx(
        a.score,
        SURPLUS_SCORE_OFFSET + (surplus_a * 6.5 / 27.0) * boost_a * 100.0
    ));

    let b = &exp.candidates[1];
    let surplus_b = 0.81 - 80.0 / 168.0;
    assert!(approx(b.bottleneck_boost, 1.0), "no 5h cap, no boost");
    assert!(approx(
        b.score,
        SURPLUS_SCORE_OFFSET + (surplus_b * 20.0 / 80.0) * 100.0
    ));

    let c = &exp.candidates[2];
    assert!(c.pacing_surplus.unwrap() < 0.0);
    assert!(approx(c.score, 0.52 * 6.5 / 139.0));
    assert!(c.rationale.contains("behind pace"), "{}", c.rationale);
}

#[test]
fn drain_expiring_prefers_any_surplus_over_bigger_deficit_accounts() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let accounts = vec![
        account("big-behind")
            .weight(50.0)
            .weekly(0.60, 150.0)
            .build(),
        account("small-ahead")
            .weight(1.0)
            .weekly(0.50, 150.0)
            .build(),
    ];
    // small-ahead: 50% left vs 89% pace -> also behind. Both behind: capacity wins.
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("big-behind")
    );
    let accounts = vec![
        account("big-behind")
            .weight(50.0)
            .weekly(0.60, 150.0)
            .build(),
        account("small-ahead")
            .weight(1.0)
            .weekly(0.50, 50.0)
            .build(),
    ];
    let d = sched.select(&accounts, &request(), t0()).unwrap();
    assert_eq!(d.account_id, id("small-ahead"));
    assert!(d.score > SURPLUS_SCORE_OFFSET);
}

#[test]
fn drain_expiring_tie_breaks_on_hours_left_then_id() {
    let sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    // 0.25 surplus / 84h == 0.125 surplus / 42h exactly.
    let accounts = vec![
        account("aa-long").weekly(0.25, 84.0).build(),
        account("zz-short").weekly(0.625, 42.0).build(),
    ];
    let exp = sched.explain(&accounts, &request(), t0());
    assert_eq!(exp.candidates[0].score, exp.candidates[1].score);
    assert_eq!(exp.selected, Some(id("zz-short")));

    let accounts = vec![
        account("acct-b").weekly(0.25, 84.0).build(),
        account("acct-a").weekly(0.25, 84.0).build(),
    ];
    assert_eq!(
        sched.explain(&accounts, &request(), t0()).selected,
        Some(id("acct-a"))
    );
}

#[test]
fn drain_expiring_falls_back_to_behind_pace_rate_with_5h_damping() {
    let mut sched = Scheduler::new(config(RoutingPolicy::DrainExpiring));
    let mut accounts = vec![
        account("p")
            .weight(6.5)
            .weekly(0.5, 139.0)
            .session(0.0, 4.0)
            .build(),
        account("q")
            .weight(20.0)
            .weekly(0.7, 160.0)
            .session(0.0, 4.0)
            .build(),
    ];
    // p: 0.5*6.5/139 = 0.0234; q: 0.3*20/160 = 0.0375.
    assert_eq!(
        sched
            .select(&accounts, &request(), t0())
            .unwrap()
            .account_id,
        id("q")
    );
    // q's 5h window at 90%: 0.0375 * (1 - 0.45) = 0.0206 < 0.0234.
    find(&mut accounts, "q")
        .quota
        .session_5h
        .as_mut()
        .unwrap()
        .utilization = 0.9;
    let d = sched.select(&accounts, &request(), t0()).unwrap();
    assert_eq!(d.account_id, id("p"));
    assert!(approx(d.score, 0.5 * 6.5 / 139.0));
}

#[test]
fn bottleneck_boost_matches_its_documented_range() {
    // Base alone (little weekly quota left): 1.0 at 48h up to 4.0 at 0h.
    let (b0, w0) = bottleneck_boost(true, 0.0, 0.01, 1.0);
    assert_eq!(w0, Some(0.0));
    // At 0h no windows remain, so any quota left doubles the base: 4.0 * 2.0.
    assert!(approx(b0, 8.0), "{b0}");
    let (b1, _) = bottleneck_boost(true, 1.0, 0.01, 1.0);
    assert!(approx(b1, 3.9375), "{b1}");
    // Upper bound over the whole domain is 8.0; lower bound is 1.0.
    for h in 0..=48 {
        for wr in [0.0, 0.05, 0.3, 0.7, 1.0] {
            let (b, _) = bottleneck_boost(true, f64::from(h), wr, 1.0);
            assert!((1.0..=8.0).contains(&b), "boost {b} at {h}h, {wr} left");
        }
    }
}

#[test]
fn bottleneck_boost_rises_toward_the_deadline() {
    // Outside the horizon or without a session cap: no boost.
    assert_eq!(bottleneck_boost(true, 49.0, 0.5, 1.0), (1.0, None));
    assert_eq!(bottleneck_boost(false, 10.0, 0.5, 1.0), (1.0, None));
    // Session window nearly capped: no boost, but windows still reported.
    assert_eq!(bottleneck_boost(true, 10.0, 0.5, 0.05), (1.0, Some(2.0)));
    // 48h: boost starts at exactly 1.0.
    let (b48, w48) = bottleneck_boost(true, 48.0, 0.3, 1.0);
    assert!(approx(b48, 1.0));
    assert_eq!(w48, Some(10.0));
    // 27h, little left relative to 6 windows: 1 + 21/24 * 1.5.
    let (b27, _) = bottleneck_boost(true, 27.0, 0.4, 1.0);
    assert!(approx(b27, 2.3125));
    // 6h, 2 windows can drain ~0.30 but 0.60 is left: scaled by 1 + (0.6 - 0.3)/0.6.
    let (b6, w6) = bottleneck_boost(true, 6.0, 0.6, 1.0);
    assert_eq!(w6, Some(2.0));
    assert!(approx(b6, (1.0 + (42.0 / 24.0) * 1.5) * 1.5));
    // Monotonic as the deadline approaches.
    let mut last = 0.0;
    for h in (1..=48).rev() {
        let (b, _) = bottleneck_boost(true, f64::from(h), 0.2, 1.0);
        assert!(b >= last, "boost fell at {h}h");
        last = b;
    }

    // The config override beats inference from the snapshot.
    let forced_off = account("x")
        .session_limit(Some(false))
        .weekly(0.5, 20.0)
        .session(0.0, 3.0)
        .build();
    let m = pacing_metrics(&forced_off, t0());
    assert!(!m.has_session_limit);
    assert!(approx(m.bottleneck_boost, 1.0));
    let forced_on = account("y")
        .session_limit(Some(true))
        .weekly(0.5, 20.0)
        .build();
    let m = pacing_metrics(&forced_on, t0());
    assert!(m.has_session_limit);
    assert!(m.bottleneck_boost > 1.0);
    assert_eq!(m.remaining_5h_windows, Some(4.0));
}

#[test]
fn unknown_reset_defaults_to_a_full_week() {
    let mut rec = account("x").weekly(0.5, 10.0).build();
    rec.quota.weekly_7d.as_mut().unwrap().reset_at = None;
    let m = pacing_metrics(&rec, t0());
    assert_eq!(m.hours_left, 168.0);
    assert!(approx(m.pacing_surplus, -0.5));
    // Less than an hour left is floored at one hour.
    let rec = account("y").weekly(0.5, 0.25).build();
    assert_eq!(pacing_metrics(&rec, t0()).hours_left, 1.0);
}

#[test]
fn paced_balance_respects_capacity_proportions() {
    let mut sched = Scheduler::new(config(RoutingPolicy::PacedBalance));
    let accounts = vec![
        account("big").weight(20.0).weekly(0.5, 100.0).build(),
        account("small").weight(6.5).weekly(0.5, 100.0).build(),
    ];
    // 20 : 6.5 == 40 : 13, one full cycle is 53 picks.
    let c = counts(&mut sched, &accounts, 530);
    assert!(count(&c, "big").abs_diff(400) <= 1, "{c:?}");
    assert!(count(&c, "small").abs_diff(130) <= 1, "{c:?}");
}

#[test]
fn paced_balance_weighs_remaining_quota_time_and_session_use() {
    let sched = Scheduler::new(config(RoutingPolicy::PacedBalance));
    let accounts = vec![
        account("a")
            .weight(10.0)
            .weekly(0.5, 100.0)
            .session(0.4, 2.0)
            .build(),
        account("b").weight(10.0).weekly(0.8, 50.0).build(),
    ];
    let exp = sched.explain(&accounts, &request(), t0());
    let score = |n: &str| {
        exp.candidates
            .iter()
            .find(|c| c.account_id.as_str() == n)
            .unwrap()
            .score
    };
    assert!(approx(score("a"), (0.5 * 10.0 / 100.0) * (1.0 - 0.2)));
    assert!(approx(score("b"), 0.2 * 10.0 / 50.0));
}

#[test]
fn explain_does_not_mutate_round_robin_state() {
    let mut sched = Scheduler::new(config(RoutingPolicy::PacedBalance));
    let accounts = vec![
        account("big").weight(20.0).weekly(0.5, 100.0).build(),
        account("small").weight(6.5).weekly(0.5, 100.0).build(),
    ];
    let first = sched.explain(&accounts, &request(), t0());
    for _ in 0..10 {
        let again = sched.explain(&accounts, &request(), t0());
        assert_eq!(again.selected, first.selected);
    }
    assert!(sched.recent_events().is_empty());
    let d = sched.select(&accounts, &request(), t0()).unwrap();
    assert_eq!(Some(d.account_id), first.selected);
}

#[test]
fn fill_first_uses_top_tier_with_smooth_weighted_round_robin() {
    let mut sched = Scheduler::new(config(RoutingPolicy::FillFirst));
    let accounts = vec![
        account("tier1-x")
            .priority(200)
            .weight(13.0)
            .weekly(0.1, 100.0)
            .build(),
        account("tier1-y")
            .priority(200)
            .weight(40.0)
            .weekly(0.1, 100.0)
            .build(),
        account("tier1-z")
            .priority(200)
            .weight(13.0)
            .weekly(0.1, 100.0)
            .build(),
        account("tier2")
            .priority(100)
            .weight(100.0)
            .weekly(0.0, 100.0)
            .build(),
    ];
    let c = counts(&mut sched, &accounts, 660);
    assert_eq!(count(&c, "tier2"), 0);
    let total = 660.0;
    let share = |n: &str| f64::from(count(&c, n)) / total;
    assert!((share("tier1-x") - 0.20).abs() < 0.005, "{c:?}");
    assert!((share("tier1-y") - 0.60).abs() < 0.01, "{c:?}");
    assert!((share("tier1-z") - 0.20).abs() < 0.005, "{c:?}");
    assert!(count(&c, "tier1-y").abs_diff(400) <= 1, "{c:?}");

    // Smooth: the heavy account never runs more than 3 picks in a row out of a 13:40:13 mix.
    let mut run = 0;
    for i in 0..66 {
        let d = sched
            .select(&accounts, &request(), t0() + minutes(i))
            .unwrap();
        run = if d.account_id == id("tier1-y") {
            run + 1
        } else {
            0
        };
        assert!(run <= 3);
    }

    // When the whole top tier is unavailable, the next tier takes over.
    let mut req = request();
    req.exclude = vec![id("tier1-x"), id("tier1-y"), id("tier1-z")];
    let d = sched.select(&accounts, &req, t0()).unwrap();
    assert_eq!(d.account_id, id("tier2"));
    assert!(d.reason.contains("tier 100"), "{}", d.reason);
}

#[test]
fn set_policy_switches_live_and_resets_round_robin() {
    let accounts = vec![
        account("big").weight(20.0).weekly(0.5, 100.0).build(),
        account("small").weight(6.5).weekly(0.5, 100.0).build(),
    ];
    let mut fresh = Scheduler::new(config(RoutingPolicy::PacedBalance));
    let expected: Vec<_> = (0..12)
        .map(|_| {
            fresh
                .select(&accounts, &request(), t0())
                .unwrap()
                .account_id
        })
        .collect();

    let mut sched = Scheduler::new(RoutingConfig::default());
    assert_eq!(sched.policy(), RoutingPolicy::DrainExpiring);
    sched.set_policy(RoutingPolicy::PacedBalance);
    for _ in 0..5 {
        sched.select(&accounts, &request(), t0());
    }
    sched.set_policy(RoutingPolicy::FillFirst);
    assert_eq!(sched.policy(), RoutingPolicy::FillFirst);
    assert_eq!(sched.config().policy, RoutingPolicy::FillFirst);
    sched.set_policy(RoutingPolicy::PacedBalance);
    let got: Vec<_> = (0..12)
        .map(|_| {
            sched
                .select(&accounts, &request(), t0())
                .unwrap()
                .account_id
        })
        .collect();
    assert_eq!(got, expected);
    let last = sched.recent_events().pop().unwrap();
    assert_eq!(last.policy, RoutingPolicy::PacedBalance);
}

#[test]
fn recent_events_are_a_bounded_ring_buffer() {
    let accounts = vec![account("a").weekly(0.1, 100.0).build()];
    let mut sched = Scheduler::new(RoutingConfig::default());
    for i in 0..250 {
        sched.select(&accounts, &request(), t0() + minutes(i));
    }
    let events = sched.recent_events();
    assert_eq!(events.len(), crate::DEFAULT_EVENT_CAPACITY);
    assert_eq!(events.first().unwrap().timestamp, t0() + minutes(50));
    assert_eq!(events.last().unwrap().timestamp, t0() + minutes(249));
    assert_eq!(events[0].label, "a");
    assert_eq!(events[0].model, MODEL);

    let mut small = Scheduler::with_event_capacity(RoutingConfig::default(), 5);
    for i in 0..12 {
        small.select(&accounts, &request(), t0() + minutes(i));
    }
    let events = small.recent_events();
    assert_eq!(events.len(), 5);
    assert_eq!(events[0].timestamp, t0() + minutes(7));
}
