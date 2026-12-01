use super::fixtures::*;
use crate::simulator::{SimAccount, SimError, SimReport, Simulator, sim_request};
use crate::{ExclusionReason, RoutingPolicy, Scheduler};
use switchgear_core::{AccountRecord, ProviderKind, RoutingRequest, WindowStatus};

const STEP_MINUTES: i64 = 10;
/// Per-request cost for a 6.5x account: a full 5h window holds ~49 requests.
const SESSION_COST: f64 = 0.02;
/// One full 5h window burns ~15% of a 6.5x weekly quota.
const WEEKLY_COST: f64 = 0.003;
const GUARD: f64 = 0.98;

/// Costs scale inversely with plan capacity: a 20x plan absorbs a request with
/// 6.5/20 of the utilization a 6.5x plan would.
fn sim_account(rec: AccountRecord) -> SimAccount {
    let scale = 6.5 / rec.config.capacity_weight;
    SimAccount {
        record: rec,
        session_cost_per_request: SESSION_COST * scale,
        weekly_cost_per_request: WEEKLY_COST * scale,
    }
}

/// acct-a: 6.5x, 40% left, 27h to reset, 5h cap.
/// acct-b: 20x, 81% left, 80h to reset, no 5h cap.
/// acct-c: 6.5x, 52% left, 139h to reset, 5h cap.
fn staggered() -> Simulator {
    let accounts = vec![
        sim_account(
            account("acct-a")
                .weight(6.5)
                .weekly(0.60, 27.0)
                .session(0.0, 5.0)
                .build(),
        ),
        sim_account(account("acct-b").weight(20.0).weekly(0.19, 80.0).build()),
        sim_account(
            account("acct-c")
                .weight(6.5)
                .weekly(0.48, 139.0)
                .session(0.0, 5.0)
                .build(),
        ),
    ];
    Simulator::new(
        Scheduler::new(config(RoutingPolicy::DrainExpiring)),
        accounts,
        t0(),
    )
    .unwrap()
}

fn req() -> RoutingRequest {
    sim_request(ProviderKind::Anthropic, MODEL)
}

fn run_steps(sim: &mut Simulator, steps: usize, per_step: u32) -> SimReport {
    sim.run(&req(), steps, per_step, minutes(STEP_MINUTES))
        .unwrap()
}

fn steps_for_hours(h: i64) -> usize {
    (h * 60 / STEP_MINUTES) as usize
}

fn served(step: &crate::simulator::StepRecord, name: &str) -> u32 {
    step.served.get(&id(name)).copied().unwrap_or(0)
}

#[test]
fn staggered_resets_drain_the_expiring_account_first() {
    let mut sim = staggered();

    // Phase 1: up to 10 minutes before acct-a's weekly reset.
    let phase1 = run_steps(&mut sim, steps_for_hours(27) - 1, 2);
    assert_eq!(phase1.unserved, 0);
    assert_eq!(
        phase1.steps[0].leader,
        Some(id("acct-a")),
        "expiring account drains first"
    );
    assert_eq!(
        phase1.total_for(&id("acct-c")),
        0,
        "acct-c (behind pace) stays untouched"
    );
    assert!(phase1.total_for(&id("acct-a")) > 0);
    assert!(phase1.total_for(&id("acct-b")) > 0);

    // acct-a is drained up to its 5h ceiling, never past the guard.
    let a5h_max = phase1
        .steps
        .iter()
        .filter_map(|s| s.snapshot[&id("acct-a")].session_util)
        .fold(0.0, f64::max);
    assert!(
        a5h_max >= 0.85,
        "acct-a should approach its 5h ceiling, peaked at {a5h_max}"
    );
    assert!(
        a5h_max < GUARD + SESSION_COST,
        "5h window overshot: {a5h_max}"
    );

    // While acct-a is at its 5h ceiling, traffic spills into acct-b.
    assert!(
        phase1.steps.iter().any(|s| {
            s.snapshot[&id("acct-a")].session_util.unwrap() >= 0.85
                && served(s, "acct-b") == 2
                && served(s, "acct-a") == 0
        }),
        "expected a step where acct-a was session-capped and acct-b took everything"
    );
    // When acct-a's 5h window rolls over, it leads again.
    let at_5h = &phase1.steps[steps_for_hours(5)];
    assert_eq!(at_5h.at, t0() + hours(5.0));
    assert_eq!(at_5h.leader, Some(id("acct-a")));

    // By the end of its week, acct-a has burned (nearly) all of its expiring 40%.
    let a7d_end = sim
        .account(&id("acct-a"))
        .unwrap()
        .record
        .quota
        .weekly_7d
        .as_ref()
        .unwrap()
        .utilization;
    assert!(a7d_end >= 0.95, "acct-a left quota to expire: {a7d_end}");
    let exp = sim.scheduler().explain(&sim.records(), &req(), sim.now());
    let a = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-a"))
        .unwrap();
    assert_eq!(a.excluded_reason, Some(ExclusionReason::WeeklyCapReached));
    assert_eq!(exp.selected, Some(id("acct-b")));

    // Phase 2: acct-a's weekly window resets and the pool re-ranks automatically.
    sim.step(&req(), 2, minutes(STEP_MINUTES)).unwrap();
    assert_eq!(sim.now(), t0() + hours(27.0));
    let exp = sim.scheduler().explain(&sim.records(), &req(), sim.now());
    let a = exp
        .candidates
        .iter()
        .find(|c| c.account_id == id("acct-a"))
        .unwrap();
    assert!(a.eligible, "acct-a is back after its reset");
    assert_eq!(a.weekly_remaining, Some(1.0));
    assert_eq!(a.weekly_hours_left, Some(168.0));
    assert!(
        approx(a.pacing_surplus.unwrap(), 0.0),
        "a fresh week is exactly on pace"
    );
    let order: Vec<_> = exp
        .candidates
        .iter()
        .map(|c| c.account_id.as_str())
        .collect();
    assert_eq!(
        order[0], "acct-b",
        "acct-b now has the most urgent surplus: {order:?}"
    );
    assert_eq!(exp.selected, Some(id("acct-b")));

    // Phase 3: acct-b carries the load; acct-c is still behind pace and untouched.
    let phase3 = run_steps(&mut sim, steps_for_hours(13), 2);
    assert_eq!(phase3.unserved, 0);
    assert!(phase3.steps.iter().all(|s| s.leader == Some(id("acct-b"))));
    assert_eq!(phase3.total_for(&id("acct-c")), 0);
}

#[test]
fn staggered_resets_hand_over_as_each_week_nears_its_end() {
    let mut sim = staggered();
    let report = run_steps(&mut sim, steps_for_hours(120), 2);
    assert_eq!(report.unserved, 0);

    // acct-c only joins once it is ahead of linear pace (52% left with < 87.4h to go).
    let first_c = report
        .steps
        .iter()
        .find(|s| served(s, "acct-c") > 0)
        .expect("acct-c eventually serves");
    assert!(
        first_c.at >= t0() + hours(52.0),
        "acct-c used too early at {}",
        first_c.at
    );

    // acct-b drains its expiring quota before its own reset at 80h.
    let before_b_reset = report
        .steps
        .iter()
        .rfind(|s| s.at < t0() + hours(80.0))
        .unwrap();
    let b7d = before_b_reset.snapshot[&id("acct-b")].weekly_util.unwrap();
    assert!(b7d >= 0.95, "acct-b left quota to expire: {b7d}");

    // No window ever crosses the overage guard by more than one request.
    for s in &report.steps {
        for (name, snap) in &s.snapshot {
            for util in [snap.session_util, snap.weekly_util].into_iter().flatten() {
                assert!(util < GUARD + SESSION_COST, "{name} at {util} on {}", s.at);
            }
        }
    }
}

#[test]
fn simulation_is_deterministic() {
    let a = run_steps(&mut staggered(), steps_for_hours(60), 3);
    let b = run_steps(&mut staggered(), steps_for_hours(60), 3);
    assert_eq!(a, b);
    let total: u64 = a.totals.values().sum::<u64>() + a.unserved;
    assert_eq!(total, (steps_for_hours(60) * 3) as u64);
}

#[test]
fn overage_guard_holds_in_simulation_and_opt_in_allows_overage() {
    let build = |allow: bool| {
        let rec = account("acct-a")
            .weight(6.5)
            .allow_overage(allow)
            .weekly(0.90, 100.0)
            .overage(WindowStatus::Allowed)
            .build();
        Simulator::new(
            Scheduler::new(config(RoutingPolicy::DrainExpiring)),
            vec![sim_account(rec)],
            t0(),
        )
        .unwrap()
    };

    let mut guarded = build(false);
    let report = run_steps(&mut guarded, 30, 2);
    assert!(report.unserved > 0, "guard must stop before paid overage");
    let util = guarded.accounts()[0]
        .record
        .quota
        .weekly_7d
        .as_ref()
        .unwrap()
        .utilization;
    assert!(
        (GUARD..GUARD + WEEKLY_COST).contains(&util),
        "stopped at {util}"
    );
    let exp = guarded
        .scheduler()
        .explain(&guarded.records(), &req(), guarded.now());
    assert_eq!(
        exp.candidates[0].excluded_reason,
        Some(ExclusionReason::OverageGuardTripped)
    );

    let mut opted_in = build(true);
    let report = run_steps(&mut opted_in, 30, 2);
    assert_eq!(
        report.unserved, 0,
        "opted-in account keeps serving via overage"
    );
    let w = opted_in.accounts()[0]
        .record
        .quota
        .weekly_7d
        .clone()
        .unwrap();
    assert!(w.utilization > 1.0);
    assert_eq!(w.status, WindowStatus::Rejected);
}

#[test]
fn paced_balance_shares_load_by_capacity_over_a_day() {
    let accounts = vec![
        sim_account(account("big").weight(20.0).weekly(0.0, 168.0).build()),
        sim_account(account("small").weight(6.5).weekly(0.0, 168.0).build()),
    ];
    let mut sim = Simulator::new(
        Scheduler::new(config(RoutingPolicy::PacedBalance)),
        accounts,
        t0(),
    )
    .unwrap();
    let report = run_steps(&mut sim, steps_for_hours(24), 3);
    assert_eq!(report.unserved, 0);
    let big = report.total_for(&id("big")) as f64;
    let small = report.total_for(&id("small")) as f64;
    let share = big / (big + small);
    let expected = 20.0 / 26.5;
    assert!(
        (share - expected).abs() < 0.02,
        "big share {share:.3}, expected {expected:.3}"
    );
}

#[test]
fn simulator_rejects_bad_input() {
    let dup = vec![
        sim_account(account("x").build()),
        sim_account(account("x").build()),
    ];
    let err = Simulator::new(
        Scheduler::new(config(RoutingPolicy::DrainExpiring)),
        dup,
        t0(),
    )
    .unwrap_err();
    assert_eq!(err, SimError::DuplicateAccount(id("x")));

    let mut negative = sim_account(account("y").build());
    negative.weekly_cost_per_request = -0.1;
    let err = Simulator::new(
        Scheduler::new(config(RoutingPolicy::DrainExpiring)),
        vec![negative],
        t0(),
    )
    .unwrap_err();
    assert_eq!(err, SimError::NegativeCost(id("y")));

    let mut sim = staggered();
    assert_eq!(
        sim.step(&req(), 1, minutes(0)).unwrap_err(),
        SimError::NonPositiveStep
    );
    assert_eq!(
        sim.advance(minutes(-5)).unwrap_err(),
        SimError::NonPositiveStep
    );
    assert_eq!(sim.now(), t0());
}

#[test]
fn windows_roll_over_on_their_cadence() {
    let mut sim = staggered();
    sim.advance(hours(11.0)).unwrap();
    let a = &sim.account(&id("acct-a")).unwrap().record.quota;
    // 5h windows reset at +5h and +10h; the next is at +15h.
    assert_eq!(
        a.session_5h.as_ref().unwrap().reset_at,
        Some(t0() + hours(15.0))
    );
    sim.advance(hours(17.0)).unwrap();
    let a = &sim.account(&id("acct-a")).unwrap().record.quota;
    let w = a.weekly_7d.as_ref().unwrap();
    assert_eq!(w.reset_at, Some(t0() + hours(27.0 + 168.0)));
    assert_eq!(w.utilization, 0.0);
    assert_eq!(w.status, WindowStatus::Allowed);
}
