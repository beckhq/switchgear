//! Wake-time reserve floor tests: timezone parsing, active hours, next wake calculation,
//! and interactive vs. background routing behavior.

use chrono::{TimeZone, Utc};
use switchgear_core::{ReserveConfig, RoutingConfig, RoutingPolicy, RoutingRequest};

use crate::evaluate::{exclusion_text, is_in_active_hours, next_wake_at, parse_timezone_offset};
use crate::{ExclusionReason, Scheduler};

use super::fixtures::{account, hours, id, request};

fn bg_request() -> RoutingRequest {
    RoutingRequest {
        background: true,
        ..request()
    }
}

fn reserve_scheduler(reserve: ReserveConfig) -> Scheduler {
    Scheduler::new(RoutingConfig {
        policy: RoutingPolicy::DrainExpiring,
        reserve,
        ..RoutingConfig::default()
    })
}

#[test]
fn parse_timezone_offset_supports_utc_fixed_and_iana_with_dst() {
    let winter = Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap();
    let summer = Utc.with_ymd_and_hms(2026, 7, 15, 12, 0, 0).unwrap();

    assert_eq!(parse_timezone_offset("UTC", winter).local_minus_utc(), 0);
    assert_eq!(parse_timezone_offset("utc", summer).local_minus_utc(), 0);
    assert_eq!(
        parse_timezone_offset("-07:00", winter).local_minus_utc(),
        -7 * 3600
    );
    assert_eq!(
        parse_timezone_offset("+05:30", winter).local_minus_utc(),
        5 * 3600 + 30 * 60
    );
    assert_eq!(
        parse_timezone_offset("UTC-7", winter).local_minus_utc(),
        -7 * 3600
    );
    assert_eq!(
        parse_timezone_offset("UTC+5:30", winter).local_minus_utc(),
        5 * 3600 + 30 * 60
    );

    // IANA winter vs summer DST transitions.
    assert_eq!(
        parse_timezone_offset("America/Los_Angeles", winter).local_minus_utc(),
        -8 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/Los_Angeles", summer).local_minus_utc(),
        -7 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/Denver", winter).local_minus_utc(),
        -7 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/Denver", summer).local_minus_utc(),
        -6 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/Chicago", winter).local_minus_utc(),
        -6 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/Chicago", summer).local_minus_utc(),
        -5 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/New_York", winter).local_minus_utc(),
        -5 * 3600
    );
    assert_eq!(
        parse_timezone_offset("America/New_York", summer).local_minus_utc(),
        -4 * 3600
    );
    assert_eq!(
        parse_timezone_offset("Europe/London", winter).local_minus_utc(),
        0
    );
    assert_eq!(
        parse_timezone_offset("Europe/London", summer).local_minus_utc(),
        3600
    );
    assert_eq!(
        parse_timezone_offset("Europe/Berlin", winter).local_minus_utc(),
        3600
    );
    assert_eq!(
        parse_timezone_offset("Europe/Berlin", summer).local_minus_utc(),
        2 * 3600
    );
    assert_eq!(
        parse_timezone_offset("Asia/Tokyo", winter).local_minus_utc(),
        9 * 3600
    );
    assert_eq!(
        parse_timezone_offset("Asia/Tokyo", summer).local_minus_utc(),
        9 * 3600
    );

    // "local" resolves to a valid fixed offset, and unknown names fall back to UTC.
    let _local = parse_timezone_offset("local", winter);
    assert_eq!(
        parse_timezone_offset("Mars/Olympus", winter).local_minus_utc(),
        0
    );
}

#[test]
fn next_wake_at_and_active_hours_respect_timezone() {
    let reserve = ReserveConfig {
        enabled: true,
        timezone: "-07:00".to_string(),
        active_start_hour: 8,
        active_end_hour: 22,
        ..ReserveConfig::default()
    };

    // 2026-01-05 09:00 UTC == 02:00 local (-07:00) -> wake is same day 08:00 local == 15:00 UTC.
    let overnight = Utc.with_ymd_and_hms(2026, 1, 5, 9, 0, 0).unwrap();
    assert!(!is_in_active_hours(overnight, &reserve));
    assert_eq!(
        next_wake_at(overnight, &reserve),
        Utc.with_ymd_and_hms(2026, 1, 5, 15, 0, 0).unwrap()
    );

    // Exactly at 08:00 local (15:00 UTC) -> strictly after means tomorrow 08:00 local.
    let at_wake = Utc.with_ymd_and_hms(2026, 1, 5, 15, 0, 0).unwrap();
    assert!(is_in_active_hours(at_wake, &reserve));
    assert_eq!(
        next_wake_at(at_wake, &reserve),
        Utc.with_ymd_and_hms(2026, 1, 6, 15, 0, 0).unwrap()
    );

    // 21:59 local (next day 04:59 UTC) is still active; 22:00 local (05:00 UTC) is inactive.
    let late_active = Utc.with_ymd_and_hms(2026, 1, 6, 4, 59, 0).unwrap();
    let sleep_start = Utc.with_ymd_and_hms(2026, 1, 6, 5, 0, 0).unwrap();
    assert!(is_in_active_hours(late_active, &reserve));
    assert!(!is_in_active_hours(sleep_start, &reserve));
}

#[test]
fn background_respects_weekly_and_session_floors_unless_reset_precedes_wake() {
    // now = 2026-01-05 02:00 UTC, wake = 2026-01-05 08:00 UTC (6 hours away).
    let now = Utc.with_ymd_and_hms(2026, 1, 5, 2, 0, 0).unwrap();
    let reserve = ReserveConfig {
        enabled: true,
        timezone: "UTC".to_string(),
        active_start_hour: 8,
        active_end_hour: 22,
        wake_reserve_floor: 0.25,
        session_reserve_floor: 0.20,
    };
    let sched = reserve_scheduler(reserve);

    // Account A: 20% weekly left (<= 25% floor), resets in 48h (AFTER wake) -> protected!
    let mut acct_protected_weekly = account("protected-weekly").build();
    acct_protected_weekly.quota.weekly_7d =
        Some(super::fixtures::window(0.80, now + hours(48.0), 7 * 86_400));

    // Account B: 10% weekly left (<= 25% floor), resets in 4h (BEFORE wake!) -> BURN FREELY!
    let mut acct_reset_before_wake = account("burn-freely-weekly").build();
    acct_reset_before_wake.quota.weekly_7d =
        Some(super::fixtures::window(0.90, now + hours(4.0), 7 * 86_400));

    // Account C: plenty of weekly (80% left), but 15% 5h session left (<= 20% floor)
    // and 5h resets in 7h (after wake) -> protected!
    let mut acct_protected_session = account("protected-session").build();
    acct_protected_session.quota.weekly_7d =
        Some(super::fixtures::window(0.20, now + hours(72.0), 7 * 86_400));
    acct_protected_session.quota.session_5h =
        Some(super::fixtures::window(0.85, now + hours(7.0), 5 * 3_600));

    // Account D: 10% 5h session left (<= 20% floor), resets in 3h (BEFORE wake!) -> BURN FREELY!
    let mut acct_session_resets = account("burn-freely-session").build();
    acct_session_resets.quota.weekly_7d =
        Some(super::fixtures::window(0.20, now + hours(72.0), 7 * 86_400));
    acct_session_resets.quota.session_5h =
        Some(super::fixtures::window(0.90, now + hours(3.0), 5 * 3_600));

    let accounts = vec![
        acct_protected_weekly,
        acct_reset_before_wake,
        acct_protected_session,
        acct_session_resets,
    ];

    let exp = sched.explain(&accounts, &bg_request(), now);
    assert_eq!(exp.selected, Some(id("burn-freely-weekly")));

    let find = |name: &str| {
        exp.candidates
            .iter()
            .find(|c| c.account_id == id(name))
            .unwrap()
    };
    assert_eq!(
        find("protected-weekly").excluded_reason,
        Some(ExclusionReason::WakeReserveProtected)
    );
    assert!(
        find("protected-weekly")
            .rationale
            .contains(exclusion_text(&ExclusionReason::WakeReserveProtected))
    );
    assert_eq!(
        find("protected-session").excluded_reason,
        Some(ExclusionReason::WakeReserveProtected)
    );
    assert!(find("burn-freely-weekly").eligible);
    assert!(find("burn-freely-session").eligible);

    // Interactive requests NEVER trigger WakeReserveProtected.
    let interactive_only = vec![accounts[0].clone()];
    let interactive_exp = sched.explain(&interactive_only, &request(), now);
    assert_eq!(interactive_exp.selected, Some(id("protected-weekly")));
    assert!(interactive_exp.candidates[0].eligible);

    // When reserve is disabled, background requests are not protected either.
    let disabled_sched = reserve_scheduler(ReserveConfig::default());
    let disabled_exp = disabled_sched.explain(&interactive_only, &bg_request(), now);
    assert_eq!(disabled_exp.selected, Some(id("protected-weekly")));
}
