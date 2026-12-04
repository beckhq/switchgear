//! Per-key runaway circuit breaker tests: pause, request cap, token cap, sliding-window
//! eviction, accurate retry-after calculation, and bounded memory coalescing.

use chrono::Duration;
use switchgear_core::ClientKeyScope;

use crate::{BREAKER_WINDOW_SECS, BreakerTripped, ClientBreakerTracker};

use super::fixtures::t0;

#[test]
fn paused_key_is_rejected_immediately() {
    let mut tracker = ClientBreakerTracker::new();
    let scope = ClientKeyScope {
        paused: true,
        max_requests_per_hour: Some(100),
        ..ClientKeyScope::default()
    };

    assert_eq!(
        tracker.check("overnight-bot", &scope, t0()),
        Err(BreakerTripped::Paused)
    );
    let status = tracker.status("overnight-bot", &scope, t0());
    assert!(status.paused);
    assert_eq!(status.requests_1h, 0);
    assert_eq!(status.tokens_1h, 0);
    assert_eq!(status.tripped.as_deref(), Some("client key is paused"));
}

#[test]
fn request_cap_sliding_window_eviction_and_retry_after() {
    let mut tracker = ClientBreakerTracker::new();
    let scope = ClientKeyScope {
        max_requests_per_hour: Some(2),
        ..ClientKeyScope::default()
    };

    let t1 = t0();
    let t2 = t0() + Duration::seconds(120);
    let t3 = t0() + Duration::seconds(200);

    assert_eq!(tracker.check("agent", &scope, t1), Ok(()));
    tracker.record_request("agent", t1);
    assert_eq!(tracker.check("agent", &scope, t2), Ok(()));
    tracker.record_request("agent", t2);

    // Third request within 1h trips the cap; t1 expires at t0 + 3600s -> retry_after = 3400s.
    let err = tracker.check("agent", &scope, t3).unwrap_err();
    assert_eq!(
        err,
        BreakerTripped::RequestCap {
            used: 2,
            limit: 2,
            retry_after_secs: 3400,
        }
    );
    assert_eq!(err.retry_after_secs(), Some(3400));

    // Recording tokens does not inflate request count.
    tracker.record_tokens("agent", 5_000, t3);
    let st = tracker.status("agent", &scope, t3);
    assert_eq!(st.requests_1h, 2);
    assert_eq!(st.tokens_1h, 5_000);
    assert!(st.tripped.is_some());

    // 1 second before t1 expires: still tripped with retry_after_secs = 1.
    let just_before = t1 + Duration::seconds(BREAKER_WINDOW_SECS - 1);
    assert_eq!(
        tracker.check("agent", &scope, just_before),
        Err(BreakerTripped::RequestCap {
            used: 2,
            limit: 2,
            retry_after_secs: 1,
        })
    );

    // Exactly when t1 expires (3600s later): allowed again!
    let at_expiry = t1 + Duration::seconds(BREAKER_WINDOW_SECS);
    assert_eq!(tracker.check("agent", &scope, at_expiry), Ok(()));
    let st_after = tracker.status("agent", &scope, at_expiry);
    assert_eq!(st_after.requests_1h, 1);
    assert!(st_after.tripped.is_none());
}

#[test]
fn token_cap_computes_retry_after_from_exact_entry_needed_to_drop_below_limit() {
    let mut tracker = ClientBreakerTracker::new();
    let scope = ClientKeyScope {
        max_tokens_per_hour: Some(1_000),
        ..ClientKeyScope::default()
    };

    let t1 = t0();
    let t2 = t0() + Duration::seconds(600);
    let t3 = t0() + Duration::seconds(1_200);

    tracker.record_tokens("agent", 200, t1);
    tracker.record_tokens("agent", 400, t2);
    tracker.record_tokens("agent", 700, t3);

    // Total = 1300 >= 1000. Dropping t1 (200) leaves 1100 (still >= 1000).
    // Must wait for t2 (400) to expire (at t0 + 4200s) so remaining becomes 700 < 1000!
    // At t3 (t0 + 1200s), wait = 4200 - 1200 = 3000s.
    let err = tracker.check("agent", &scope, t3).unwrap_err();
    assert_eq!(
        err,
        BreakerTripped::TokenCap {
            used: 1_300,
            limit: 1_000,
            retry_after_secs: 3_000,
        }
    );

    // After t1 expires (t0 + 3600s), 1100 still remain -> wait = 600s until t2 expires.
    let after_t1 = t1 + Duration::seconds(BREAKER_WINDOW_SECS);
    assert_eq!(
        tracker.check("agent", &scope, after_t1),
        Err(BreakerTripped::TokenCap {
            used: 1_100,
            limit: 1_000,
            retry_after_secs: 600,
        })
    );

    // After t2 expires (t0 + 4200s), 700 remain < 1000 -> allowed!
    let after_t2 = t2 + Duration::seconds(BREAKER_WINDOW_SECS);
    assert_eq!(tracker.check("agent", &scope, after_t2), Ok(()));
}

#[test]
fn zero_cap_trips_immediately_and_subsequent_expiry_clears_idle_key() {
    let mut tracker = ClientBreakerTracker::new();
    let zero_scope = ClientKeyScope {
        max_requests_per_hour: Some(0),
        ..ClientKeyScope::default()
    };
    assert_eq!(
        tracker.check("blocked", &zero_scope, t0()),
        Err(BreakerTripped::RequestCap {
            used: 0,
            limit: 0,
            retry_after_secs: BREAKER_WINDOW_SECS as u64,
        })
    );

    let open = ClientKeyScope::default();
    tracker.record_request("ephemeral", t0());
    tracker.record_tokens("ephemeral", 123, t0());
    let st = tracker.status(
        "ephemeral",
        &open,
        t0() + Duration::seconds(BREAKER_WINDOW_SECS + 10),
    );
    assert_eq!(st.requests_1h, 0);
    assert_eq!(st.tokens_1h, 0);
    assert!(st.tripped.is_none());
}
