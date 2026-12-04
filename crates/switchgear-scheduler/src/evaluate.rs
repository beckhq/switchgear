//! Pure, side-effect-free per-account evaluation: eligibility filters, the overage guard,
//! and the pacing metrics every routing policy scores from.

use chrono::{
    DateTime, Datelike, Duration, FixedOffset, Local, NaiveDate, Offset, TimeZone, Timelike, Utc,
};
use switchgear_core::{
    AccountRecord, ExclusionReason, ReserveConfig, RoutingRequest, WindowState, WindowStatus,
};

/// Hours in a full weekly window; also the assumed horizon when a reset time is unknown.
pub const WEEK_HOURS: f64 = 168.0;
/// Below this many hours to the weekly reset, 5h session caps start to bound how much
/// of the remaining weekly quota can still be drained.
pub const BOTTLENECK_HORIZON_HOURS: f64 = 48.0;
/// Length of a short session window, in hours.
pub const SESSION_WINDOW_HOURS: f64 = 5.0;
/// Approximate share of a weekly quota that one full 5h session window can burn.
pub const WEEKLY_SHARE_PER_SESSION_WINDOW: f64 = 0.15;
/// A session window with less headroom than this gets no bottleneck boost: it is about to cap.
pub const MIN_SESSION_HEADROOM_FOR_BOOST: f64 = 0.10;
/// Model-family matcher (`opus`, `sonnet`, `haiku`, `fable`, `mythos`), shared with the
/// providers so the buckets they record and the buckets the scheduler checks always agree.
pub use switchgear_core::model_family;

/// A window's utilization and status as the scheduler should treat them at `now`.
///
/// A window whose `reset_at` has passed counts as fresh (`0.0`, `Allowed`) until the
/// next upstream observation refreshes it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EffectiveWindow {
    pub utilization: f64,
    pub status: WindowStatus,
    pub reset: bool,
}

pub fn effective_window(window: &WindowState, now: DateTime<Utc>) -> EffectiveWindow {
    if window.has_reset(now) {
        EffectiveWindow {
            utilization: 0.0,
            status: WindowStatus::Allowed,
            reset: true,
        }
    } else {
        EffectiveWindow {
            utilization: window.utilization.max(0.0),
            status: window.status,
            reset: false,
        }
    }
}

/// True if a `model_buckets` key applies to `model`: an exact (case-insensitive) match,
/// or both name the same model family (`opus` / `seven_day_opus` vs `claude-opus-4-5`).
pub fn bucket_matches(key: &str, model: &str) -> bool {
    if key.eq_ignore_ascii_case(model) {
        return true;
    }
    matches!((model_family(key), model_family(model)), (Some(a), Some(b)) if a == b)
}

/// Pre-scoring filters, in order: provider, enabled, already tried, client-key scope,
/// paused, cooldown, quota/overage guard, then (when enabled) wake-time reserve floors.
///
/// An account outside the request's client-key scope is excluded here, before overrides
/// and session affinity are considered, so neither a Pin nor a sticky session can route a
/// scoped key to it.
pub fn exclusion(
    account: &AccountRecord,
    req: &RoutingRequest,
    paused: bool,
    overage_guard_threshold: f64,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    exclusion_with_reserve(
        account,
        req,
        paused,
        overage_guard_threshold,
        &ReserveConfig::default(),
        now,
    )
}

/// Like [`exclusion`], also applying wake-time reserve floors when `req.background && reserve.enabled`.
pub fn exclusion_with_reserve(
    account: &AccountRecord,
    req: &RoutingRequest,
    paused: bool,
    overage_guard_threshold: f64,
    reserve: &ReserveConfig,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    if account.config.provider != req.provider {
        return Some(ExclusionReason::WrongProvider);
    }
    if !account.config.enabled {
        return Some(ExclusionReason::Disabled);
    }
    if req.exclude.contains(&account.config.id) {
        return Some(ExclusionReason::AlreadyTried);
    }
    if let Some(scope) = &req.scope
        && !scope.allows(&account.config)
    {
        return Some(ExclusionReason::NotInKeyScope);
    }
    if paused {
        return Some(ExclusionReason::PausedOverride);
    }
    if account.health.is_in_cooldown(now) {
        return Some(ExclusionReason::InCooldown);
    }
    if let Some(reason) = quota_exclusion(account, &req.model, overage_guard_threshold, now) {
        return Some(reason);
    }
    wake_reserve_exclusion(account, req, reserve, now)
}

/// Wake-time reserve floor check for background requests.
///
/// Interactive requests (`req.background == false`) are never excluded. When a window's
/// `reset_at` occurs on or before `next_wake_at(now, reserve)`, the window resets before
/// wake time so background traffic may burn it freely.
pub fn wake_reserve_exclusion(
    account: &AccountRecord,
    req: &RoutingRequest,
    reserve: &ReserveConfig,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    if !req.background || !reserve.enabled {
        return None;
    }

    const EPS: f64 = 1e-9;
    let wake = next_wake_at(now, reserve);

    if let Some(weekly) = &account.quota.weekly_7d {
        let resets_before_wake = weekly.reset_at.is_some_and(|reset| reset <= wake);
        if !resets_before_wake {
            let eff = effective_window(weekly, now);
            let weekly_remaining = (1.0 - eff.utilization).clamp(0.0, 1.0);
            let floor = reserve.wake_reserve_floor.clamp(0.0, 1.0);
            if floor > 0.0 && weekly_remaining <= floor + EPS {
                return Some(ExclusionReason::WakeReserveProtected);
            }
        }
    }

    if let Some(session) = &account.quota.session_5h {
        let resets_before_wake = session.reset_at.is_some_and(|reset| reset <= wake);
        if !resets_before_wake {
            let eff = effective_window(session, now);
            let session_remaining = (1.0 - eff.utilization).clamp(0.0, 1.0);
            let floor = reserve.session_reserve_floor.clamp(0.0, 1.0);
            if floor > 0.0 && session_remaining <= floor + EPS {
                return Some(ExclusionReason::WakeReserveProtected);
            }
        }
    }

    None
}

/// Parse a timezone string into a [`FixedOffset`] at `now`.
///
/// Supports `"UTC"`, `"local"`, fixed offsets (`"-07:00"`, `"+05:30"`, `"UTC-7"`), and
/// common IANA names (`"America/Los_Angeles"`, `"America/Denver"`, `"America/Chicago"`,
/// `"America/New_York"`, `"Europe/London"`, `"Europe/Berlin"`, `"Asia/Tokyo"`) with DST.
/// Unrecognized values fall back to UTC.
pub fn parse_timezone_offset(tz: &str, now: DateTime<Utc>) -> FixedOffset {
    let trimmed = tz.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("utc")
        || trimmed.eq_ignore_ascii_case("gmt")
        || trimmed.eq_ignore_ascii_case("z")
    {
        return utc_offset();
    }
    if trimmed.eq_ignore_ascii_case("local") {
        return now.with_timezone(&Local).offset().fix();
    }

    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "america/los_angeles" => return hours_offset(if us_dst_active(now, -8) { -7 } else { -8 }),
        "america/denver" => return hours_offset(if us_dst_active(now, -7) { -6 } else { -7 }),
        "america/chicago" => return hours_offset(if us_dst_active(now, -6) { -5 } else { -6 }),
        "america/new_york" => return hours_offset(if us_dst_active(now, -5) { -4 } else { -5 }),
        "europe/london" => return hours_offset(if eu_dst_active(now) { 1 } else { 0 }),
        "europe/berlin" => return hours_offset(if eu_dst_active(now) { 2 } else { 1 }),
        "asia/tokyo" => return hours_offset(9),
        _ => {}
    }

    parse_fixed_offset(trimmed).unwrap_or_else(utc_offset)
}

/// Next occurrence of `active_start_hour:00:00` in the configured timezone strictly after `now`.
pub fn next_wake_at(now: DateTime<Utc>, reserve: &ReserveConfig) -> DateTime<Utc> {
    let wake_hour = u32::from(reserve.active_start_hour.min(23));
    let offset = parse_timezone_offset(&reserve.timezone, now);
    let local_now = now.with_timezone(&offset);
    let today_naive = local_now
        .date_naive()
        .and_hms_opt(wake_hour, 0, 0)
        .expect("valid wake hour");
    let today_utc = offset
        .from_local_datetime(&today_naive)
        .single()
        .expect("fixed offset is unambiguous")
        .with_timezone(&Utc);
    if today_utc > now {
        return today_utc;
    }

    let tomorrow_date = local_now.date_naive() + Duration::days(1);
    let tomorrow_naive = tomorrow_date
        .and_hms_opt(wake_hour, 0, 0)
        .expect("valid wake hour");
    let tomorrow_offset = parse_timezone_offset(&reserve.timezone, now + Duration::days(1));
    let tomorrow_utc = tomorrow_offset
        .from_local_datetime(&tomorrow_naive)
        .single()
        .expect("fixed offset is unambiguous")
        .with_timezone(&Utc);
    if tomorrow_utc > now {
        tomorrow_utc
    } else {
        tomorrow_utc + Duration::days(1)
    }
}

/// True when `now` falls within `[active_start_hour, active_end_hour)` in `reserve.timezone`.
pub fn is_in_active_hours(now: DateTime<Utc>, reserve: &ReserveConfig) -> bool {
    let offset = parse_timezone_offset(&reserve.timezone, now);
    let hour = now.with_timezone(&offset).hour() as u8;
    let start = reserve.active_start_hour.min(23);
    let end = reserve.active_end_hour.min(23);
    if start == end {
        false
    } else if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

fn utc_offset() -> FixedOffset {
    FixedOffset::east_opt(0).expect("UTC fixed offset")
}

fn hours_offset(hours: i32) -> FixedOffset {
    FixedOffset::east_opt(hours * 3600).unwrap_or_else(utc_offset)
}

fn parse_fixed_offset(raw: &str) -> Option<FixedOffset> {
    let stripped = if raw.len() >= 3
        && (raw[..3].eq_ignore_ascii_case("utc") || raw[..3].eq_ignore_ascii_case("gmt"))
    {
        raw[3..].trim()
    } else {
        raw
    };
    let (sign, rest) = if let Some(r) = stripped.strip_prefix('+') {
        (1, r)
    } else {
        (-1, stripped.strip_prefix('-')?)
    };

    let (hours, mins): (i32, i32) = if let Some((h_str, m_str)) = rest.split_once(':') {
        if m_str.len() != 2 || h_str.is_empty() || h_str.len() > 2 {
            return None;
        }
        (h_str.parse().ok()?, m_str.parse().ok()?)
    } else if rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()) {
        (rest[..2].parse().ok()?, rest[2..].parse().ok()?)
    } else if (1..=2).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit()) {
        (rest.parse().ok()?, 0)
    } else {
        return None;
    };

    if !(0..=23).contains(&hours) || !(0..=59).contains(&mins) {
        return None;
    }
    let total_secs = hours * 3600 + mins * 60;
    if sign >= 0 {
        FixedOffset::east_opt(total_secs)
    } else {
        FixedOffset::west_opt(total_secs)
    }
}

fn nth_sunday_of_month(year: i32, month: u32, n: u32) -> NaiveDate {
    let first = NaiveDate::from_ymd_opt(year, month, 1).expect("valid first of month");
    let days_until_sun = (7 - first.weekday().num_days_from_sunday()) % 7;
    let day = 1 + days_until_sun + (n - 1) * 7;
    NaiveDate::from_ymd_opt(year, month, day).expect("valid nth sunday")
}

fn last_sunday_of_month(year: i32, month: u32) -> NaiveDate {
    let next_month_first = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
    }
    .expect("valid next month");
    let last = next_month_first - Duration::days(1);
    let back = i64::from(last.weekday().num_days_from_sunday());
    last - Duration::days(back)
}

fn us_dst_active(now: DateTime<Utc>, std_offset_hours: i32) -> bool {
    let year = now.year();
    let start_utc = nth_sunday_of_month(year, 3, 2)
        .and_hms_opt(2, 0, 0)
        .expect("valid dst start")
        .and_utc()
        - Duration::hours(i64::from(std_offset_hours));
    let end_utc = nth_sunday_of_month(year, 11, 1)
        .and_hms_opt(1, 0, 0)
        .expect("valid dst end")
        .and_utc()
        - Duration::hours(i64::from(std_offset_hours));
    now >= start_utc && now < end_utc
}

fn eu_dst_active(now: DateTime<Utc>) -> bool {
    let year = now.year();
    let start_utc = last_sunday_of_month(year, 3)
        .and_hms_opt(1, 0, 0)
        .expect("valid eu dst start")
        .and_utc();
    let end_utc = last_sunday_of_month(year, 10)
        .and_hms_opt(1, 0, 0)
        .expect("valid eu dst end")
        .and_utc();
    now >= start_utc && now < end_utc
}

/// The overage guard.
///
/// With `allow_overage = false`, a window counts as exhausted when upstream rejects it
/// *or* its utilization reaches `threshold`, so the account stops before any paid overage.
/// The reason is `OverageGuardTripped` when upstream reports overage as available (the next
/// request would be billed), else the specific cap that was reached.
///
/// With `allow_overage = true`, only a hard upstream rejection excludes the account, and only
/// when overage is not available to absorb it.
pub fn quota_exclusion(
    account: &AccountRecord,
    model: &str,
    threshold: f64,
    now: DateTime<Utc>,
) -> Option<ExclusionReason> {
    let quota = &account.quota;
    let allow_overage = account.config.allow_overage;
    let overage_available = quota
        .overage
        .as_ref()
        .is_some_and(|o| o.status == WindowStatus::Allowed);

    let tripped = |window: &WindowState| -> bool {
        let eff = effective_window(window, now);
        let hard = eff.status.is_exhausted();
        if allow_overage {
            hard && !overage_available
        } else {
            hard || eff.utilization >= threshold
        }
    };

    let cap = if quota.session_5h.as_ref().is_some_and(tripped) {
        Some(ExclusionReason::SessionCapReached)
    } else if quota.weekly_7d.as_ref().is_some_and(tripped) {
        Some(ExclusionReason::WeeklyCapReached)
    } else if quota
        .model_buckets
        .iter()
        .any(|(key, window)| bucket_matches(key, model) && tripped(window))
    {
        Some(ExclusionReason::ModelBucketCapReached)
    } else {
        None
    };

    cap.map(|reason| {
        if !allow_overage && overage_available {
            ExclusionReason::OverageGuardTripped
        } else {
            reason
        }
    })
}

/// Pacing metrics for one account at `now`, shared by every policy and by `explain`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PacingMetrics {
    /// Effective 5h utilization (`0.0` when there is no session window or it has reset).
    pub effective_5h_util: f64,
    /// Session headroom `1.0 - effective_5h_util`, when the account has a session window.
    pub session_5h_remaining: Option<f64>,
    /// Effective weekly utilization (`0.0` when unknown or reset).
    pub effective_7d_util: f64,
    /// `1.0 - effective_7d_util`, clamped to `[0, 1]`.
    pub weekly_remaining: f64,
    /// Hours to the weekly reset, at least `1.0`; `168.0` when unknown.
    pub hours_left: f64,
    /// Fraction a perfectly linear burn would still have left: `hours_left / 168`.
    pub linear_pace_remaining: f64,
    /// `weekly_remaining - linear_pace_remaining`: positive means quota will expire unused.
    pub pacing_surplus: f64,
    /// Whether the account has a 5h session cap (config override, else inferred).
    pub has_session_limit: bool,
    /// `ceil(hours_left / 5)` when the bottleneck horizon applies.
    pub remaining_5h_windows: Option<f64>,
    /// Urgency multiplier (`>= 1.0`) for session-capped accounts close to their weekly reset.
    pub bottleneck_boost: f64,
}

pub fn pacing_metrics(account: &AccountRecord, now: DateTime<Utc>) -> PacingMetrics {
    let quota = &account.quota;
    let has_session_limit = account
        .config
        .has_session_limit
        .unwrap_or_else(|| quota.inferred_has_session_limit());

    let session = quota.session_5h.as_ref().map(|w| effective_window(w, now));
    let effective_5h_util = session.map_or(0.0, |s| s.utilization);
    let session_5h_remaining = session.map(|s| (1.0 - s.utilization).clamp(0.0, 1.0));

    let weekly = quota.weekly_7d.as_ref();
    let weekly_eff = weekly.map(|w| effective_window(w, now));
    let effective_7d_util = weekly_eff.map_or(0.0, |w| w.utilization);
    let weekly_remaining = (1.0 - effective_7d_util).clamp(0.0, 1.0);

    let hours_left = match (weekly, weekly_eff) {
        (Some(w), Some(eff)) if !eff.reset => w
            .secs_until_reset(now)
            .map_or(WEEK_HOURS, |secs| (secs as f64 / 3600.0).max(1.0)),
        _ => WEEK_HOURS,
    };
    let linear_pace_remaining = (hours_left / WEEK_HOURS).clamp(0.0, 1.0);
    let pacing_surplus = weekly_remaining - linear_pace_remaining;

    let session_headroom = if has_session_limit {
        session_5h_remaining.unwrap_or(1.0)
    } else {
        1.0
    };
    let (bottleneck_boost, remaining_5h_windows) = bottleneck_boost(
        has_session_limit,
        hours_left,
        weekly_remaining,
        session_headroom,
    );

    PacingMetrics {
        effective_5h_util,
        session_5h_remaining,
        effective_7d_util,
        weekly_remaining,
        hours_left,
        linear_pace_remaining,
        pacing_surplus,
        has_session_limit,
        remaining_5h_windows,
        bottleneck_boost,
    }
}

/// Urgency boost for a session-capped account within 48h of its weekly reset.
///
/// Each remaining 5h window can only burn a slice of the weekly quota, so as the deadline
/// approaches, the account must be drained harder. With `h = hours_left`:
///
/// * `base = 1.0 + (48 - h) / 24 * 1.5`, rising linearly from `1.0` at 48h to `4.0` at 0h
///   (`pacing_metrics` floors `h` at 1h, so `3.9375` in practice).
/// * `drainable = ceil(h / 5) * 0.15`, the weekly share the remaining 5h windows can burn.
///   When `weekly_remaining > drainable`, `base` is multiplied by
///   `1.0 + min((weekly_remaining - drainable) / weekly_remaining, 1.0)`, a factor in `(1, 2]`.
///
/// The result is clamped to at least `1.0`, so the multiplier lies in `[1.0, 8.0]`. Returns
/// `(1.0, None)` outside the 48h horizon or without a session cap, and `(1.0, Some(windows))`
/// when the current session window has `MIN_SESSION_HEADROOM_FOR_BOOST` or less headroom.
pub fn bottleneck_boost(
    has_session_limit: bool,
    hours_left: f64,
    weekly_remaining: f64,
    session_headroom: f64,
) -> (f64, Option<f64>) {
    if !has_session_limit || hours_left > BOTTLENECK_HORIZON_HOURS {
        return (1.0, None);
    }
    let windows = (hours_left / SESSION_WINDOW_HOURS).ceil();
    if session_headroom <= MIN_SESSION_HEADROOM_FOR_BOOST {
        return (1.0, Some(windows));
    }
    let mut boost = 1.0 + ((BOTTLENECK_HORIZON_HOURS - hours_left) / 24.0) * 1.5;
    let drainable = windows * WEEKLY_SHARE_PER_SESSION_WINDOW;
    if weekly_remaining > drainable {
        boost *= 1.0 + ((weekly_remaining - drainable) / weekly_remaining).min(1.0);
    }
    (boost.max(1.0), Some(windows))
}

/// Short human-readable name for an exclusion reason.
pub fn exclusion_text(reason: &ExclusionReason) -> &'static str {
    match reason {
        ExclusionReason::Disabled => "disabled",
        ExclusionReason::WrongProvider => "wrong provider",
        ExclusionReason::AlreadyTried => "already tried for this request",
        ExclusionReason::PausedOverride => "paused by operator override",
        ExclusionReason::InCooldown => "in cooldown",
        ExclusionReason::SessionCapReached => "5h session cap reached",
        ExclusionReason::WeeklyCapReached => "weekly cap reached",
        ExclusionReason::ModelBucketCapReached => "model bucket cap reached",
        ExclusionReason::OverageGuardTripped => "overage guard tripped (would bill paid overage)",
        ExclusionReason::NotInKeyScope => {
            "outside the client key's scope (not in its allowed accounts or tags)"
        }
        ExclusionReason::WakeReserveProtected => "protected by wake-time reserve floor",
    }
}
