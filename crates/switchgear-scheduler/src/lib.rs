//! Dynamic quota-pacing scheduler, overage guard, session affinity, and deterministic simulator.
//!
//! The crate is pure: no I/O and no wall clock. Every time-dependent call takes
//! `now: DateTime<Utc>`, so routing is reproducible in tests and in the simulator.
//!
//! - [`Scheduler`] picks an account per request under a live-switchable [`RoutingPolicy`],
//!   honouring operator overrides and sticky session affinity, and explains its choice with
//!   [`Scheduler::explain`].
//! - [`evaluate`] holds the pure eligibility filters, overage guard and pacing metrics.
//! - [`simulator`] replays multi-day traffic against a scheduler with a virtual clock.
//! - [`telemetry`] tracks rolling usage, prompt-cache savings, TTFT EWMA, and empirical capacity
//!   calibration.
//! - [`forecast`] computes the pool fuel gauge, runway classification, and expiry-waste warnings.

pub mod evaluate;
pub mod forecast;
mod scheduler;
pub mod simulator;
pub mod telemetry;

#[cfg(test)]
mod tests;

pub use forecast::compute_pool_forecast;
pub use scheduler::{DEFAULT_EVENT_CAPACITY, SURPLUS_SCORE_OFFSET, Scheduler};
pub use switchgear_core::{
    AccountForecast, AccountRecord, AccountScoreBreakdown, AccountTelemetry, CalibratedCapacity,
    ClientActivity, ExclusionReason, OverrideKind, PoolForecast, RouteExplanation, RoutingConfig,
    RoutingDecision, RoutingEvent, RoutingPolicy, RoutingRequest, RunwayStatus, TelemetrySnapshot,
    TemporaryOverride, UsageMetrics,
};
pub use telemetry::{RequestTelemetryInput, TelemetryTracker};
