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

pub mod evaluate;
mod scheduler;
pub mod simulator;

#[cfg(test)]
mod tests;

pub use scheduler::{DEFAULT_EVENT_CAPACITY, SURPLUS_SCORE_OFFSET, Scheduler};
pub use switchgear_core::{
    AccountRecord, AccountScoreBreakdown, ExclusionReason, OverrideKind, RouteExplanation,
    RoutingConfig, RoutingDecision, RoutingEvent, RoutingPolicy, RoutingRequest, TemporaryOverride,
};
