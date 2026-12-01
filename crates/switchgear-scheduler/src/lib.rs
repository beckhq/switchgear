//! Dynamic quota-pacing scheduler, overage guard, session affinity, and deterministic simulator.

pub use switchgear_core::{
    AccountRecord, AccountScoreBreakdown, ExclusionReason, OverrideKind, RouteExplanation,
    RoutingConfig, RoutingDecision, RoutingEvent, RoutingPolicy, RoutingRequest, TemporaryOverride,
};
