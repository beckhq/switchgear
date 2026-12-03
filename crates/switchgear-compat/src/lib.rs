//! Opt-in, read-only CLIProxy / T3 Code compatibility adapter.
//!
//! T3 Code's `kind: 'cliproxy'` usage-limit source talks to a CLIProxy management API. This
//! crate serves the subset of that API the dashboard reads, built entirely from switchgear's
//! own non-secret [`AccountRecord`]s, so CLIProxy's wire schema never reaches
//! `switchgear-core`:
//!
//! | Route | Auth | Purpose |
//! |---|---|---|
//! | `GET /v0/management/auth-files` | management key | account list with quota signals |
//! | `GET /v0/management/auth-files/models?name=<id>` | management key | models one account can serve |
//! | `POST /v0/management/api-call` | management key | answers **only** the Claude OAuth usage URL, synthesized from the cached quota snapshot; never forwards upstream and never uses a credential |
//! | `GET /v1/models` | client or management key | OpenAI-style model discovery |
//!
//! Nothing here can mutate state, and no response ever contains an OAuth token, API key, or
//! filesystem path: [`AccountRecord`] carries none of them.

mod api_call;
mod auth;
mod auth_files;
mod models;

#[cfg(test)]
mod tests;

use axum::Router;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use std::sync::Arc;

pub use auth_files::{AuthFile, AuthFilesResponse, CompatCooldown, CompatQuota, auth_index};
pub use models::{ModelEntry, ModelList};
pub use switchgear_core::{AccountRecord, ModelInfo, SecretString};

/// What the compatibility layer needs from the running hub. Implemented by the server crate.
pub trait CompatDataSource: Send + Sync {
    /// Non-secret snapshot of every account in the pool.
    fn accounts(&self) -> Vec<AccountRecord>;
    /// Models exposed by `/v1/models`.
    fn models(&self) -> Vec<ModelInfo>;
    /// Constant-time check of a candidate management key.
    fn verify_management_key(&self, candidate: &str) -> bool;
    /// Constant-time check of a candidate client access key.
    fn verify_client_key(&self, candidate: &str) -> bool;
}

/// Injectable wall clock (deterministic in tests).
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct CompatState {
    pub(crate) source: Arc<dyn CompatDataSource>,
    pub(crate) clock: Clock,
}

impl CompatState {
    pub(crate) fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }
}

/// Router with the CLIProxy-compatible routes (management endpoints + `GET /v1/models`),
/// using the system clock.
pub fn compat_router(source: Arc<dyn CompatDataSource>) -> Router {
    compat_router_with_clock(source, Arc::new(Utc::now))
}

/// Same as [`compat_router`], with an explicit clock for cooldown and pacing evaluation.
pub fn compat_router_with_clock(source: Arc<dyn CompatDataSource>, clock: Clock) -> Router {
    let state = CompatState { source, clock };
    compat_management_routes()
        .route("/v1/models", get(models::list))
        .with_state(state)
}

/// Router with only the `/v0/management/*` CLIProxy-compatible routes, for hubs that serve
/// `GET /v1/models` through their own proxy handler.
pub fn compat_management_router(source: Arc<dyn CompatDataSource>) -> Router {
    compat_management_router_with_clock(source, Arc::new(Utc::now))
}

/// Same as [`compat_management_router`], with an explicit clock for cooldown and pacing evaluation.
pub fn compat_management_router_with_clock(
    source: Arc<dyn CompatDataSource>,
    clock: Clock,
) -> Router {
    let state = CompatState { source, clock };
    compat_management_routes().with_state(state)
}

fn compat_management_routes() -> Router<CompatState> {
    Router::new()
        .route("/v0/management/auth-files", get(auth_files::list))
        .route(
            "/v0/management/auth-files/models",
            get(models::account_models),
        )
        .route("/v0/management/api-call", post(api_call::handle))
}
