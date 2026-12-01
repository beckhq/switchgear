//! HTTP/2 SSE proxy server, `/api/v1/*` management API, and embedded web console.
//!
//! * [`build_hub_router`] serves a hub: the authenticated native proxy (`/v1/messages`,
//!   `/v1/messages/count_tokens`, `/v1/models`), the management API under `/api/v1`, the
//!   opt-in CLIProxy shim, the cluster's `/internal/*` routes, and the web console.
//! * [`build_edge_router`] serves an edge: a credential-free forwarder to the hubs.
//! * [`spawn_hub_background_tasks`] runs the cluster heartbeat/replication loop and
//!   housekeeping; [`shutdown_signal`] resolves on Ctrl-C or SIGTERM.
//!
//! Secrets (OAuth tokens, API keys, client and management keys, the cluster PSK) never
//! appear in a response body, a log line, or an error message.

mod api;
mod assets;
mod auth;
mod background;
mod compat_source;
mod edge;
mod error;
mod keysync;
mod proxy;
mod router;
mod state;

#[cfg(test)]
mod tests;

pub use background::{BackgroundTasks, shutdown_signal, spawn_hub_background_tasks};
pub use edge::{build_edge_router, build_edge_router_with_key};
pub use error::ServerError;
pub use router::{build_hub_router, serve};
pub use state::HubState;
pub use switchgear_core::SwitchgearConfig;

/// Response header naming the hub that served a proxied request (non-secret).
pub const NODE_HEADER: &str = "x-switchgear-node";
/// Request header a Standby adds when forwarding to the Primary, so the Primary never
/// forwards the request back (loop protection).
pub const FORWARDED_HEADER: &str = "x-switchgear-forwarded-by";
/// Optional client-supplied session key for sticky prompt-cache affinity.
pub const SESSION_HEADER: &str = "x-switchgear-session";
/// Largest request body accepted on proxy routes (long contexts with images).
pub const MAX_PROXY_BODY_BYTES: usize = 64 * 1024 * 1024;
