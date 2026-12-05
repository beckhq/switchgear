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
mod proxy;
mod router;
mod state;

#[cfg(test)]
mod tests;

pub use auth::is_loopback_host;
pub use background::{BackgroundTasks, shutdown_signal, spawn_hub_background_tasks};
pub use edge::{build_edge_router, build_edge_router_with_key, edge_forwarder};
pub use error::ServerError;
pub use router::{build_hub_router, serve};
pub use state::{HubState, refresh_sensors};
pub use switchgear_core::SwitchgearConfig;

/// Response header naming the hub that served a proxied request (non-secret).
pub const NODE_HEADER: &str = "x-switchgear-node";
/// Request header a Standby adds when forwarding to the Primary, so the Primary never
/// forwards the request back (loop protection).
pub const FORWARDED_HEADER: &str = "x-switchgear-forwarded-by";
/// Optional client-supplied session key for sticky prompt-cache affinity.
pub const SESSION_HEADER: &str = "x-switchgear-session";
/// Optional client-supplied provider override for OpenAI-wire routes (`/v1/responses`, `/v1/chat/completions`).
pub const PROVIDER_HEADER: &str = "x-switchgear-provider";
/// Request header an Edge forwarder attaches so hubs can passively track edge binary drift.
/// Stripped automatically before forwarding upstream to providers.
pub const EDGE_VERSION_HEADER: &str = "x-switchgear-edge-version";
/// Largest request body accepted on proxy routes (long contexts with images).
pub const MAX_PROXY_BODY_BYTES: usize = 64 * 1024 * 1024;
/// How long an edge (or a Standby forwarding to its Primary) waits for a hub's response
/// headers before trying the next hub.
///
/// Connecting stays fast (`connect_timeout_ms`, 1.5s by default) so a dead hub fails over
/// at once, but a live hub may take a while to answer a non-streaming model call; giving up
/// on it early would send the same request upstream twice.
pub const FORWARD_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
