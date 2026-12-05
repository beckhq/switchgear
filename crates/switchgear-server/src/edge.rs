//! Edge router: a credential-free local endpoint that forwards to the hubs.

use crate::error::{ServerError, json_error, not_found};
use crate::{EDGE_VERSION_HEADER, FORWARD_HEADER_TIMEOUT, MAX_PROXY_BODY_BYTES};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::{Value, json};
use std::sync::Arc;
use switchgear_cluster::EdgeForwarder;
use switchgear_core::{EdgeConfig, SecretString};

/// Path prefixes an edge forwards to the hubs.
const FORWARDED_PREFIXES: [&str; 4] = ["/v1/", "/v1beta/", "/v0/", "/api/"];

struct EdgeState {
    forwarder: Arc<EdgeForwarder>,
    node_id: String,
    client_key: Option<SecretString>,
}

/// Builds the edge's forwarder from `config`, with [`FORWARD_HEADER_TIMEOUT`] for response
/// headers: `connect_timeout_ms` still fails a dead hub over quickly, but a slow model call
/// on a live hub is not abandoned (and duplicated on the next hub) after a few seconds.
pub fn edge_forwarder(config: EdgeConfig) -> Result<EdgeForwarder, ServerError> {
    Ok(EdgeForwarder::new(config)?.with_header_timeout(FORWARD_HEADER_TIMEOUT))
}

/// Edge router without a stored client key: client auth headers pass through unchanged.
pub fn build_edge_router(forwarder: Arc<EdgeForwarder>, node_id: String) -> Router {
    build_edge_router_with_key(forwarder, node_id, None)
}

/// Edge router. With `client_key` (set by `switchgear edge set-key`), requests to `/v1/*`
/// and `/v1beta/*` carry that key upstream in place of whatever the local client sent, so
/// local agents can use a placeholder token. `/api/*` and `/v0/*` always pass the client's
/// own headers, since they need the management key.
pub fn build_edge_router_with_key(
    forwarder: Arc<EdgeForwarder>,
    node_id: String,
    client_key: Option<SecretString>,
) -> Router {
    let state = Arc::new(EdgeState {
        forwarder,
        node_id,
        client_key,
    });
    Router::new()
        .route("/healthz", get(healthz))
        .fallback(forward)
        .layer(DefaultBodyLimit::max(MAX_PROXY_BODY_BYTES))
        .with_state(state)
}

async fn healthz(State(state): State<Arc<EdgeState>>) -> Json<Value> {
    let hubs = state.forwarder.hub_health();
    let healthy = hubs.iter().filter(|h| h.healthy).count();
    Json(json!({
        "status": "ok",
        "role": "edge",
        "version": env!("CARGO_PKG_VERSION"),
        "node_id": state.node_id,
        "healthy_hubs": healthy,
        "hubs": hubs,
    }))
}

async fn forward(
    State(state): State<Arc<EdgeState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path();
    if !FORWARDED_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return not_found(format!("no route for {path} on an edge"));
    }
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| path.to_string(), |pq| pq.as_str().to_string());
    let mut headers = headers;
    headers.insert(
        HeaderName::from_static(EDGE_VERSION_HEADER),
        HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    if (path.starts_with("/v1/") || path.starts_with("/v1beta/"))
        && let Some(key) = &state.client_key
        && let Ok(value) = HeaderValue::from_str(&format!("Bearer {}", key.expose_secret()))
    {
        headers.remove("x-api-key");
        headers.remove("x-goog-api-key");
        headers.insert(header::AUTHORIZATION, value);
    }
    match state
        .forwarder
        .forward(method, &path_and_query, &headers, body)
        .await
    {
        Ok(resp) => resp.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "no hub could take the request");
            json_error(
                StatusCode::BAD_GATEWAY,
                "no_hub_available",
                "no switchgear hub is reachable",
            )
        }
    }
}
