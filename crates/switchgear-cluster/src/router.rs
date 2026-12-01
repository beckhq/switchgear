//! `/internal/cluster/*` HTTP endpoints, all behind the cluster auth header.

use crate::coordinator::ClusterCoordinator;
use crate::protocol::*;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::Arc;
use switchgear_store::StoreError;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Builds the authenticated cluster router. Mount it on the hub's HTTP server.
///
/// Every route requires `X-Switchgear-Cluster-Auth` to equal the PSK-derived token,
/// compared in constant time; anything else gets a bare `401`.
pub fn cluster_router(coordinator: Arc<ClusterCoordinator>) -> Router {
    Router::new()
        .route(PATH_STATUS, get(status))
        .route(PATH_HEARTBEAT, post(heartbeat))
        .route(PATH_REPLICATE, post(replicate))
        .route(PATH_RECONCILE, post(reconcile))
        .route(PATH_STEP_DOWN, post(step_down))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            coordinator.clone(),
            require_cluster_auth,
        ))
        .with_state(coordinator)
}

async fn require_cluster_auth(
    State(coordinator): State<Arc<ClusterCoordinator>>,
    req: Request,
    next: Next,
) -> Response {
    let authorized = req
        .headers()
        .get(CLUSTER_AUTH_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| coordinator.auth_token().ct_eq(v));
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn status(State(c): State<Arc<ClusterCoordinator>>) -> Json<ClusterStatus> {
    Json(c.status())
}

async fn heartbeat(
    State(c): State<Arc<ClusterCoordinator>>,
    Json(msg): Json<HeartbeatMessage>,
) -> Json<HeartbeatAck> {
    Json(c.handle_heartbeat(msg))
}

async fn replicate(
    State(c): State<Arc<ClusterCoordinator>>,
    Json(snapshot): Json<switchgear_store::ReplicatedSnapshot>,
) -> Result<Json<ReplicateResponse>, Rejection> {
    c.handle_replicate(snapshot).map(Json)
}

async fn reconcile(
    State(c): State<Arc<ClusterCoordinator>>,
    Json(req): Json<ReconcileRequest>,
) -> Result<Json<ReconcileResponse>, Rejection> {
    c.handle_reconcile(req).map(Json)
}

async fn step_down(
    State(c): State<Arc<ClusterCoordinator>>,
    Json(req): Json<StepDownRequest>,
) -> Result<Json<StepDownResponse>, Rejection> {
    c.handle_step_down(req).await.map(Json)
}

/// Error reply from a cluster handler. Bodies never include secret material.
#[derive(Debug)]
pub(crate) struct Rejection {
    status: StatusCode,
    body: Value,
}

impl Rejection {
    /// `409` carrying the responder's view so the caller can resolve roles.
    pub(crate) fn conflict<T: Serialize>(body: &T) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            body: serde_json::to_value(body).unwrap_or_else(|_| json!({ "error": "conflict" })),
        }
    }

    pub(crate) fn bad_request(message: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            body: json!({ "error": message }),
        }
    }

    pub(crate) fn unavailable(message: &str) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: json!({ "error": message }),
        }
    }

    pub(crate) fn forbidden(message: &str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            body: json!({ "error": message }),
        }
    }

    pub(crate) fn from_store(err: StoreError) -> Self {
        match err {
            StoreError::Crypto
            | StoreError::SecretPayload(_)
            | StoreError::UnsupportedVersion(_) => {
                Self::bad_request("snapshot rejected: failed authentication or decoding")
            }
            StoreError::InvalidInput(_) => Self::bad_request("snapshot rejected: invalid content"),
            other => {
                tracing::error!(error = %other, "cluster request failed on local storage");
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    body: json!({ "error": "local storage error" }),
                }
            }
        }
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}
