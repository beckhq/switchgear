use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::json;
use switchgear_cluster::ClusterError;
use switchgear_store::StoreError;
use thiserror::Error;

/// Errors from assembling or running a hub or edge. Never carries secret material.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Cluster(#[from] ClusterError),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// JSON error body `{ "error": <code>, "message": <text> }` with `status`.
pub(crate) fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": code, "message": message.into() })),
    )
        .into_response()
}

pub(crate) fn unauthorized() -> Response {
    let mut resp = json_error(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "missing or invalid key",
    );
    resp.headers_mut().insert(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static("Bearer"),
    );
    resp
}

pub(crate) fn bad_request(message: impl Into<String>) -> Response {
    json_error(StatusCode::BAD_REQUEST, "bad_request", message)
}

pub(crate) fn not_found(message: impl Into<String>) -> Response {
    json_error(StatusCode::NOT_FOUND, "not_found", message)
}

pub(crate) fn conflict(message: impl Into<String>) -> Response {
    json_error(StatusCode::CONFLICT, "conflict", message)
}

/// Maps a store failure to a response without echoing internal detail to the caller.
pub(crate) fn store_error(err: StoreError) -> Response {
    match err {
        StoreError::AccountNotFound(id) => not_found(format!("account {id} not found")),
        StoreError::NotFound(what) => not_found(format!("{what} not found")),
        StoreError::InvalidInput(msg) => bad_request(msg),
        other => {
            tracing::error!(error = %other, "state store operation failed");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_error",
                "local state storage failed; see the hub log",
            )
        }
    }
}

/// Parses a JSON request body, answering malformed input with a JSON `400`.
pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Box<Response>> {
    serde_json::from_slice(body)
        .map_err(|e| Box::new(bad_request(format!("invalid JSON body: {e}"))))
}
