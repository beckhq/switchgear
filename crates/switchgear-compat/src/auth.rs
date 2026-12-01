//! Bearer / `x-api-key` extraction and JSON auth errors.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode, header};
use serde_json::json;

use crate::CompatState;

/// `Authorization: Bearer <token>` (scheme matched case-insensitively).
pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn api_key(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("x-api-key")?.to_str().ok()?.trim();
    (!value.is_empty()).then_some(value)
}

pub(crate) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({ "error": "unauthorized", "message": "missing or invalid key" })),
    )
        .into_response()
}

/// Management endpoints accept only the management key, as a bearer token.
pub(crate) fn is_management(state: &CompatState, headers: &HeaderMap) -> bool {
    bearer(headers).is_some_and(|token| state.source.verify_management_key(token))
}

/// Client endpoints accept a client or management key, as a bearer token or `x-api-key`.
pub(crate) fn is_client(state: &CompatState, headers: &HeaderMap) -> bool {
    [bearer(headers), api_key(headers)]
        .into_iter()
        .flatten()
        .any(|key| state.source.verify_client_key(key) || state.source.verify_management_key(key))
}
