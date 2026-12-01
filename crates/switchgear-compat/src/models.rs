//! `GET /v1/models` and `GET /v0/management/auth-files/models?name=<id>`.

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::CompatState;
use crate::auth::{is_client, is_management, unauthorized};

/// OpenAI-style `/v1/models` body.
#[derive(Debug, Clone, Serialize)]
pub struct ModelList {
    pub object: &'static str,
    pub data: Vec<ModelEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelEntry {
    pub id: String,
    pub object: &'static str,
    pub created: i64,
    pub owned_by: String,
}

pub(crate) async fn list(State(state): State<CompatState>, headers: HeaderMap) -> Response {
    if !is_client(&state, &headers) {
        return unauthorized();
    }
    let data = state
        .source
        .models()
        .into_iter()
        .map(|m| ModelEntry {
            id: m.id,
            object: "model",
            created: m.created,
            owned_by: m.owned_by,
        })
        .collect();
    Json(ModelList {
        object: "list",
        data,
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct AccountModelsQuery {
    name: Option<String>,
}

/// Models routable through one account: every model of that account's provider.
pub(crate) async fn account_models(
    State(state): State<CompatState>,
    headers: HeaderMap,
    Query(query): Query<AccountModelsQuery>,
) -> Response {
    if !is_management(&state, &headers) {
        return unauthorized();
    }
    let Some(name) = query.name.filter(|n| !n.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing name" })),
        )
            .into_response();
    };
    let Some(account) = state
        .source
        .accounts()
        .into_iter()
        .find(|a| a.config.id.as_str() == name)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "auth file not found" })),
        )
            .into_response();
    };
    let models: Vec<_> = state
        .source
        .models()
        .into_iter()
        .filter(|m| m.provider == account.config.provider)
        .map(|m| json!({ "id": m.id }))
        .collect();
    Json(json!({ "models": models })).into_response()
}
