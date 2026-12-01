//! `POST /v0/management/api-call`, narrowed to a single read-only use.
//!
//! In CLIProxy this endpoint makes an arbitrary upstream request with the account's token
//! substituted for `$TOKEN$`. T3 Code uses it only to read Claude usage from
//! [`CLAUDE_USAGE_URL`]. switchgear answers exactly that request from its cached
//! [`QuotaSnapshot`], without contacting the provider or touching any credential, and refuses
//! everything else with `403`.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use switchgear_core::{ProviderKind, QuotaSnapshot, WindowState};

use crate::CompatState;
use crate::auth::{is_management, unauthorized};
use crate::auth_files::auth_index;

/// The one upstream URL this endpoint answers (Claude's OAuth usage API).
pub const CLAUDE_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";

#[derive(Debug, Deserialize)]
struct ApiCallRequest {
    auth_index: String,
    #[serde(default)]
    method: Option<String>,
    url: String,
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn window_json(window: Option<&WindowState>, now: DateTime<Utc>) -> Value {
    match window {
        None => Value::Null,
        // A window whose reset time has passed is fresh until the next observation.
        Some(w) if w.has_reset(now) => json!({ "utilization": 0.0, "resets_at": null }),
        Some(w) => json!({
            "utilization": w.utilization * 100.0,
            "resets_at": w.reset_at.map(|r| r.to_rfc3339_opts(SecondsFormat::Secs, true)),
        }),
    }
}

/// Claude `get_usage` body (percentages 0-100) synthesized from a quota snapshot.
pub(crate) fn claude_usage_body(quota: &QuotaSnapshot, now: DateTime<Utc>) -> Value {
    let limits: Vec<Value> = quota
        .model_buckets
        .iter()
        .map(|(bucket, window)| {
            let w = window_json(Some(window), now);
            json!({
                "kind": "weekly_scoped",
                "percent": w["utilization"],
                "resets_at": w["resets_at"],
                "scope": { "model": { "display_name": bucket } },
            })
        })
        .collect();
    let extra_usage = quota.overage.as_ref().map(|o| {
        json!({
            "is_enabled": o.disabled_reason.is_none(),
            "monthly_limit": null,
            "used_credits": null,
            "utilization": o.utilization.map(|u| u * 100.0),
        })
    });
    json!({
        "five_hour": window_json(quota.session_5h.as_ref(), now),
        "seven_day": window_json(quota.weekly_7d.as_ref(), now),
        "extra_usage": extra_usage,
        "limits": limits,
    })
}

pub(crate) async fn handle(
    State(state): State<CompatState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_management(&state, &headers) {
        return unauthorized();
    }
    let Ok(request) = serde_json::from_slice::<ApiCallRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "invalid api-call body");
    };
    let method = request.method.as_deref().unwrap_or("GET");
    if !method.eq_ignore_ascii_case("GET") || request.url.trim_end_matches('/') != CLAUDE_USAGE_URL
    {
        return error(
            StatusCode::FORBIDDEN,
            "switchgear's compat api-call is read-only and answers only GET of the Claude usage URL",
        );
    }
    let Some(account) = state
        .source
        .accounts()
        .into_iter()
        .find(|a| auth_index(a.config.id.as_str()) == request.auth_index)
    else {
        return error(StatusCode::NOT_FOUND, "auth file not found");
    };
    if account.config.provider != ProviderKind::Anthropic {
        return error(
            StatusCode::FORBIDDEN,
            "the Claude usage URL needs a Claude account",
        );
    }
    let usage = claude_usage_body(&account.quota, state.now());
    Json(json!({ "status_code": 200, "body": usage.to_string() })).into_response()
}
