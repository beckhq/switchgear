//! `GET /v0/management/auth-files`: switchgear accounts in CLIProxy's auth-file shape.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::Serialize;
use std::collections::BTreeMap;
use switchgear_core::{AccountRecord, WindowState, WindowStatus};

use crate::CompatState;
use crate::auth::{is_management, unauthorized};

/// Response body of `GET /v0/management/auth-files`.
#[derive(Debug, Clone, Serialize)]
pub struct AuthFilesResponse {
    pub files: Vec<AuthFile>,
}

/// One account as CLIProxy clients expect it. Deliberately has no token, key, or path field.
#[derive(Debug, Clone, Serialize)]
pub struct AuthFile {
    pub id: String,
    pub name: String,
    pub account: String,
    pub account_type: String,
    pub auth_index: String,
    pub provider: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Omitted (not `null`) when unknown: T3 Code decodes it as an optional *string*.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub label: String,
    pub status: &'static str,
    pub status_message: String,
    pub disabled: bool,
    pub unavailable: bool,
    pub priority: i32,
    pub weight: i64,
    pub success: u64,
    pub failed: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub modtime: DateTime<Utc>,
    pub last_refresh: Option<DateTime<Utc>>,
    pub cooldowns: Vec<CompatCooldown>,
    pub quota: CompatQuota,
    pub model_quotas: BTreeMap<String, CompatQuota>,
    pub runtime_only: bool,
    pub source: &'static str,
}

/// An active cooldown. `model` is `None` for an account-wide cooldown.
#[derive(Debug, Clone, Serialize)]
pub struct CompatCooldown {
    pub model: Option<String>,
    pub until: DateTime<Utc>,
    pub reason: Option<String>,
}

/// Raw rate-limit signals as observed at `observed_at`.
#[derive(Debug, Clone, Serialize)]
pub struct CompatQuota {
    pub observed_at: Option<DateTime<Utc>>,
    pub signals: BTreeMap<String, String>,
}

/// Stable 16-hex-digit index for an account id (64-bit FNV-1a; fixed across releases and
/// platforms, unlike `std`'s `DefaultHasher`).
pub fn auth_index(id: &str) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let hash = id
        .bytes()
        .fold(OFFSET, |h, b| (h ^ u64::from(b)).wrapping_mul(PRIME));
    format!("{hash:016x}")
}

pub(crate) fn status_str(status: WindowStatus) -> &'static str {
    match status {
        WindowStatus::Allowed => "allowed",
        WindowStatus::AllowedWarning => "allowed_warning",
        WindowStatus::Rejected => "rejected",
        WindowStatus::Unknown => "unknown",
    }
}

/// Anthropic-style unified header names for a model bucket (`claude-opus` → `...-claude-opus-...`).
fn bucket_signals(bucket: &str, window: &WindowState) -> BTreeMap<String, String> {
    let prefix = format!("anthropic-ratelimit-unified-{bucket}");
    let mut signals = BTreeMap::new();
    signals.insert(
        format!("{prefix}-utilization"),
        window.utilization.to_string(),
    );
    signals.insert(
        format!("{prefix}-status"),
        status_str(window.status).to_string(),
    );
    signals.insert(
        format!("{prefix}-window-secs"),
        window.window_secs.to_string(),
    );
    if let Some(reset) = window.reset_at {
        signals.insert(format!("{prefix}-reset"), reset.timestamp().to_string());
    }
    signals
}

/// Map one record into the CLIProxy auth-file shape.
pub fn to_auth_file(record: &AccountRecord, now: DateTime<Utc>) -> AuthFile {
    let config = &record.config;
    let id = config.id.as_str().to_string();
    let compat = config.provider.compat_name();
    let unavailable = record.health.is_in_cooldown(now);
    let status = if !config.enabled {
        "disabled"
    } else if unavailable {
        "cooldown"
    } else {
        "active"
    };
    let status_message = if unavailable {
        record.health.cooldown_reason.clone().unwrap_or_default()
    } else {
        String::new()
    };
    let cooldowns = record
        .health
        .cooldown_until
        .filter(|_| unavailable)
        .map(|until| CompatCooldown {
            model: None,
            until,
            reason: record.health.cooldown_reason.clone(),
        })
        .into_iter()
        .collect();
    let model_quotas = record
        .quota
        .model_buckets
        .iter()
        .map(|(bucket, window)| {
            let quota = CompatQuota {
                observed_at: record.quota.observed_at,
                signals: bucket_signals(bucket, window),
            };
            (bucket.clone(), quota)
        })
        .collect();

    AuthFile {
        auth_index: auth_index(&id),
        name: id.clone(),
        account: config.email.clone().unwrap_or_else(|| config.label.clone()),
        account_type: record.auth_type.clone(),
        provider: compat,
        kind: compat,
        email: config.email.clone(),
        label: config.label.clone(),
        status,
        status_message,
        disabled: !config.enabled,
        unavailable,
        priority: config.priority,
        weight: (config.capacity_weight * 2.0).round().max(1.0) as i64,
        success: record.health.total_success,
        failed: record.health.total_failed,
        created_at: record.created_at,
        updated_at: record.updated_at,
        modtime: record.updated_at,
        last_refresh: record.last_refresh,
        cooldowns,
        quota: CompatQuota {
            observed_at: record.quota.observed_at,
            signals: record.quota.raw_signals.clone(),
        },
        model_quotas,
        runtime_only: false,
        source: "file",
        id,
    }
}

pub(crate) async fn list(State(state): State<CompatState>, headers: HeaderMap) -> Response {
    if !is_management(&state, &headers) {
        return unauthorized();
    }
    let now = state.now();
    let files = state
        .source
        .accounts()
        .iter()
        .map(|record| to_auth_file(record, now))
        .collect();
    Json(AuthFilesResponse { files }).into_response()
}
