//! Native management API under `/api/v1`, behind the management key.
//!
//! The console contract is documented at the top of `web/dist/app.js`. Beyond it, the CLI
//! uses `keys`, `accounts` (create), `login/claude/*`, and `cluster/psk` so that state
//! changes go through the running daemon instead of racing it on disk.

use crate::auth;
use crate::error::{
    bad_request, conflict, json_error, not_found, parse_json, store_error, unauthorized,
};
use crate::state::{HubState, MAX_PENDING_LOGINS, PendingLogin};
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use switchgear_cluster::{CLUSTER_AUTH_HEADER, ClusterError};
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, ClientKeyScope, ClusterRole,
    ComponentVersionStatus, FleetVersionSummary, LiveFlowEvent, OverrideKind, ParsedVersion,
    PeerStatus, ProviderError, ProviderKind, RoutingPolicy, RoutingRequest, SecretString,
    TelemetrySnapshot, TemporaryOverride, normalize_tags,
};
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_providers::parse_codex_auth_json;
use switchgear_scheduler::{
    OracleRequest, compute_pool_forecast, effective_oracle_roles, evaluate_oracle,
};
use switchgear_store::VaultCrypto;

/// Longest operator override accepted (30 days).
const MAX_OVERRIDE_SECS: u64 = 30 * 24 * 3600;
/// Internal peer-to-peer promote endpoint behind `X-Switchgear-Cluster-Auth`.
pub(crate) const PATH_INTERNAL_PROMOTE: &str = "/internal/cluster/promote";
/// Max response bytes read from an internal peer promote call.
const MAX_INTERNAL_RESP_BYTES: usize = 64 * 1024;

pub(crate) fn router(state: Arc<HubState>) -> Router {
    let management_routes = Router::new()
        .route("/api/v1/status", get(status))
        .route("/api/v1/accounts", get(accounts).post(create_account))
        .route("/api/v1/accounts/api-key", post(create_api_key_account))
        .route("/api/v1/accounts/import-codex", post(import_codex_account))
        .route("/api/v1/accounts/{id}", delete(remove_account))
        .route("/api/v1/accounts/{id}/toggle", post(toggle_account))
        .route("/api/v1/accounts/{id}/tags", post(set_account_tags))
        .route("/api/v1/route/explain", get(explain).post(explain_post))
        .route("/api/v1/route/policy", put(set_policy))
        .route("/api/v1/route/override", post(set_override))
        .route(
            "/api/v1/route/override/{account_id}",
            delete(clear_override),
        )
        .route("/api/v1/events", get(events))
        .route("/api/v1/telemetry", get(telemetry))
        .route("/api/v1/forecast", get(forecast))
        .route("/api/v1/sensors", get(sensors))
        .route("/api/v1/sensors/refresh", post(refresh_sensors))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/cluster/peers", get(peers))
        .route("/api/v1/cluster/failback", post(failback))
        .route("/api/v1/cluster/transfer", post(transfer))
        .route("/api/v1/cluster/drill", post(drill))
        .route("/api/v1/cluster/psk", post(ensure_psk))
        .route("/api/v1/keys", get(list_keys).post(mint_key))
        .route("/api/v1/keys/{name}", patch(update_key).delete(revoke_key))
        .route("/api/v1/login/claude/start", post(login_start))
        .route("/api/v1/login/claude/finish", post(login_finish))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_management,
        ))
        .with_state(state.clone());

    let client_or_mgmt_routes = Router::new()
        .route("/api/v1/recommend", post(recommend))
        .with_state(state);

    management_routes.merge(client_or_mgmt_routes)
}

async fn require_management(
    State(state): State<Arc<HubState>>,
    req: Request,
    next: Next,
) -> Response {
    if !auth::is_management(&state, req.headers()) {
        return unauthorized();
    }
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    resp
}

/// Mutations of replicated state (accounts, credentials, client keys) are accepted only
/// by the active writer. A Standby, or a Primary handing over, answers `409` and names the
/// Primary to send the request to, instead of creating state that would be fenced off (or
/// would fork the registry) when the Primary replicates.
fn require_active_writer(state: &HubState) -> Result<(), Box<Response>> {
    if state.is_active_writer() {
        return Ok(());
    }
    let active_primary_url = state
        .coordinator
        .as_ref()
        .and_then(|c| c.active_primary_url())
        .filter(|url| {
            state
                .config
                .cluster
                .advertise_url
                .as_deref()
                .is_none_or(|own| own.trim_end_matches('/') != url.trim_end_matches('/'))
        });
    let message = "standby node is read-only; send mutations to the active primary";
    Err(Box::new(
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": message,
                "message": message,
                "role": state.role(),
                "active_primary_url": active_primary_url,
            })),
        )
            .into_response(),
    ))
}

/// Returns peer status list from the coordinator (empty when standalone).
fn current_peers(state: &HubState) -> Vec<PeerStatus> {
    state
        .coordinator
        .as_ref()
        .map(|c| c.peer_statuses())
        .unwrap_or_default()
}

/// Computes fleet-relative version status per client key plus the aggregate fleet drift summary.
fn fleet_version_snapshot(
    state: &HubState,
) -> (
    std::collections::BTreeMap<String, Vec<ComponentVersionStatus>>,
    FleetVersionSummary,
) {
    let peers = current_peers(state);
    state
        .telemetry()
        .fleet_version_statuses(state.node_id(), env!("CARGO_PKG_VERSION"), &peers)
}

/// Returns `(latest_version, latest_on)` across this hub and all reachable peers reporting a version.
fn latest_hub_version(state: &HubState, peers: &[PeerStatus]) -> Option<(String, String)> {
    let mut best: Option<(ParsedVersion, String, String)> = None;
    let mut consider = |raw_ver: &str, node_id: &str| {
        let Some(parsed) = ParsedVersion::parse(raw_ver) else {
            return;
        };
        let normalized = parsed.as_str().to_string();
        match &mut best {
            None => best = Some((parsed, normalized, node_id.to_string())),
            Some((cur_p, cur_raw, cur_node)) => {
                let cmp = parsed.cmp(cur_p);
                if cmp.is_gt() || (cmp.is_eq() && node_id < cur_node.as_str()) {
                    *cur_p = parsed;
                    *cur_raw = normalized;
                    *cur_node = node_id.to_string();
                }
            }
        }
    };
    consider(env!("CARGO_PKG_VERSION"), state.node_id());
    for peer in peers {
        if peer.reachable
            && let Some(ver) = peer.software_version.as_deref()
        {
            consider(ver, &peer.id);
        }
    }
    best.map(|(_, ver, node)| (ver, node))
}

// ----- status & accounts -----------------------------------------------------

async fn status(State(state): State<Arc<HubState>>) -> Json<Value> {
    let now = Utc::now();
    let version = state.store.cluster_version();
    let accounts = state.store.list_accounts();
    let active = accounts
        .iter()
        .filter(|a| a.config.enabled && !a.health.is_in_cooldown(now))
        .count();
    let (policy, affinity_count, overrides) = {
        let s = state.scheduler();
        (s.policy(), s.affinity_count(now), s.active_overrides(now))
    };
    let primary_url = state
        .coordinator
        .as_ref()
        .and_then(|c| c.active_primary_url());
    let (_, fleet_versions) = fleet_version_snapshot(&state);
    Json(json!({
        "role": state.role(),
        "node_id": state.node_id(),
        "version": env!("CARGO_PKG_VERSION"),
        "generation": version.generation,
        "seq": version.seq,
        "policy": policy,
        "overage_guard_pct": state.config.routing.overage_guard_threshold * 100.0,
        "session_affinity": state.config.routing.session_affinity,
        "session_affinity_ttl_secs": state.config.routing.session_affinity_ttl_secs,
        "affinity_count": affinity_count,
        "overrides": overrides,
        "accounts_total": accounts.len(),
        "accounts_active": active,
        "compat_cliproxy": state.config.compat.cliproxy,
        "passthrough": state.config.server.passthrough,
        "oauth_login_enabled": state.login_provider.has_oauth_client_id(),
        "oauth_refresh_providers": state.oauth_refresh_providers(),
        "mirror_warnings": state.mirror_warnings(),
        "fleet_versions": fleet_versions,
        "reserve_enabled": state.config.routing.reserve.enabled,
        "reserve": &state.config.routing.reserve,
        "oracle_roles": effective_oracle_roles(&state.config.oracle)
            .into_iter()
            .map(|r| r.name)
            .collect::<Vec<_>>(),
        "primary_url": primary_url,
        "started_at": state.started_at,
    }))
}

async fn accounts(State(state): State<Arc<HubState>>) -> Json<Value> {
    let overrides = state.scheduler().active_overrides(Utc::now());
    let list: Vec<Value> = state
        .store
        .list_accounts()
        .into_iter()
        .map(|record| {
            let ov = overrides
                .iter()
                .find(|o| o.account_id == record.config.id)
                .cloned();
            let mut value = serde_json::to_value(&record).unwrap_or(Value::Null);
            if let Value::Object(map) = &mut value {
                map.insert("override".into(), json!(ov));
            }
            value
        })
        .collect();
    Json(json!({ "accounts": list }))
}

#[derive(Deserialize)]
struct ToggleBody {
    enabled: bool,
}

async fn remove_account(State(state): State<Arc<HubState>>, Path(id): Path<String>) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let account_id = AccountId::new(id);
    match state.store.remove_account(&account_id) {
        Ok(true) => {
            state.scheduler().clear_override(&account_id);
            tracing::info!(account = %account_id, "account removed");
            state.push_snapshot_soon();
            Json(json!({ "id": account_id, "removed": true })).into_response()
        }
        Ok(false) => not_found("account not found"),
        Err(e) => store_error(e),
    }
}

async fn toggle_account(
    State(state): State<Arc<HubState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: ToggleBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    match state
        .store
        .set_account_enabled(&AccountId::new(id), body.enabled)
    {
        Ok(record) => {
            state.push_snapshot_soon();
            Json(record).into_response()
        }
        Err(e) => store_error(e),
    }
}

#[derive(Deserialize)]
struct TagsBody {
    tags: Vec<String>,
}

/// Longest tag accepted, and most tags on one account.
const MAX_TAG_LEN: usize = 64;
const MAX_TAGS: usize = 32;

/// Normalizes and validates account tags (or scope tags): trimmed, lowercase, sorted,
/// deduplicated, each made of letters, digits, `-`, `_` or `.`.
pub(crate) fn validate_tags(raw: Vec<String>, what: &str) -> Result<Vec<String>, Box<Response>> {
    if raw.iter().any(|t| t.trim().is_empty()) {
        return Err(Box::new(bad_request(format!("{what} must not be empty"))));
    }
    let tags = normalize_tags(raw);
    if tags.len() > MAX_TAGS {
        return Err(Box::new(bad_request(format!(
            "at most {MAX_TAGS} {what} are allowed"
        ))));
    }
    if let Some(bad) = tags.iter().find(|t| {
        t.len() > MAX_TAG_LEN
            || !t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    }) {
        return Err(Box::new(bad_request(format!(
            "{what} may use only letters, digits, '-', '_' and '.' (got {bad:?})"
        ))));
    }
    Ok(tags)
}

/// `POST /api/v1/accounts/{id}/tags`: replaces an account's tags (`[]` clears them).
async fn set_account_tags(
    State(state): State<Arc<HubState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: TagsBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let tags = match validate_tags(body.tags, "tags") {
        Ok(t) => t,
        Err(r) => return *r,
    };
    match state.store.set_account_tags(&AccountId::new(id), tags) {
        Ok(record) => {
            tracing::info!(account = %record.config.id, tags = ?record.config.tags, "account tags set");
            state.push_snapshot_soon();
            Json(record).into_response()
        }
        Err(e) => store_error(e),
    }
}

#[derive(Deserialize)]
struct CreateAccountBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default = "default_provider")]
    provider: ProviderKind,
    label: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    capacity: Option<f64>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    base_url: Option<String>,
    api_key: String,
}

fn default_provider() -> ProviderKind {
    ProviderKind::Anthropic
}

/// Validates and normalizes an optional per-account upstream base URL.
pub(crate) fn validate_base_url(raw: Option<String>) -> Result<Option<String>, Box<Response>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Box::new(bad_request(
            "base_url must not contain whitespace or control characters",
        )));
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(Box::new(bad_request(
            "base_url must start with http:// or https://",
        )));
    }
    if trimmed.contains('#') {
        return Err(Box::new(bad_request(
            "base_url must not contain a fragment",
        )));
    }
    let uri: http::Uri = trimmed
        .parse()
        .map_err(|e| Box::new(bad_request(format!("invalid base_url: {e}"))))?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(Box::new(bad_request(
            "base_url must use http:// or https://",
        )));
    }
    let Some(authority) = uri.authority() else {
        return Err(Box::new(bad_request("base_url must include a host")));
    };
    if authority.host().is_empty() {
        return Err(Box::new(bad_request("base_url must include a host")));
    }
    if authority.as_str().contains('@') {
        return Err(Box::new(bad_request("base_url must not embed credentials")));
    }
    if uri.query().is_some() {
        return Err(Box::new(bad_request(
            "base_url must not contain query parameters",
        )));
    }
    let normalized = trimmed.trim_end_matches('/').to_string();
    if normalized == "http:" || normalized == "https:" {
        return Err(Box::new(bad_request("base_url must include a host")));
    }
    Ok(Some(normalized))
}

/// `POST /api/v1/accounts`: adds an API-key account. The key is stored only in the vault.
async fn create_account(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: CreateAccountBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let api_key = SecretString::new(body.api_key.trim());
    if api_key.is_empty() {
        return bad_request("api_key must not be empty");
    }
    let base_url = match validate_base_url(body.base_url) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let mut config = match account_config(
        body.id.as_deref(),
        body.provider,
        &body.label,
        body.email,
        body.capacity,
        body.priority,
    ) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    config.base_url = base_url;
    let tags = match body.tags.map(|t| validate_tags(t, "tags")).transpose() {
        Ok(t) => t,
        Err(r) => return *r,
    };
    save_account(&state, config, tags, AccountCredentials::ApiKey(api_key))
}

#[derive(Deserialize)]
struct CreateApiKeyAccountBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    label: String,
    api_key: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, alias = "capacity")]
    capacity_weight: Option<f64>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    allow_overage: Option<bool>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    base_url: Option<String>,
}

/// `POST /api/v1/accounts/api-key`: first-class official API-key onboarding.
/// Rejects duplicate account IDs with `409 Conflict` and never echoes `api_key`.
async fn create_api_key_account(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: CreateApiKeyAccountBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let provider = match parse_provider(body.provider.as_deref()) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let api_key = SecretString::new(body.api_key.trim());
    if api_key.is_empty() {
        return bad_request("api_key must not be empty");
    }
    let base_url = match validate_base_url(body.base_url) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let mut config = match account_config(
        body.id.as_deref(),
        provider,
        &body.label,
        body.email,
        body.capacity_weight,
        body.priority,
    ) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if let Some(allow_overage) = body.allow_overage {
        config.allow_overage = allow_overage;
    }
    let tags = match body.tags.map(|t| validate_tags(t, "tags")).transpose() {
        Ok(t) => t.unwrap_or_default(),
        Err(r) => return *r,
    };
    config.tags = tags;
    config.base_url = base_url;

    let id = config.id.clone();
    if state.store.get_account(&id).is_some() {
        return conflict(format!("account {id} already exists"));
    }
    if let Err(e) = state.store.upsert_account(config) {
        return store_error(e);
    }
    if let Err(e) = state
        .store
        .update_credentials(&id, AccountCredentials::ApiKey(api_key))
    {
        return store_error(e);
    }
    if let Err(e) = state.store.reset_account_quota(&id) {
        return store_error(e);
    }
    tracing::info!(account = %id, provider = %provider, "API-key account added");
    state.push_snapshot_soon();
    match state.store.get_account(&id) {
        Some(record) => (StatusCode::CREATED, Json(record)).into_response(),
        None => not_found("account vanished after saving"),
    }
}

#[derive(Deserialize)]
struct ImportCodexAccountBody {
    #[serde(default)]
    id: Option<String>,
    label: String,
    auth_json: Value,
    #[serde(default, alias = "capacity")]
    capacity_weight: Option<f64>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    allow_overage: Option<bool>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

/// Wipes every string inside a JSON value by moving it into a `SecretString` (zeroized on drop).
fn wipe_json_value(value: &mut Value) {
    match value {
        Value::String(s) => drop(SecretString::new(std::mem::take(s))),
        Value::Array(items) => items.iter_mut().for_each(wipe_json_value),
        Value::Object(map) => map.values_mut().for_each(wipe_json_value),
        _ => {}
    }
}

/// `POST /api/v1/accounts/import-codex`: imports Codex CLI OAuth credentials (`~/.codex/auth.json`)
/// as a `ProviderKind::OpenAi` subscription account. Idempotent on re-import, replicates to Standby
/// immediately, rejects writes on Standby with `409`, and never echoes tokens.
async fn import_codex_account(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let mut body: ImportCodexAccountBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let parsed = parse_codex_auth_json(&body.auth_json);
    wipe_json_value(&mut body.auth_json);
    let parsed = match parsed {
        Ok(p) => p,
        Err(msg) => return bad_request(msg),
    };
    let mut config = match account_config(
        body.id.as_deref(),
        ProviderKind::OpenAi,
        &body.label,
        parsed.email,
        body.capacity_weight,
        body.priority,
    ) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if let Some(allow_overage) = body.allow_overage {
        config.allow_overage = allow_overage;
    }
    let tags = match body.tags.map(|t| validate_tags(t, "tags")).transpose() {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let id = config.id.clone();
    tracing::info!(account = %id, provider = "openai", "Codex OAuth account imported");
    save_account(
        &state,
        config,
        tags,
        AccountCredentials::OAuth(parsed.tokens),
    )
}

pub(crate) fn account_config(
    id: Option<&str>,
    provider: ProviderKind,
    label: &str,
    email: Option<String>,
    capacity: Option<f64>,
    priority: Option<i32>,
) -> Result<AccountConfig, Box<Response>> {
    let label = label.trim();
    if label.is_empty() {
        return Err(Box::new(bad_request("label must not be empty")));
    }
    let id = id
        .map(str::to_string)
        .unwrap_or_else(|| slug(label))
        .trim()
        .to_string();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        return Err(Box::new(bad_request(
            "account id may use only letters, digits, '-', '_' and '.'",
        )));
    }
    let capacity = capacity.unwrap_or(1.0);
    if !capacity.is_finite() || capacity <= 0.0 {
        return Err(Box::new(bad_request("capacity must be a positive number")));
    }
    Ok(AccountConfig {
        id: AccountId::new(id),
        provider,
        label: label.to_string(),
        email: email
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty()),
        capacity_weight: capacity,
        priority: priority.unwrap_or(100),
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
        tags: Vec::new(),
        base_url: None,
    })
}

/// Lowercase ASCII slug of a label (`Acct A` → `acct-a`).
pub(crate) fn slug(label: &str) -> String {
    let mut out = String::new();
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// `tags: None` keeps an existing account's tags (a plain re-login); `Some` replaces them.
fn save_account(
    state: &Arc<HubState>,
    config: AccountConfig,
    tags: Option<Vec<String>>,
    credentials: AccountCredentials,
) -> Response {
    let id = config.id.clone();
    // Keep an existing account's routing flags (enabled, overage, priority) on re-login.
    let mut config = match state.store.get_account(&id) {
        Some(existing) => AccountConfig {
            enabled: existing.config.enabled,
            allow_overage: existing.config.allow_overage,
            has_session_limit: existing.config.has_session_limit,
            tags: existing.config.tags,
            ..config
        },
        None => config,
    };
    if let Some(tags) = tags {
        config.tags = tags;
    }
    if let Err(e) = state.store.upsert_account(config) {
        return store_error(e);
    }
    if let Err(e) = state.store.update_credentials(&id, credentials) {
        return store_error(e);
    }
    if let Err(e) = state.store.reset_account_quota(&id) {
        return store_error(e);
    }
    state.push_snapshot_soon();
    match state.store.get_account(&id) {
        Some(record) => (StatusCode::CREATED, Json(record)).into_response(),
        None => not_found("account vanished after saving"),
    }
}

// ----- routing ------------------------------------------------------------------

#[derive(Deserialize)]
struct ExplainQuery {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    /// Explain as this client key would be routed (under its scope).
    #[serde(default, alias = "client_key")]
    client: Option<String>,
    #[serde(default)]
    background: Option<bool>,
}

#[derive(Deserialize)]
struct ExplainBody {
    #[serde(default)]
    provider: Option<String>,
    model: String,
    #[serde(default, alias = "client")]
    client_key: Option<String>,
    #[serde(default)]
    background: Option<bool>,
}

pub(crate) fn parse_provider(raw: Option<&str>) -> Result<ProviderKind, Box<Response>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty());
    match raw {
        None => Ok(ProviderKind::Anthropic),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "anthropic" | "claude" => Ok(ProviderKind::Anthropic),
            "openai" | "codex" => Ok(ProviderKind::OpenAi),
            "gemini" | "google" => Ok(ProviderKind::Gemini),
            "xai" | "grok" => Ok(ProviderKind::Xai),
            "openrouter" => Ok(ProviderKind::OpenRouter),
            "vercel" => Ok(ProviderKind::Vercel),
            "typesafe" | "jev" => Ok(ProviderKind::Typesafe),
            "openai-compat" | "openai_compat" | "custom" => Ok(ProviderKind::OpenAiCompat),
            _ => Err(Box::new(bad_request(format!("unknown provider {raw:?}")))),
        },
    }
}

fn explain_inner(
    state: &HubState,
    provider: Option<&str>,
    model: Option<String>,
    client_key: Option<&str>,
    background_override: Option<bool>,
) -> Response {
    let provider = match parse_provider(provider) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(model) = model.filter(|m| !m.trim().is_empty()) else {
        return bad_request("model is required");
    };
    let (scope, scope_background) = match client_key.map(str::trim).filter(|c| !c.is_empty()) {
        None => (None, false),
        Some(client) => match state.store.client_key_scope(client) {
            Some(scope) => {
                let bg = scope.background;
                ((!scope.is_unrestricted()).then_some(scope), bg)
            }
            None => return not_found(format!("client key {client:?} not found")),
        },
    };
    let accounts = state.store.list_accounts();
    let req = RoutingRequest {
        provider,
        model,
        session_key: None,
        exclude: Vec::new(),
        scope,
        background: background_override.unwrap_or(scope_background),
    };
    Json(state.scheduler().explain(&accounts, &req, Utc::now())).into_response()
}

async fn explain(State(state): State<Arc<HubState>>, Query(q): Query<ExplainQuery>) -> Response {
    explain_inner(
        &state,
        q.provider.as_deref(),
        q.model,
        q.client.as_deref(),
        q.background,
    )
}

async fn explain_post(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    let body: ExplainBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    explain_inner(
        &state,
        body.provider.as_deref(),
        Some(body.model),
        body.client_key.as_deref(),
        body.background,
    )
}

#[derive(Deserialize)]
struct RecommendBody {
    role: String,
    #[serde(default)]
    exclude_providers: Vec<String>,
    #[serde(default)]
    exclude_models: Vec<String>,
    #[serde(default)]
    client_key: Option<String>,
    #[serde(default)]
    background: Option<bool>,
}

/// `POST /api/v1/recommend`: read-only strict role-matrix capacity oracle.
/// Accepts either the management key or a client key (enforcing the caller's scope fail-closed).
async fn recommend(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(caller) = auth::client_caller(&state, &headers) else {
        return unauthorized();
    };
    let (obs_name, obs_scope, obs_restricted) = caller.telemetry_identity();
    crate::proxy::observe_client_versions(
        &state,
        &obs_name,
        &obs_scope,
        obs_restricted,
        &headers,
        None,
    );
    let body: RecommendBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let role = body.role.trim();
    if role.is_empty() {
        return bad_request("role must not be empty");
    }

    let (scope, background) = match caller {
        auth::Caller::Client {
            scope: caller_scope,
            ..
        } => {
            let bg = caller_scope.background || body.background.unwrap_or(false);
            let routing_scope = (!caller_scope.is_unrestricted()).then_some(caller_scope);
            (routing_scope, bg)
        }
        auth::Caller::Management => {
            match body
                .client_key
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
            {
                None => (None, body.background.unwrap_or(false)),
                Some(client) => match state.store.client_key_scope(client) {
                    Some(scope) => {
                        let bg = body.background.unwrap_or(scope.background);
                        ((!scope.is_unrestricted()).then_some(scope), bg)
                    }
                    None => return bad_request(format!("unknown client_key {client:?}")),
                },
            }
        }
    };

    let req = OracleRequest {
        role: role.to_string(),
        exclude_providers: body.exclude_providers,
        exclude_models: body.exclude_models,
        scope,
        background,
    };
    let accounts = state.store.list_accounts();
    let sensors = state
        .sensors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let recommendation = {
        let scheduler = state.scheduler();
        evaluate_oracle(
            &scheduler,
            &accounts,
            &sensors,
            &state.config.oracle,
            &req,
            Utc::now(),
        )
    };
    let mut resp = Json(recommendation).into_response();
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
struct PolicyBody {
    policy: RoutingPolicy,
}

async fn set_policy(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    let body: PolicyBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    state.scheduler().set_policy(body.policy);
    tracing::info!(policy = ?body.policy, "routing policy changed");
    Json(json!({ "policy": body.policy })).into_response()
}

#[derive(Deserialize)]
struct OverrideBody {
    account_id: String,
    kind: OverrideKind,
    duration_secs: u64,
    #[serde(default)]
    reason: Option<String>,
}

async fn set_override(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    let body: OverrideBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if body.duration_secs == 0 || body.duration_secs > MAX_OVERRIDE_SECS {
        return bad_request("duration_secs must be between 1 and 2592000 (30 days)");
    }
    let id = AccountId::new(body.account_id);
    if state.store.get_account(&id).is_none() {
        return not_found(format!("account {id} not found"));
    }
    let secs = i64::try_from(body.duration_secs).unwrap_or(i64::MAX);
    let ov = TemporaryOverride {
        account_id: id,
        kind: body.kind,
        expires_at: Utc::now() + Duration::seconds(secs),
        reason: body.reason.map(|r| r.chars().take(200).collect::<String>()),
    };
    state.scheduler().set_override(ov.clone());
    tracing::info!(account = %ov.account_id, kind = ?ov.kind, "override set");
    Json(ov).into_response()
}

async fn clear_override(
    State(state): State<Arc<HubState>>,
    Path(account_id): Path<String>,
) -> Response {
    let id = AccountId::new(account_id);
    let mut s = state.scheduler();
    let existed = s
        .active_overrides(Utc::now())
        .iter()
        .any(|o| o.account_id == id);
    s.clear_override(&id);
    Json(json!({ "account_id": id, "cleared": existed })).into_response()
}

async fn events(State(state): State<Arc<HubState>>) -> Json<Value> {
    Json(json!({ "events": state.scheduler().recent_events() }))
}

// ----- telemetry, forecast, live stream ------------------------------------------

async fn telemetry(State(state): State<Arc<HubState>>) -> Json<TelemetrySnapshot> {
    let accounts = state.store.list_accounts();
    let peers = current_peers(&state);
    Json(state.telemetry().snapshot_with_fleet(
        &accounts,
        state.node_id(),
        env!("CARGO_PKG_VERSION"),
        &peers,
        Utc::now(),
    ))
}

#[derive(Deserialize)]
struct ForecastQuery {
    #[serde(default)]
    provider: Option<String>,
}

async fn forecast(State(state): State<Arc<HubState>>, Query(q): Query<ForecastQuery>) -> Response {
    let provider = match q
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match parse_provider(Some(raw)) {
            Ok(p) => Some(p),
            Err(r) => return *r,
        },
    };
    let accounts = state.store.list_accounts();
    let tracker = state.telemetry();
    Json(compute_pool_forecast(
        &accounts,
        &tracker,
        provider,
        Utc::now(),
    ))
    .into_response()
}

/// `GET /api/v1/sensors`: cached read-only external CLI quota sensor snapshots.
async fn sensors(State(state): State<Arc<HubState>>) -> Json<Value> {
    let readings = state
        .sensors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Json(json!({ "sensors": readings }))
}

/// `POST /api/v1/sensors/refresh`: polls configured read-only external CLI sensors immediately.
async fn refresh_sensors(State(state): State<Arc<HubState>>) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let readings = crate::state::refresh_sensors(&state).await;
    Json(json!({ "sensors": readings })).into_response()
}

async fn stream(
    State(state): State<Arc<HubState>>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.flow_tx.subscribe();
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(event) => match serde_json::to_string(&event) {
                    Ok(data) => return Some((Ok(Event::default().data(data)), rx)),
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to serialize live flow event");
                    }
                },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(skipped, "live flow stream lagged; continuing");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(StdDuration::from_secs(15))
            .text("keep-alive"),
    )
}

// ----- cluster -------------------------------------------------------------------

pub(crate) fn internal_cluster_router(state: Arc<HubState>) -> Router {
    Router::new()
        .route(PATH_INTERNAL_PROMOTE, post(internal_promote))
        .with_state(state)
}

async fn peers(State(state): State<Arc<HubState>>) -> Json<Value> {
    let version = state.store.cluster_version();
    let local = json!({
        "id": state.node_id(),
        "url": state.config.cluster.advertise_url,
        "role": state.role(),
        "reachable": true,
        "generation": version.generation,
        "seq": version.seq,
        "software_version": env!("CARGO_PKG_VERSION"),
    });
    let (peers, primary_url) = match &state.coordinator {
        Some(c) => (c.peer_statuses(), c.active_primary_url()),
        None => (Vec::new(), None),
    };
    let (hub_latest_version, hub_latest_on) = latest_hub_version(&state, &peers)
        .map(|(v, n)| (Some(v), Some(n)))
        .unwrap_or((None, None));
    Json(json!({
        "local": local,
        "peers": peers,
        "primary_url": primary_url,
        "hub_latest_version": hub_latest_version,
        "hub_latest_on": hub_latest_on,
    }))
}

async fn failback(State(state): State<Arc<HubState>>) -> Response {
    let Some(coordinator) = state.coordinator.clone() else {
        return conflict("this hub is standalone: no cluster is configured");
    };
    match coordinator.request_failback().await {
        Ok(version) => {
            state.push_snapshot_soon();
            state.emit_flow(LiveFlowEvent::TopologyChanged {
                timestamp: Utc::now(),
                active_primary: state.node_id().to_string(),
                role: coordinator.role().to_string(),
                generation: version.generation,
                seq: version.seq,
            });
            Json(json!({
                "message": format!("{} is now primary", state.node_id()),
                "role": coordinator.role(),
                "generation": version.generation,
                "seq": version.seq,
            }))
            .into_response()
        }
        Err(ClusterError::NotStandby(role)) => conflict(format!(
            "failback is requested from the standby that should become primary; this hub is {role}"
        )),
        Err(ClusterError::NoPrimary) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_primary",
            "no primary hub is reachable to hand over",
        ),
        Err(e) => {
            tracing::warn!(error = %e, "failback failed");
            json_error(
                StatusCode::BAD_GATEWAY,
                "failback_failed",
                "failback failed; see the hub log",
            )
        }
    }
}

/// `POST /internal/cluster/promote`: PSK-authenticated peer trigger to promote this standby.
async fn internal_promote(State(state): State<Arc<HubState>>, headers: HeaderMap) -> Response {
    let authorized = state
        .cluster_auth_token
        .as_ref()
        .zip(
            headers
                .get(CLUSTER_AUTH_HEADER)
                .and_then(|v| v.to_str().ok()),
        )
        .is_some_and(|(expected, presented)| expected.ct_eq(presented));
    if !authorized {
        return unauthorized();
    }
    let Some(coordinator) = state.coordinator.clone() else {
        return bad_request("cluster transfer requires a multi-hub cluster");
    };
    if coordinator.role() == ClusterRole::Primary {
        let version = state.store.cluster_version();
        return Json(json!({
            "transferred": false,
            "active_primary": state.node_id(),
            "generation": version.generation,
            "seq": version.seq,
            "message": "already primary",
        }))
        .into_response();
    }
    let from_hub = coordinator.status().primary_id.unwrap_or_default();
    match coordinator.request_failback().await {
        Ok(version) => {
            state.push_snapshot_soon();
            state.emit_flow(LiveFlowEvent::TopologyChanged {
                timestamp: Utc::now(),
                active_primary: state.node_id().to_string(),
                role: coordinator.role().to_string(),
                generation: version.generation,
                seq: version.seq,
            });
            Json(json!({
                "transferred": true,
                "from_hub": from_hub,
                "to_hub": state.node_id(),
                "active_primary": state.node_id(),
                "generation": version.generation,
                "seq": version.seq,
                "message": format!("{} is now primary", state.node_id()),
            }))
            .into_response()
        }
        Err(ClusterError::NotStandby(role)) => conflict(format!(
            "promotion requires standby role; this hub is {role}"
        )),
        Err(ClusterError::NoPrimary) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_primary",
            "no primary hub is reachable to hand over",
        ),
        Err(e) => {
            tracing::warn!(error = %e, "internal peer promotion failed");
            json_error(
                StatusCode::BAD_GATEWAY,
                "promote_failed",
                "promotion failed; see the hub log",
            )
        }
    }
}

/// Sends an authenticated `POST /internal/cluster/promote` to a peer hub.
async fn request_peer_promote(state: &Arc<HubState>, peer_url: &str) -> Result<Value, String> {
    let token = state
        .cluster_auth_token
        .as_ref()
        .ok_or_else(|| "cluster auth token unavailable".to_string())?;
    let forwarder = state
        .forwarder_for(peer_url)
        .ok_or_else(|| "cannot build peer client".to_string())?;
    let mut headers = HeaderMap::new();
    let auth_val = HeaderValue::from_str(token.expose_secret())
        .map_err(|_| "invalid cluster auth header".to_string())?;
    headers.insert(CLUSTER_AUTH_HEADER, auth_val);

    let mut resp = forwarder
        .forward(Method::POST, PATH_INTERNAL_PROMOTE, &headers, Bytes::new())
        .await
        .map_err(|e| format!("peer unreachable: {e}"))?;

    let mut buf = Vec::new();
    while let Some(chunk) = resp.body.next().await {
        let chunk = chunk.map_err(|e| format!("failed reading peer response: {e}"))?;
        if buf.len().saturating_add(chunk.len()) > MAX_INTERNAL_RESP_BYTES {
            return Err("peer response too large".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
    if !resp.status.is_success() {
        let msg = body["message"]
            .as_str()
            .or_else(|| body["error"].as_str())
            .unwrap_or("peer rejected promotion");
        return Err(format!("peer answered {}: {msg}", resp.status));
    }
    Ok(body)
}

#[derive(Deserialize)]
struct TransferBody {
    target_hub_id: String,
}

/// `POST /api/v1/cluster/transfer`: one-click Primary transfer to `target_hub_id`.
async fn transfer(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    let Some(coordinator) = state.coordinator.clone() else {
        return bad_request("cluster transfer requires a multi-hub cluster");
    };
    let body: TransferBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let target_hub_id = body.target_hub_id.trim().to_string();
    if target_hub_id.is_empty() {
        return bad_request("target_hub_id must not be empty");
    }

    if target_hub_id == state.node_id() {
        if coordinator.role() == ClusterRole::Primary {
            let version = state.store.cluster_version();
            return Json(json!({
                "transferred": false,
                "active_primary": target_hub_id,
                "generation": version.generation,
                "seq": version.seq,
                "message": "already primary",
            }))
            .into_response();
        }
        let from_hub = coordinator.status().primary_id.unwrap_or_default();
        return match coordinator.request_failback().await {
            Ok(version) => {
                state.push_snapshot_soon();
                state.emit_flow(LiveFlowEvent::TopologyChanged {
                    timestamp: Utc::now(),
                    active_primary: state.node_id().to_string(),
                    role: coordinator.role().to_string(),
                    generation: version.generation,
                    seq: version.seq,
                });
                Json(json!({
                    "transferred": true,
                    "from_hub": from_hub,
                    "to_hub": state.node_id(),
                    "active_primary": state.node_id(),
                    "generation": version.generation,
                    "seq": version.seq,
                    "message": format!("{} is now primary", state.node_id()),
                }))
                .into_response()
            }
            Err(ClusterError::NotStandby(role)) => conflict(format!(
                "transfer requires standby role; this hub is {role}"
            )),
            Err(ClusterError::NoPrimary) => json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_primary",
                "no primary hub is reachable to hand over",
            ),
            Err(e) => {
                tracing::warn!(error = %e, "cluster transfer failed");
                json_error(
                    StatusCode::BAD_GATEWAY,
                    "transfer_failed",
                    "cluster transfer failed; see the hub log",
                )
            }
        };
    }

    let Some(peer) = state
        .config
        .cluster
        .peers
        .iter()
        .find(|p| p.id == target_hub_id)
        .cloned()
    else {
        return not_found(format!("unknown hub {target_hub_id:?}"));
    };

    let from_hub = if coordinator.role() == ClusterRole::Primary {
        if let Err(e) = coordinator.push_snapshot_to_peers().await {
            tracing::debug!(error = %e, "pre-transfer snapshot push skipped");
        }
        state.node_id().to_string()
    } else {
        coordinator.status().primary_id.unwrap_or_default()
    };

    match request_peer_promote(&state, &peer.url).await {
        Ok(peer_resp) => {
            let transferred = peer_resp["transferred"].as_bool().unwrap_or(false);
            let generation = peer_resp["generation"]
                .as_u64()
                .unwrap_or_else(|| state.store.cluster_version().generation);
            let seq = peer_resp["seq"]
                .as_u64()
                .unwrap_or_else(|| state.store.cluster_version().seq);
            if transferred {
                state.emit_flow(LiveFlowEvent::TopologyChanged {
                    timestamp: Utc::now(),
                    active_primary: target_hub_id.clone(),
                    role: coordinator.role().to_string(),
                    generation,
                    seq,
                });
                Json(json!({
                    "transferred": true,
                    "from_hub": from_hub,
                    "to_hub": target_hub_id,
                    "active_primary": target_hub_id,
                    "generation": generation,
                    "seq": seq,
                    "message": format!("{target_hub_id} is now primary"),
                }))
                .into_response()
            } else {
                Json(json!({
                    "transferred": false,
                    "active_primary": target_hub_id,
                    "generation": generation,
                    "seq": seq,
                    "message": peer_resp["message"].as_str().unwrap_or("already primary"),
                }))
                .into_response()
            }
        }
        Err(detail) => {
            tracing::warn!(target = %target_hub_id, error = %detail, "peer transfer failed");
            json_error(
                StatusCode::BAD_GATEWAY,
                "transfer_failed",
                format!("could not promote peer {target_hub_id}: {detail}"),
            )
        }
    }
}

/// `POST /api/v1/cluster/drill`: runs a live step-down + failback round-trip failover drill.
async fn drill(State(state): State<Arc<HubState>>) -> Response {
    let Some(coordinator) = state.coordinator.clone() else {
        return bad_request("failover drill requires a multi-hub cluster");
    };
    let started = Instant::now();
    let hb_results = coordinator.send_heartbeat().await;
    let reachable_peer = state.config.cluster.peers.iter().find(|peer| {
        hb_results
            .iter()
            .any(|r| r.peer_id == peer.id && r.result.is_ok())
    });

    let Some(peer) = reachable_peer.cloned() else {
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let timestamp = Utc::now();
        let from_hub = state.node_id().to_string();
        let to_hub = state
            .config
            .cluster
            .peers
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
        let detail = "no reachable peer hub for failover drill".to_string();
        state.emit_flow(LiveFlowEvent::DrillResult {
            timestamp,
            ok: false,
            from_hub: from_hub.clone(),
            to_hub: to_hub.clone(),
            elapsed_ms,
            detail: detail.clone(),
        });
        return Json(json!({
            "timestamp": timestamp,
            "ok": false,
            "from_hub": from_hub,
            "to_hub": to_hub,
            "elapsed_ms": elapsed_ms,
            "detail": detail,
        }))
        .into_response();
    };

    let initial_gen = state.store.cluster_version().generation;
    let initial_role = coordinator.role();

    let (ok, from_hub, to_hub, detail, final_gen, final_seq) = match initial_role {
        ClusterRole::Primary => {
            let from_hub = state.node_id().to_string();
            let to_hub = peer.id.clone();
            if let Err(e) = coordinator.push_snapshot_to_peers().await {
                tracing::debug!(error = %e, "pre-drill snapshot push skipped");
            }
            match request_peer_promote(&state, &peer.url).await {
                Ok(peer_resp) => {
                    let gen1 = peer_resp["generation"].as_u64().unwrap_or(0);
                    if gen1 <= initial_gen || coordinator.role() != ClusterRole::Standby {
                        let v = state.store.cluster_version();
                        (
                            false,
                            from_hub,
                            to_hub,
                            format!(
                                "step-down verification failed (gen {initial_gen} -> {gen1}, role {})",
                                coordinator.role()
                            ),
                            v.generation,
                            v.seq,
                        )
                    } else {
                        match coordinator.request_failback().await {
                            Ok(ver2) => {
                                state.push_snapshot_soon();
                                state.emit_flow(LiveFlowEvent::TopologyChanged {
                                    timestamp: Utc::now(),
                                    active_primary: state.node_id().to_string(),
                                    role: coordinator.role().to_string(),
                                    generation: ver2.generation,
                                    seq: ver2.seq,
                                });
                                let elapsed_ms = u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                let ok = ver2.generation > gen1
                                    && coordinator.role() == ClusterRole::Primary;
                                let detail = if ok {
                                    format!(
                                        "step-down to {to_hub} (gen {gen1}) and failback to {from_hub} (gen {}) verified in {elapsed_ms}ms",
                                        ver2.generation
                                    )
                                } else {
                                    format!(
                                        "failback verification failed (gen {gen1} -> {}, role {})",
                                        ver2.generation,
                                        coordinator.role()
                                    )
                                };
                                (ok, from_hub, to_hub, detail, ver2.generation, ver2.seq)
                            }
                            Err(e) => {
                                let v = state.store.cluster_version();
                                (
                                    false,
                                    from_hub,
                                    to_hub,
                                    format!("failback step failed after step-down: {e}"),
                                    v.generation,
                                    v.seq,
                                )
                            }
                        }
                    }
                }
                Err(e) => {
                    let v = state.store.cluster_version();
                    (
                        false,
                        from_hub,
                        to_hub,
                        format!("step-down to peer failed: {e}"),
                        v.generation,
                        v.seq,
                    )
                }
            }
        }
        ClusterRole::Standby => {
            let from_hub = peer.id.clone();
            let to_hub = state.node_id().to_string();
            match coordinator.request_failback().await {
                Ok(ver1) => {
                    let gen1 = ver1.generation;
                    if gen1 <= initial_gen || coordinator.role() != ClusterRole::Primary {
                        let v = state.store.cluster_version();
                        (
                            false,
                            from_hub,
                            to_hub,
                            format!(
                                "standby promotion verification failed (gen {initial_gen} -> {gen1}, role {})",
                                coordinator.role()
                            ),
                            v.generation,
                            v.seq,
                        )
                    } else {
                        if let Err(e) = coordinator.push_snapshot_to_peers().await {
                            tracing::debug!(error = %e, "mid-drill snapshot push skipped");
                        }
                        match request_peer_promote(&state, &peer.url).await {
                            Ok(peer_resp) => {
                                let gen2 = peer_resp["generation"].as_u64().unwrap_or(0);
                                let seq2 = peer_resp["seq"].as_u64().unwrap_or(0);
                                state.emit_flow(LiveFlowEvent::TopologyChanged {
                                    timestamp: Utc::now(),
                                    active_primary: peer.id.clone(),
                                    role: coordinator.role().to_string(),
                                    generation: gen2,
                                    seq: seq2,
                                });
                                let elapsed_ms = u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                let ok = gen2 > gen1 && coordinator.role() == ClusterRole::Standby;
                                let detail = if ok {
                                    format!(
                                        "failover to {to_hub} (gen {gen1}) and failback to {from_hub} (gen {gen2}) verified in {elapsed_ms}ms"
                                    )
                                } else {
                                    format!(
                                        "failback verification failed (gen {gen1} -> {gen2}, role {})",
                                        coordinator.role()
                                    )
                                };
                                (ok, from_hub, to_hub, detail, gen2, seq2)
                            }
                            Err(e) => {
                                let v = state.store.cluster_version();
                                (
                                    false,
                                    from_hub,
                                    to_hub,
                                    format!("failback to peer failed: {e}"),
                                    v.generation,
                                    v.seq,
                                )
                            }
                        }
                    }
                }
                Err(e) => {
                    let v = state.store.cluster_version();
                    (
                        false,
                        from_hub,
                        to_hub,
                        format!("failover promotion failed: {e}"),
                        v.generation,
                        v.seq,
                    )
                }
            }
        }
        other => {
            let v = state.store.cluster_version();
            (
                false,
                state.node_id().to_string(),
                peer.id,
                format!("failover drill requires primary or standby role; this hub is {other}"),
                v.generation,
                v.seq,
            )
        }
    };

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let timestamp = Utc::now();
    state.emit_flow(LiveFlowEvent::DrillResult {
        timestamp,
        ok,
        from_hub: from_hub.clone(),
        to_hub: to_hub.clone(),
        elapsed_ms,
        detail: detail.clone(),
    });
    Json(json!({
        "timestamp": timestamp,
        "ok": ok,
        "from_hub": from_hub,
        "to_hub": to_hub,
        "elapsed_ms": elapsed_ms,
        "detail": detail,
        "generation": final_gen,
        "seq": final_seq,
    }))
    .into_response()
}

/// `POST /api/v1/cluster/psk`: creates the cluster PSK if none exists. Never returns it.
async fn ensure_psk(State(state): State<Arc<HubState>>) -> Response {
    if state.store.key_ring().cluster_psk.is_some() {
        return Json(json!({ "created": false })).into_response();
    }
    match state
        .store
        .set_cluster_psk(Some(VaultCrypto::generate_psk()))
    {
        Ok(()) => Json(json!({ "created": true, "restart_required": true })).into_response(),
        Err(e) => store_error(e),
    }
}

// ----- client keys ------------------------------------------------------------------

fn key_entry_json(
    state: &HubState,
    name: &str,
    scope: &ClientKeyScope,
    versions: &[ComponentVersionStatus],
    now: chrono::DateTime<Utc>,
) -> Value {
    let status = state.breakers().status(name, scope, now);
    json!({
        "name": name,
        "scope": scope,
        "paused": scope.paused,
        "background": scope.background,
        "max_requests_per_hour": scope.max_requests_per_hour,
        "max_tokens_per_hour": scope.max_tokens_per_hour,
        "requests_1h": status.requests_1h,
        "tokens_1h": status.tokens_1h,
        "tripped": status.tripped,
        "versions": versions,
    })
}

/// `GET /api/v1/keys`: names (`keys`, kept for older clients) and each key's scope plus
/// live circuit-breaker state and passively observed versions (`entries`). Never values.
async fn list_keys(State(state): State<Arc<HubState>>) -> Json<Value> {
    let now = Utc::now();
    let summaries = state.store.client_key_summaries();
    let (per_client, fleet_versions) = fleet_version_snapshot(&state);
    let names: Vec<&str> = summaries.iter().map(|(name, _)| name.as_str()).collect();
    let entries: Vec<Value> = summaries
        .iter()
        .map(|(name, scope)| {
            let versions = per_client.get(name).map(Vec::as_slice).unwrap_or(&[]);
            key_entry_json(&state, name, scope, versions, now)
        })
        .collect();
    Json(json!({
        "keys": names,
        "entries": entries,
        "fleet_versions": fleet_versions,
    }))
}

#[derive(Deserialize)]
struct MintBody {
    name: String,
    #[serde(default)]
    allowed_accounts: Vec<String>,
    #[serde(default)]
    allowed_tags: Vec<String>,
    #[serde(default)]
    background: bool,
    #[serde(default)]
    paused: bool,
    #[serde(default)]
    max_requests_per_hour: Option<u64>,
    #[serde(default)]
    max_tokens_per_hour: Option<u64>,
}

/// `POST /api/v1/keys`: mints (or rotates) a client key. The only response that ever
/// carries a key value, returned once to the management-key holder.
async fn mint_key(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: MintBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_whitespace) {
        return bad_request("key name must be 1-64 characters without whitespace");
    }
    if body.allowed_accounts.iter().any(|a| a.trim().is_empty()) {
        return bad_request("allowed_accounts must not contain empty entries");
    }
    let allowed_tags = match validate_tags(body.allowed_tags, "allowed_tags") {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let scope = ClientKeyScope {
        allowed_accounts: body
            .allowed_accounts
            .iter()
            .map(|a| AccountId::new(a.trim()))
            .collect(),
        allowed_tags,
        background: body.background,
        paused: body.paused,
        max_requests_per_hour: body.max_requests_per_hour,
        max_tokens_per_hour: body.max_tokens_per_hour,
    }
    .normalized();
    match state.store.mint_client_key_with_scope(name, scope.clone()) {
        Ok(key) => {
            state.push_snapshot_soon();
            tracing::info!(name, scope = %scope.summary(), "client key minted");
            (
                StatusCode::CREATED,
                Json(json!({ "name": name, "key": key.expose_secret(), "scope": scope })),
            )
                .into_response()
        }
        Err(e) => store_error(e),
    }
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct UpdateKeyBody {
    #[serde(default)]
    paused: Option<bool>,
    #[serde(default)]
    background: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    max_requests_per_hour: Option<Option<u64>>,
    #[serde(default)]
    clear_max_requests_per_hour: bool,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    max_tokens_per_hour: Option<Option<u64>>,
    #[serde(default)]
    clear_max_tokens_per_hour: bool,
    #[serde(default)]
    allowed_accounts: Option<Vec<String>>,
    #[serde(default)]
    allowed_tags: Option<Vec<String>>,
}

/// `PATCH /api/v1/keys/{name}`: updates a client key's scope, pause state, background flag,
/// or hourly circuit-breaker caps without rotating its secret.
async fn update_key(
    State(state): State<Arc<HubState>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: UpdateKeyBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let Some(mut scope) = state.store.client_key_scope(&name) else {
        return not_found(format!("client key {name:?} not found"));
    };

    if let Some(paused) = body.paused {
        scope.paused = paused;
    }
    if let Some(background) = body.background {
        scope.background = background;
    }
    if body.clear_max_requests_per_hour {
        scope.max_requests_per_hour = None;
    } else if let Some(limit) = body.max_requests_per_hour {
        scope.max_requests_per_hour = limit;
    }
    if body.clear_max_tokens_per_hour {
        scope.max_tokens_per_hour = None;
    } else if let Some(limit) = body.max_tokens_per_hour {
        scope.max_tokens_per_hour = limit;
    }
    if let Some(allowed_accounts) = body.allowed_accounts {
        if allowed_accounts.iter().any(|a| a.trim().is_empty()) {
            return bad_request("allowed_accounts must not contain empty entries");
        }
        scope.allowed_accounts = allowed_accounts
            .iter()
            .map(|a| AccountId::new(a.trim()))
            .collect();
    }
    if let Some(allowed_tags) = body.allowed_tags {
        scope.allowed_tags = match validate_tags(allowed_tags, "allowed_tags") {
            Ok(t) => t,
            Err(r) => return *r,
        };
    }

    match state.store.update_client_key_scope(&name, scope) {
        Ok(updated) => {
            state.push_snapshot_soon();
            tracing::info!(name, scope = %updated.summary(), "client key scope updated");
            let (per_client, _) = fleet_version_snapshot(&state);
            let versions = per_client.get(&name).map(Vec::as_slice).unwrap_or(&[]);
            Json(key_entry_json(
                &state,
                &name,
                &updated,
                versions,
                Utc::now(),
            ))
            .into_response()
        }
        Err(e) => store_error(e),
    }
}

/// `DELETE /api/v1/keys/{name}`: replaces the key with a replicated revocation tombstone.
/// `revoked` is true only once the tombstone is committed; a storage failure is a `500`.
async fn revoke_key(State(state): State<Arc<HubState>>, Path(name): Path<String>) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let revoked = match state.store.revoke_client_key(&name) {
        Ok(revoked) => revoked,
        Err(e) => return store_error(e),
    };
    if revoked {
        tracing::info!(name, "client key revoked");
        state.push_snapshot_soon();
    }
    Json(json!({ "name": name, "revoked": revoked })).into_response()
}

// ----- login --------------------------------------------------------------------------

/// `POST /api/v1/login/claude/start`: begins a PKCE login held by the daemon.
async fn login_start(State(state): State<Arc<HubState>>) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    state.prune_logins(Utc::now());
    let pkce = PkceChallenge::generate();
    let url = match state.login_provider.authorize_url(&pkce) {
        Ok(url) => url,
        Err(ProviderError::Protocol(msg)) => {
            tracing::warn!(error = %msg, "Anthropic OAuth client_id is not configured");
            return json_error(StatusCode::BAD_REQUEST, "oauth_not_configured", msg);
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot build authorize URL");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "login_error",
                "cannot build the authorize URL",
            );
        }
    };
    let login_id = pkce.state.clone();
    let mut logins = state.logins.lock().unwrap_or_else(|e| e.into_inner());
    if logins.len() >= MAX_PENDING_LOGINS {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_logins",
            "too many logins in progress; finish or wait 15 minutes",
        );
    }
    logins.insert(
        login_id.clone(),
        PendingLogin {
            pkce,
            created_at: Utc::now(),
        },
    );
    Json(json!({ "login_id": login_id, "authorize_url": url })).into_response()
}

#[derive(Deserialize)]
struct LoginFinishBody {
    login_id: String,
    code: String,
    label: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    capacity: Option<f64>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

/// `POST /api/v1/login/claude/finish`: exchanges the pasted code inside the daemon, so
/// tokens never cross the API.
async fn login_finish(State(state): State<Arc<HubState>>, body: Bytes) -> Response {
    if let Err(r) = require_active_writer(&state) {
        return *r;
    }
    let body: LoginFinishBody = match parse_json(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    state.prune_logins(Utc::now());
    let pending = state
        .logins
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&body.login_id);
    let Some(pending) = pending else {
        return not_found("login not found or expired; start again");
    };
    let tags = match body.tags.map(|t| validate_tags(t, "tags")).transpose() {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let config = match account_config(
        body.id.as_deref(),
        ProviderKind::Anthropic,
        &body.label,
        body.email,
        body.capacity,
        body.priority,
    ) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if let (_, Some(state_param)) = switchgear_providers::split_pasted_code(&body.code)
        && state_param != pending.pkce.state
    {
        return bad_request("pasted code belongs to a different login");
    }
    match state
        .login_provider
        .exchange_code(&body.code, &pending.pkce)
        .await
    {
        Ok(tokens) => {
            let account_id = config.id.clone();
            let resp = save_account(&state, config, tags, AccountCredentials::OAuth(tokens));
            if resp.status().is_success() {
                let state = state.clone();
                tokio::spawn(async move {
                    crate::background::poll_account_quota(&state, &account_id).await;
                });
            }
            resp
        }
        Err(ProviderError::Protocol(msg)) => {
            tracing::warn!(error = %msg, "Anthropic OAuth client_id is not configured");
            json_error(StatusCode::BAD_REQUEST, "oauth_not_configured", msg)
        }
        Err(e) => {
            tracing::warn!(error = %e, "OAuth code exchange failed");
            json_error(
                StatusCode::BAD_GATEWAY,
                "login_failed",
                "the authorization code was not accepted; start the login again",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_labels() {
        assert_eq!(slug("Acct A"), "acct-a");
        assert_eq!(slug("  team / main  "), "team-main");
        assert_eq!(slug("acct-b"), "acct-b");
    }

    #[test]
    fn provider_aliases() {
        assert_eq!(parse_provider(None).unwrap(), ProviderKind::Anthropic);
        assert_eq!(
            parse_provider(Some("anthropic")).unwrap(),
            ProviderKind::Anthropic
        );
        assert_eq!(
            parse_provider(Some("claude")).unwrap(),
            ProviderKind::Anthropic
        );
        assert_eq!(
            parse_provider(Some("openai")).unwrap(),
            ProviderKind::OpenAi
        );
        assert_eq!(parse_provider(Some("codex")).unwrap(), ProviderKind::OpenAi);
        assert_eq!(
            parse_provider(Some("gemini")).unwrap(),
            ProviderKind::Gemini
        );
        assert_eq!(
            parse_provider(Some("google")).unwrap(),
            ProviderKind::Gemini
        );
        assert_eq!(parse_provider(Some("xai")).unwrap(), ProviderKind::Xai);
        assert_eq!(parse_provider(Some("grok")).unwrap(), ProviderKind::Xai);
        assert_eq!(
            parse_provider(Some("openrouter")).unwrap(),
            ProviderKind::OpenRouter
        );
        assert_eq!(
            parse_provider(Some("vercel")).unwrap(),
            ProviderKind::Vercel
        );
        assert_eq!(
            parse_provider(Some("typesafe")).unwrap(),
            ProviderKind::Typesafe
        );
        assert_eq!(parse_provider(Some("jev")).unwrap(), ProviderKind::Typesafe);
        assert_eq!(
            parse_provider(Some("openai-compat")).unwrap(),
            ProviderKind::OpenAiCompat
        );
        assert_eq!(
            parse_provider(Some("openai_compat")).unwrap(),
            ProviderKind::OpenAiCompat
        );
        assert_eq!(
            parse_provider(Some("custom")).unwrap(),
            ProviderKind::OpenAiCompat
        );
        assert!(parse_provider(Some("nope")).is_err());
    }

    #[test]
    fn base_url_validation_normalizes_and_rejects_bad_urls() {
        assert_eq!(validate_base_url(None).unwrap(), None);
        assert_eq!(validate_base_url(Some("   ".into())).unwrap(), None);
        assert_eq!(
            validate_base_url(Some(" https://api.example.test/v1/ ".into())).unwrap(),
            Some("https://api.example.test/v1".into())
        );
        assert_eq!(
            validate_base_url(Some("http://127.0.0.1:11434///".into())).unwrap(),
            Some("http://127.0.0.1:11434".into())
        );
        for bad in [
            "ftp://example.test",
            "not-a-url",
            "https://",
            "https://user:pass@example.test",
            "https://example.test/v1?key=1",
            "https://example.test/v1#frag",
            "https://bad host.test",
        ] {
            assert!(
                validate_base_url(Some(bad.into())).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn tags_are_normalized_and_validated() {
        assert_eq!(
            validate_tags(vec![" Work ".into(), "ci".into(), "work".into()], "tags").unwrap(),
            vec!["ci".to_string(), "work".to_string()]
        );
        assert!(validate_tags(vec![], "tags").unwrap().is_empty());
        assert!(validate_tags(vec!["  ".into()], "tags").is_err());
        assert!(validate_tags(vec!["has space".into()], "tags").is_err());
        assert!(validate_tags(vec!["a,b".into()], "tags").is_err());
        assert!(validate_tags(vec!["x".repeat(65)], "tags").is_err());
    }
}
