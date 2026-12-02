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
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use switchgear_cluster::ClusterError;
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, ClientKeyScope, OverrideKind, ProviderKind,
    RoutingPolicy, RoutingRequest, SecretString, TemporaryOverride, normalize_tags,
};
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_store::VaultCrypto;

/// Longest operator override accepted (30 days).
const MAX_OVERRIDE_SECS: u64 = 30 * 24 * 3600;

pub(crate) fn router(state: Arc<HubState>) -> Router {
    Router::new()
        .route("/api/v1/status", get(status))
        .route("/api/v1/accounts", get(accounts).post(create_account))
        .route("/api/v1/accounts/{id}", delete(remove_account))
        .route("/api/v1/accounts/{id}/toggle", post(toggle_account))
        .route("/api/v1/accounts/{id}/tags", post(set_account_tags))
        .route("/api/v1/route/explain", get(explain))
        .route("/api/v1/route/policy", put(set_policy))
        .route("/api/v1/route/override", post(set_override))
        .route(
            "/api/v1/route/override/{account_id}",
            delete(clear_override),
        )
        .route("/api/v1/events", get(events))
        .route("/api/v1/cluster/peers", get(peers))
        .route("/api/v1/cluster/failback", post(failback))
        .route("/api/v1/cluster/psk", post(ensure_psk))
        .route("/api/v1/keys", get(list_keys).post(mint_key))
        .route("/api/v1/keys/{name}", delete(revoke_key))
        .route("/api/v1/login/claude/start", post(login_start))
        .route("/api/v1/login/claude/finish", post(login_finish))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_management,
        ))
        .with_state(state)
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
    api_key: String,
}

fn default_provider() -> ProviderKind {
    ProviderKind::Anthropic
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
    let config = match account_config(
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
    let tags = match body.tags.map(|t| validate_tags(t, "tags")).transpose() {
        Ok(t) => t,
        Err(r) => return *r,
    };
    save_account(&state, config, tags, AccountCredentials::ApiKey(api_key))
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
    #[serde(default)]
    client: Option<String>,
}

pub(crate) fn parse_provider(raw: Option<&str>) -> Result<ProviderKind, Box<Response>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty());
    match raw {
        None => Ok(ProviderKind::Anthropic),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "anthropic" | "claude" => Ok(ProviderKind::Anthropic),
            "openai" | "codex" => Ok(ProviderKind::OpenAi),
            "gemini" => Ok(ProviderKind::Gemini),
            "xai" | "grok" => Ok(ProviderKind::Xai),
            _ => Err(Box::new(bad_request(format!("unknown provider {raw:?}")))),
        },
    }
}

async fn explain(State(state): State<Arc<HubState>>, Query(q): Query<ExplainQuery>) -> Response {
    let provider = match parse_provider(q.provider.as_deref()) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(model) = q.model.filter(|m| !m.trim().is_empty()) else {
        return bad_request("model is required");
    };
    let scope = match q.client.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        None => None,
        Some(client) => match state.store.client_key_scope(client) {
            Some(scope) => (!scope.is_unrestricted()).then_some(scope),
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
    };
    Json(state.scheduler().explain(&accounts, &req, Utc::now())).into_response()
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

// ----- cluster -------------------------------------------------------------------

async fn peers(State(state): State<Arc<HubState>>) -> Json<Value> {
    let version = state.store.cluster_version();
    let local = json!({
        "id": state.node_id(),
        "url": state.config.cluster.advertise_url,
        "role": state.role(),
        "reachable": true,
        "generation": version.generation,
        "seq": version.seq,
    });
    let (peers, primary_url) = match &state.coordinator {
        Some(c) => (c.peer_statuses(), c.active_primary_url()),
        None => (Vec::new(), None),
    };
    Json(json!({ "local": local, "peers": peers, "primary_url": primary_url }))
}

async fn failback(State(state): State<Arc<HubState>>) -> Response {
    let Some(coordinator) = state.coordinator.clone() else {
        return conflict("this hub is standalone: no cluster is configured");
    };
    match coordinator.request_failback().await {
        Ok(version) => {
            state.push_snapshot_soon();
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

/// `GET /api/v1/keys`: names (`keys`, kept for older clients) and each key's scope
/// (`entries`). Never values.
async fn list_keys(State(state): State<Arc<HubState>>) -> Json<Value> {
    let summaries = state.store.client_key_summaries();
    let names: Vec<&str> = summaries.iter().map(|(name, _)| name.as_str()).collect();
    let entries: Vec<Value> = summaries
        .iter()
        .map(|(name, scope)| json!({ "name": name, "scope": scope }))
        .collect();
    Json(json!({ "keys": names, "entries": entries }))
}

#[derive(Deserialize)]
struct MintBody {
    name: String,
    #[serde(default)]
    allowed_accounts: Vec<String>,
    #[serde(default)]
    allowed_tags: Vec<String>,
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
            parse_provider(Some("claude")).unwrap(),
            ProviderKind::Anthropic
        );
        assert_eq!(parse_provider(Some("grok")).unwrap(), ProviderKind::Xai);
        assert!(parse_provider(Some("nope")).is_err());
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
