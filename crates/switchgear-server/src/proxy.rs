//! Native pass-through proxy: routing, pre-stream failover, OAuth refresh, quota capture.

use crate::auth;
use crate::error::{bad_request, json_error, unauthorized};
use crate::state::HubState;
use crate::{EDGE_VERSION_HEADER, FORWARDED_HEADER, NODE_HEADER, PROVIDER_HEADER, SESSION_HEADER};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use futures_util::Stream;
use http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

static NEXT_FLOW_REQ_ID: AtomicU64 = AtomicU64::new(1);

fn next_flow_request_id() -> String {
    format!("req-{}", NEXT_FLOW_REQ_ID.fetch_add(1, Ordering::Relaxed))
}

fn is_streaming_response(resp: &ProxyResponse) -> bool {
    let ct = resp
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    ct.as_deref().is_some_and(|v| v.contains("event-stream"))
}
use std::time::Instant;
use switchgear_core::{
    AccountCredentials, AccountId, AccountRecord, ClusterRole, LiveFlowEvent, ModelInfo,
    ProviderAdapter, ProviderError, ProviderKind, ProxyBodyStream, ProxyRequest, ProxyResponse,
    QuotaSnapshot, RoutingRequest, WindowStatus, extract_client_cli,
};
use switchgear_providers::{
    FALLBACK_MODELS, GEMINI_FALLBACK_MODELS, OPENAI_FALLBACK_MODELS, OPENROUTER_FALLBACK_MODELS,
    TYPESAFE_FALLBACK_MODELS, UsageHandle, VERCEL_FALLBACK_MODELS, XAI_FALLBACK_MODELS, tap_usage,
    usage_from_message_json,
};
use switchgear_scheduler::{BreakerTripped, RequestTelemetryInput};

/// Refresh OAuth access tokens this close to expiry.
const REFRESH_MARGIN_SECS: i64 = 5 * 60;
/// Longest cooldown applied from a single rate-limit answer.
const MAX_COOLDOWN_SECS: i64 = 7 * 24 * 3600;
/// Cap on buffered non-streaming JSON bytes inspected for usage telemetry.
const MAX_JSON_TAP_BYTES: usize = 4 * 1024 * 1024;

/// Synthetic account ID used for Transparent Pass-Through Mode telemetry.
const PASSTHROUGH_ACCOUNT_ID: &str = "passthrough";
/// Synthetic client name used for Transparent Pass-Through Mode telemetry.
const PASSTHROUGH_CLIENT_NAME: &str = "local-cli";

#[derive(Debug, Clone, Copy)]
enum ProxyRoute {
    Anthropic,
    OpenAiWire,
    Gemini,
    Typesafe,
}

/// `POST /v1/messages`, `POST /v1/messages/count_tokens`.
pub(crate) async fn proxy(
    State(state): State<Arc<HubState>>,
    extensions: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_proxy(
        ProxyRoute::Anthropic,
        state,
        extensions,
        method,
        uri,
        headers,
        body,
    )
    .await
}

/// `POST /v1/responses`, `POST /v1/chat/completions`.
pub(crate) async fn proxy_openai_wire(
    State(state): State<Arc<HubState>>,
    extensions: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_proxy(
        ProxyRoute::OpenAiWire,
        state,
        extensions,
        method,
        uri,
        headers,
        body,
    )
    .await
}

/// `ANY /v1beta/{*rest}` (Google Gemini API).
pub(crate) async fn proxy_gemini(
    State(state): State<Arc<HubState>>,
    extensions: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_proxy(
        ProxyRoute::Gemini,
        state,
        extensions,
        method,
        uri,
        headers,
        body,
    )
    .await
}

/// `ANY /v1/typesafe/{*rest}` (TypeSafe AI / Jev).
pub(crate) async fn proxy_typesafe(
    State(state): State<Arc<HubState>>,
    extensions: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_proxy(
        ProxyRoute::Typesafe,
        state,
        extensions,
        method,
        uri,
        headers,
        body,
    )
    .await
}

async fn handle_proxy(
    route: ProxyRoute,
    state: Arc<HubState>,
    extensions: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_string(), |pq| pq.as_str().to_string());

    if let Some(caller) = auth::client_caller(&state, &headers) {
        if let auth::Caller::Client { name, scope } = &caller {
            let now = Utc::now();
            let mut breakers = state.breakers();
            if let Err(tripped) = breakers.check(name, scope, now) {
                drop(breakers);
                return breaker_tripped_response(tripped);
            }
            breakers.record_request(name, now);
        }
        if let Some(resp) =
            forward_to_primary(&state, &method, &path_and_query, &headers, &body).await
        {
            return resp;
        }
        return serve_locally(
            &state,
            route,
            &caller,
            method,
            path_and_query,
            headers,
            body,
        )
        .await;
    }

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    if auth::can_passthrough(&state, &headers, peer_addr) {
        return serve_passthrough(&state, route, method, path_and_query, headers, body).await;
    }

    unauthorized()
}

fn breaker_tripped_response(tripped: BreakerTripped) -> Response {
    match tripped {
        BreakerTripped::Paused => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "client_key_paused",
            "client key is paused by operator",
        ),
        BreakerTripped::RequestCap {
            used,
            limit,
            retry_after_secs,
        } => {
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "client_key_rate_limited",
                format!("client key exceeded {limit} requests/hour ({used}/{limit})"),
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
            resp
        }
        BreakerTripped::TokenCap {
            used,
            limit,
            retry_after_secs,
        } => {
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "client_key_token_budget_exceeded",
                format!("client key exceeded {limit} tokens/hour ({used}/{limit})"),
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
            resp
        }
    }
}

/// Resolves which OpenAI-wire provider (`/v1/responses`, `/v1/chat/completions`) should handle a
/// request based on the optional `x-switchgear-provider` header, model naming conventions, and
/// enabled accounts in the pool.
pub(crate) fn resolve_openai_wire_provider(
    headers: &HeaderMap,
    model: &str,
    accounts: &[AccountRecord],
) -> Result<ProviderKind, Box<Response>> {
    if let Some(raw_val) = headers.get(PROVIDER_HEADER) {
        let raw = raw_val.to_str().map_err(|_| {
            Box::new(bad_request(
                "x-switchgear-provider header must be valid UTF-8",
            ))
        })?;
        return parse_openai_wire_provider_header(raw);
    }

    let has_enabled = |kind: ProviderKind| {
        accounts
            .iter()
            .any(|a| a.config.enabled && a.config.provider == kind)
    };

    let model_trimmed = model.trim();
    if model_trimmed.to_ascii_lowercase().starts_with("grok") && has_enabled(ProviderKind::Xai) {
        return Ok(ProviderKind::Xai);
    }

    if model_trimmed.contains('/') {
        for kind in [
            ProviderKind::OpenRouter,
            ProviderKind::Vercel,
            ProviderKind::OpenAiCompat,
            ProviderKind::OpenAi,
        ] {
            if has_enabled(kind) {
                return Ok(kind);
            }
        }
        return Ok(ProviderKind::OpenAi);
    }

    for kind in [
        ProviderKind::OpenAi,
        ProviderKind::Xai,
        ProviderKind::OpenRouter,
        ProviderKind::Vercel,
        ProviderKind::OpenAiCompat,
    ] {
        if has_enabled(kind) {
            return Ok(kind);
        }
    }
    Ok(ProviderKind::OpenAi)
}

fn parse_openai_wire_provider_header(raw: &str) -> Result<ProviderKind, Box<Response>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openai" | "codex" => Ok(ProviderKind::OpenAi),
        "xai" | "grok" => Ok(ProviderKind::Xai),
        "openrouter" => Ok(ProviderKind::OpenRouter),
        "vercel" => Ok(ProviderKind::Vercel),
        "openai-compat" | "openai_compat" | "custom" => Ok(ProviderKind::OpenAiCompat),
        _ => Err(Box::new(bad_request(format!(
            "invalid x-switchgear-provider {raw:?}; expected openai, codex, xai, grok, openrouter, vercel, openai-compat, or custom"
        )))),
    }
}

/// Extracts the model name from `/v1beta/models/<model>:<action>` or `/v1beta/models/<model>`,
/// defaulting to `"gemini"` if absent.
pub(crate) fn extract_gemini_model(path_and_query: &str) -> String {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    if let Some(after) = path.strip_prefix("/v1beta/models/") {
        let segment = after.split('/').next().unwrap_or("");
        let model = segment.split(':').next().unwrap_or("").trim();
        if !model.is_empty() {
            return model.to_string();
        }
    }
    "gemini".to_string()
}

/// Strips the `/v1/typesafe` mount prefix while preserving the rest of the path and query string.
pub(crate) fn strip_typesafe_prefix(path_and_query: &str) -> String {
    let stripped = path_and_query
        .strip_prefix("/v1/typesafe")
        .unwrap_or(path_and_query);
    if stripped.is_empty() || stripped.starts_with('?') {
        format!("/{stripped}")
    } else if stripped.starts_with('/') {
        stripped.to_string()
    } else {
        format!("/{stripped}")
    }
}

/// Resolves `(provider, model, upstream_path_and_query)` for a route.
fn resolve_route_target(
    route: ProxyRoute,
    headers: &HeaderMap,
    path_and_query: String,
    parsed_body: Option<&Value>,
    accounts: &[AccountRecord],
) -> Result<(ProviderKind, String, String), Box<Response>> {
    let body_model = parsed_body
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    match route {
        ProxyRoute::Anthropic => Ok((ProviderKind::Anthropic, body_model, path_and_query)),
        ProxyRoute::OpenAiWire => {
            let provider = resolve_openai_wire_provider(headers, &body_model, accounts)?;
            Ok((provider, body_model, path_and_query))
        }
        ProxyRoute::Gemini => {
            let model = extract_gemini_model(&path_and_query);
            Ok((ProviderKind::Gemini, model, path_and_query))
        }
        ProxyRoute::Typesafe => {
            let model = if body_model.is_empty() {
                "jev".to_string()
            } else {
                body_model
            };
            let upstream_path = strip_typesafe_prefix(&path_and_query);
            Ok((ProviderKind::Typesafe, model, upstream_path))
        }
    }
}

/// Passively records observed edge and coding-agent CLI versions for a client key.
/// Never reads credentials, never makes network calls, and ignores generic HTTP libraries.
pub(crate) fn observe_client_versions(
    state: &HubState,
    client_name: &str,
    scope_summary: &str,
    restricted: bool,
    headers: &HeaderMap,
    query: Option<&str>,
) {
    let edge_version = headers
        .get(EDGE_VERSION_HEADER)
        .and_then(|v| v.to_str().ok());
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let cli = extract_client_cli(user_agent, query);
    if edge_version.is_none() && cli.is_none() {
        return;
    }
    state.telemetry().record_client_versions(
        client_name,
        scope_summary,
        restricted,
        edge_version,
        cli.as_ref().map(|(c, v)| (c.as_str(), v.as_str())),
        Utc::now(),
    );
}

/// Transparent Pass-Through Mode: forwards an unmodified local CLI request straight to the
/// upstream provider using the caller's own `Authorization` / `x-api-key` / `x-goog-api-key`
/// headers without storing or logging them, while capturing full TTFT, prompt-cache, quota,
/// and flow telemetry.
async fn serve_passthrough(
    state: &Arc<HubState>,
    route: ProxyRoute,
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let query = path_and_query.split_once('?').map(|(_, q)| q);
    observe_client_versions(
        state,
        PASSTHROUGH_CLIENT_NAME,
        PASSTHROUGH_ACCOUNT_ID,
        false,
        &headers,
        query,
    );
    let parsed_body = serde_json::from_slice::<Value>(&body).ok();
    let accounts = state.store.list_accounts();
    let (provider, model, upstream_path_and_query) = match resolve_route_target(
        route,
        &headers,
        path_and_query,
        parsed_body.as_ref(),
        &accounts,
    ) {
        Ok(target) => target,
        Err(resp) => return *resp,
    };
    drop(parsed_body);

    let Some(adapter) = state.providers.get(provider) else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
            "no adapter registered for this provider",
        );
    };

    let req = ProxyRequest {
        method,
        path_and_query: upstream_path_and_query,
        headers: headers.clone(),
        body,
        model: (!model.is_empty()).then(|| model.clone()),
        base_url: None,
    };
    let started_at_instant = Instant::now();
    match adapter.proxy_passthrough(req, &headers).await {
        Ok(resp) => {
            let ttft_ms =
                Some(u64::try_from(started_at_instant.elapsed().as_millis()).unwrap_or(u64::MAX));
            let account_id = AccountId::new(PASSTHROUGH_ACCOUNT_ID);
            if let Some(quota) = resp.observed_quota.as_ref() {
                state
                    .telemetry()
                    .record_quota_observation(&account_id, quota, Utc::now());
            }
            let req_id = next_flow_request_id();
            let streaming = is_streaming_response(&resp);
            if resp.status.is_success() {
                let policy = state.scheduler().policy();
                state.emit_flow(LiveFlowEvent::RequestFlow {
                    timestamp: Utc::now(),
                    client_name: PASSTHROUGH_CLIENT_NAME.to_string(),
                    scope_restricted: false,
                    hub_id: state.node_id().to_string(),
                    account_id: account_id.clone(),
                    account_label: PASSTHROUGH_ACCOUNT_ID.to_string(),
                    model: model.clone(),
                    policy,
                    via_affinity: false,
                    cache_bust: false,
                    ttft_ms,
                    cache_hit_rate: None,
                    request_id: Some(req_id.clone()),
                    streaming: Some(streaming),
                });
            }
            tracing::info!(
                mode = "passthrough",
                provider = %provider,
                model = %model,
                status = %resp.status,
                "proxied"
            );
            let ctx = TelemetryContext {
                request_id: resp.status.is_success().then_some(req_id),
                account_id,
                client_name: PASSTHROUGH_CLIENT_NAME.to_string(),
                track_breaker: false,
                scope_summary: PASSTHROUGH_ACCOUNT_ID.to_string(),
                restricted: false,
                model,
                ttft_ms,
                cache_bust: false,
            };
            into_response(state, ctx, resp)
        }
        Err(err) => {
            tracing::warn!(mode = "passthrough", provider = %provider, error = %err, "upstream passthrough request failed");
            json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "the upstream provider request failed",
            )
        }
    }
}

/// A Standby sends client traffic to the active Primary, which owns session affinity
/// and OAuth refresh. Returns `None` to serve locally (we are not a Standby, the request
/// was already forwarded once, or the Primary is unreachable).
async fn forward_to_primary(
    state: &Arc<HubState>,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Option<Response> {
    let coordinator = state.coordinator.as_ref()?;
    if coordinator.role() != ClusterRole::Standby || headers.contains_key(FORWARDED_HEADER) {
        return None;
    }
    let url = coordinator.active_primary_url()?;
    if state
        .config
        .cluster
        .advertise_url
        .as_deref()
        .is_some_and(|own| own.trim_end_matches('/') == url.trim_end_matches('/'))
    {
        return None;
    }
    let forwarder = state.forwarder_for(&url)?;
    let mut headers = headers.clone();
    if let Ok(v) = HeaderValue::from_str(state.node_id()) {
        headers.insert(FORWARDED_HEADER, v);
    }
    match forwarder
        .forward(method.clone(), path_and_query, &headers, body.clone())
        .await
    {
        Ok(resp) => Some(resp.into_response()),
        Err(e) => {
            tracing::warn!(error = %e, "primary unreachable; serving from local replica");
            None
        }
    }
}

async fn serve_locally(
    state: &Arc<HubState>,
    route: ProxyRoute,
    caller: &auth::Caller,
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    let scope = caller.routing_scope().cloned();
    let initial_accounts: Vec<AccountRecord> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| scope.as_ref().is_none_or(|s| s.allows(&a.config)))
        .collect();
    let (provider, model, upstream_path_and_query) = match resolve_route_target(
        route,
        &headers,
        path_and_query,
        parsed.as_ref(),
        &initial_accounts,
    ) {
        Ok(target) => target,
        Err(resp) => return *resp,
    };
    let session_key = if state.config.routing.session_affinity {
        derive_session_key(&headers, parsed.as_ref())
    } else {
        None
    };
    // A scoped key routes only inside its scope (never falling back outside it) and keeps
    // its own affinity bindings, so its sessions never share a binding with other callers.
    let session_key = match caller.scoped_name() {
        Some(client_name) => session_key.map(|raw_key| format!("client:{client_name}:{raw_key}")),
        None => session_key,
    };
    drop(parsed);

    let Some(adapter) = state.providers.get(provider) else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
            "no adapter registered for this provider",
        );
    };

    let (client_name, scope_summary, restricted) = caller.telemetry_identity();
    let query = upstream_path_and_query.split_once('?').map(|(_, q)| q);
    observe_client_versions(
        state,
        &client_name,
        &scope_summary,
        restricted,
        &headers,
        query,
    );
    let background = matches!(caller, auth::Caller::Client { scope, .. } if scope.background);
    let track_breaker = matches!(caller, auth::Caller::Client { .. });
    let prev_bound = session_key
        .as_deref()
        .and_then(|sk| state.scheduler().bound_account(sk, Utc::now()));

    let attempts = state.config.routing.max_failover_attempts.max(1);
    let mut exclude: Vec<AccountId> = Vec::new();
    let mut tried = 0usize;
    while tried < attempts {
        let now = Utc::now();
        let accounts = state.store.list_accounts();
        let request = RoutingRequest {
            provider,
            model: model.clone(),
            session_key: session_key.clone(),
            exclude: exclude.clone(),
            scope: scope.clone(),
            background,
        };
        let Some(decision) = state.scheduler().select(&accounts, &request, now) else {
            break;
        };
        let cache_bust = prev_bound
            .as_ref()
            .is_some_and(|prev| prev != &decision.account_id);
        tried += 1;
        let id = decision.account_id;
        let account_record = accounts.iter().find(|a| a.config.id == id);
        let account_label =
            account_record.map_or_else(|| id.to_string(), |a| a.config.label.clone());
        let account_base_url = account_record.and_then(|a| a.config.base_url.clone());

        let Some(creds) = state.store.get_credentials(&id) else {
            tracing::warn!(account = %id, "account has no credentials; skipping");
            record_failure(state, &id, "no credentials stored", None);
            exclude.push(id);
            continue;
        };
        let creds = match ensure_fresh(state, &id, creds, adapter.as_ref()).await {
            Ok(creds) => creds,
            Err(Unrefreshed::NotWriter) => {
                // Not the account's fault: no cooldown, no failure count.
                tracing::info!(account = %id, "token expired and this hub may not refresh it; failing over");
                exclude.push(id);
                continue;
            }
            Err(Unrefreshed::Provider(ProviderError::Protocol(msg))) => {
                // Local hub configuration error (e.g. missing oauth_client_id): do NOT apply
                // a cluster-replicated cooldown onto the healthy account.
                tracing::error!(
                    account = %id,
                    error = %msg,
                    "local hub misconfiguration prevented OAuth refresh; skipping account without applying cooldown"
                );
                exclude.push(id);
                continue;
            }
            Err(Unrefreshed::Provider(err)) => {
                tracing::warn!(account = %id, error = %err, "OAuth refresh failed; failing over");
                let cooldown = Some(fallback_cooldown(state, now));
                record_failure(state, &id, "OAuth refresh failed", cooldown);
                exclude.push(id);
                continue;
            }
        };

        let req = ProxyRequest {
            method: method.clone(),
            path_and_query: upstream_path_and_query.clone(),
            headers: headers.clone(),
            body: body.clone(),
            model: (!model.is_empty()).then(|| model.clone()),
            base_url: account_base_url,
        };
        // Taken before the request goes out: a cooldown recorded after this instant (by a
        // concurrent request) is newer than this request's outcome and must survive it.
        let started_at = Utc::now();
        let started_at_instant = Instant::now();
        match adapter.proxy_request(&creds, req).await {
            Ok(resp) => {
                let ttft_ms = Some(
                    u64::try_from(started_at_instant.elapsed().as_millis()).unwrap_or(u64::MAX),
                );
                record_success(state, &id, started_at, resp.observed_quota.clone());
                let req_id = next_flow_request_id();
                let streaming = is_streaming_response(&resp);
                if resp.status.is_success() {
                    state.emit_flow(LiveFlowEvent::RequestFlow {
                        timestamp: Utc::now(),
                        client_name: client_name.clone(),
                        scope_restricted: restricted,
                        hub_id: state.node_id().to_string(),
                        account_id: id.clone(),
                        account_label,
                        model: model.clone(),
                        policy: decision.policy,
                        via_affinity: decision.via_affinity,
                        cache_bust,
                        ttft_ms,
                        cache_hit_rate: None,
                        request_id: Some(req_id.clone()),
                        streaming: Some(streaming),
                    });
                }
                tracing::info!(account = %id, provider = %provider, model = %model, status = %resp.status, "proxied");
                let ctx = TelemetryContext {
                    request_id: resp.status.is_success().then_some(req_id),
                    account_id: id,
                    client_name,
                    track_breaker,
                    scope_summary,
                    restricted,
                    model,
                    ttft_ms,
                    cache_bust,
                };
                return into_response(state, ctx, resp);
            }
            Err(err) if err.is_retryable_failover() => {
                tracing::warn!(account = %id, provider = %provider, error = %err, "pre-stream failure; failing over");
                handle_retryable(state, &id, err, Utc::now());
                exclude.push(id);
            }
            Err(ProviderError::UpstreamClientError { status, message }) => {
                tracing::debug!(account = %id, provider = %provider, %status, error = %message, "upstream rejected client request");
                return json_error(status, "upstream_client_error", message);
            }
            Err(err) => {
                tracing::warn!(account = %id, provider = %provider, error = %err, "upstream request failed");
                record_failure(state, &id, "upstream request failed", None);
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "the upstream provider request failed",
                );
            }
        }
    }
    if scope.is_some() {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_account_available",
            "no account in this client key's scope can serve this request right now",
        );
    }
    json_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "no_account_available",
        "no pooled account can serve this request right now",
    )
}

/// Stable affinity key: explicit header, Anthropic `metadata.user_id`, or a hash of the
/// system prompt plus the first user message (the prompt-cache prefix).
pub(crate) fn derive_session_key(headers: &HeaderMap, body: Option<&Value>) -> Option<String> {
    if let Some(v) = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some(format!("hdr:{}", fnv1a_hex(v.as_bytes())));
    }
    let body = body?;
    if let Some(user) = body
        .pointer("/metadata/user_id")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
    {
        return Some(format!("uid:{}", fnv1a_hex(user.as_bytes())));
    }
    let system = body.get("system").map(Value::to_string).unwrap_or_default();
    let first_user = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|m| {
            m.iter()
                .find(|msg| msg.get("role").and_then(Value::as_str) == Some("user"))
        })
        .and_then(|msg| msg.get("content"))
        .map(Value::to_string)
        .unwrap_or_default();
    if system.is_empty() && first_user.is_empty() {
        return None;
    }
    let mut prefix = system.into_bytes();
    prefix.push(0);
    prefix.extend_from_slice(first_user.as_bytes());
    Some(format!("pfx:{}", fnv1a_hex(&prefix)))
}

/// 128-bit FNV-1a, hex. Not cryptographic; the key only groups requests in memory.
fn fnv1a_hex(bytes: &[u8]) -> String {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let hash = bytes
        .iter()
        .fold(OFFSET, |h, b| (h ^ u128::from(*b)).wrapping_mul(PRIME));
    format!("{hash:032x}")
}

/// Why [`ensure_fresh`] could not hand back usable credentials.
enum Unrefreshed {
    /// The access token has expired and this hub is not the writer (Standby, or a Primary
    /// stepping down), so it must not spend the single-use refresh token.
    NotWriter,
    Provider(ProviderError),
}

/// Refreshes an OAuth token that expires within five minutes, if this hub is the writer.
///
/// Fenced against leadership changes: under the account's refresh lock it takes the
/// coordinator's [`RefreshGuard`](switchgear_cluster::RefreshGuard) and holds it across the
/// whole refresh, the store write and the snapshot push, so a planned step-down waits for
/// the rotated token and hands it over. A non-writer never refreshes; it keeps using a
/// token that has not expired yet, and otherwise fails over.
async fn ensure_fresh(
    state: &Arc<HubState>,
    id: &AccountId,
    creds: AccountCredentials,
    adapter: &dyn ProviderAdapter,
) -> Result<AccountCredentials, Unrefreshed> {
    if !needs_refresh(&creds, Utc::now()) {
        return Ok(creds);
    }
    let lock = state.refresh_lock(id);
    let _serial = lock.lock().await;
    let _fence = match &state.coordinator {
        Some(coordinator) => match coordinator.begin_credential_refresh().await {
            Some(guard) => Some(guard),
            None => {
                let current = state.store.get_credentials(id).unwrap_or(creds);
                return if is_expired(&current, Utc::now()) {
                    Err(Unrefreshed::NotWriter)
                } else {
                    Ok(current)
                };
            }
        },
        None => None,
    };
    // Another request may have refreshed (or a newer token replicated in) while we waited.
    let current = state.store.get_credentials(id).unwrap_or(creds);
    let AccountCredentials::OAuth(tokens) = &current else {
        return Ok(current);
    };
    if !needs_refresh(&current, Utc::now()) {
        return Ok(current);
    }
    let refreshed = adapter
        .refresh_oauth(tokens)
        .await
        .map_err(Unrefreshed::Provider)?;
    let refreshed = AccountCredentials::OAuth(refreshed);
    match state.store.update_credentials(id, refreshed.clone()) {
        Ok(_) => {
            tracing::info!(account = %id, "OAuth token refreshed");
            // Still fenced: peers get the rotated token before a handover can start.
            if let Some(coordinator) = &state.coordinator
                && let Err(e) = coordinator.push_snapshot_to_peers().await
            {
                tracing::debug!(error = %e, "snapshot push after refresh skipped");
            }
        }
        Err(e) => {
            tracing::error!(account = %id, error = %e, "failed to persist refreshed OAuth token");
        }
    }
    Ok(refreshed)
}

fn is_expired(creds: &AccountCredentials, now: DateTime<Utc>) -> bool {
    match creds {
        AccountCredentials::OAuth(t) => t.expires_at.is_some_and(|exp| exp <= now),
        AccountCredentials::ApiKey(_) => false,
    }
}

fn needs_refresh(creds: &AccountCredentials, now: DateTime<Utc>) -> bool {
    match creds {
        AccountCredentials::OAuth(t) => {
            t.refresh_token.is_some()
                && t.expires_at
                    .is_some_and(|exp| exp - now < Duration::seconds(REFRESH_MARGIN_SECS))
        }
        AccountCredentials::ApiKey(_) => false,
    }
}

/// Counts a success in one atomic store update. A cooldown recorded after `started_at`
/// (e.g. a concurrent request's 429) is kept.
fn record_success(
    state: &HubState,
    id: &AccountId,
    started_at: DateTime<Utc>,
    quota: Option<QuotaSnapshot>,
) {
    if let Some(quota) = quota {
        state
            .telemetry()
            .record_quota_observation(id, &quota, Utc::now());
        if let Err(e) = state.store.update_quota(id, quota) {
            tracing::warn!(account = %id, error = %e, "failed to record quota");
        }
    }
    if let Err(e) = state
        .store
        .record_request_success(id, started_at, Utc::now())
    {
        tracing::warn!(account = %id, error = %e, "failed to record account health");
    }
}

/// Counts a failure (and applies `cooldown_until`) in one atomic store update.
fn record_failure(
    state: &HubState,
    id: &AccountId,
    message: &str,
    cooldown_until: Option<DateTime<Utc>>,
) {
    let reason = cooldown_until.map(|_| message.to_string());
    if let Err(e) = state.store.record_request_failure(
        id,
        cooldown_until,
        reason,
        message.to_string(),
        Utc::now(),
    ) {
        tracing::warn!(account = %id, error = %e, "failed to record account health");
    }
}

fn fallback_cooldown(state: &HubState, now: DateTime<Utc>) -> DateTime<Utc> {
    let secs = i64::try_from(state.config.routing.fallback_cooldown_secs)
        .unwrap_or(MAX_COOLDOWN_SECS)
        .clamp(1, MAX_COOLDOWN_SECS);
    now + Duration::seconds(secs)
}

fn is_model_bucket_only_rejection(quota: Option<&QuotaSnapshot>) -> bool {
    let Some(q) = quota else {
        return false;
    };
    let account_wide_exhausted = q
        .session_5h
        .iter()
        .chain(q.weekly_7d.iter())
        .any(|w| w.status == WindowStatus::Rejected || w.utilization >= 1.0);
    if account_wide_exhausted {
        return false;
    }
    q.model_buckets
        .values()
        .any(|w| w.status == WindowStatus::Rejected || w.utilization >= 1.0)
}

fn handle_retryable(state: &HubState, id: &AccountId, err: ProviderError, now: DateTime<Utc>) {
    match err {
        ProviderError::RateLimited {
            retry_after_secs,
            quota,
        } => {
            let model_only =
                retry_after_secs.is_none() && is_model_bucket_only_rejection(quota.as_deref());
            let until = (!model_only)
                .then(|| cooldown_until(state, retry_after_secs, quota.as_deref(), now));
            if let Some(quota) = quota {
                state.telemetry().record_quota_observation(id, &quota, now);
                if let Err(e) = state.store.update_quota(id, *quota) {
                    tracing::warn!(account = %id, error = %e, "failed to record quota");
                }
            }
            let reason = if model_only {
                "model-specific quota rate limited by upstream (429)"
            } else {
                "rate limited by upstream (429)"
            };
            record_failure(state, id, reason, until);
        }
        ProviderError::Overloaded { status } => {
            record_failure(state, id, &format!("upstream overloaded ({status})"), None);
        }
        ProviderError::AuthFailed { .. } => {
            let until = fallback_cooldown(state, now);
            record_failure(state, id, "upstream authentication failed", Some(until));
        }
        ProviderError::Transport(_) => {
            record_failure(state, id, "upstream transport error", None);
        }
        _ => record_failure(state, id, "upstream request failed", None),
    }
}

/// `Retry-After` if given, else the earliest future reset of an exhausted account-wide window
/// (`session_5h` or `weekly_7d`), else the configured fallback cooldown. Model-specific bucket
/// limits are enforced per model by the scheduler rather than cooling down the whole account.
pub(crate) fn cooldown_until(
    state: &HubState,
    retry_after_secs: Option<u64>,
    quota: Option<&QuotaSnapshot>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    if let Some(secs) = retry_after_secs {
        let secs = i64::try_from(secs)
            .unwrap_or(MAX_COOLDOWN_SECS)
            .clamp(1, MAX_COOLDOWN_SECS);
        return now + Duration::seconds(secs);
    }
    let exhausted_reset = quota.and_then(|q| {
        q.session_5h
            .iter()
            .chain(q.weekly_7d.iter())
            .filter(|w| w.status == WindowStatus::Rejected || w.utilization >= 1.0)
            .filter_map(|w| w.reset_at)
            .filter(|r| *r > now)
            .min()
    });
    match exhausted_reset {
        Some(reset) => reset.min(now + Duration::seconds(MAX_COOLDOWN_SECS)),
        None => fallback_cooldown(state, now),
    }
}

struct TelemetryContext {
    request_id: Option<String>,
    account_id: AccountId,
    client_name: String,
    track_breaker: bool,
    scope_summary: String,
    restricted: bool,
    model: String,
    ttft_ms: Option<u64>,
    cache_bust: bool,
}

struct SseTelemetryStream {
    inner: ProxyBodyStream,
    usage: UsageHandle,
    state: Arc<HubState>,
    ctx: Option<TelemetryContext>,
    record_usage: bool,
}

impl SseTelemetryStream {
    fn record_once(&mut self) {
        let Some(ctx) = self.ctx.take() else {
            return;
        };
        let event = {
            let mut tap = self.usage.lock();
            tap.finish();
            tap.event()
        };
        let model = event
            .model
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| ctx.model.clone());
        tracing::debug!(
            account = %ctx.account_id,
            model = %model,
            input_tokens = event.usage.input_tokens,
            output_tokens = event.usage.output_tokens,
            cache_read_input_tokens = event.usage.cache_read_input_tokens,
            cache_creation_input_tokens = event.usage.cache_creation_input_tokens,
            "stream finished"
        );
        let now = Utc::now();
        if let Some(request_id) = ctx.request_id.clone() {
            self.state.emit_flow(LiveFlowEvent::RequestEnd {
                timestamp: now,
                request_id,
                client_name: ctx.client_name.clone(),
                hub_id: self.state.node_id().to_string(),
                account_id: ctx.account_id.clone(),
            });
        }
        if self.record_usage {
            let total_tokens = event
                .usage
                .input_tokens
                .saturating_add(event.usage.output_tokens)
                .saturating_add(event.usage.cache_creation_input_tokens)
                .saturating_add(event.usage.cache_read_input_tokens);
            if ctx.track_breaker {
                self.state
                    .breakers()
                    .record_tokens(&ctx.client_name, total_tokens, now);
            }
            self.state
                .telemetry()
                .record_request(RequestTelemetryInput {
                    timestamp: now,
                    account_id: ctx.account_id,
                    client_name: ctx.client_name,
                    scope_summary: ctx.scope_summary,
                    restricted: ctx.restricted,
                    model,
                    usage: event.usage,
                    ttft_ms: ctx.ttft_ms,
                    cache_bust: ctx.cache_bust,
                });
        }
    }
}

impl Stream for SseTelemetryStream {
    type Item = Result<Bytes, ProviderError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = self.inner.as_mut().poll_next(cx);
        if matches!(poll, Poll::Ready(None)) {
            self.record_once();
        }
        poll
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl Drop for SseTelemetryStream {
    fn drop(&mut self) {
        self.record_once();
    }
}

struct JsonUsageTapStream {
    inner: ProxyBodyStream,
    buf: Vec<u8>,
    overflowed: bool,
    state: Arc<HubState>,
    ctx: Option<TelemetryContext>,
}

impl JsonUsageTapStream {
    fn record_once(&mut self) {
        let Some(ctx) = self.ctx.take() else {
            return;
        };
        let now = Utc::now();
        if let Some(request_id) = ctx.request_id.clone() {
            self.state.emit_flow(LiveFlowEvent::RequestEnd {
                timestamp: now,
                request_id,
                client_name: ctx.client_name.clone(),
                hub_id: self.state.node_id().to_string(),
                account_id: ctx.account_id.clone(),
            });
        }
        if self.overflowed {
            return;
        }
        if let Some(event) = usage_from_message_json(&self.buf) {
            let total_tokens = event
                .usage
                .input_tokens
                .saturating_add(event.usage.output_tokens)
                .saturating_add(event.usage.cache_creation_input_tokens)
                .saturating_add(event.usage.cache_read_input_tokens);
            if ctx.track_breaker {
                self.state
                    .breakers()
                    .record_tokens(&ctx.client_name, total_tokens, now);
            }
            let model = event
                .model
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| ctx.model.clone());
            self.state
                .telemetry()
                .record_request(RequestTelemetryInput {
                    timestamp: now,
                    account_id: ctx.account_id,
                    client_name: ctx.client_name,
                    scope_summary: ctx.scope_summary,
                    restricted: ctx.restricted,
                    model,
                    usage: event.usage,
                    ttft_ms: ctx.ttft_ms,
                    cache_bust: ctx.cache_bust,
                });
        }
    }
}

impl Stream for JsonUsageTapStream {
    type Item = Result<Bytes, ProviderError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = self.inner.as_mut().poll_next(cx);
        match &poll {
            Poll::Ready(Some(Ok(chunk))) => {
                if !self.overflowed {
                    if self.buf.len().saturating_add(chunk.len()) <= MAX_JSON_TAP_BYTES {
                        self.buf.extend_from_slice(chunk);
                    } else {
                        self.overflowed = true;
                        self.buf.clear();
                    }
                }
            }
            Poll::Ready(None) => {
                self.record_once();
            }
            _ => {}
        }
        poll
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl Drop for JsonUsageTapStream {
    fn drop(&mut self) {
        self.record_once();
    }
}

fn into_response(state: &Arc<HubState>, ctx: TelemetryContext, resp: ProxyResponse) -> Response {
    let content_type = resp
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let streaming = content_type
        .as_deref()
        .is_some_and(|v| v.contains("event-stream"));
    let is_json = content_type.as_deref().is_some_and(|v| v.contains("json"));
    let body: ProxyBodyStream = if streaming || (resp.status.is_success() && !is_json) {
        let (tapped, usage) = tap_usage(resp.body);
        Box::pin(SseTelemetryStream {
            inner: tapped,
            usage,
            state: Arc::clone(state),
            ctx: Some(ctx),
            record_usage: resp.status.is_success(),
        })
    } else if resp.status.is_success() && is_json {
        Box::pin(JsonUsageTapStream {
            inner: resp.body,
            buf: Vec::new(),
            overflowed: false,
            state: Arc::clone(state),
            ctx: Some(ctx),
        })
    } else {
        resp.body
    };
    let mut out = Response::new(Body::from_stream(body));
    *out.status_mut() = resp.status;
    *out.headers_mut() = resp.headers;
    if let Ok(v) = HeaderValue::from_str(state.node_id()) {
        out.headers_mut().insert(NODE_HEADER, v);
    }
    out
}

fn tuple_models(provider: ProviderKind, entries: &[(&str, &str)]) -> Vec<ModelInfo> {
    entries
        .iter()
        .map(|(id, owned_by)| ModelInfo {
            id: (*id).to_string(),
            provider,
            owned_by: (*owned_by).to_string(),
            created: 0,
        })
        .collect()
}

fn fallback_models_for_provider(kind: ProviderKind) -> Vec<ModelInfo> {
    match kind {
        ProviderKind::Anthropic => FALLBACK_MODELS
            .iter()
            .map(|id| ModelInfo {
                id: (*id).to_string(),
                provider: ProviderKind::Anthropic,
                owned_by: "anthropic".into(),
                created: 0,
            })
            .collect(),
        ProviderKind::OpenAi => tuple_models(ProviderKind::OpenAi, OPENAI_FALLBACK_MODELS),
        ProviderKind::Gemini => tuple_models(ProviderKind::Gemini, GEMINI_FALLBACK_MODELS),
        ProviderKind::Xai => tuple_models(ProviderKind::Xai, XAI_FALLBACK_MODELS),
        ProviderKind::OpenRouter => {
            tuple_models(ProviderKind::OpenRouter, OPENROUTER_FALLBACK_MODELS)
        }
        ProviderKind::Vercel => tuple_models(ProviderKind::Vercel, VERCEL_FALLBACK_MODELS),
        ProviderKind::Typesafe => tuple_models(ProviderKind::Typesafe, TYPESAFE_FALLBACK_MODELS),
        ProviderKind::OpenAiCompat => Vec::new(),
    }
}

/// Aggregated, deduplicated model list across all providers with enabled accounts
/// (falling back to Anthropic's static list when no accounts are configured yet).
pub(crate) fn model_infos_for_accounts(accounts: &[AccountRecord]) -> Vec<ModelInfo> {
    let enabled_providers: BTreeSet<ProviderKind> = accounts
        .iter()
        .filter(|a| a.config.enabled)
        .map(|a| a.config.provider)
        .collect();

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_provider = |kind: ProviderKind| {
        for model in fallback_models_for_provider(kind) {
            if seen.insert(model.id.clone()) {
                out.push(model);
            }
        }
    };

    if enabled_providers.is_empty() {
        push_provider(ProviderKind::Anthropic);
    } else {
        for kind in enabled_providers {
            push_provider(kind);
        }
    }
    out
}

/// True when `GET /v1/models` carries Codex CLI's `client_version=` query parameter.
///
/// Codex CLI's `codex_models_manager` expects the Codex backend's `{ "models": [...] }`
/// schema rather than the OpenAI `{ "object": "list", "data": [...] }` schema.
fn is_codex_models_query(query: Option<&str>) -> bool {
    query.is_some_and(|q| q.split('&').any(|pair| pair.starts_with("client_version=")))
}

async fn try_proxy_codex_models(
    state: &Arc<HubState>,
    caller: &auth::Caller,
    path_and_query: &str,
    headers: &HeaderMap,
) -> Option<Response> {
    let adapter = state.providers.get(ProviderKind::OpenAi)?;
    let scope = caller.routing_scope();
    let accounts = state.store.list_accounts();
    let candidates: Vec<_> = accounts
        .into_iter()
        .filter(|a| {
            a.config.enabled
                && a.config.provider == ProviderKind::OpenAi
                && scope.is_none_or(|s| s.allows(&a.config))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let mut saw_oauth = false;
    for account in candidates {
        let id = account.config.id;
        let Some(creds) = state.store.get_credentials(&id) else {
            continue;
        };
        if !matches!(creds, AccountCredentials::OAuth(_)) {
            continue;
        }
        saw_oauth = true;
        let now = Utc::now();
        let creds = match ensure_fresh(state, &id, creds, adapter.as_ref()).await {
            Ok(creds) => creds,
            Err(Unrefreshed::NotWriter) => continue,
            Err(Unrefreshed::Provider(ProviderError::Protocol(msg))) => {
                tracing::error!(
                    account = %id,
                    error = %msg,
                    "local hub misconfiguration prevented OAuth refresh during codex models fetch"
                );
                continue;
            }
            Err(Unrefreshed::Provider(err)) => {
                tracing::warn!(account = %id, error = %err, "OAuth refresh failed during codex models fetch");
                let cooldown = Some(fallback_cooldown(state, now));
                record_failure(state, &id, "OAuth refresh failed", cooldown);
                continue;
            }
        };
        let req = ProxyRequest {
            method: Method::GET,
            path_and_query: path_and_query.to_string(),
            headers: headers.clone(),
            body: Bytes::new(),
            model: None,
            base_url: account.config.base_url.clone(),
        };
        let started_at = Utc::now();
        match adapter.proxy_request(&creds, req).await {
            Ok(resp) => {
                record_success(state, &id, started_at, resp.observed_quota.clone());
                let mut out = Response::new(Body::from_stream(resp.body));
                *out.status_mut() = resp.status;
                *out.headers_mut() = resp.headers;
                if let Ok(v) = HeaderValue::from_str(state.node_id()) {
                    out.headers_mut().insert(NODE_HEADER, v);
                }
                return Some(out);
            }
            Err(err) if err.is_retryable_failover() => {
                tracing::warn!(account = %id, error = %err, "codex models fetch failed; trying next account");
                handle_retryable(state, &id, err, Utc::now());
            }
            Err(ProviderError::UpstreamClientError { status, message }) => {
                return Some(json_error(status, "upstream_client_error", message));
            }
            Err(err) => {
                tracing::warn!(account = %id, error = %err, "codex models fetch upstream failure");
                return Some(json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "the upstream provider request failed",
                ));
            }
        }
    }

    saw_oauth.then(|| {
        json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_account_available",
            "no Codex account can serve the model catalog right now",
        )
    })
}

/// `GET /v1/models`: passes Codex CLI catalog probes (`?client_version=...`) straight to the
/// Codex backend when an enabled OpenAI OAuth account is in scope; otherwise returns a list
/// readable by both Anthropic-style (`data[].id`, `type`, `display_name`) and OpenAI-style
/// (`object`, `owned_by`) clients.
pub(crate) async fn list_models(
    State(state): State<Arc<HubState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(caller) = auth::client_caller(&state, &headers) else {
        return unauthorized();
    };
    if is_codex_models_query(uri.query()) {
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| uri.path().to_string(), |pq| pq.as_str().to_string());
        if let Some(resp) = forward_to_primary(
            &state,
            &Method::GET,
            &path_and_query,
            &headers,
            &Bytes::new(),
        )
        .await
        {
            return resp;
        }
        let (client_name, scope_summary, restricted) = caller.telemetry_identity();
        observe_client_versions(
            &state,
            &client_name,
            &scope_summary,
            restricted,
            &headers,
            uri.query(),
        );
        if let Some(resp) = try_proxy_codex_models(&state, &caller, &path_and_query, &headers).await
        {
            return resp;
        }
    } else {
        let (client_name, scope_summary, restricted) = caller.telemetry_identity();
        observe_client_versions(
            &state,
            &client_name,
            &scope_summary,
            restricted,
            &headers,
            uri.query(),
        );
    }
    let accounts = state.store.list_accounts();
    let data: Vec<Value> = model_infos_for_accounts(&accounts)
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "type": "model",
                "object": "model",
                "display_name": m.id,
                "created": m.created,
                "owned_by": m.owned_by,
                "provider": m.provider,
            })
        })
        .collect();
    let first = data.first().map(|m| m["id"].clone());
    let last = data.last().map(|m| m["id"].clone());
    Json(json!({
        "object": "list",
        "data": data,
        "has_more": false,
        "first_id": first,
        "last_id": last,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_prefers_header_then_user_id_then_prefix() {
        let mut headers = HeaderMap::new();
        let body = json!({
            "model": "claude-opus-5-5",
            "metadata": { "user_id": "user-123" },
            "system": "be brief",
            "messages": [{ "role": "user", "content": "hi" }],
        });
        let uid = derive_session_key(&headers, Some(&body)).unwrap();
        assert!(uid.starts_with("uid:"));
        assert!(!uid.contains("user-123"));

        headers.insert(SESSION_HEADER, HeaderValue::from_static("thread-9"));
        assert!(
            derive_session_key(&headers, Some(&body))
                .unwrap()
                .starts_with("hdr:")
        );

        let no_uid = json!({
            "system": "be brief",
            "messages": [{ "role": "user", "content": "hi" }, { "role": "assistant", "content": "x" }],
        });
        let a = derive_session_key(&HeaderMap::new(), Some(&no_uid)).unwrap();
        let more = json!({
            "system": "be brief",
            "messages": [{ "role": "user", "content": "hi" }, { "role": "assistant", "content": "y" },
                         { "role": "user", "content": "next" }],
        });
        // Same cache prefix → same key, even as the conversation grows.
        assert_eq!(
            a,
            derive_session_key(&HeaderMap::new(), Some(&more)).unwrap()
        );
        assert!(a.starts_with("pfx:"));
        assert!(derive_session_key(&HeaderMap::new(), Some(&json!({}))).is_none());
        assert!(derive_session_key(&HeaderMap::new(), None).is_none());
    }

    #[test]
    fn refresh_only_near_expiry_with_refresh_token() {
        use switchgear_core::{OAuthTokens, SecretString};
        let now = Utc::now();
        let tokens = |exp: Option<DateTime<Utc>>, refresh: bool| {
            AccountCredentials::OAuth(OAuthTokens {
                access_token: SecretString::new("a"),
                refresh_token: refresh.then(|| SecretString::new("r")),
                expires_at: exp,
                scopes: vec![],
                token_type: "Bearer".into(),
                last_refresh: None,
                chatgpt_account_id: None,
            })
        };
        assert!(needs_refresh(
            &tokens(Some(now + Duration::minutes(2)), true),
            now
        ));
        assert!(!needs_refresh(
            &tokens(Some(now + Duration::minutes(30)), true),
            now
        ));
        assert!(!needs_refresh(
            &tokens(Some(now + Duration::minutes(2)), false),
            now
        ));
        assert!(!needs_refresh(&tokens(None, true), now));
        assert!(!needs_refresh(
            &AccountCredentials::ApiKey(SecretString::new("k")),
            now
        ));
    }

    fn dummy_account(id: &str, provider: ProviderKind, enabled: bool) -> AccountRecord {
        use switchgear_core::{AccountConfig, AccountHealth, CredentialVersion};
        AccountRecord {
            config: AccountConfig {
                id: AccountId::new(id),
                provider,
                label: id.into(),
                email: None,
                capacity_weight: 1.0,
                priority: 100,
                allow_overage: false,
                enabled,
                has_session_limit: None,
                tags: Vec::new(),
                base_url: None,
            },
            quota: QuotaSnapshot::default(),
            health: AccountHealth::default(),
            version: CredentialVersion::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_refresh: None,
            auth_type: "api_key".into(),
        }
    }

    #[test]
    fn openai_wire_provider_resolution_rules() {
        let accounts = vec![
            dummy_account("oa", ProviderKind::OpenAi, true),
            dummy_account("xa", ProviderKind::Xai, true),
            dummy_account("or", ProviderKind::OpenRouter, true),
            dummy_account("vc", ProviderKind::Vercel, true),
            dummy_account("oc", ProviderKind::OpenAiCompat, true),
        ];

        // Explicit header wins (with aliases), invalid header is rejected with 400.
        for (val, expected) in [
            ("openai", ProviderKind::OpenAi),
            ("codex", ProviderKind::OpenAi),
            ("xai", ProviderKind::Xai),
            ("grok", ProviderKind::Xai),
            ("openrouter", ProviderKind::OpenRouter),
            ("vercel", ProviderKind::Vercel),
            ("openai-compat", ProviderKind::OpenAiCompat),
            ("custom", ProviderKind::OpenAiCompat),
        ] {
            let mut h = HeaderMap::new();
            h.insert(PROVIDER_HEADER, HeaderValue::from_str(val).unwrap());
            assert_eq!(
                resolve_openai_wire_provider(&h, "gpt-5", &accounts).unwrap(),
                expected
            );
        }
        for bad in ["anthropic", "gemini", "typesafe", "unknown", ""] {
            let mut h = HeaderMap::new();
            h.insert(PROVIDER_HEADER, HeaderValue::from_str(bad).unwrap());
            let err = resolve_openai_wire_provider(&h, "gpt-5", &accounts).unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad:?}");
        }

        // Model heuristics without header.
        let empty = HeaderMap::new();
        assert_eq!(
            resolve_openai_wire_provider(&empty, "grok-4.7", &accounts).unwrap(),
            ProviderKind::Xai
        );
        assert_eq!(
            resolve_openai_wire_provider(&empty, "GROK-4-fast", &accounts).unwrap(),
            ProviderKind::Xai
        );
        assert_eq!(
            resolve_openai_wire_provider(&empty, "openai/gpt-5", &accounts).unwrap(),
            ProviderKind::OpenRouter
        );
        assert_eq!(
            resolve_openai_wire_provider(&empty, "gpt-5.3-codex", &accounts).unwrap(),
            ProviderKind::OpenAi
        );

        // Slash model falls back OpenRouter -> Vercel -> OpenAiCompat -> OpenAi.
        let no_or = vec![
            dummy_account("vc", ProviderKind::Vercel, true),
            dummy_account("oc", ProviderKind::OpenAiCompat, true),
        ];
        assert_eq!(
            resolve_openai_wire_provider(&empty, "anthropic/claude-sonnet-4.5", &no_or).unwrap(),
            ProviderKind::Vercel
        );
        let only_compat = vec![dummy_account("oc", ProviderKind::OpenAiCompat, true)];
        assert_eq!(
            resolve_openai_wire_provider(&empty, "local/llama", &only_compat).unwrap(),
            ProviderKind::OpenAiCompat
        );
        assert_eq!(
            resolve_openai_wire_provider(&empty, "llama3", &only_compat).unwrap(),
            ProviderKind::OpenAiCompat
        );

        // Disabled accounts are ignored; empty pool defaults to OpenAi.
        let disabled = vec![dummy_account("xa", ProviderKind::Xai, false)];
        assert_eq!(
            resolve_openai_wire_provider(&empty, "grok-4", &disabled).unwrap(),
            ProviderKind::OpenAi
        );
    }

    #[test]
    fn gemini_model_and_typesafe_prefix_helpers() {
        assert_eq!(
            extract_gemini_model("/v1beta/models/gemini-4-neon:generateContent"),
            "gemini-4-neon"
        );
        assert_eq!(
            extract_gemini_model("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"),
            "gemini-2.5-pro"
        );
        assert_eq!(
            extract_gemini_model("/v1beta/models/gemini-2.5-flash"),
            "gemini-2.5-flash"
        );
        assert_eq!(extract_gemini_model("/v1beta/models"), "gemini");
        assert_eq!(extract_gemini_model("/v1beta/cachedContents"), "gemini");

        assert_eq!(
            strip_typesafe_prefix("/v1/typesafe/v1/system-one"),
            "/v1/system-one"
        );
        assert_eq!(
            strip_typesafe_prefix("/v1/typesafe/v1/system-one?stream=true&a=1"),
            "/v1/system-one?stream=true&a=1"
        );
        assert_eq!(strip_typesafe_prefix("/v1/typesafe/"), "/");
    }

    #[test]
    fn model_aggregation_deduplicates_across_enabled_providers() {
        let accounts = vec![
            dummy_account("a", ProviderKind::OpenRouter, true),
            dummy_account("b", ProviderKind::Vercel, true),
            dummy_account("c", ProviderKind::Gemini, true),
            dummy_account("d", ProviderKind::Xai, false),
        ];
        let models = model_infos_for_accounts(&accounts);
        let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
        // `openai/gpt-5` appears in both OpenRouter and Vercel fallbacks -> deduplicated.
        assert_eq!(ids.iter().filter(|&&id| id == "openai/gpt-5").count(), 1);
        assert!(ids.contains(&"gemini-2.5-pro"));
        // Disabled xAI provider is not included.
        assert!(!ids.contains(&"grok-4"));
    }

    #[test]
    fn model_bucket_only_rejection_does_not_trigger_account_wide_cooldown() {
        use std::collections::BTreeMap;
        use switchgear_core::WindowState;

        let now = Utc::now();
        let mut q = QuotaSnapshot {
            observed_at: Some(now),
            session_5h: Some(WindowState {
                utilization: 0.25,
                reset_at: Some(now + Duration::hours(3)),
                status: WindowStatus::Allowed,
                window_secs: 18_000,
            }),
            weekly_7d: Some(WindowState {
                utilization: 0.40,
                reset_at: Some(now + Duration::days(4)),
                status: WindowStatus::Allowed,
                window_secs: 604_800,
            }),
            model_buckets: BTreeMap::from([(
                "opus".into(),
                WindowState {
                    utilization: 1.0,
                    reset_at: Some(now + Duration::days(3)),
                    status: WindowStatus::Rejected,
                    window_secs: 604_800,
                },
            )]),
            ..Default::default()
        };
        assert!(is_model_bucket_only_rejection(Some(&q)));

        // Once an account-wide window is exhausted, it is no longer model-bucket-only.
        q.weekly_7d.as_mut().unwrap().status = WindowStatus::Rejected;
        assert!(!is_model_bucket_only_rejection(Some(&q)));
    }
}
