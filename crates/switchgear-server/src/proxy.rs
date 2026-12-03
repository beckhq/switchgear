//! Native pass-through proxy: routing, pre-stream failover, OAuth refresh, quota capture.

use crate::auth;
use crate::error::{json_error, unauthorized};
use crate::state::HubState;
use crate::{FORWARDED_HEADER, NODE_HEADER, SESSION_HEADER};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use futures_util::Stream;
use http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use switchgear_core::{
    AccountCredentials, AccountId, ClusterRole, LiveFlowEvent, ModelInfo, ProviderAdapter,
    ProviderError, ProviderKind, ProxyBodyStream, ProxyRequest, ProxyResponse, QuotaSnapshot,
    RoutingRequest, WindowStatus,
};
use switchgear_providers::{FALLBACK_MODELS, UsageHandle, tap_usage, usage_from_message_json};
use switchgear_scheduler::RequestTelemetryInput;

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

/// `POST /v1/messages`, `POST /v1/messages/count_tokens`.
pub(crate) async fn proxy(
    State(state): State<Arc<HubState>>,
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
        if let Some(resp) =
            forward_to_primary(&state, &method, &path_and_query, &headers, &body).await
        {
            return resp;
        }
        return serve_locally(&state, &caller, method, path_and_query, headers, body).await;
    }

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    if auth::can_passthrough(&state, &headers, peer_addr) {
        return serve_passthrough(&state, method, path_and_query, headers, body).await;
    }

    unauthorized()
}

/// Transparent Pass-Through Mode: forwards an unmodified local CLI request straight to the
/// upstream provider using the caller's own `Authorization` / `x-api-key` headers without
/// storing or logging them, while capturing full TTFT, prompt-cache, quota, and flow telemetry.
async fn serve_passthrough(
    state: &Arc<HubState>,
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let model = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("model").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();

    let Some(adapter) = state.providers.get(ProviderKind::Anthropic) else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
            "no adapter registered for this provider",
        );
    };

    let req = ProxyRequest {
        method,
        path_and_query,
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
                });
            }
            tracing::info!(
                mode = "passthrough",
                model = %model,
                status = %resp.status,
                "proxied"
            );
            let ctx = TelemetryContext {
                account_id,
                client_name: PASSTHROUGH_CLIENT_NAME.to_string(),
                scope_summary: PASSTHROUGH_ACCOUNT_ID.to_string(),
                restricted: false,
                model,
                ttft_ms,
                cache_bust: false,
            };
            into_response(state, ctx, resp)
        }
        Err(err) => {
            tracing::warn!(mode = "passthrough", error = %err, "upstream passthrough request failed");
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
    caller: &auth::Caller,
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    let model = parsed
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let session_key = if state.config.routing.session_affinity {
        derive_session_key(&headers, parsed.as_ref())
    } else {
        None
    };
    // A scoped key routes only inside its scope (never falling back outside it) and keeps
    // its own affinity bindings, so its sessions never share a binding with other callers.
    let scope = caller.routing_scope().cloned();
    let session_key = match caller.scoped_name() {
        Some(client_name) => session_key.map(|raw_key| format!("client:{client_name}:{raw_key}")),
        None => session_key,
    };
    drop(parsed);

    let provider = ProviderKind::Anthropic;
    let Some(adapter) = state.providers.get(provider) else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
            "no adapter registered for this provider",
        );
    };

    let (client_name, scope_summary, restricted) = caller.telemetry_identity();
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
        };
        let Some(decision) = state.scheduler().select(&accounts, &request, now) else {
            break;
        };
        let cache_bust = prev_bound
            .as_ref()
            .is_some_and(|prev| prev != &decision.account_id);
        tried += 1;
        let id = decision.account_id;
        let account_label = accounts
            .iter()
            .find(|a| a.config.id == id)
            .map_or_else(|| id.to_string(), |a| a.config.label.clone());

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
            path_and_query: path_and_query.clone(),
            headers: headers.clone(),
            body: body.clone(),
            model: (!model.is_empty()).then(|| model.clone()),
            base_url: None,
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
                    });
                }
                tracing::info!(account = %id, model = %model, status = %resp.status, "proxied");
                let ctx = TelemetryContext {
                    account_id: id,
                    client_name,
                    scope_summary,
                    restricted,
                    model,
                    ttft_ms,
                    cache_bust,
                };
                return into_response(state, ctx, resp);
            }
            Err(err) if err.is_retryable_failover() => {
                tracing::warn!(account = %id, error = %err, "pre-stream failure; failing over");
                handle_retryable(state, &id, err, Utc::now());
                exclude.push(id);
            }
            Err(err) => {
                tracing::warn!(account = %id, error = %err, "upstream request failed");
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

fn handle_retryable(state: &HubState, id: &AccountId, err: ProviderError, now: DateTime<Utc>) {
    match err {
        ProviderError::RateLimited {
            retry_after_secs,
            quota,
        } => {
            let until = cooldown_until(state, retry_after_secs, quota.as_deref(), now);
            if let Some(quota) = quota {
                state.telemetry().record_quota_observation(id, &quota, now);
                if let Err(e) = state.store.update_quota(id, *quota) {
                    tracing::warn!(account = %id, error = %e, "failed to record quota");
                }
            }
            record_failure(state, id, "rate limited by upstream (429)", Some(until));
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

/// `Retry-After` if given, else the earliest future reset of an exhausted window, else the
/// configured fallback cooldown.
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
            .chain(q.model_buckets.values())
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
    account_id: AccountId,
    client_name: String,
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
        if self.record_usage {
            self.state
                .telemetry()
                .record_request(RequestTelemetryInput {
                    timestamp: Utc::now(),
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
        if self.overflowed {
            return;
        }
        if let Some(event) = usage_from_message_json(&self.buf) {
            let model = event
                .model
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| ctx.model.clone());
            self.state
                .telemetry()
                .record_request(RequestTelemetryInput {
                    timestamp: Utc::now(),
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

fn into_response(state: &Arc<HubState>, ctx: TelemetryContext, resp: ProxyResponse) -> Response {
    let content_type = resp
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let streaming = content_type.is_some_and(|v| v.trim_start().starts_with("text/event-stream"));
    let is_json = content_type.is_some_and(|v| v.to_ascii_lowercase().contains("json"));
    let body: ProxyBodyStream = if streaming {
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

/// Static model list for `/v1/models` (and the compat shim).
pub(crate) fn model_infos() -> Vec<ModelInfo> {
    FALLBACK_MODELS
        .iter()
        .map(|id| ModelInfo {
            id: (*id).to_string(),
            provider: ProviderKind::Anthropic,
            owned_by: "anthropic".into(),
            created: 0,
        })
        .collect()
}

/// `GET /v1/models` when the compat shim is off: a list readable by both Anthropic-style
/// (`data[].id`, `type`, `display_name`) and OpenAI-style (`object`, `owned_by`) clients.
pub(crate) async fn list_models(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
) -> Response {
    if !auth::is_client(&state, &headers) {
        return unauthorized();
    }
    let data: Vec<Value> = model_infos()
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "type": "model",
                "object": "model",
                "display_name": m.id,
                "created": m.created,
                "owned_by": m.owned_by,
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
}
