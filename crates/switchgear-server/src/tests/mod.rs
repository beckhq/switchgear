//! Offline end-to-end tests: real localhost servers, a mock Anthropic upstream, no network.
#![allow(clippy::field_reassign_with_default)]

mod auth_ui;
mod cluster_e2e;
mod codex_e2e;
mod hardening;
mod hub_e2e;
mod scope_e2e;
mod v015_e2e;
mod v016_e2e;
mod v02_e2e;
mod version_drift_e2e;
mod wave2_e2e;

use crate::HubState;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Duration, Utc};
use http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use switchgear_cluster::ClusterCoordinator;
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, OAuthTokens, ProviderKind, QuotaSnapshot,
    SecretString, SwitchgearConfig, WindowState, WindowStatus,
};
use switchgear_providers::{AnthropicConfig, AnthropicProvider, ProviderRegistry};
use switchgear_store::FileStore;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower::ServiceExt;

pub(crate) const SSE_BODY: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello from the pool\"}}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

// ----- servers -------------------------------------------------------------------

pub(crate) struct Server {
    pub(crate) url: String,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Server {
    pub(crate) async fn start(router: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::start_on(listener, router)
    }

    pub(crate) fn start_on(listener: TcpListener, router: Router) -> Self {
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            crate::serve(listener, router, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        Self {
            url,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    pub(crate) async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let abort = task.abort_handle();
            if tokio::time::timeout(std::time::Duration::from_secs(5), task)
                .await
                .is_err()
            {
                abort.abort();
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

// ----- mock Anthropic upstream -------------------------------------------------------

/// What the mock saw: one entry per `/v1/messages` call (the credential it carried) and
/// per token refresh (the refresh token presented).
///
/// The token endpoint behaves like a real rotating OAuth server: refresh tokens are
/// `ref-<acct>-<n>`, only the newest one per account is valid (`ref-<acct>-1` to start),
/// each is single-use, and presenting a spent one answers `400 invalid_grant` and is
/// recorded in `reused`.
#[derive(Default)]
pub(crate) struct MockLog {
    pub(crate) messages: Mutex<Vec<String>>,
    pub(crate) refreshes: Mutex<Vec<String>>,
    /// Refresh tokens presented again after they were spent. Must stay empty.
    pub(crate) reused: Mutex<Vec<String>>,
    spent: Mutex<std::collections::HashSet<String>>,
    /// Newest valid refresh generation per account (absent = 1).
    live: Mutex<std::collections::HashMap<String, u32>>,
    /// Delay before the token endpoint answers, to widen race windows.
    pub(crate) refresh_delay_ms: std::sync::atomic::AtomicU64,
}

/// Credentials the mock answers with a full SSE stream.
const SSE_CREDENTIALS: [&str; 3] = ["key-b", "tok-c-new", "tok-c-old"];
/// Credential the mock answers with one SSE event and then a broken connection.
pub(crate) const BROKEN_STREAM_CREDENTIAL: &str = "key-broken";

/// The first event of [`SSE_BODY`], all a broken stream delivers.
pub(crate) fn first_sse_event() -> &'static str {
    SSE_BODY.split_inclusive("\n\n").next().unwrap()
}

pub(crate) fn credential_of(headers: &HeaderMap) -> String {
    if let Some(k) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return k.to_string();
    }
    headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string()
}

async fn mock_messages(
    State(log): State<Arc<MockLog>>,
    headers: HeaderMap,
    _body: Bytes,
) -> Response {
    let cred = credential_of(&headers);
    log.messages.lock().unwrap().push(cred.clone());
    let reset_5h = (Utc::now() + Duration::hours(3)).timestamp().to_string();
    let reset_7d = (Utc::now() + Duration::days(4)).timestamp().to_string();
    match cred.as_str() {
        // acct-a after its refresh: out of 5-hour quota.
        "tok-a-new" => Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/json")
            .header("retry-after", "1800")
            .header("anthropic-ratelimit-unified-status", "rejected")
            .header("anthropic-ratelimit-unified-5h-status", "rejected")
            .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
            .header("anthropic-ratelimit-unified-5h-reset", reset_5h)
            .header("anthropic-ratelimit-unified-7d-status", "allowed")
            .header("anthropic-ratelimit-unified-7d-utilization", "0.41")
            .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
            .body(Body::from(
                r#"{"type":"error","error":{"type":"rate_limit_error","message":"limit"}}"#,
            ))
            .unwrap(),
        BROKEN_STREAM_CREDENTIAL => {
            use futures_util::StreamExt;
            // Headers and the first event go out; only then does the connection break.
            let first = futures_util::stream::once(async {
                Ok::<_, std::io::Error>(Bytes::from_static(first_sse_event().as_bytes()))
            });
            let broken = futures_util::stream::once(async {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "upstream connection reset mid-stream",
                ))
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(first.chain(broken)))
                .unwrap()
        }
        c if SSE_CREDENTIALS.contains(&c) => {
            let chunks: Vec<Result<Bytes, std::io::Error>> = SSE_BODY
                .split_inclusive("\n\n")
                .map(|c| Ok(Bytes::from(c.to_string())))
                .collect();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .header("anthropic-ratelimit-unified-5h-status", "allowed")
                .header("anthropic-ratelimit-unified-5h-utilization", "0.2")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h)
                .header("anthropic-ratelimit-unified-7d-status", "allowed")
                .header("anthropic-ratelimit-unified-7d-utilization", "0.15")
                .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
                .body(Body::from_stream(futures_util::stream::iter(chunks)))
                .unwrap()
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            axum::Json(
                json!({"type":"error","error":{"type":"authentication_error","message":"bad"}}),
            ),
        )
            .into_response(),
    }
}

async fn mock_token(State(log): State<Arc<MockLog>>, body: Bytes) -> Response {
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let refresh = req["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    log.refreshes.lock().unwrap().push(refresh.clone());
    let delay = log
        .refresh_delay_ms
        .load(std::sync::atomic::Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let invalid_grant = || {
        (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_grant"})),
        )
            .into_response()
    };
    if req["grant_type"] != "refresh_token" {
        return invalid_grant();
    }
    // ref-<acct>-<n>
    let Some((acct, n)) = refresh
        .strip_prefix("ref-")
        .and_then(|rest| rest.rsplit_once('-'))
        .and_then(|(acct, n)| Some((acct.to_string(), n.parse::<u32>().ok()?)))
    else {
        return invalid_grant();
    };
    // Check and rotate under one lock, so two racing refreshes cannot both succeed.
    {
        let mut spent = log.spent.lock().unwrap();
        if spent.contains(&refresh) {
            log.reused.lock().unwrap().push(refresh.clone());
            return invalid_grant();
        }
        let mut live = log.live.lock().unwrap();
        let current = live.entry(acct.clone()).or_insert(1);
        if n != *current {
            return invalid_grant();
        }
        spent.insert(refresh.clone());
        *current = n + 1;
    }
    axum::Json(json!({
        "access_token": format!("tok-{acct}-new"),
        "refresh_token": format!("ref-{acct}-{}", n + 1),
        "expires_in": 3600,
        "token_type": "Bearer",
    }))
    .into_response()
}

pub(crate) async fn mock_upstream() -> (Server, Arc<MockLog>) {
    let log = Arc::new(MockLog::default());
    let router = Router::new()
        .route("/v1/messages", post(mock_messages))
        .route("/v1/oauth/token", post(mock_token))
        .with_state(log.clone());
    (Server::start(router).await, log)
}

// ----- hub assembly -------------------------------------------------------------------

pub(crate) fn registry(upstream: &str) -> Arc<ProviderRegistry> {
    let provider = AnthropicProvider::new(AnthropicConfig::single_origin(upstream)).unwrap();
    Arc::new(ProviderRegistry::new().with(Arc::new(provider)))
}

pub(crate) fn account(id: &str, capacity: f64) -> AccountConfig {
    AccountConfig {
        id: AccountId::new(id),
        provider: ProviderKind::Anthropic,
        label: id.to_string(),
        email: None,
        capacity_weight: capacity,
        priority: 100,
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
        tags: Vec::new(),
        base_url: None,
    }
}

/// OAuth credentials whose access token expires `expires_in_secs` from now (negative:
/// already expired).
pub(crate) fn oauth(access: &str, refresh: &str, expires_in_secs: i64) -> AccountCredentials {
    AccountCredentials::OAuth(OAuthTokens {
        access_token: SecretString::new(access),
        refresh_token: Some(SecretString::new(refresh)),
        expires_at: Some(Utc::now() + Duration::seconds(expires_in_secs)),
        scopes: vec!["user:inference".into()],
        token_type: "Bearer".into(),
        last_refresh: None,
        chatgpt_account_id: None,
    })
}

/// The refresh token currently stored for `id`.
pub(crate) fn stored_refresh(store: &FileStore, id: &str) -> String {
    match store.get_credentials(&AccountId::new(id)).unwrap() {
        AccountCredentials::OAuth(t) => t.refresh_token.unwrap().expose_secret().to_string(),
        AccountCredentials::ApiKey(_) => panic!("expected OAuth credentials for {id}"),
    }
}

pub(crate) fn weekly(utilization: f64, reset_at: DateTime<Utc>) -> QuotaSnapshot {
    QuotaSnapshot {
        observed_at: Some(Utc::now()),
        weekly_7d: Some(WindowState {
            utilization,
            reset_at: Some(reset_at),
            status: WindowStatus::Allowed,
            window_secs: 7 * 24 * 3600,
        }),
        ..QuotaSnapshot::default()
    }
}

pub(crate) fn hub(
    config: SwitchgearConfig,
    store: Arc<FileStore>,
    upstream: &str,
    coordinator: Option<Arc<ClusterCoordinator>>,
) -> Arc<HubState> {
    Arc::new(HubState::new(config, store, registry(upstream), coordinator).unwrap())
}

// ----- requests ------------------------------------------------------------------------

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

impl Reply {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

pub(crate) async fn call(router: &Router, req: Request<Body>) -> Reply {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        headers,
        body,
    }
}

pub(crate) fn get(uri: &str, key: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(key) = key {
        b = b.header("authorization", format!("Bearer {key}"));
    }
    b.body(Body::empty()).unwrap()
}

pub(crate) fn send_json(method: &str, uri: &str, key: Option<&str>, body: Value) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(key) = key {
        b = b.header("authorization", format!("Bearer {key}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

pub(crate) fn messages_body() -> Value {
    json!({
        "model": "claude-opus-5-5",
        "max_tokens": 64,
        "stream": true,
        "metadata": { "user_id": "session-under-test" },
        "messages": [{ "role": "user", "content": "hi" }],
    })
}

/// Polls `check` every 25ms until it holds or `secs` elapse.
pub(crate) async fn wait_for(secs: u64, what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}
