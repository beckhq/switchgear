//! Offline end-to-end tests: real localhost servers, a mock Anthropic upstream, no network.
#![allow(clippy::field_reassign_with_default)]

mod auth_ui;
mod cluster_e2e;
mod hub_e2e;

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
    AccountConfig, AccountId, ProviderKind, QuotaSnapshot, SwitchgearConfig, WindowState,
    WindowStatus,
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
#[derive(Default)]
pub(crate) struct MockLog {
    pub(crate) messages: Mutex<Vec<String>>,
    pub(crate) refreshes: Mutex<Vec<String>>,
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
        "key-b" => {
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
    if req["grant_type"] == "refresh_token" && refresh == "ref-a-1" {
        axum::Json(json!({
            "access_token": "tok-a-new",
            "refresh_token": "ref-a-2",
            "expires_in": 3600,
            "token_type": "Bearer",
        }))
        .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_grant"})),
        )
            .into_response()
    }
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
