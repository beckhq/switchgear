//! Offline tests for the Anthropic adapter against local axum mock servers.

use crate::anthropic::{SESSION_WINDOW_SECS, WEEKLY_WINDOW_SECS, parse_quota_headers_at};
use crate::{
    AnthropicConfig, AnthropicProvider, PkceChallenge, exchange_authorization_code, tap_usage,
};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::{get, post};
use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use switchgear_core::{
    AccountCredentials, OAuthTokens, ProviderAdapter, ProviderError, ProxyBodyStream, ProxyRequest,
    QuotaSnapshot, SecretString, WindowState, WindowStatus,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

const ACCESS_TOKEN: &str = "test-access-token";
const API_KEY: &str = "test-api-key";
const CLIENT_PROXY_KEY: &str = "client-proxy-key";

async fn spawn(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn provider(origin: &str) -> AnthropicProvider {
    AnthropicProvider::new(AnthropicConfig::single_origin(origin)).unwrap()
}

fn oauth_creds() -> AccountCredentials {
    AccountCredentials::OAuth(OAuthTokens {
        access_token: SecretString::new(ACCESS_TOKEN),
        refresh_token: Some(SecretString::new("test-refresh-token")),
        expires_at: None,
        scopes: vec!["user:inference".into()],
        token_type: "Bearer".into(),
        last_refresh: None,
        chatgpt_account_id: None,
    })
}

fn api_key_creds() -> AccountCredentials {
    AccountCredentials::ApiKey(SecretString::new(API_KEY))
}

/// Builds a header map from mixed-case names, as a real client or server might send them.
fn header_map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

fn ts(secs: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(secs, 0)
}

fn client_request(path: &str, model: Option<&str>) -> ProxyRequest {
    ProxyRequest {
        method: Method::POST,
        path_and_query: path.into(),
        headers: header_map(&[
            ("Host", "127.0.0.1:8317"),
            ("Authorization", &format!("Bearer {CLIENT_PROXY_KEY}")),
            ("X-Api-Key", CLIENT_PROXY_KEY),
            ("Anthropic-Version", "2023-06-01"),
            ("Anthropic-Beta", "prompt-caching-2024-07-31"),
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
            ("User-Agent", "test-client/1.0"),
            ("Content-Length", "999"),
        ]),
        body: Bytes::from_static(
            br#"{"model":"claude-opus-5-5","stream":true,"max_tokens":64,"messages":[]}"#,
        ),
        model: model.map(str::to_string),
        base_url: None,
    }
}

async fn collect(mut body: ProxyBodyStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    out
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

#[test]
fn parses_5h_7d_and_allowed_overage_headers() {
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let headers = header_map(&[
        ("Anthropic-Ratelimit-Unified-Status", "allowed"),
        ("Anthropic-Ratelimit-Unified-Reset", "1764518400"),
        ("anthropic-ratelimit-unified-5h-status", "allowed"),
        ("ANTHROPIC-RATELIMIT-UNIFIED-5H-RESET", "1764518400"),
        ("Anthropic-Ratelimit-Unified-5h-Utilization", "0.42"),
        ("Anthropic-Ratelimit-Unified-7d-Status", "allowed_warning"),
        ("Anthropic-Ratelimit-Unified-7d-Reset", "1764864000"),
        ("Anthropic-Ratelimit-Unified-7d-Utilization", "0.81"),
        (
            "Anthropic-Ratelimit-Unified-Representative-Claim",
            "five_hour",
        ),
        ("Anthropic-Ratelimit-Unified-Fallback-Percentage", "0.5"),
        ("Anthropic-Ratelimit-Unified-Overage-Status", "allowed"),
        ("Anthropic-Ratelimit-Unified-Overage-Reset", "1767225600"),
        ("Anthropic-Ratelimit-Unified-Overage-Utilization", "0.1"),
        ("Content-Type", "text/event-stream"),
        ("Request-Id", "req_test"),
    ]);
    let q = parse_quota_headers_at(&headers, None, now).unwrap();
    assert_eq!(q.observed_at, Some(now));

    let s = q.session_5h.as_ref().unwrap();
    assert_eq!(s.window_secs, SESSION_WINDOW_SECS);
    assert_eq!(s.window_secs, 18000);
    assert!((s.utilization - 0.42).abs() < 1e-9);
    assert_eq!(s.reset_at, ts(1_764_518_400));
    assert_eq!(s.status, WindowStatus::Allowed);
    assert!(q.inferred_has_session_limit());

    let w = q.weekly_7d.as_ref().unwrap();
    assert_eq!(w.window_secs, WEEKLY_WINDOW_SECS);
    assert_eq!(w.window_secs, 604_800);
    assert!((w.utilization - 0.81).abs() < 1e-9);
    assert_eq!(w.reset_at, ts(1_764_864_000));
    assert_eq!(w.status, WindowStatus::AllowedWarning);

    let o = q.overage.as_ref().unwrap();
    assert_eq!(o.status, WindowStatus::Allowed);
    assert_eq!(o.utilization, Some(0.1));
    assert_eq!(o.reset_at, ts(1_767_225_600));
    assert_eq!(o.disabled_reason, None);

    assert_eq!(q.representative_claim.as_deref(), Some("five_hour"));
    assert!(q.model_buckets.is_empty());

    // Every anthropic-ratelimit-* header verbatim under its Title-Case name, nothing else.
    assert_eq!(q.raw_signals.len(), 13);
    assert_eq!(
        q.raw_signals["Anthropic-Ratelimit-Unified-7d-Utilization"],
        "0.81"
    );
    assert_eq!(
        q.raw_signals["Anthropic-Ratelimit-Unified-5h-Reset"],
        "1764518400"
    );
    assert_eq!(
        q.raw_signals["Anthropic-Ratelimit-Unified-Fallback-Percentage"],
        "0.5"
    );
    assert!(
        q.raw_signals
            .keys()
            .all(|k| k.starts_with("Anthropic-Ratelimit-"))
    );
}

#[test]
fn parses_20x_weekly_only_with_rejected_overage_and_model_buckets() {
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let headers = header_map(&[
        ("Anthropic-Ratelimit-Unified-Status", "allowed"),
        ("Anthropic-Ratelimit-Unified-7d-Status", "allowed"),
        ("Anthropic-Ratelimit-Unified-7d-Reset", "1764864000"),
        ("Anthropic-Ratelimit-Unified-7d-Utilization", "0.27"),
        ("Anthropic-Ratelimit-Unified-7d-Opus-Status", "rejected"),
        ("Anthropic-Ratelimit-Unified-7d-Opus-Reset", "1764864000"),
        ("Anthropic-Ratelimit-Unified-7d-Opus-Utilization", "1.0"),
        ("Anthropic-Ratelimit-Unified-7d_sonnet-Utilization", "0.3"),
        (
            "Anthropic-Ratelimit-Unified-Representative-Claim",
            "seven_day",
        ),
        ("Anthropic-Ratelimit-Unified-Overage-Status", "rejected"),
        (
            "Anthropic-Ratelimit-Unified-Overage-Disabled-Reason",
            "out_of_credits",
        ),
    ]);
    let q = parse_quota_headers_at(&headers, Some("claude-opus-5-5"), now).unwrap();

    assert!(q.session_5h.is_none(), "20x accounts have no 5h window");
    assert!(!q.inferred_has_session_limit());
    let w = q.weekly_7d.as_ref().unwrap();
    assert!((w.utilization - 0.27).abs() < 1e-9);
    assert_eq!(w.status, WindowStatus::Allowed);

    let o = q.overage.as_ref().unwrap();
    assert_eq!(o.status, WindowStatus::Rejected);
    assert!(o.status.is_exhausted());
    assert_eq!(o.disabled_reason.as_deref(), Some("out_of_credits"));
    assert_eq!(o.utilization, None);

    let opus = &q.model_buckets["opus"];
    assert_eq!(opus.status, WindowStatus::Rejected);
    assert_eq!(opus.window_secs, WEEKLY_WINDOW_SECS);
    assert!((opus.utilization - 1.0).abs() < 1e-9);
    assert_eq!(q.model_buckets["claude-opus-5-5"], *opus);
    let sonnet = &q.model_buckets["sonnet"];
    assert!((sonnet.utilization - 0.3).abs() < 1e-9);
    assert_eq!(sonnet.status, WindowStatus::Unknown);
    assert_eq!(q.model_buckets.len(), 3);

    assert_eq!(q.representative_claim.as_deref(), Some("seven_day"));
    assert_eq!(
        q.raw_signals["Anthropic-Ratelimit-Unified-Overage-Disabled-Reason"],
        "out_of_credits"
    );
    assert_eq!(q.raw_signals.len(), 11);
}

#[test]
fn no_ratelimit_headers_means_no_snapshot_and_api_key_headers_are_kept_raw() {
    let none = header_map(&[("Content-Type", "application/json")]);
    assert!(crate::parse_quota_headers(&none, None).is_none());

    let api_key = header_map(&[
        ("Anthropic-Ratelimit-Requests-Limit", "50"),
        ("Anthropic-Ratelimit-Input-Tokens-Remaining", "39000"),
    ]);
    let q = crate::parse_quota_headers(&api_key, None).unwrap();
    assert!(q.session_5h.is_none() && q.weekly_7d.is_none() && q.overage.is_none());
    assert_eq!(q.raw_signals["Anthropic-Ratelimit-Requests-Limit"], "50");
    assert_eq!(
        q.raw_signals["Anthropic-Ratelimit-Input-Tokens-Remaining"],
        "39000"
    );
}

/// An account already known to be weekly-exhausted, with an exhausted opus bucket.
fn exhausted_weekly_snapshot(observed: DateTime<Utc>) -> QuotaSnapshot {
    let weekly = WindowState {
        utilization: 1.0,
        reset_at: ts(1_764_864_000),
        status: WindowStatus::Rejected,
        window_secs: WEEKLY_WINDOW_SECS,
    };
    QuotaSnapshot {
        observed_at: Some(observed),
        weekly_7d: Some(weekly.clone()),
        model_buckets: [("opus".to_string(), weekly)].into_iter().collect(),
        ..QuotaSnapshot::default()
    }
}

#[test]
fn five_hour_only_headers_leave_weekly_and_buckets_absent_and_merge_keeps_caps() {
    let earlier = Utc.with_ymd_and_hms(2026, 11, 30, 11, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let headers = header_map(&[
        ("Anthropic-Ratelimit-Unified-5h-Status", "allowed"),
        ("Anthropic-Ratelimit-Unified-5h-Reset", "1764514800"),
        ("Anthropic-Ratelimit-Unified-5h-Utilization", "0.12"),
    ]);
    let q = parse_quota_headers_at(&headers, Some("claude-opus-5-5"), now).unwrap();
    assert_eq!(q.observed_at, Some(now));
    assert!(q.session_5h.is_some());
    assert!(q.weekly_7d.is_none(), "no 7d headers, no 7d window");
    assert!(q.model_buckets.is_empty(), "no bucket headers, no buckets");
    assert!(q.overage.is_none());

    let mut merged = exhausted_weekly_snapshot(earlier);
    assert!(merged.merge_observation(q));
    assert_eq!(merged.observed_at, Some(now));
    let weekly = merged.weekly_7d.as_ref().unwrap();
    assert_eq!(weekly.status, WindowStatus::Rejected);
    assert!((weekly.utilization - 1.0).abs() < 1e-9);
    assert_eq!(merged.model_buckets["opus"].status, WindowStatus::Rejected);
    assert!((merged.session_5h.as_ref().unwrap().utilization - 0.12).abs() < 1e-9);
}

#[test]
fn unparseable_or_reset_only_window_headers_synthesize_no_window() {
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let headers = header_map(&[
        ("Anthropic-Ratelimit-Unified-5h-Utilization", "not-a-number"),
        ("Anthropic-Ratelimit-Unified-7d-Reset", "1764864000"),
        ("Anthropic-Ratelimit-Unified-7d-Opus-Utilization", "NaN"),
        (
            "Anthropic-Ratelimit-Unified-Representative-Claim",
            "five_hour",
        ),
    ]);
    let q = parse_quota_headers_at(&headers, Some("claude-opus-5-5"), now).unwrap();
    // A phantom 0.0 session window would flip the inferred 5h cap on.
    assert!(q.session_5h.is_none());
    assert!(!q.inferred_has_session_limit());
    assert!(q.weekly_7d.is_none());
    assert!(q.model_buckets.is_empty());
    // The raw headers are still kept for dashboards.
    assert_eq!(q.raw_signals.len(), 4);

    // Merging into a snapshot with no windows adds none.
    let mut fresh = QuotaSnapshot::default();
    fresh.merge_observation(q);
    assert!(fresh.session_5h.is_none() && fresh.weekly_7d.is_none());
    assert!(fresh.model_buckets.is_empty());
}

#[test]
fn oauth_usage_keeps_observed_at_and_absent_buckets() {
    let earlier = Utc.with_ymd_and_hms(2026, 11, 30, 11, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let usage = json!({
        "five_hour": {"utilization": 20.0, "resets_at": "2026-11-30T15:00:00Z"},
        "seven_day_sonnet": {"utilization": 10.0, "resets_at": "2026-12-04T16:00:00Z"},
        "seven_day_opus": null,
        "seven_day_mythos": {"utilization": null},
    });
    let q = crate::parse_oauth_usage(&usage, now);
    assert_eq!(q.observed_at, Some(now));
    assert!(q.weekly_7d.is_none());
    assert_eq!(q.model_buckets.keys().collect::<Vec<_>>(), ["sonnet"]);

    let mut merged = exhausted_weekly_snapshot(earlier);
    merged.merge_observation(q);
    assert_eq!(merged.observed_at, Some(now));
    assert_eq!(
        merged.weekly_7d.as_ref().unwrap().status,
        WindowStatus::Rejected
    );
    assert_eq!(merged.model_buckets["opus"].status, WindowStatus::Rejected);
    assert!((merged.model_buckets["sonnet"].utilization - 0.10).abs() < 1e-9);
}

#[test]
fn providers_and_core_agree_on_model_families() {
    for model in [
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-haiku-5-5",
        "claude-fable-5-2",
        "claude-mythos-1",
        "gpt-x",
    ] {
        assert_eq!(
            crate::model_family(model),
            switchgear_core::model_family(model)
        );
    }
    assert_eq!(crate::model_family("claude-mythos-1"), Some("mythos"));

    // A mythos bucket header is aliased under the requested mythos model id.
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let headers = header_map(&[
        ("Anthropic-Ratelimit-Unified-7d-Mythos-Status", "rejected"),
        ("Anthropic-Ratelimit-Unified-7d-Mythos-Utilization", "1.0"),
    ]);
    let q = parse_quota_headers_at(&headers, Some("claude-mythos-1"), now).unwrap();
    assert_eq!(
        q.model_buckets["claude-mythos-1"],
        q.model_buckets["mythos"]
    );
}

// ---------------------------------------------------------------------------
// Streaming pass-through
// ---------------------------------------------------------------------------

type Captured = Arc<Mutex<Option<(HeaderMap, Bytes)>>>;
type BodyRx = Arc<Mutex<Option<mpsc::Receiver<Result<Bytes, std::io::Error>>>>>;

#[derive(Clone)]
struct StreamMock {
    captured: Captured,
    body_rx: BodyRx,
}

async fn streaming_messages(
    State(mock): State<StreamMock>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    *mock.captured.lock().unwrap() = Some((headers, body));
    let rx = mock.body_rx.lock().unwrap().take().expect("one request");
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "text/event-stream")
        .header("Anthropic-Ratelimit-Unified-5h-Status", "allowed")
        .header("Anthropic-Ratelimit-Unified-5h-Reset", "1764518400")
        .header("Anthropic-Ratelimit-Unified-5h-Utilization", "0.12")
        .header("Anthropic-Ratelimit-Unified-7d-Status", "allowed")
        .header("Anthropic-Ratelimit-Unified-7d-Reset", "1764864000")
        .header("Anthropic-Ratelimit-Unified-7d-Utilization", "0.34")
        .header(
            "Anthropic-Ratelimit-Unified-Representative-Claim",
            "seven_day",
        )
        .header("Request-Id", "req_stream")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap()
}

const SSE_CHUNKS: [&str; 4] = [
    // message_start split mid-JSON across the first two chunks.
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_test\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":12,",
    "\"cache_creation_input_tokens\":2048,\"cache_read_input_tokens\":4096,\"output_tokens\":1}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi there\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":37}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];

/// Reads from `body` until exactly `expected` has arrived.
async fn read_chunk(body: &mut ProxyBodyStream, expected: &str) {
    let mut got = Vec::new();
    while got.len() < expected.len() {
        let chunk = body.next().await.expect("stream ended early").unwrap();
        got.extend_from_slice(&chunk);
    }
    assert_eq!(String::from_utf8(got).unwrap(), expected);
}

#[tokio::test]
async fn streams_sse_incrementally_with_oauth_injection_and_usage_tap() {
    let (tx, rx) = mpsc::channel(8);
    let mock = StreamMock {
        captured: Arc::default(),
        body_rx: Arc::new(Mutex::new(Some(rx))),
    };
    let router = Router::new()
        .route("/v1/messages", post(streaming_messages))
        .with_state(mock.clone());
    let origin = spawn(router).await;
    let provider = provider(&origin);

    let resp = provider
        .proxy_request(
            &oauth_creds(),
            client_request("/v1/messages?beta=true", Some("claude-opus-5-5")),
        )
        .await
        .unwrap();

    // Headers and quota are available before any body byte has been sent.
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.headers["content-type"], "text/event-stream");
    assert_eq!(resp.headers["request-id"], "req_stream");
    assert!(resp.headers.get("transfer-encoding").is_none());
    let quota = resp.observed_quota.clone().unwrap();
    assert!((quota.session_5h.as_ref().unwrap().utilization - 0.12).abs() < 1e-9);
    assert!((quota.weekly_7d.as_ref().unwrap().utilization - 0.34).abs() < 1e-9);
    assert_eq!(quota.representative_claim.as_deref(), Some("seven_day"));
    assert_eq!(
        quota.raw_signals["Anthropic-Ratelimit-Unified-7d-Utilization"],
        "0.34"
    );

    // What upstream received.
    let (headers, body) = mock.captured.lock().unwrap().clone().unwrap();
    assert_eq!(headers["authorization"], format!("Bearer {ACCESS_TOKEN}"));
    assert_eq!(
        headers["anthropic-beta"],
        "prompt-caching-2024-07-31,oauth-2025-04-20"
    );
    assert!(
        headers.get("x-api-key").is_none(),
        "client proxy key must be stripped"
    );
    assert!(
        !headers
            .iter()
            .any(|(_, v)| v.to_str().unwrap_or("").contains(CLIENT_PROXY_KEY)),
        "client proxy key leaked upstream"
    );
    assert_eq!(headers["anthropic-version"], "2023-06-01");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept"], "text/event-stream");
    assert_eq!(headers["user-agent"], "test-client/1.0");
    assert!(headers.get("accept-encoding").is_none());
    assert_ne!(headers["host"], "127.0.0.1:8317");
    assert_eq!(body, client_request("/", None).body);

    // Each chunk reaches the client before the next one is even produced upstream.
    let (mut body, usage) = tap_usage(resp.body);
    for chunk in SSE_CHUNKS {
        tx.send(Ok(Bytes::from_static(chunk.as_bytes())))
            .await
            .unwrap();
        read_chunk(&mut body, chunk).await;
    }
    assert!(usage.lock().has_usage());
    drop(tx);
    assert!(body.next().await.is_none());

    let tap = usage.lock();
    let totals = tap.usage();
    assert_eq!(totals.input_tokens, 12);
    assert_eq!(totals.output_tokens, 37);
    assert_eq!(totals.cache_creation_input_tokens, 2048);
    assert_eq!(totals.cache_read_input_tokens, 4096);
    assert_eq!(tap.model(), Some("claude-opus-5-5"));
    assert_eq!(tap.stop_reason(), Some("end_turn"));
    assert!(tap.is_complete());
}

#[tokio::test]
async fn api_key_accounts_use_x_api_key_without_oauth_beta() {
    let captured: Captured = Arc::default();
    let router = Router::new()
        .route(
            "/v1/messages/count_tokens",
            post(
                |State(c): State<Captured>, headers: HeaderMap, body: Bytes| async move {
                    *c.lock().unwrap() = Some((headers, body));
                    r#"{"input_tokens":3}"#
                },
            ),
        )
        .with_state(captured.clone());
    let origin = spawn(router).await;

    let mut req = client_request("/v1/messages/count_tokens", None);
    req.headers.remove("anthropic-version");
    let resp = provider(&origin)
        .proxy_request(&api_key_creds(), req)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.observed_quota.is_none());
    assert_eq!(collect(resp.body).await, br#"{"input_tokens":3}"#);

    let (headers, _) = captured.lock().unwrap().clone().unwrap();
    assert_eq!(headers["x-api-key"], API_KEY);
    assert!(headers.get("authorization").is_none());
    assert_eq!(headers["anthropic-beta"], "prompt-caching-2024-07-31");
    assert_eq!(
        headers["anthropic-version"], "2023-06-01",
        "default version added"
    );
}

// ---------------------------------------------------------------------------
// Pre-stream failover classification
// ---------------------------------------------------------------------------

const BAD_REQUEST_BODY: &str = r#"{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: field required"}}"#;

fn failover_router() -> Router {
    Router::new()
        .route(
            "/v1/rate-limited",
            post(|| async {
                Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header("Retry-After", "17")
                    .header("Anthropic-Ratelimit-Unified-Status", "rejected")
                    .header("Anthropic-Ratelimit-Unified-5h-Status", "rejected")
                    .header("Anthropic-Ratelimit-Unified-5h-Utilization", "1.0")
                    .header("Anthropic-Ratelimit-Unified-5h-Reset", "1764518400")
                    .header("Anthropic-Ratelimit-Unified-7d-Status", "allowed")
                    .header("Anthropic-Ratelimit-Unified-7d-Utilization", "0.55")
                    .header("Anthropic-Ratelimit-Unified-Representative-Claim", "five_hour")
                    .header("Anthropic-Ratelimit-Unified-Overage-Status", "rejected")
                    .header("Anthropic-Ratelimit-Unified-Overage-Disabled-Reason", "org_level_disabled")
                    .body(Body::from(r#"{"type":"error","error":{"type":"rate_limit_error","message":"limited"}}"#))
                    .unwrap()
            }),
        )
        .route(
            "/v1/overloaded",
            post(|| async {
                Response::builder()
                    .status(StatusCode::from_u16(529).unwrap())
                    .body(Body::from(r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#))
                    .unwrap()
            }),
        )
        .route(
            "/v1/unavailable",
            post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
        .route(
            "/v1/unauthorized",
            post(|headers: HeaderMap| async move {
                // Echo the credential back, as a misbehaving upstream might.
                let auth = headers["authorization"].to_str().unwrap().to_string();
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Body::from(
                        json!({"type":"error","error":{"type":"authentication_error","message":format!("invalid {auth}")}})
                            .to_string(),
                    ))
                    .unwrap()
            }),
        )
        .route(
            "/v1/bad-request",
            post(|| async {
                Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("Content-Type", "application/json")
                    .header("Anthropic-Ratelimit-Unified-7d-Utilization", "0.5")
                    .body(Body::from(BAD_REQUEST_BODY))
                    .unwrap()
            }),
        )
}

#[tokio::test]
async fn classifies_upstream_failures_before_streaming() {
    let origin = spawn(failover_router()).await;
    let provider = provider(&origin);
    let creds = oauth_creds();
    let send = |path: &'static str| {
        provider.proxy_request(&creds, client_request(path, Some("claude-sonnet-5-5")))
    };

    // 429 → rate limited, with Retry-After and the quota that explains it.
    match send("/v1/rate-limited").await.err().unwrap() {
        ProviderError::RateLimited {
            retry_after_secs,
            quota,
        } => {
            assert_eq!(retry_after_secs, Some(17));
            let quota = quota.unwrap();
            let session = quota.session_5h.unwrap();
            assert_eq!(session.status, WindowStatus::Rejected);
            assert_eq!(session.reset_at, ts(1_764_518_400));
            assert_eq!(quota.representative_claim.as_deref(), Some("five_hour"));
            let overage = quota.overage.unwrap();
            assert_eq!(overage.status, WindowStatus::Rejected);
            assert_eq!(
                overage.disabled_reason.as_deref(),
                Some("org_level_disabled")
            );
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // 529 / 503 → overloaded.
    for (path, code) in [("/v1/overloaded", 529), ("/v1/unavailable", 503)] {
        match send(path).await.err().unwrap() {
            ProviderError::Overloaded { status } => assert_eq!(status.as_u16(), code),
            other => panic!("expected Overloaded, got {other:?}"),
        }
    }

    // 401 → auth failed, with the token scrubbed from the message.
    let err = send("/v1/unauthorized").await.err().unwrap();
    assert!(err.is_retryable_failover());
    match &err {
        ProviderError::AuthFailed { message } => {
            assert!(message.contains("401"), "{message}");
            assert!(message.contains("authentication_error"), "{message}");
            assert!(!message.contains(ACCESS_TOKEN), "token leaked: {message}");
        }
        other => panic!("expected AuthFailed, got {other:?}"),
    }
    assert!(!format!("{err} {err:?}").contains(ACCESS_TOKEN));

    // 400 → passed through untouched so the client sees Anthropic's own error.
    let resp = send("/v1/bad-request").await.unwrap();
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers["content-type"], "application/json");
    assert!(resp.observed_quota.as_ref().unwrap().weekly_7d.is_some());
    assert_eq!(collect(resp.body).await, BAD_REQUEST_BODY.as_bytes());

    // Paths that escape the configured origin are refused before any request.
    let err = send("https://elsewhere.invalid/v1/messages")
        .await
        .err()
        .unwrap();
    assert!(matches!(err, ProviderError::Unsupported(_)));
}

#[tokio::test]
async fn connection_failure_is_a_transport_error() {
    // Bind and drop a listener to get a port nothing listens on.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let err = provider(&format!("http://{addr}"))
        .proxy_request(&oauth_creds(), client_request("/v1/messages", None))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, ProviderError::Transport(_)), "{err:?}");
    assert!(err.is_retryable_failover());
}

// ---------------------------------------------------------------------------
// OAuth
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct TokenMock {
    requests: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
}

async fn token_endpoint(
    State(mock): State<TokenMock>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let json: Value = serde_json::from_slice(&body).expect("token requests are JSON");
    mock.requests.lock().unwrap().push((headers, json.clone()));
    let ok = |v: Value| {
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    };
    let grant = |v: Value| {
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from(v.to_string()))
            .unwrap()
    };
    match (json["grant_type"].as_str(), json["refresh_token"].as_str()) {
        (Some("authorization_code"), _) => ok(json!({
            "access_token": "access-1",
            "refresh_token": "refresh-1",
            "expires_in": 28800,
            "scope": "user:inference user:profile",
            "token_type": "Bearer",
        })),
        // First refresh rotates the refresh token.
        (Some("refresh_token"), Some("refresh-1")) => ok(json!({
            "access_token": "access-2",
            "refresh_token": "refresh-2",
            "expires_in": 28800,
        })),
        // Second refresh omits it: the current one stays valid.
        (Some("refresh_token"), Some("refresh-2")) => ok(json!({
            "access_token": "access-3",
            "expires_in": 3600,
            "token_type": "Bearer",
        })),
        (Some("refresh_token"), Some(other)) => grant(json!({
            "error": "invalid_grant",
            "error_description": format!("refresh token {other} was revoked"),
        })),
        _ => grant(json!({"error": "unsupported_grant_type"})),
    }
}

#[tokio::test]
async fn oauth_code_exchange_and_rotating_refresh() {
    let mock = TokenMock::default();
    let router = Router::new()
        .route("/v1/oauth/token", post(token_endpoint))
        .with_state(mock.clone());
    let origin = spawn(router).await;
    let provider = provider(&origin);
    let config = provider.config().clone();

    let pkce = PkceChallenge::generate();
    let url = provider.authorize_url(&pkce).unwrap();
    assert!(url.starts_with(&format!("{origin}/oauth/authorize?")));
    assert!(url.contains(&format!("code_challenge={}", pkce.code_challenge)));

    // Exchange the code#state string the callback page displays.
    let before = Utc::now();
    let tokens = exchange_authorization_code(
        provider.http_client(),
        &config,
        &format!("auth-code#{}", pkce.state),
        &pkce.code_verifier,
        &config.redirect_uri,
    )
    .await
    .unwrap();
    assert_eq!(tokens.access_token.expose_secret(), "access-1");
    assert_eq!(
        tokens.refresh_token.as_ref().unwrap().expose_secret(),
        "refresh-1"
    );
    assert_eq!(tokens.scopes, ["user:inference", "user:profile"]);
    assert_eq!(tokens.token_type, "Bearer");
    let expires = tokens.expires_at.unwrap();
    assert!(expires >= before + chrono::Duration::seconds(28800));
    assert!(tokens.last_refresh.unwrap() >= before);

    {
        let requests = mock.requests.lock().unwrap();
        let (headers, body) = &requests[0];
        assert!(
            headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        assert_eq!(body["grant_type"], "authorization_code");
        assert_eq!(body["code"], "auth-code");
        assert_eq!(body["state"], pkce.state.as_str());
        assert_eq!(body["code_verifier"], pkce.code_verifier.expose_secret());
        assert_eq!(body["client_id"], config.client_id.as_str());
        assert_eq!(body["redirect_uri"], config.redirect_uri.as_str());
    }

    // Rotation: the new refresh token replaces the old one.
    let rotated = provider.refresh_oauth(&tokens).await.unwrap();
    assert_eq!(rotated.access_token.expose_secret(), "access-2");
    assert_eq!(
        rotated.refresh_token.as_ref().unwrap().expose_secret(),
        "refresh-2"
    );
    assert_eq!(rotated.scopes, tokens.scopes, "scopes kept when omitted");
    assert!(rotated.last_refresh.unwrap() >= tokens.last_refresh.unwrap());

    // Omitted: the current refresh token is kept.
    let kept = provider.refresh_oauth(&rotated).await.unwrap();
    assert_eq!(kept.access_token.expose_secret(), "access-3");
    assert_eq!(
        kept.refresh_token.as_ref().unwrap().expose_secret(),
        "refresh-2"
    );
    assert!(kept.expires_at.unwrap() < rotated.expires_at.unwrap());
    assert!(kept.last_refresh.is_some());

    {
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].1["refresh_token"], "refresh-1");
        assert_eq!(requests[2].1["refresh_token"], "refresh-2");
        assert_eq!(requests[2].1["client_id"], config.client_id.as_str());
    }

    // A revoked refresh token fails auth without echoing the token.
    let mut revoked = kept.clone();
    revoked.refresh_token = Some(SecretString::new("revoked-refresh-secret"));
    let err = provider.refresh_oauth(&revoked).await.err().unwrap();
    match &err {
        ProviderError::AuthFailed { message } => {
            assert!(message.contains("invalid_grant"), "{message}");
            assert!(!message.contains("revoked-refresh-secret"), "{message}");
        }
        other => panic!("expected AuthFailed, got {other:?}"),
    }

    // No refresh token at all.
    revoked.refresh_token = None;
    assert!(matches!(
        provider.refresh_oauth(&revoked).await,
        Err(ProviderError::AuthFailed { .. })
    ));
}

// ---------------------------------------------------------------------------
// Usage polling and model listing
// ---------------------------------------------------------------------------

async fn usage_endpoint(headers: HeaderMap) -> Response {
    let authorized = headers
        .get("authorization")
        .is_some_and(|v| v == format!("Bearer {ACCESS_TOKEN}").as_str())
        && headers
            .get("anthropic-beta")
            .is_some_and(|v| v.to_str().unwrap().contains("oauth-2025-04-20"));
    if !authorized {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::from(
                r#"{"error":{"type":"authentication_error","message":"no"}}"#,
            ))
            .unwrap();
    }
    let body = json!({
        "five_hour": {"utilization": 42.0, "resets_at": "2026-12-01T03:00:00.123456+00:00"},
        "seven_day": {"utilization": 63.5, "resets_at": "2026-12-04T00:00:00Z"},
        "seven_day_oauth_apps": null,
        "seven_day_opus": {"utilization": 100.0, "resets_at": "2026-12-04T00:00:00Z"},
        "seven_day_sonnet": {"utilization": 12.0, "resets_at": null},
        "extra_usage": {"is_enabled": true, "monthly_limit": 5000, "used_credits": 250.0, "utilization": 5.0}
    });
    Response::builder()
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn polls_oauth_usage_into_quota_snapshot() {
    let router = Router::new().route("/api/oauth/usage", get(usage_endpoint));
    let origin = spawn(router).await;
    let provider = provider(&origin);

    let q = provider.poll_quota(&oauth_creds()).await.unwrap();
    assert!(q.observed_at.is_some());

    let s = q.session_5h.as_ref().unwrap();
    assert!((s.utilization - 0.42).abs() < 1e-9);
    assert_eq!(s.window_secs, 18000);
    assert_eq!(s.status, WindowStatus::Allowed);
    assert_eq!(
        s.reset_at,
        Some(
            Utc.with_ymd_and_hms(2026, 12, 1, 3, 0, 0).unwrap()
                + chrono::Duration::microseconds(123_456)
        )
    );

    let w = q.weekly_7d.as_ref().unwrap();
    assert!((w.utilization - 0.635).abs() < 1e-9);
    assert_eq!(w.window_secs, 604_800);
    let weekly_reset = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
    assert_eq!(w.reset_at, Some(weekly_reset));

    let opus = &q.model_buckets["opus"];
    assert_eq!(opus.status, WindowStatus::Rejected);
    assert!((opus.utilization - 1.0).abs() < 1e-9);
    let sonnet = &q.model_buckets["sonnet"];
    assert_eq!(sonnet.reset_at, None);
    assert!(
        !q.model_buckets.contains_key("oauth_apps"),
        "null windows skipped"
    );

    let o = q.overage.as_ref().unwrap();
    assert_eq!(o.status, WindowStatus::Allowed);
    assert_eq!(o.utilization, Some(0.05));

    let raw = &q.raw_signals;
    assert_eq!(raw["Anthropic-Ratelimit-Unified-5h-Utilization"], "0.42");
    assert_eq!(raw["Anthropic-Ratelimit-Unified-7d-Utilization"], "0.635");
    assert_eq!(
        raw["Anthropic-Ratelimit-Unified-7d-Reset"],
        weekly_reset.timestamp().to_string()
    );
    assert_eq!(
        raw["Anthropic-Ratelimit-Unified-7d-Opus-Status"],
        "rejected"
    );
    assert_eq!(raw["Anthropic-Ratelimit-Unified-Overage-Status"], "allowed");
    assert!(!raw.contains_key("Anthropic-Ratelimit-Unified-7d-Sonnet-Reset"));

    // API-key accounts have no subscription usage to poll.
    assert!(matches!(
        provider.poll_quota(&api_key_creds()).await,
        Err(ProviderError::Unsupported(_))
    ));

    // A bad token is an auth failure the router can act on.
    let mut bad = oauth_creds();
    if let AccountCredentials::OAuth(t) = &mut bad {
        t.access_token = SecretString::new("expired-token");
    }
    assert!(matches!(
        provider.poll_quota(&bad).await,
        Err(ProviderError::AuthFailed { .. })
    ));
}

#[tokio::test]
async fn lists_models_with_static_fallback() {
    let router = Router::new().route(
        "/v1/models",
        get(|headers: HeaderMap| async move {
            if headers.get("x-api-key").is_some_and(|v| v == API_KEY) {
                let body = json!({
                    "data": [
                        {"type": "model", "id": "claude-opus-5-5", "display_name": "Claude Opus 5.5", "created_at": "2026-10-01T00:00:00Z"},
                        {"type": "model", "id": "claude-haiku-5-5", "display_name": "Claude Haiku 5.5", "created_at": "2026-09-01T00:00:00Z"}
                    ],
                    "has_more": false
                });
                Response::builder()
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            } else {
                // Upstream without OAuth model listing.
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from(r#"{"type":"error","error":{"type":"not_found_error","message":"Not found"}}"#))
                    .unwrap()
            }
        }),
    );
    let origin = spawn(router).await;
    let provider = provider(&origin);

    let listed = provider.list_models(&api_key_creds()).await.unwrap();
    let ids: Vec<_> = listed.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, ["claude-opus-5-5", "claude-haiku-5-5"]);
    assert_eq!(
        listed[0].created,
        Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0)
            .unwrap()
            .timestamp()
    );
    assert_eq!(listed[0].owned_by, "anthropic");

    let fallback = provider.list_models(&oauth_creds()).await.unwrap();
    let ids: Vec<_> = fallback.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, crate::FALLBACK_MODELS);
}

#[tokio::test]
async fn default_oauth_client_id_is_empty_and_oauth_ops_return_actionable_protocol_error() {
    let cfg = AnthropicConfig::default();
    assert!(cfg.client_id.is_empty());

    let provider = AnthropicProvider::new(cfg).unwrap();
    let pkce = PkceChallenge::from_verifier("test-verifier", "test-state");

    let check_err = |err: ProviderError| match err {
        ProviderError::Protocol(msg) => {
            assert!(msg.contains("providers.anthropic.oauth_client_id"), "{msg}");
            assert!(
                msg.contains("SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID"),
                "{msg}"
            );
            assert!(msg.contains("switchgear accounts add-key"), "{msg}");
            assert!(msg.contains("server.passthrough = true"), "{msg}");
        }
        other => panic!("expected ProviderError::Protocol, got {other:?}"),
    };

    check_err(provider.authorize_url(&pkce).unwrap_err());
    check_err(provider.exchange_code("code-123", &pkce).await.unwrap_err());
    let tokens = OAuthTokens {
        access_token: SecretString::new("a"),
        refresh_token: Some(SecretString::new("r")),
        expires_at: None,
        scopes: vec![],
        token_type: "Bearer".into(),
        last_refresh: None,
        chatgpt_account_id: None,
    };
    check_err(provider.refresh_oauth(&tokens).await.unwrap_err());
}

#[test]
fn from_config_applies_explicit_oauth_client_id_and_base_url() {
    let cfg = switchgear_core::AnthropicProviderConfig {
        oauth_client_id: Some("  custom-oauth-id  ".into()),
        base_url: Some("https://anthropic.example.test/".into()),
    };
    let provider = AnthropicProvider::from_config(&cfg).unwrap();
    assert_eq!(provider.config().client_id, "custom-oauth-id");
    assert_eq!(provider.config().base_url, "https://anthropic.example.test");
}

#[tokio::test]
async fn proxy_passthrough_forwards_caller_auth_headers_and_parses_quota() {
    let (tx, rx) = mpsc::channel(8);
    let mock = StreamMock {
        captured: Arc::default(),
        body_rx: Arc::new(Mutex::new(Some(rx))),
    };
    let router = Router::new()
        .route("/v1/messages", post(streaming_messages))
        .with_state(mock.clone());
    let origin = spawn(router).await;
    let provider = provider(&origin);

    let caller_headers = header_map(&[
        ("Host", "127.0.0.1:8317"),
        ("Authorization", "Bearer cli-own-oauth-token"),
        ("Anthropic-Version", "2023-06-01"),
        ("Anthropic-Beta", "claude-code-20250219,oauth-2025-04-20"),
        ("Content-Type", "application/json"),
        ("Accept", "text/event-stream"),
    ]);
    let req = ProxyRequest {
        method: Method::POST,
        path_and_query: "/v1/messages?beta=true".into(),
        headers: caller_headers.clone(),
        body: Bytes::from_static(br#"{"model":"claude-opus-5-5","stream":true,"messages":[]}"#),
        model: Some("claude-opus-5-5".into()),
        base_url: None,
    };

    let resp = provider
        .proxy_passthrough(req, &caller_headers)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    let quota = resp.observed_quota.clone().unwrap();
    assert!((quota.session_5h.as_ref().unwrap().utilization - 0.12).abs() < 1e-9);
    assert!((quota.weekly_7d.as_ref().unwrap().utilization - 0.34).abs() < 1e-9);

    let (headers, _) = mock.captured.lock().unwrap().clone().unwrap();
    assert_eq!(headers["authorization"], "Bearer cli-own-oauth-token");
    assert!(headers.get("x-api-key").is_none());
    assert_eq!(
        headers["anthropic-beta"],
        "claude-code-20250219,oauth-2025-04-20"
    );
    assert_eq!(headers["anthropic-version"], "2023-06-01");

    let (mut body, usage) = tap_usage(resp.body);
    for chunk in SSE_CHUNKS {
        tx.send(Ok(Bytes::from_static(chunk.as_bytes())))
            .await
            .unwrap();
        read_chunk(&mut body, chunk).await;
    }
    drop(tx);
    assert!(body.next().await.is_none());
    assert_eq!(usage.lock().usage().cache_read_input_tokens, 4096);
}
