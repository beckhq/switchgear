//! Offline end-to-end tests for v0.1.5: telemetry & cache-bust tracking, pool forecast,
//! live SSE `/api/v1/stream`, one-click Primary transfer, and live failover drill.

use super::*;
use crate::{build_hub_router, spawn_hub_background_tasks};
use axum::routing::post;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use switchgear_core::{ClusterConfig, ClusterRole, PeerConfig, SecretString};
use switchgear_store::VaultCrypto;

const CACHED_SSE_BODY: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_c1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":500,\"cache_read_input_tokens\":4400,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"cached ok\"}}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":250}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

const NON_STREAMING_JSON_BODY: &str = r#"{"id":"msg_j1","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[{"type":"text","text":"plain json"}],"usage":{"input_tokens":80,"cache_creation_input_tokens":20,"cache_read_input_tokens":900,"output_tokens":40}}"#;

struct TelemetryMockState {
    acct_a_calls: AtomicUsize,
}

async fn telemetry_mock_messages(
    State(mock): State<Arc<TelemetryMockState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cred = credential_of(&headers);
    let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let stream = req_json["stream"].as_bool().unwrap_or(true);
    let reset_5h = (Utc::now() + Duration::hours(3)).timestamp().to_string();
    let reset_7d = (Utc::now() + Duration::days(4)).timestamp().to_string();

    if cred == "key-a" {
        let call_num = mock.acct_a_calls.fetch_add(1, Ordering::SeqCst);
        if call_num >= 1 {
            // Second turn on acct-a hits 429 so the session must fail over to acct-b -> cache bust!
            return Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("content-type", "application/json")
                .header("retry-after", "600")
                .header("anthropic-ratelimit-unified-5h-status", "rejected")
                .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                .header("anthropic-ratelimit-unified-5h-reset", reset_5h)
                .header("anthropic-ratelimit-unified-7d-status", "allowed")
                .header("anthropic-ratelimit-unified-7d-utilization", "0.50")
                .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
                .body(Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"limit"}}"#,
                ))
                .unwrap();
        }
    }

    if stream {
        let chunks: Vec<Result<Bytes, std::io::Error>> = CACHED_SSE_BODY
            .split_inclusive("\n\n")
            .map(|c| Ok(Bytes::from(c.to_string())))
            .collect();
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .header("anthropic-ratelimit-unified-5h-status", "allowed")
            .header("anthropic-ratelimit-unified-5h-utilization", "0.25")
            .header("anthropic-ratelimit-unified-5h-reset", reset_5h)
            .header("anthropic-ratelimit-unified-7d-status", "allowed")
            .header("anthropic-ratelimit-unified-7d-utilization", "0.35")
            .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .unwrap()
    } else {
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-5h-status", "allowed")
            .header("anthropic-ratelimit-unified-5h-utilization", "0.25")
            .header("anthropic-ratelimit-unified-5h-reset", reset_5h)
            .header("anthropic-ratelimit-unified-7d-status", "allowed")
            .header("anthropic-ratelimit-unified-7d-utilization", "0.35")
            .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
            .body(Body::from(NON_STREAMING_JSON_BODY))
            .unwrap()
    }
}

async fn telemetry_mock_upstream() -> Server {
    let state = Arc::new(TelemetryMockState {
        acct_a_calls: AtomicUsize::new(0),
    });
    let router = Router::new()
        .route("/v1/messages", post(telemetry_mock_messages))
        .with_state(state);
    Server::start(router).await
}

#[tokio::test]
async fn telemetry_tracks_sse_and_json_usage_cache_savings_and_429_cache_bust() {
    let upstream = telemetry_mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-tel").unwrap());

    store.upsert_account(account("acct-a", 10.0)).unwrap();
    store.upsert_account(account("acct-b", 20.0)).unwrap();
    let a = AccountId::new("acct-a");
    let b = AccountId::new("acct-b");
    store
        .update_credentials(&a, AccountCredentials::ApiKey(SecretString::new("key-a")))
        .unwrap();
    store
        .update_credentials(&b, AccountCredentials::ApiKey(SecretString::new("key-b")))
        .unwrap();
    // Make acct-a win first under drain-expiring (resets sooner with surplus).
    store
        .update_quota(&a, weekly(0.20, Utc::now() + Duration::hours(6)))
        .unwrap();
    store
        .update_quota(&b, weekly(0.10, Utc::now() + Duration::days(6)))
        .unwrap();

    let client_key = store
        .mint_client_key("workstation")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-tel".into();
    let state = hub(config, store.clone(), &upstream.url, None);
    let app = build_hub_router(state.clone());

    // Management auth gate on new endpoints.
    for path in ["/api/v1/telemetry", "/api/v1/forecast", "/api/v1/stream"] {
        assert_eq!(
            call(&app, get(path, Some(&client_key))).await.status,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }

    // Turn 1: SSE request lands on acct-a and binds session affinity.
    let r1 = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(r1.status, StatusCode::OK, "{}", r1.text());
    assert_eq!(r1.text(), CACHED_SSE_BODY);

    let t1 = call(&app, get("/api/v1/telemetry", Some(&mgmt))).await;
    assert_eq!(t1.status, StatusCode::OK, "{}", t1.text());
    let t1 = t1.json();
    assert_eq!(t1["totals"]["requests_total"], 1);
    assert_eq!(t1["totals"]["input_tokens"], 100);
    assert_eq!(t1["totals"]["output_tokens"], 250);
    assert_eq!(t1["totals"]["cache_creation_input_tokens"], 500);
    assert_eq!(t1["totals"]["cache_read_input_tokens"], 4400);
    assert_eq!(t1["totals"]["cache_busts"], 0);
    // Cache hit rate = 4400 / (100 + 500 + 4400) = 0.88.
    let hit = t1["cache_hit_rate"].as_f64().unwrap();
    assert!((hit - 0.88).abs() < 1e-6, "hit={hit}");
    assert!(t1["totals"]["estimated_api_cost_usd"].as_f64().unwrap() > 0.0);
    assert!(
        t1["totals"]["estimated_cache_savings_usd"]
            .as_f64()
            .unwrap()
            > 0.0
    );
    assert!(t1["totals"]["ttft_ms_ewma"].as_f64().is_some());

    let clients = t1["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["client_name"], "workstation");
    assert_eq!(clients[0]["scope_summary"], "all");
    assert_eq!(clients[0]["restricted"], false);
    assert_eq!(clients[0]["last_account"], "acct-a");
    assert_eq!(clients[0]["requests_total"], 1);

    // Turn 2: same session hits 429 on acct-a -> fails over to acct-b -> increments cache_busts!
    let r2 = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(r2.status, StatusCode::OK, "{}", r2.text());
    assert_eq!(r2.text(), CACHED_SSE_BODY);

    let t2 = call(&app, get("/api/v1/telemetry", Some(&mgmt)))
        .await
        .json();
    assert_eq!(t2["totals"]["requests_total"], 2);
    assert_eq!(t2["totals"]["cache_busts"], 1);
    assert_eq!(t2["totals"]["input_tokens"], 200);
    assert_eq!(t2["totals"]["output_tokens"], 500);
    assert_eq!(t2["totals"]["cache_read_input_tokens"], 8800);
    assert_eq!(t2["clients"][0]["last_account"], "acct-b");

    // Turn 3: non-streaming JSON request passes through untouched and updates telemetry.
    let non_stream_req = json!({
        "model": "claude-sonnet-5-5",
        "max_tokens": 64,
        "stream": false,
        "metadata": { "user_id": "session-under-test" },
        "messages": [{ "role": "user", "content": "hi" }],
    });
    let r3 = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), non_stream_req),
    )
    .await;
    assert_eq!(r3.status, StatusCode::OK, "{}", r3.text());
    assert_eq!(r3.text(), NON_STREAMING_JSON_BODY);

    let t3 = call(&app, get("/api/v1/telemetry", Some(&mgmt)))
        .await
        .json();
    assert_eq!(t3["totals"]["requests_total"], 3);
    assert_eq!(t3["totals"]["input_tokens"], 280);
    assert_eq!(t3["totals"]["output_tokens"], 540);
    assert_eq!(t3["totals"]["cache_creation_input_tokens"], 1020);
    assert_eq!(t3["totals"]["cache_read_input_tokens"], 9700);
    assert_eq!(t3["totals"]["cache_busts"], 1);
    assert!(t3["by_model"]["claude-sonnet-5-5"].is_object());
    assert!(t3["by_model"]["claude-opus-5-5"].is_object());

    upstream.stop().await;
}

#[tokio::test]
async fn forecast_returns_capacity_weighted_remaining_and_next_refill() {
    let (upstream, _log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-fc").unwrap());

    // acct-a: cap 10, 40% used -> 60% remaining, resets in 12h (soonest refill).
    // acct-b: cap 30, 20% used -> 80% remaining, resets in 4d.
    // Weighted remaining = (10 * 60 + 30 * 80) / 40 = 3000 / 40 = 75.0%.
    // Next refill gain = (10 * 40) / 40 = 10.0%.
    store.upsert_account(account("acct-a", 10.0)).unwrap();
    store.upsert_account(account("acct-b", 30.0)).unwrap();
    store
        .update_quota(
            &AccountId::new("acct-a"),
            weekly(0.40, Utc::now() + Duration::hours(12)),
        )
        .unwrap();
    store
        .update_quota(
            &AccountId::new("acct-b"),
            weekly(0.20, Utc::now() + Duration::days(4)),
        )
        .unwrap();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-fc".into();
    let app = build_hub_router(hub(config, store, &upstream.url, None));

    let resp = call(
        &app,
        get("/api/v1/forecast?provider=anthropic", Some(&mgmt)),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    let fc = resp.json();
    assert_eq!(fc["provider"], "anthropic");
    assert_eq!(fc["total_capacity"], 40.0);
    let rem = fc["overall_remaining_pct"].as_f64().unwrap();
    assert!((rem - 75.0).abs() < 0.01, "rem={rem}");
    assert_eq!(fc["next_refill_account"], "acct-a");
    assert!(fc["next_refill_in_secs"].as_i64().unwrap() > 11 * 3600);
    let gain = fc["next_refill_gain_pct"].as_f64().unwrap();
    assert!((gain - 10.0).abs() < 0.01, "gain={gain}");
    assert_eq!(fc["status"], "healthy");
    assert_eq!(fc["accounts"].as_array().unwrap().len(), 2);

    // Invalid provider returns 400.
    let bad = call(&app, get("/api/v1/forecast?provider=unknown", Some(&mgmt))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    upstream.stop().await;
}

#[tokio::test]
async fn stream_endpoint_delivers_live_request_flow_event() {
    let (upstream, _log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-sse").unwrap());
    store.upsert_account(account("acct-b", 20.0)).unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-b"),
            AccountCredentials::ApiKey(SecretString::new("key-b")),
        )
        .unwrap();
    let client_key = store
        .mint_client_key("dev-laptop")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-sse".into();
    let app = build_hub_router(hub(config, store, &upstream.url, None));

    // Open the SSE stream first so the broadcast receiver is subscribed.
    let sse_resp = app
        .clone()
        .oneshot(get("/api/v1/stream", Some(&mgmt)))
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(
        sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"))
    );

    // Execute a proxied request; this should immediately emit a LiveFlowEvent::RequestFlow.
    let proxy_resp = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(proxy_resp.status, StatusCode::OK, "{}", proxy_resp.text());

    // Read chunks from the SSE response body until we observe the request_flow JSON payload.
    let mut body_stream = sse_resp.into_body().into_data_stream();
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), body_stream.next())
        .await
        .expect("timed out waiting for SSE event")
        .expect("stream ended early")
        .expect("stream error");
    let text = String::from_utf8_lossy(&chunk);
    let data_line = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .unwrap_or_else(|| panic!("expected SSE data line, got: {text:?}"));
    let event: Value = serde_json::from_str(data_line).unwrap();
    assert_eq!(event["type"], "request_flow");
    assert_eq!(event["client_name"], "dev-laptop");
    assert_eq!(event["scope_restricted"], false);
    assert_eq!(event["hub_id"], "hub-sse");
    assert_eq!(event["account_id"], "acct-b");
    assert_eq!(event["model"], "claude-opus-5-5");
    assert_eq!(event["cache_bust"], false);

    upstream.stop().await;
}

fn two_node_cluster_cfg(
    node: &str,
    role: ClusterRole,
    url: &str,
    priority: u32,
    peer: (&str, &str, u32),
) -> SwitchgearConfig {
    let mut cfg = SwitchgearConfig::default();
    cfg.cluster = ClusterConfig {
        node_id: node.into(),
        role,
        advertise_url: Some(url.into()),
        priority,
        heartbeat_interval_ms: 100,
        failover_timeout_ms: 1500,
        peers: vec![PeerConfig {
            id: peer.0.into(),
            url: peer.1.into(),
            priority: peer.2,
        }],
    };
    cfg.edge.connect_timeout_ms = 500;
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_transfer_and_failover_drill_succeed_between_two_hubs() {
    let (upstream, _log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();

    // Standalone hub rejects transfer and drill with 400 Bad Request.
    {
        let solo_dir = tempfile::tempdir().unwrap();
        let solo_store = Arc::new(FileStore::open_or_init(solo_dir.path(), "solo").unwrap());
        let solo_mgmt = solo_store
            .key_ring()
            .management_key
            .expose_secret()
            .to_string();
        let solo_app = build_hub_router(hub(
            SwitchgearConfig::default(),
            solo_store,
            &upstream.url,
            None,
        ));
        let r = call(
            &solo_app,
            send_json(
                "POST",
                "/api/v1/cluster/transfer",
                Some(&solo_mgmt),
                json!({ "target_hub_id": "solo" }),
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        let d = call(
            &solo_app,
            send_json("POST", "/api/v1/cluster/drill", Some(&solo_mgmt), json!({})),
        )
        .await;
        assert_eq!(d.status, StatusCode::BAD_REQUEST);
    }

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url1 = format!("http://{}", l1.local_addr().unwrap());
    let url2 = format!("http://{}", l2.local_addr().unwrap());

    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let store1 = Arc::new(FileStore::open_or_init(dir1.path(), "hub1").unwrap());
    let store2 = Arc::new(FileStore::open_or_init(dir2.path(), "hub2").unwrap());
    store1.set_cluster_psk(Some(psk.clone())).unwrap();
    store2.set_cluster_psk(Some(psk.clone())).unwrap();
    store1.upsert_account(account("acct-b", 20.0)).unwrap();
    store1
        .update_credentials(
            &AccountId::new("acct-b"),
            AccountCredentials::ApiKey(SecretString::new("key-b")),
        )
        .unwrap();
    let mgmt1 = store1.key_ring().management_key.expose_secret().to_string();
    let mgmt2 = store2.key_ring().management_key.expose_secret().to_string();

    let cfg1 = two_node_cluster_cfg("hub1", ClusterRole::Primary, &url1, 1, ("hub2", &url2, 10));
    let cfg2 = two_node_cluster_cfg("hub2", ClusterRole::Standby, &url2, 10, ("hub1", &url1, 1));
    let coord1 = Arc::new(
        ClusterCoordinator::new(
            cfg1.cluster.clone(),
            store1.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let coord2 = Arc::new(
        ClusterCoordinator::new(
            cfg2.cluster.clone(),
            store2.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let state1 = hub(cfg1, store1.clone(), &upstream.url, Some(coord1.clone()));
    let state2 = hub(cfg2, store2.clone(), &upstream.url, Some(coord2.clone()));

    let app1 = build_hub_router(state1.clone());
    let app2 = build_hub_router(state2.clone());
    let server1 = Server::start_on(l1, app1.clone());
    let server2 = Server::start_on(l2, app2.clone());
    let _tasks1 = spawn_hub_background_tasks(state1.clone());
    let _tasks2 = spawn_hub_background_tasks(state2.clone());

    wait_for(10, "initial replication to hub2", || {
        store2.get_credentials(&AccountId::new("acct-b")).is_some()
    })
    .await;
    assert_eq!(coord1.role(), ClusterRole::Primary);
    assert_eq!(coord2.role(), ClusterRole::Standby);

    // Unknown target returns 404.
    let unknown = call(
        &app1,
        send_json(
            "POST",
            "/api/v1/cluster/transfer",
            Some(&mgmt1),
            json!({ "target_hub_id": "hub-missing" }),
        ),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    // Targeting the current Primary is a clean no-op (transferred: false).
    let noop = call(
        &app1,
        send_json(
            "POST",
            "/api/v1/cluster/transfer",
            Some(&mgmt1),
            json!({ "target_hub_id": "hub1" }),
        ),
    )
    .await;
    assert_eq!(noop.status, StatusCode::OK, "{}", noop.text());
    assert_eq!(noop.json()["transferred"], false);
    assert_eq!(noop.json()["active_primary"], "hub1");

    // 1. One-click transfer from Primary (hub1) -> Standby (hub2).
    let xfer = call(
        &app1,
        send_json(
            "POST",
            "/api/v1/cluster/transfer",
            Some(&mgmt1),
            json!({ "target_hub_id": "hub2" }),
        ),
    )
    .await;
    assert_eq!(xfer.status, StatusCode::OK, "{}", xfer.text());
    let xfer_json = xfer.json();
    assert_eq!(xfer_json["transferred"], true);
    assert_eq!(xfer_json["from_hub"], "hub1");
    assert_eq!(xfer_json["to_hub"], "hub2");
    assert_eq!(coord1.role(), ClusterRole::Standby);
    assert_eq!(coord2.role(), ClusterRole::Primary);

    // 2. Transfer back by calling transfer on Standby (hub1) targeting itself.
    let xfer_back = call(
        &app1,
        send_json(
            "POST",
            "/api/v1/cluster/transfer",
            Some(&mgmt1),
            json!({ "target_hub_id": "hub1" }),
        ),
    )
    .await;
    assert_eq!(xfer_back.status, StatusCode::OK, "{}", xfer_back.text());
    assert_eq!(xfer_back.json()["transferred"], true);
    assert_eq!(xfer_back.json()["to_hub"], "hub1");
    assert_eq!(coord1.role(), ClusterRole::Primary);
    assert_eq!(coord2.role(), ClusterRole::Standby);

    // 3. Failover drill from Primary (hub1): step-down -> hub2 -> failback -> hub1, emits DrillResult!
    let mut flow_rx = state1.flow_tx.subscribe();
    let gen_before = store1.cluster_version().generation;
    let drill = call(
        &app1,
        send_json("POST", "/api/v1/cluster/drill", Some(&mgmt1), json!({})),
    )
    .await;
    assert_eq!(drill.status, StatusCode::OK, "{}", drill.text());
    let drill_json = drill.json();
    assert_eq!(drill_json["ok"], true, "{drill_json}");
    assert_eq!(drill_json["from_hub"], "hub1");
    assert_eq!(drill_json["to_hub"], "hub2");
    assert!(drill_json["elapsed_ms"].as_u64().is_some());
    assert!(
        store1.cluster_version().generation >= gen_before + 2,
        "generation should advance across both step-down and failback"
    );
    assert_eq!(coord1.role(), ClusterRole::Primary);
    assert_eq!(coord2.role(), ClusterRole::Standby);

    // Verify DrillResult was broadcast over flow_tx.
    let mut saw_drill_event = false;
    while let Ok(ev) = flow_rx.try_recv() {
        if let switchgear_core::LiveFlowEvent::DrillResult {
            ok,
            from_hub,
            to_hub,
            ..
        } = ev
        {
            assert!(ok);
            assert_eq!(from_hub, "hub1");
            assert_eq!(to_hub, "hub2");
            saw_drill_event = true;
        }
    }
    assert!(
        saw_drill_event,
        "expected LiveFlowEvent::DrillResult on flow_tx"
    );

    // Verify internal promote rejects missing cluster auth.
    let unauth = call(
        &app2,
        send_json("POST", "/internal/cluster/promote", None, json!({})),
    )
    .await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    // And management key on Standby also works for drill.
    let drill2 = call(
        &app2,
        send_json("POST", "/api/v1/cluster/drill", Some(&mgmt2), json!({})),
    )
    .await;
    assert_eq!(drill2.status, StatusCode::OK, "{}", drill2.text());
    assert_eq!(drill2.json()["ok"], true, "{}", drill2.text());
    assert_eq!(coord1.role(), ClusterRole::Primary);
    assert_eq!(coord2.role(), ClusterRole::Standby);

    server1.stop().await;
    server2.stop().await;
    upstream.stop().await;
}
