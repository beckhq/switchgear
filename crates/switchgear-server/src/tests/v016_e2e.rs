//! v0.1.6 end-to-end tests: official API-key onboarding (`POST /api/v1/accounts/api-key`),
//! explicit OAuth client_id opt-in enforcement, and Transparent Pass-Through Mode.

use super::*;
use crate::build_hub_router;
use axum::extract::ConnectInfo;
use std::net::SocketAddr;
use switchgear_cluster::ClusterCoordinator;
use switchgear_core::{ClusterConfig, ClusterRole, LiveFlowEvent, PeerConfig};
use switchgear_store::VaultCrypto;

#[derive(Default)]
struct CaptureLog {
    headers: Mutex<Vec<HeaderMap>>,
}

async fn capture_messages(
    State(log): State<Arc<CaptureLog>>,
    headers: HeaderMap,
    _body: Bytes,
) -> Response {
    log.headers.lock().unwrap().push(headers);
    let reset_5h = (Utc::now() + Duration::hours(3)).timestamp().to_string();
    let reset_7d = (Utc::now() + Duration::days(4)).timestamp().to_string();
    let chunks: Vec<Result<Bytes, std::io::Error>> = SSE_BODY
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
        .header("anthropic-ratelimit-unified-7d-utilization", "0.40")
        .header("anthropic-ratelimit-unified-7d-reset", reset_7d)
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

async fn capturing_upstream() -> (Server, Arc<CaptureLog>) {
    let log = Arc::new(CaptureLog::default());
    let router = Router::new()
        .route("/v1/messages", post(capture_messages))
        .with_state(log.clone());
    (Server::start(router).await, log)
}

#[tokio::test]
async fn api_key_endpoint_onboards_routes_prevents_duplicates_and_never_leaks_key() {
    let (upstream, log) = capturing_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-apikey").unwrap());
    let client_key = store
        .mint_client_key("laptop")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-apikey".into();
    let state = hub(config, store.clone(), &upstream.url, None);
    let app = build_hub_router(state);

    let secret_key = "sk-ant-api03-official-test-key";

    // Unauthorized without management key.
    let unauth = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            Some(&client_key),
            json!({ "label": "Work API", "api_key": secret_key }),
        ),
    )
    .await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // Creates API-key account with 201 Created and never echoes the key.
    let created = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            Some(&mgmt),
            json!({
                "provider": "anthropic",
                "label": "Work API",
                "api_key": secret_key,
                "capacity_weight": 3.5,
                "allow_overage": true,
                "tags": ["Work", "prod", "work"],
            }),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert!(!created.text().contains(secret_key));
    let body = created.json();
    assert_eq!(body["config"]["id"], "work-api");
    assert_eq!(body["config"]["provider"], "anthropic");
    assert_eq!(body["config"]["label"], "Work API");
    assert_eq!(body["config"]["capacity_weight"], 3.5);
    assert_eq!(body["config"]["allow_overage"], true);
    assert_eq!(body["config"]["tags"], json!(["prod", "work"]));

    // Duplicate account ID is rejected with 409 Conflict.
    let dup = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            Some(&mgmt),
            json!({
                "label": "Work API",
                "api_key": "sk-ant-another",
            }),
        ),
    )
    .await;
    assert_eq!(dup.status, StatusCode::CONFLICT, "{}", dup.text());
    assert!(!dup.text().contains("sk-ant-another"));

    // Routing /v1/messages sends x-api-key upstream (never Authorization Bearer).
    let proxied = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(proxied.status, StatusCode::OK, "{}", proxied.text());
    assert_eq!(proxied.text(), SSE_BODY);

    {
        let captured = log.headers.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0]["x-api-key"], secret_key);
        assert!(captured[0].get("authorization").is_none());
    }

    // GET /api/v1/accounts never leaks the key either.
    let listed = call(&app, get("/api/v1/accounts", Some(&mgmt))).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(!listed.text().contains(secret_key));
}

#[tokio::test]
async fn api_key_endpoint_refuses_on_standby_with_409() {
    let (upstream, _log) = capturing_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-standby").unwrap());
    let psk = VaultCrypto::generate_psk();
    store.set_cluster_psk(Some(psk.clone())).unwrap();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let cluster = ClusterConfig {
        node_id: "hub-standby".into(),
        role: ClusterRole::Standby,
        advertise_url: Some("http://hub-standby.test:8317".into()),
        priority: 20,
        heartbeat_interval_ms: 100,
        failover_timeout_ms: 3000,
        peers: vec![PeerConfig {
            id: "hub-primary".into(),
            url: "http://127.0.0.1:9".into(),
            priority: 10,
        }],
    };
    let coordinator = Arc::new(
        ClusterCoordinator::new(
            cluster.clone(),
            store.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let mut config = SwitchgearConfig::default();
    config.cluster = cluster;
    let state = hub(config, store, &upstream.url, Some(coordinator));
    let app = build_hub_router(state);

    let res = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            Some(&mgmt),
            json!({ "label": "Blocked", "api_key": "sk-ant-standby-secret" }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert!(!res.text().contains("sk-ant-standby-secret"));
}

#[tokio::test]
async fn oauth_login_start_returns_actionable_error_without_client_id() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-oauth").unwrap());
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-oauth".into();
    // Explicitly ensure no client_id is set on the login provider regardless of host env.
    let state = Arc::new(
        HubState::new(config, store, registry("http://127.0.0.1:9"), None)
            .unwrap()
            .with_login_provider(AnthropicProvider::new(AnthropicConfig::default()).unwrap()),
    );
    let app = build_hub_router(state);

    let res = call(
        &app,
        send_json("POST", "/api/v1/login/claude/start", Some(&mgmt), json!({})),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let body = res.json();
    assert_eq!(body["error"], "oauth_not_configured");
    let msg = body["message"].as_str().unwrap();
    assert!(msg.contains("providers.anthropic.oauth_client_id"), "{msg}");
    assert!(msg.contains("switchgear accounts add-key"), "{msg}");
    assert!(msg.contains("server.passthrough = true"), "{msg}");
}

#[tokio::test]
async fn passthrough_mode_forwards_cli_auth_records_telemetry_and_enforces_loopback_guards() {
    let (upstream, log) = capturing_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-pt").unwrap());
    let client_key = store
        .mint_client_key("managed-client")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    // 1. Passthrough enabled on loopback 127.0.0.1 with ZERO stored accounts.
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-pt".into();
    config.server.host = "127.0.0.1".into();
    config.server.passthrough = true;
    let state = hub(config, store.clone(), &upstream.url, None);
    let mut flow_rx = state.flow_tx.subscribe();
    let app = build_hub_router(state.clone());

    // GET /api/v1/status reports passthrough: true.
    let st = call(&app, get("/api/v1/status", Some(&mgmt))).await;
    assert_eq!(st.status, StatusCode::OK);
    assert_eq!(st.json()["passthrough"], true);

    // Caller sends their own OAuth bearer token + beta header (like unmodified `claude` CLI).
    let cli_token = "cli-ephemeral-bearer-token";
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {cli_token}"))
        .header("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
        .header("anthropic-version", "2023-06-01")
        .body(Body::from(messages_body().to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));

    let resp = call(&app, req).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.text(), SSE_BODY);

    // Caller sends their own x-api-key header directly.
    let cli_api_key = "sk-ant-cli-direct-key";
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .header("x-api-key", cli_api_key)
        .body(Body::from(messages_body().to_string()))
        .unwrap();
    let resp2 = call(&app, req2).await;
    assert_eq!(resp2.status, StatusCode::OK, "{}", resp2.text());
    assert_eq!(resp2.text(), SSE_BODY);

    // Upstream saw both caller auth headers untouched.
    {
        let captured = log.headers.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0]["authorization"], format!("Bearer {cli_token}"));
        assert_eq!(
            captured[0]["anthropic-beta"],
            "claude-code-20250219,oauth-2025-04-20"
        );
        assert!(captured[0].get("x-api-key").is_none());
        assert_eq!(captured[1]["x-api-key"], cli_api_key);
        assert!(captured[1].get("authorization").is_none());
    }

    // Zero accounts were stored in the vault.
    assert!(store.list_accounts().is_empty());

    // LiveFlowEvent::RequestFlow was emitted under local-cli / passthrough.
    let ev = flow_rx.try_recv().expect("expected RequestFlow event");
    match ev {
        LiveFlowEvent::RequestFlow {
            client_name,
            account_id,
            model,
            ..
        } => {
            assert_eq!(client_name, "local-cli");
            assert_eq!(account_id.as_str(), "passthrough");
            assert_eq!(model, "claude-opus-5-5");
        }
        other => panic!("expected RequestFlow, got {other:?}"),
    }

    // Telemetry recorded both requests under local-cli and passthrough, without leaking tokens.
    let tel = call(&app, get("/api/v1/telemetry", Some(&mgmt))).await;
    assert_eq!(tel.status, StatusCode::OK);
    let tel_text = tel.text();
    assert!(!tel_text.contains(cli_token));
    assert!(!tel_text.contains(cli_api_key));
    let tel_json = tel.json();
    assert_eq!(tel_json["totals"]["requests_total"], 2);
    assert_eq!(tel_json["clients"][0]["client_name"], "local-cli");
    assert_eq!(tel_json["clients"][0]["last_account"], "passthrough");
    assert_eq!(tel_json["clients"][0]["requests_total"], 2);
    assert_eq!(tel_json["accounts"][0]["account_id"], "passthrough");
    assert_eq!(tel_json["accounts"][0]["metrics"]["requests_total"], 2);

    // A normal switchgear client key still takes the managed pool path (503 when pool is empty,
    // NEVER forwarding the switchgear client key to upstream!).
    let managed = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(managed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(log.headers.lock().unwrap().len(), 2);

    // Non-loopback peer ConnectInfo is refused with 401 even when bind host is 127.0.0.1.
    let mut remote_req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .header("authorization", "Bearer remote-token")
        .body(Body::from(messages_body().to_string()))
        .unwrap();
    remote_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 10], 44444))));
    let remote_resp = call(&app, remote_req).await;
    assert_eq!(remote_resp.status, StatusCode::UNAUTHORIZED);

    // Missing upstream auth header is refused with 401.
    let no_auth = call(
        &app,
        send_json("POST", "/v1/messages", None, messages_body()),
    )
    .await;
    assert_eq!(no_auth.status, StatusCode::UNAUTHORIZED);

    // 2. Passthrough disabled (`passthrough = false`) refuses caller auth with 401.
    let mut disabled_cfg = SwitchgearConfig::default();
    disabled_cfg.server.host = "127.0.0.1".into();
    disabled_cfg.server.passthrough = false;
    let disabled_app = build_hub_router(hub(disabled_cfg, store.clone(), &upstream.url, None));
    let res = call(
        &disabled_app,
        send_json("POST", "/v1/messages", Some(cli_token), messages_body()),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // 3. Non-loopback bind host (`0.0.0.0`) refuses passthrough with 401 even if passthrough = true.
    let mut non_loopback_cfg = SwitchgearConfig::default();
    non_loopback_cfg.server.host = "0.0.0.0".into();
    non_loopback_cfg.server.passthrough = true;
    let non_loopback_app = build_hub_router(hub(non_loopback_cfg, store, &upstream.url, None));
    let res = call(
        &non_loopback_app,
        send_json("POST", "/v1/messages", Some(cli_token), messages_body()),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(log.headers.lock().unwrap().len(), 2);
}
