//! End-to-end tests for OpenAI Codex subscription OAuth import, routing to
//! `chatgpt.com/backend-api/codex`, `x-codex-*` 5h/7d quota header capture,
//! Primary-fenced refresh token rotation, and Standby `409` rejection + replication.

use super::*;
use crate::{build_hub_router, spawn_hub_background_tasks};
use http::Uri;
use switchgear_cluster::ClusterCoordinator;
use switchgear_core::{
    ClusterConfig, ClusterRole, OpenAiProviderConfig, PeerConfig, ProvidersConfig,
};
use switchgear_providers::ProviderRegistry;
use switchgear_store::VaultCrypto;

fn base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn fake_jwt(payload: &Value) -> String {
    let header = base64url_no_pad(br#"{"alg":"RS256","typ":"JWT"}"#);
    let body = base64url_no_pad(&serde_json::to_vec(payload).unwrap());
    format!("{header}.{body}.sig")
}

struct RecordedCodexRequest {
    uri: String,
    auth: Option<String>,
    account_id: Option<String>,
    originator: Option<String>,
}

#[derive(Default)]
struct CodexUpstreamLog {
    requests: Mutex<Vec<RecordedCodexRequest>>,
    refreshes: Mutex<Vec<Value>>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codex_import_proxies_to_codex_backend_captures_quota_refreshes_and_rejects_standby() {
    let log = Arc::new(CodexUpstreamLog::default());
    let l1 = log.clone();
    let l2 = log.clone();
    let l3 = log.clone();

    let fresh_access = fake_jwt(&json!({
        "exp": (Utc::now() + Duration::hours(2)).timestamp(),
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct-codex-live-77"
        }
    }));
    let fresh_access_resp = fresh_access.clone();

    let upstream = Server::start(
        Router::new()
            .route(
                "/backend-api/codex/responses",
                post(move |uri: Uri, headers: HeaderMap, _body: Bytes| {
                    let l = l1.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let account_id = headers
                            .get("chatgpt-account-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let originator = headers
                            .get("originator")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        l.requests.lock().unwrap().push(RecordedCodexRequest {
                            uri: uri.to_string(),
                            auth,
                            account_id,
                            originator,
                        });

                        let sse = concat!(
                            "event: response.created\n",
                            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\"}}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\",\"status\":\"completed\",\"usage\":{\"input_tokens\":600,\"output_tokens\":40,\"input_tokens_details\":{\"cached_tokens\":450}}}}\n\n",
                        );
                        let reset_5h = (Utc::now() + Duration::hours(4)).timestamp().to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .header("x-codex-primary-used-percent", "28.5")
                            .header("x-codex-primary-window-minutes", "300")
                            .header("x-codex-primary-reset-at", reset_5h)
                            .header("x-codex-secondary-used-percent", "64")
                            .header("x-codex-secondary-window-minutes", "10080")
                            .header("x-codex-secondary-reset-after-seconds", "172800")
                            .body(Body::from(sse))
                            .unwrap()
                    }
                }),
            )
            .route(
                "/backend-api/codex/models",
                axum::routing::get(move |uri: Uri, headers: HeaderMap| {
                    let l = l3.clone();
                    async move {
                        l.requests.lock().unwrap().push(RecordedCodexRequest {
                            uri: uri.to_string(),
                            auth: headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                            account_id: headers
                                .get("chatgpt-account-id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                            originator: headers
                                .get("originator")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                        });
                        axum::Json(json!({
                            "models": [
                                { "slug": "gpt-5.4", "display_name": "gpt-5.4" }
                            ]
                        }))
                    }
                }),
            )
            .route(
                "/oauth/token",
                post(move |body: Bytes| {
                    let l = l2.clone();
                    let tok = fresh_access_resp.clone();
                    async move {
                        let req: Value = serde_json::from_slice(&body).unwrap();
                        l.refreshes.lock().unwrap().push(req);
                        axum::Json(json!({
                            "access_token": tok,
                            "refresh_token": "rt-codex-rotated-2",
                            "expires_in": 7200,
                            "token_type": "Bearer"
                        }))
                    }
                }),
            ),
    )
    .await;

    // Spin up Primary + Standby pair so we verify replication and Standby 409 rejection.
    let psk = VaultCrypto::generate_psk();
    let l_primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_standby = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url_primary = format!("http://{}", l_primary.local_addr().unwrap());
    let url_standby = format!("http://{}", l_standby.local_addr().unwrap());

    let dir_p = tempfile::tempdir().unwrap();
    let dir_s = tempfile::tempdir().unwrap();
    let store_p = Arc::new(FileStore::open_or_init(dir_p.path(), "hub-p").unwrap());
    let store_s = Arc::new(FileStore::open_or_init(dir_s.path(), "hub-s").unwrap());
    store_p.set_cluster_psk(Some(psk.clone())).unwrap();
    store_s.set_cluster_psk(Some(psk.clone())).unwrap();

    let client_key = store_p
        .mint_client_key("codex-cli")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt_p = store_p
        .key_ring()
        .management_key
        .expose_secret()
        .to_string();
    let mgmt_s = store_s
        .key_ring()
        .management_key
        .expose_secret()
        .to_string();

    let make_cfg = |node_id: &str, role: ClusterRole, url: &str, peer_id: &str, peer_url: &str| {
        let mut cfg = SwitchgearConfig::default();
        cfg.cluster = ClusterConfig {
            node_id: node_id.into(),
            role,
            advertise_url: Some(url.into()),
            priority: if role == ClusterRole::Primary { 1 } else { 10 },
            heartbeat_interval_ms: 100,
            failover_timeout_ms: 2000,
            peers: vec![PeerConfig {
                id: peer_id.into(),
                url: peer_url.into(),
                priority: if role == ClusterRole::Primary { 10 } else { 1 },
            }],
        };
        cfg.providers = ProvidersConfig {
            openai: OpenAiProviderConfig {
                base_url: Some(upstream.url.clone()),
                codex_base_url: Some(format!("{}/backend-api/codex", upstream.url)),
                oauth_token_url: Some(format!("{}/oauth/token", upstream.url)),
                oauth_client_id: Some("test-client-id".into()),
            },
            ..Default::default()
        };
        cfg
    };

    let cfg_p = make_cfg(
        "hub-p",
        ClusterRole::Primary,
        &url_primary,
        "hub-s",
        &url_standby,
    );
    let cfg_s = make_cfg(
        "hub-s",
        ClusterRole::Standby,
        &url_standby,
        "hub-p",
        &url_primary,
    );

    let coord_p = Arc::new(
        ClusterCoordinator::new(
            cfg_p.cluster.clone(),
            store_p.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let coord_s = Arc::new(
        ClusterCoordinator::new(
            cfg_s.cluster.clone(),
            store_s.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );

    let providers_p = Arc::new(ProviderRegistry::from_config(&cfg_p.providers).unwrap());
    let providers_s = Arc::new(ProviderRegistry::from_config(&cfg_s.providers).unwrap());

    let state_p =
        Arc::new(HubState::new(cfg_p, store_p.clone(), providers_p, Some(coord_p)).unwrap());
    let state_s =
        Arc::new(HubState::new(cfg_s, store_s.clone(), providers_s, Some(coord_s)).unwrap());

    let router_p = build_hub_router(state_p.clone());
    let router_s = build_hub_router(state_s.clone());
    let _bg_p = spawn_hub_background_tasks(state_p);
    let _bg_s = spawn_hub_background_tasks(state_s);
    let srv_p = Server::start_on(l_primary, router_p.clone());
    let srv_s = Server::start_on(l_standby, router_s.clone());

    // Prepare an already-expiring Codex auth.json so the first request triggers Primary-fenced refresh!
    let expiring_access = fake_jwt(&json!({
        "exp": (Utc::now() + Duration::seconds(30)).timestamp(),
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct-codex-live-77"
        }
    }));
    let id_token = fake_jwt(&json!({ "email": "dev@example.test" }));
    let import_payload = json!({
        "label": "Codex Main",
        "capacity_weight": 5.0,
        "tags": ["codex", "work"],
        "auth_json": {
            "tokens": {
                "access_token": expiring_access,
                "refresh_token": "rt-codex-initial-1",
                "id_token": id_token,
                "account_id": "acct-codex-live-77"
            },
            "last_refresh": "2026-12-02T10:00:00Z"
        }
    });

    // 1. Standby MUST reject import-codex with 409 Conflict.
    let standby_resp = call(
        &router_s,
        send_json(
            "POST",
            "/api/v1/accounts/import-codex",
            Some(&mgmt_s),
            import_payload.clone(),
        ),
    )
    .await;
    assert_eq!(standby_resp.status, StatusCode::CONFLICT);

    // 2. Primary accepts import-codex, never echoes tokens, and replicates to Standby.
    let imported = call(
        &router_p,
        send_json(
            "POST",
            "/api/v1/accounts/import-codex",
            Some(&mgmt_p),
            import_payload.clone(),
        ),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text());
    let imported_text = imported.text();
    assert!(!imported_text.contains("rt-codex-initial-1"));
    assert!(!imported_text.contains(&expiring_access));
    let imported_json = imported.json();
    assert_eq!(imported_json["config"]["id"], "codex-main");
    assert_eq!(imported_json["config"]["provider"], "openai");
    assert_eq!(imported_json["config"]["email"], "dev@example.test");
    assert_eq!(imported_json["auth_type"], "oauth");

    // Standby receives replicated account with chatgpt_account_id intact.
    wait_for(5, "standby replicates codex account", || {
        store_s
            .get_credentials(&AccountId::new("codex-main"))
            .is_some()
    })
    .await;
    match store_s
        .get_credentials(&AccountId::new("codex-main"))
        .unwrap()
    {
        AccountCredentials::OAuth(tokens) => {
            assert_eq!(
                tokens.chatgpt_account_id.as_deref(),
                Some("acct-codex-live-77")
            );
        }
        AccountCredentials::ApiKey(_) => panic!("expected oauth"),
    }

    // 3. POST /v1/responses refreshes the near-expiry token under Primary fence, routes to
    //    /backend-api/codex/responses with Bearer + ChatGPT-Account-Id + originator, and
    //    captures x-codex-* 5h/7d quota into GET /api/v1/accounts.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/responses")
        .header("authorization", format!("Bearer {client_key}"))
        .header("content-type", "application/json")
        .header("originator", "codex_cli_rs")
        .body(Body::from(
            json!({"model": "gpt-5.3-codex", "input": "hello", "stream": true}).to_string(),
        ))
        .unwrap();
    let proxy_resp = call(&router_p, req).await;
    assert_eq!(proxy_resp.status, StatusCode::OK, "{}", proxy_resp.text());

    // Confirm refresh happened with client_id and rotated token persisted + replicated.
    {
        let refreshes = log.refreshes.lock().unwrap();
        assert_eq!(refreshes.len(), 1);
        assert_eq!(refreshes[0]["grant_type"], "refresh_token");
        assert_eq!(refreshes[0]["refresh_token"], "rt-codex-initial-1");
        assert_eq!(refreshes[0]["client_id"], "test-client-id");
    }
    assert_eq!(stored_refresh(&store_p, "codex-main"), "rt-codex-rotated-2");
    wait_for(5, "standby replicates rotated codex refresh token", || {
        stored_refresh(&store_s, "codex-main") == "rt-codex-rotated-2"
    })
    .await;

    // Confirm upstream received the refreshed Bearer token + ChatGPT-Account-Id + rewritten path.
    {
        let reqs = log.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].uri, "/backend-api/codex/responses");
        assert_eq!(
            reqs[0].auth.as_deref(),
            Some(format!("Bearer {fresh_access}").as_str())
        );
        assert_eq!(reqs[0].account_id.as_deref(), Some("acct-codex-live-77"));
        assert_eq!(reqs[0].originator.as_deref(), Some("codex_cli_rs"));
    }

    // 4. GET /api/v1/accounts shows captured x-codex-* 5h/7d quota windows.
    let accounts_json = call(&router_p, get("/api/v1/accounts", Some(&mgmt_p)))
        .await
        .json();
    let acct = accounts_json["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["config"]["id"] == "codex-main")
        .unwrap();
    let util_5h = acct["quota"]["session_5h"]["utilization"].as_f64().unwrap();
    let util_7d = acct["quota"]["weekly_7d"]["utilization"].as_f64().unwrap();
    assert!((util_5h - 0.285).abs() < 1e-6, "got {util_5h}");
    assert!((util_7d - 0.64).abs() < 1e-6, "got {util_7d}");
    assert_eq!(acct["quota"]["session_5h"]["window_secs"], 18_000);
    assert_eq!(acct["quota"]["weekly_7d"]["window_secs"], 604_800);

    // 4b. GET /v1/models?client_version=... passes through to the Codex backend's native
    //     `{ "models": [...] }` catalog, while plain GET /v1/models returns the OpenAI list.
    let codex_models = call(
        &router_p,
        get("/v1/models?client_version=0.118.0", Some(&client_key)),
    )
    .await;
    assert_eq!(
        codex_models.status,
        StatusCode::OK,
        "{}",
        codex_models.text()
    );
    assert_eq!(codex_models.json()["models"][0]["slug"], "gpt-5.4");
    {
        let reqs = log.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[1].uri,
            "/backend-api/codex/models?client_version=0.118.0"
        );
        assert_eq!(reqs[1].account_id.as_deref(), Some("acct-codex-live-77"));
    }
    let plain_models = call(&router_p, get("/v1/models", Some(&client_key))).await;
    assert_eq!(plain_models.status, StatusCode::OK);
    assert_eq!(plain_models.json()["object"], "list");

    // 5. Re-importing is idempotent and preserves existing tags when omitted.
    let reimport = call(
        &router_p,
        send_json(
            "POST",
            "/api/v1/accounts/import-codex",
            Some(&mgmt_p),
            json!({
                "label": "Codex Main",
                "auth_json": {
                    "access_token": fresh_access,
                    "refresh_token": "rt-codex-reimport-3"
                }
            }),
        ),
    )
    .await;
    assert_eq!(reimport.status, StatusCode::CREATED);
    let reimport_json = reimport.json();
    assert_eq!(reimport_json["config"]["tags"], json!(["codex", "work"]));
    assert_eq!(
        stored_refresh(&store_p, "codex-main"),
        "rt-codex-reimport-3"
    );

    srv_p.stop().await;
    srv_s.stop().await;
    upstream.stop().await;
}
