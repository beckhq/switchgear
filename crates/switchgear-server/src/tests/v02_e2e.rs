//! v0.2 end-to-end tests: all 8 providers, OpenAI-wire routing heuristics, per-account `base_url`,
//! Gemini `/v1beta/` + edge forwarding + passthrough, TypeSafe Jev prefix rewriting,
//! universal prompt-cache telemetry & pricing, and external CLI quota sensors.

use super::*;
use crate::{
    PROVIDER_HEADER, build_edge_router_with_key, build_hub_router, edge_forwarder,
    spawn_hub_background_tasks,
};
use http::Uri;
use switchgear_cluster::ClusterCoordinator;
use switchgear_core::{
    AntigravitySensorConfig, ClusterConfig, ClusterRole, EdgeConfig, OpenAiProviderConfig,
    PeerConfig, ProvidersConfig, UpstreamProviderConfig,
};
use switchgear_providers::ProviderRegistry;
use switchgear_store::VaultCrypto;

#[derive(Default)]
struct RecordedHit {
    uri: String,
    auth: Option<String>,
    goog_key: Option<String>,
    api_key: Option<String>,
}

async fn spawn_recording_server(router: Router) -> Server {
    Server::start(router).await
}

fn add_key_account(
    store: &FileStore,
    id: &str,
    provider: ProviderKind,
    key: &str,
    base_url: Option<&str>,
) {
    let mut cfg = account(id, 1.0);
    cfg.provider = provider;
    cfg.base_url = base_url.map(str::to_string);
    store.upsert_account(cfg).unwrap();
    store
        .update_credentials(
            &AccountId::new(id),
            AccountCredentials::ApiKey(SecretString::new(key)),
        )
        .unwrap();
}

#[tokio::test]
async fn openai_chat_and_responses_route_and_capture_cached_token_telemetry() {
    let hits = Arc::new(Mutex::new(Vec::<RecordedHit>::new()));
    let h1 = hits.clone();
    let h2 = hits.clone();

    let upstream = spawn_recording_server(
        Router::new()
            .route(
                "/v1/chat/completions",
                post(move |uri: Uri, headers: HeaderMap, _body: Bytes| {
                    let h = h1.clone();
                    async move {
                        h.lock().unwrap().push(RecordedHit {
                            uri: uri.to_string(),
                            auth: headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                            goog_key: None,
                            api_key: None,
                        });
                        let body = json!({
                            "id": "chatcmpl-1",
                            "model": "gpt-5",
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                            "usage": {
                                "prompt_tokens": 1000,
                                "completion_tokens": 100,
                                "prompt_tokens_details": { "cached_tokens": 800 }
                            }
                        });
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(body.to_string()))
                            .unwrap()
                    }
                }),
            )
            .route(
                "/v1/responses",
                post(move |uri: Uri, headers: HeaderMap, _body: Bytes| {
                    let h = h2.clone();
                    async move {
                        h.lock().unwrap().push(RecordedHit {
                            uri: uri.to_string(),
                            auth: headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                            goog_key: None,
                            api_key: None,
                        });
                        let sse = concat!(
                            "event: response.created\n",
                            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\"}}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\",\"status\":\"completed\",\"usage\":{\"input_tokens\":500,\"output_tokens\":50,\"input_tokens_details\":{\"cached_tokens\":400}}}}\n\n",
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(sse))
                            .unwrap()
                    }
                }),
            ),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-oa").unwrap());
    add_key_account(
        &store,
        "oa-1",
        ProviderKind::OpenAi,
        "sk-openai-live-1",
        None,
    );
    let client_key = store
        .mint_client_key("devbox")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-oa".into();
    config.providers = ProvidersConfig {
        openai: OpenAiProviderConfig {
            base_url: Some(upstream.url.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let providers = Arc::new(ProviderRegistry::from_config(&config.providers).unwrap());
    let state = Arc::new(HubState::new(config, store, providers, None).unwrap());
    let app = build_hub_router(state);

    // 1. /v1/chat/completions (non-streaming JSON with prompt_tokens_details.cached_tokens)
    let r1 = call(
        &app,
        send_json(
            "POST",
            "/v1/chat/completions",
            Some(&client_key),
            json!({"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]}),
        ),
    )
    .await;
    assert_eq!(r1.status, StatusCode::OK, "{}", r1.text());

    // 2. /v1/responses (SSE streaming with input_tokens_details.cached_tokens)
    let r2 = call(
        &app,
        send_json(
            "POST",
            "/v1/responses",
            Some(&client_key),
            json!({"model": "gpt-5.3-codex", "input": "hi", "stream": true}),
        ),
    )
    .await;
    assert_eq!(r2.status, StatusCode::OK, "{}", r2.text());

    {
        let recorded = hits.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].uri, "/v1/chat/completions");
        assert_eq!(recorded[0].auth.as_deref(), Some("Bearer sk-openai-live-1"));
        assert_eq!(recorded[1].uri, "/v1/responses");
        assert_eq!(recorded[1].auth.as_deref(), Some("Bearer sk-openai-live-1"));
    }

    // Telemetry captured cached_tokens cleanly across both wire formats.
    let tel = call(&app, get("/api/v1/telemetry", Some(&mgmt)))
        .await
        .json();
    assert_eq!(tel["totals"]["requests_total"], 2);
    // Uncached input = (1000 - 800) + (500 - 400) = 300; cached = 800 + 400 = 1200; output = 150
    assert_eq!(tel["totals"]["input_tokens"], 300);
    assert_eq!(tel["totals"]["cache_read_input_tokens"], 1200);
    assert_eq!(tel["totals"]["output_tokens"], 150);
    assert!(tel["totals"]["estimated_api_cost_usd"].as_f64().unwrap() > 0.0);
    assert!(
        tel["totals"]["estimated_cache_savings_usd"]
            .as_f64()
            .unwrap()
            > 0.0
    );
    let hit_rate = tel["cache_hit_rate"].as_f64().unwrap();
    assert!((hit_rate - 0.8).abs() < 1e-6, "hit_rate={hit_rate}");
}

#[tokio::test]
async fn openai_wire_routes_grok_openrouter_and_per_account_base_url_compat() {
    let xai_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let or_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let compat_seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let mk_mock = |seen: Arc<Mutex<Vec<String>>>, tag: &'static str| {
        let s = seen.clone();
        Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, body: Bytes| {
                let s = s.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let model = v["model"].as_str().unwrap_or_default().to_string();
                    s.lock().unwrap().push(format!("{auth}|{model}"));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "id": format!("chatcmpl-{tag}"),
                                "provider_tag": tag,
                                "model": model,
                                "usage": {"prompt_tokens": 40, "completion_tokens": 10}
                            })
                            .to_string(),
                        ))
                        .unwrap()
                }
            }),
        )
    };

    let xai_srv = spawn_recording_server(mk_mock(xai_seen.clone(), "xai")).await;
    let or_srv = spawn_recording_server(mk_mock(or_seen.clone(), "openrouter")).await;
    let compat_srv = spawn_recording_server(mk_mock(compat_seen.clone(), "compat")).await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-multi").unwrap());
    add_key_account(&store, "xai-1", ProviderKind::Xai, "xai-key-1", None);
    add_key_account(
        &store,
        "or-1",
        ProviderKind::OpenRouter,
        "sk-or-key-1",
        None,
    );
    // Custom openai-compat account uses per-account `base_url`, NOT provider default!
    add_key_account(
        &store,
        "local-llm",
        ProviderKind::OpenAiCompat,
        "compat-key-1",
        Some(&compat_srv.url),
    );
    let client_key = store
        .mint_client_key("dev")
        .unwrap()
        .expose_secret()
        .to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-multi".into();
    config.providers = ProvidersConfig {
        xai: UpstreamProviderConfig {
            base_url: Some(xai_srv.url.clone()),
        },
        openrouter: UpstreamProviderConfig {
            base_url: Some(or_srv.url.clone()),
        },
        // Deliberately point openai_compat provider default at an unreachable port to prove
        // per-account `base_url` overrides it!
        openai_compat: UpstreamProviderConfig {
            base_url: Some("http://127.0.0.1:9".into()),
        },
        ..Default::default()
    };
    let providers = Arc::new(ProviderRegistry::from_config(&config.providers).unwrap());
    let state = Arc::new(HubState::new(config, store, providers, None).unwrap());
    let app = build_hub_router(state);

    // 1. Model starting with "grok" routes to xAI.
    let r_grok = call(
        &app,
        send_json(
            "POST",
            "/v1/chat/completions",
            Some(&client_key),
            json!({"model": "grok-4.7", "messages": []}),
        ),
    )
    .await;
    assert_eq!(r_grok.status, StatusCode::OK, "{}", r_grok.text());
    assert_eq!(r_grok.json()["provider_tag"], "xai");

    // 2. Model containing '/' routes to OpenRouter.
    let r_or = call(
        &app,
        send_json(
            "POST",
            "/v1/chat/completions",
            Some(&client_key),
            json!({"model": "openai/gpt-5", "messages": []}),
        ),
    )
    .await;
    assert_eq!(r_or.status, StatusCode::OK, "{}", r_or.text());
    assert_eq!(r_or.json()["provider_tag"], "openrouter");

    // 3. Explicit x-switchgear-provider: openai-compat routes to per-account base_url.
    let req_compat = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {client_key}"))
        .header(PROVIDER_HEADER, "openai-compat")
        .body(Body::from(
            json!({"model": "llama-3.3-70b", "messages": []}).to_string(),
        ))
        .unwrap();
    let r_compat = call(&app, req_compat).await;
    assert_eq!(r_compat.status, StatusCode::OK, "{}", r_compat.text());
    assert_eq!(r_compat.json()["provider_tag"], "compat");

    // 4. Invalid x-switchgear-provider header is rejected with 400.
    let req_bad = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {client_key}"))
        .header(PROVIDER_HEADER, "not-a-provider")
        .body(Body::from(json!({"model": "gpt-5"}).to_string()))
        .unwrap();
    let r_bad = call(&app, req_bad).await;
    assert_eq!(r_bad.status, StatusCode::BAD_REQUEST, "{}", r_bad.text());

    assert_eq!(*xai_seen.lock().unwrap(), vec!["Bearer xai-key-1|grok-4.7"]);
    assert_eq!(
        *or_seen.lock().unwrap(),
        vec!["Bearer sk-or-key-1|openai/gpt-5"]
    );
    assert_eq!(
        *compat_seen.lock().unwrap(),
        vec!["Bearer compat-key-1|llama-3.3-70b"]
    );

    // 5. GET /v1/models aggregates enabled providers' models cleanly.
    let models = call(&app, get("/v1/models", Some(&client_key))).await;
    assert_eq!(models.status, StatusCode::OK);
    let ids: Vec<String> = models.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"grok-4".to_string()));
    assert!(ids.contains(&"openai/gpt-5".to_string()));
}

#[tokio::test]
async fn gemini_v1beta_routing_telemetry_edge_forwarding_and_passthrough() {
    let hits = Arc::new(Mutex::new(Vec::<RecordedHit>::new()));
    let h = hits.clone();

    let gemini_upstream = spawn_recording_server(Router::new().route(
        "/v1beta/models/gemini-4-neon:generateContent",
        post(move |uri: Uri, headers: HeaderMap, _body: Bytes| {
            let h = h.clone();
            async move {
                h.lock().unwrap().push(RecordedHit {
                    uri: uri.to_string(),
                    auth: headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                    goog_key: headers
                        .get("x-goog-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                    api_key: headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                });
                let body = json!({
                    "candidates": [{"content": {"parts": [{"text": "hello gemini"}]}, "finishReason": "STOP"}],
                    "modelVersion": "gemini-4-neon",
                    "usageMetadata": {
                        "promptTokenCount": 600,
                        "candidatesTokenCount": 80,
                        "cachedContentTokenCount": 450,
                        "totalTokenCount": 680
                    }
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        }),
    ))
    .await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-gem").unwrap());
    add_key_account(
        &store,
        "gem-1",
        ProviderKind::Gemini,
        "AIza-managed-pool-key",
        None,
    );
    let client_key = store
        .mint_client_key("edge-laptop")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-gem".into();
    config.server.host = "127.0.0.1".into();
    config.server.passthrough = true;
    config.providers = ProvidersConfig {
        gemini: UpstreamProviderConfig {
            base_url: Some(gemini_upstream.url.clone()),
        },
        ..Default::default()
    };
    let providers = Arc::new(ProviderRegistry::from_config(&config.providers).unwrap());
    let state = Arc::new(HubState::new(config, store, providers, None).unwrap());
    let hub_router = build_hub_router(state);
    let hub_server = Server::start(hub_router.clone()).await;

    // 1. Direct hub call via Bearer client key -> upstream gets x-goog-api-key from pooled account.
    let r1 = call(
        &hub_router,
        send_json(
            "POST",
            "/v1beta/models/gemini-4-neon:generateContent",
            Some(&client_key),
            json!({"contents": [{"parts": [{"text": "hi"}]}]}),
        ),
    )
    .await;
    assert_eq!(r1.status, StatusCode::OK, "{}", r1.text());

    // 2. Edge forwarding on `/v1beta/` attaches `edge.key` as Authorization: Bearer, hub verifies
    // it and forwards upstream with the managed Gemini x-goog-api-key.
    let fwd = Arc::new(
        edge_forwarder(EdgeConfig {
            hubs: vec![hub_server.url.clone()],
            connect_timeout_ms: 1500,
            health_check_interval_ms: 3000,
        })
        .unwrap(),
    );
    let edge_app = build_edge_router_with_key(
        fwd,
        "edge-gem".into(),
        Some(SecretString::new(client_key.clone())),
    );
    let edge_req = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-4-neon:generateContent")
        .header("content-type", "application/json")
        .header("x-goog-api-key", "local-placeholder-key")
        .body(Body::from(json!({"contents": []}).to_string()))
        .unwrap();
    let r2 = call(&edge_app, edge_req).await;
    assert_eq!(r2.status, StatusCode::OK, "{}", r2.text());

    // 3. Loopback Transparent Pass-Through Mode with caller's own x-goog-api-key.
    let pt_req = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-4-neon:generateContent")
        .header("content-type", "application/json")
        .header("x-goog-api-key", "AIza-caller-direct")
        .body(Body::from(json!({"contents": []}).to_string()))
        .unwrap();
    let r3 = call(&hub_router, pt_req).await;
    assert_eq!(r3.status, StatusCode::OK, "{}", r3.text());

    // Passing a switchgear client key in x-goog-api-key must fail closed (401).
    let bad_pt = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-4-neon:generateContent")
        .header("content-type", "application/json")
        .header("x-goog-api-key", &client_key)
        .body(Body::from(json!({"contents": []}).to_string()))
        .unwrap();
    let r4 = call(&hub_router, bad_pt).await;
    assert_eq!(r4.status, StatusCode::UNAUTHORIZED);

    {
        let recorded = hits.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[0].goog_key.as_deref(),
            Some("AIza-managed-pool-key")
        );
        assert!(recorded[0].auth.is_none());
        assert_eq!(
            recorded[1].goog_key.as_deref(),
            Some("AIza-managed-pool-key")
        );
        assert!(recorded[1].auth.is_none());
        assert_eq!(recorded[2].goog_key.as_deref(), Some("AIza-caller-direct"));
        assert!(recorded[2].auth.is_none());
    }

    // Telemetry captured usageMetadata cached tokens across all 3 requests.
    let tel = call(&hub_router, get("/api/v1/telemetry", Some(&mgmt)))
        .await
        .json();
    assert_eq!(tel["totals"]["requests_total"], 3);
    // Per request: input = 600 - 450 = 150, cached = 450, output = 80
    assert_eq!(tel["totals"]["input_tokens"], 450);
    assert_eq!(tel["totals"]["cache_read_input_tokens"], 1350);
    assert_eq!(tel["totals"]["output_tokens"], 240);
    assert!(
        tel["totals"]["estimated_cache_savings_usd"]
            .as_f64()
            .unwrap()
            > 0.0
    );

    hub_server.stop().await;
}

#[tokio::test]
async fn typesafe_jev_rewrites_prefix_preserves_query_and_forwards_bearer() {
    let hits = Arc::new(Mutex::new(Vec::<RecordedHit>::new()));
    let h = hits.clone();

    let jev_upstream = spawn_recording_server(Router::new().route(
        "/v1/system-one",
        post(move |uri: Uri, headers: HeaderMap, _body: Bytes| {
            let h = h.clone();
            async move {
                h.lock().unwrap().push(RecordedHit {
                    uri: uri.to_string(),
                    auth: headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                    goog_key: None,
                    api_key: headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"ok": true, "model": "jev-latest"}).to_string(),
                    ))
                    .unwrap()
            }
        }),
    ))
    .await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-jev").unwrap());
    add_key_account(
        &store,
        "jev-main",
        ProviderKind::Typesafe,
        "jv_live_managed_123",
        None,
    );
    let client_key = store
        .mint_client_key("sdk")
        .unwrap()
        .expose_secret()
        .to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-jev".into();
    config.providers = ProvidersConfig {
        typesafe: UpstreamProviderConfig {
            base_url: Some(jev_upstream.url.clone()),
        },
        ..Default::default()
    };
    let providers = Arc::new(ProviderRegistry::from_config(&config.providers).unwrap());
    let state = Arc::new(HubState::new(config, store, providers, None).unwrap());
    let app = build_hub_router(state);

    let resp = call(
        &app,
        send_json(
            "POST",
            "/v1/typesafe/v1/system-one?stream=false&trace=1",
            Some(&client_key),
            json!({"prompt": "analyze"}),
        ),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.json()["ok"], true);

    let recorded = hits.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].uri, "/v1/system-one?stream=false&trace=1");
    assert_eq!(
        recorded[0].auth.as_deref(),
        Some("Bearer jv_live_managed_123")
    );
    assert!(recorded[0].api_key.is_none());
}

#[tokio::test]
async fn api_key_endpoint_validates_and_surfaces_base_url() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-url").unwrap());
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-url".into();
    let providers = Arc::new(ProviderRegistry::default_registry());
    let state = Arc::new(HubState::new(config, store, providers, None).unwrap());
    let app = build_hub_router(state);

    // Invalid base_url rejected with 400 (and never echoes api_key).
    for bad in [
        "ftp://ollama.local:11434",
        "not-a-url",
        "https://user:pass@example.test",
        "http://127.0.0.1:8000/v1?secret=1",
    ] {
        let res = call(
            &app,
            send_json(
                "POST",
                "/api/v1/accounts/api-key",
                Some(&mgmt),
                json!({
                    "provider": "openai-compat",
                    "label": "Bad URL",
                    "api_key": "sk-never-echo",
                    "base_url": bad,
                }),
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
        assert!(!res.text().contains("sk-never-echo"));
    }

    // Valid base_url trims whitespace & trailing slash, persists, and surfaces in GET /api/v1/accounts.
    let created = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            Some(&mgmt),
            json!({
                "provider": "custom",
                "label": "Local Ollama",
                "api_key": "ollama-secret-key",
                "base_url": "  http://127.0.0.1:11434/v1/  ",
            }),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert!(!created.text().contains("ollama-secret-key"));
    let body = created.json();
    assert_eq!(body["config"]["provider"], "openai-compat");
    assert_eq!(body["config"]["base_url"], "http://127.0.0.1:11434/v1");

    let listed = call(&app, get("/api/v1/accounts", Some(&mgmt))).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(!listed.text().contains("ollama-secret-key"));
    let accounts = listed.json()["accounts"].as_array().unwrap().clone();
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        accounts[0]["config"]["base_url"],
        "http://127.0.0.1:11434/v1"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn external_sensors_poll_refresh_background_and_standby_guard() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();

    // Create a tiny deterministic mock `agy` CLI script returning canned JSON.
    let mock_bin = dir.path().join("mock-agy.sh");
    let script = r#"#!/bin/sh
cat <<'EOF'
{"status":"SUCCESS","buckets":[{"name":"Gemini 4 Neon","remaining_pct":84.5,"reset_in":"3h 15m"},{"name":"Claude","remaining_pct":62.0,"reset_in":"1h 30m"}]}
EOF
"#;
    std::fs::write(&mock_bin, script).unwrap();
    let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_bin, perms).unwrap();

    // 1. Disabled sensor returns empty array.
    let store_disabled =
        Arc::new(FileStore::open_or_init(dir.path().join("s-off"), "hub-off").unwrap());
    let mgmt_off = store_disabled
        .key_ring()
        .management_key
        .expose_secret()
        .to_string();
    let cfg_off = SwitchgearConfig::default();
    let state_off = Arc::new(
        HubState::new(
            cfg_off,
            store_disabled,
            Arc::new(ProviderRegistry::default_registry()),
            None,
        )
        .unwrap(),
    );
    let app_off = build_hub_router(state_off);
    let r_off = call(&app_off, get("/api/v1/sensors", Some(&mgmt_off))).await;
    assert_eq!(r_off.status, StatusCode::OK);
    assert_eq!(r_off.json()["sensors"], json!([]));

    // 2. Enabled sensor refreshes via POST /api/v1/sensors/refresh and caches for GET /api/v1/sensors.
    let store = Arc::new(FileStore::open_or_init(dir.path().join("s-on"), "hub-on").unwrap());
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut cfg = SwitchgearConfig::default();
    cfg.cluster.node_id = "hub-on".into();
    cfg.sensors.antigravity = AntigravitySensorConfig {
        enabled: true,
        binary: Some(mock_bin.display().to_string()),
        label: "Antigravity".into(),
        interval_secs: 300,
        timeout_secs: 10,
    };
    let state = Arc::new(
        HubState::new(
            cfg.clone(),
            store.clone(),
            Arc::new(ProviderRegistry::default_registry()),
            None,
        )
        .unwrap(),
    );
    let app = build_hub_router(state.clone());

    // Management auth required.
    assert_eq!(
        call(&app, get("/api/v1/sensors", None)).await.status,
        StatusCode::UNAUTHORIZED
    );

    let refreshed = call(
        &app,
        send_json("POST", "/api/v1/sensors/refresh", Some(&mgmt), json!({})),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    let sensors = refreshed.json()["sensors"].as_array().unwrap().clone();
    assert_eq!(sensors.len(), 1);
    assert_eq!(sensors[0]["id"], "antigravity");
    assert_eq!(sensors[0]["label"], "Antigravity");
    assert_eq!(sensors[0]["status"], "ok");
    assert_eq!(sensors[0]["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(sensors[0]["buckets"][0]["name"], "Gemini 4 Neon");
    assert_eq!(sensors[0]["buckets"][0]["remaining_pct"], 84.5);

    // Subsequent GET returns the cached reading.
    let cached = call(&app, get("/api/v1/sensors", Some(&mgmt))).await;
    assert_eq!(cached.status, StatusCode::OK);
    assert_eq!(cached.json()["sensors"][0]["buckets"][1]["name"], "Claude");

    // 3. Background task populates sensors automatically on startup.
    let bg_state = Arc::new(
        HubState::new(
            cfg,
            store,
            Arc::new(ProviderRegistry::default_registry()),
            None,
        )
        .unwrap(),
    );
    let mut bg = spawn_hub_background_tasks(bg_state.clone());
    wait_for(5, "background sensor poll", || {
        !bg_state.sensors.lock().unwrap().is_empty()
    })
    .await;
    bg.abort();
    assert_eq!(
        bg_state.sensors.lock().unwrap()[0].buckets[0].name,
        "Gemini 4 Neon"
    );

    // 4. Standby hub refuses POST /api/v1/sensors/refresh with 409 Conflict.
    let sb_store = Arc::new(FileStore::open_or_init(dir.path().join("s-sb"), "hub-sb").unwrap());
    let psk = VaultCrypto::generate_psk();
    sb_store.set_cluster_psk(Some(psk.clone())).unwrap();
    let sb_mgmt = sb_store
        .key_ring()
        .management_key
        .expose_secret()
        .to_string();
    let cluster = ClusterConfig {
        node_id: "hub-sb".into(),
        role: ClusterRole::Standby,
        advertise_url: Some("http://hub-sb.test:8317".into()),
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
            sb_store.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let mut sb_cfg = SwitchgearConfig::default();
    sb_cfg.cluster = cluster;
    let sb_state = Arc::new(
        HubState::new(
            sb_cfg,
            sb_store,
            Arc::new(ProviderRegistry::default_registry()),
            Some(coordinator),
        )
        .unwrap(),
    );
    let sb_app = build_hub_router(sb_state);
    let sb_res = call(
        &sb_app,
        send_json("POST", "/api/v1/sensors/refresh", Some(&sb_mgmt), json!({})),
    )
    .await;
    assert_eq!(sb_res.status, StatusCode::CONFLICT, "{}", sb_res.text());
}
