//! Wave 2B end-to-end tests: wake-time reserve floors, per-key circuit breakers,
//! PATCH /api/v1/keys/{name} + Standby replication, and POST /api/v1/recommend oracle.

use super::*;
use crate::{build_hub_router, spawn_hub_background_tasks};
use chrono::Timelike;
use switchgear_core::{
    ClusterConfig, ClusterRole, ExternalSensorReading, PeerConfig, ReserveConfig, SensorBucket,
    SensorStatus,
};
use switchgear_scheduler::next_wake_at;
use switchgear_store::VaultCrypto;

#[derive(Default)]
struct Wave2Mock {
    seen: Mutex<Vec<String>>,
}

async fn wave2_messages(State(mock): State<Arc<Wave2Mock>>, headers: HeaderMap) -> Response {
    let cred = credential_of(&headers);
    mock.seen.lock().unwrap().push(cred);
    let chunks: Vec<Result<Bytes, std::io::Error>> = SSE_BODY
        .split_inclusive("\n\n")
        .map(|c| Ok(Bytes::from(c.to_string())))
        .collect();
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

fn cluster_cfg(
    node: &str,
    role: ClusterRole,
    url: &str,
    priority: u32,
    peer: (&str, &str, u32),
) -> ClusterConfig {
    ClusterConfig {
        node_id: node.into(),
        role,
        advertise_url: Some(url.into()),
        priority,
        heartbeat_interval_ms: 100,
        failover_timeout_ms: 1000,
        peers: vec![PeerConfig {
            id: peer.0.into(),
            url: peer.1.into(),
            priority: peer.2,
        }],
    }
}

#[tokio::test]
async fn background_key_obeys_wake_reserve_and_hourly_request_cap() {
    let mock = Arc::new(Wave2Mock::default());
    let upstream = Server::start(
        Router::new()
            .route("/v1/messages", post(wave2_messages))
            .with_state(mock.clone()),
    )
    .await;

    let now = Utc::now();
    // Pick a wake hour 4 hours ahead in UTC so `wake` is always 3h..4h from `now`,
    // making `wake - 1h` safely in the future and strictly before wake time.
    let wake_hour = ((now.hour() as u8) + 4) % 24;
    let reserve = ReserveConfig {
        enabled: true,
        timezone: "UTC".into(),
        active_start_hour: wake_hour,
        active_end_hour: (wake_hour + 14) % 24,
        wake_reserve_floor: 0.25,
        session_reserve_floor: 0.20,
    };
    let wake = next_wake_at(now, &reserve);

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-w2").unwrap());
    store
        .upsert_account(account("acct-after-wake", 20.0))
        .unwrap();
    store
        .upsert_account(account("acct-before-wake", 1.0))
        .unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-after-wake"),
            AccountCredentials::ApiKey(SecretString::new("key-after")),
        )
        .unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-before-wake"),
            AccountCredentials::ApiKey(SecretString::new("key-before")),
        )
        .unwrap();
    // Both are at 15% remaining (below the 25% wake reserve floor):
    // - acct-after-wake resets AFTER wake -> protected from background traffic
    // - acct-before-wake resets BEFORE wake -> allowed for background traffic
    store
        .update_quota(
            &AccountId::new("acct-after-wake"),
            weekly(0.85, wake + Duration::hours(12)),
        )
        .unwrap();
    store
        .update_quota(
            &AccountId::new("acct-before-wake"),
            weekly(0.85, wake - Duration::hours(1)),
        )
        .unwrap();

    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-w2".into();
    config.routing.reserve = reserve;
    let state = hub(config, store.clone(), &upstream.url, None);
    let app = build_hub_router(state.clone());

    // Mint a background key with max_requests_per_hour = 2.
    let minted = call(
        &app,
        send_json(
            "POST",
            "/api/v1/keys",
            Some(&mgmt),
            json!({
                "name": "nightly",
                "background": true,
                "max_requests_per_hour": 2,
            }),
        ),
    )
    .await;
    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
    let bg_key = minted.json()["key"].as_str().unwrap().to_string();

    // POST /api/v1/route/explain with client_key="nightly" reflects wake_reserve_protected.
    let explain_bg = call(
        &app,
        send_json(
            "POST",
            "/api/v1/route/explain",
            Some(&mgmt),
            json!({ "model": "claude-opus-5-5", "client_key": "nightly" }),
        ),
    )
    .await;
    assert_eq!(explain_bg.status, StatusCode::OK, "{}", explain_bg.text());
    let ex_json = explain_bg.json();
    assert_eq!(ex_json["selected"], "acct-before-wake", "{ex_json}");
    let protected = ex_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["account_id"] == "acct-after-wake")
        .unwrap();
    assert_eq!(protected["eligible"], false);
    assert_eq!(protected["excluded_reason"], "wake_reserve_protected");

    // Interactive explain (background = false) keeps acct-after-wake eligible.
    let explain_interactive = call(
        &app,
        send_json(
            "POST",
            "/api/v1/route/explain",
            Some(&mgmt),
            json!({ "model": "claude-opus-5-5" }),
        ),
    )
    .await;
    assert_eq!(explain_interactive.status, StatusCode::OK);
    let after_interactive = explain_interactive.json()["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["account_id"] == "acct-after-wake")
        .cloned()
        .unwrap();
    assert_eq!(after_interactive["eligible"], true);

    // First 2 proxy requests succeed and route exclusively to acct-before-wake.
    for _ in 0..2 {
        let resp = call(
            &app,
            send_json("POST", "/v1/messages", Some(&bg_key), messages_body()),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        assert_eq!(resp.text(), SSE_BODY);
    }
    assert_eq!(
        *mock.seen.lock().unwrap(),
        vec!["key-before".to_string(), "key-before".to_string()],
        "background key must never touch wake-reserve-protected account"
    );

    // GET /api/v1/keys reports live 1h counters and tripped state.
    let listed = call(&app, get("/api/v1/keys", Some(&mgmt))).await.json();
    let entry = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "nightly")
        .unwrap();
    assert_eq!(entry["paused"], false);
    assert_eq!(entry["background"], true);
    assert_eq!(entry["max_requests_per_hour"], 2);
    assert_eq!(entry["requests_1h"], 2);
    assert!(
        entry["tokens_1h"].as_u64().unwrap() > 0,
        "SSE stream tokens must be recorded into breaker: {entry}"
    );
    assert!(entry["tripped"].as_str().is_some(), "{entry}");

    // 3rd request hits 429 client_key_rate_limited with Retry-After header.
    let limited = call(
        &app,
        send_json("POST", "/v1/messages", Some(&bg_key), messages_body()),
    )
    .await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["error"], "client_key_rate_limited");
    let retry_after: u64 = limited
        .header("retry-after")
        .expect("Retry-After header must be present")
        .parse()
        .unwrap();
    assert!(retry_after >= 1);

    // Clearing max_requests_per_hour via PATCH with explicit null restores access.
    let cleared = call(
        &app,
        send_json(
            "PATCH",
            "/api/v1/keys/nightly",
            Some(&mgmt),
            json!({ "max_requests_per_hour": null }),
        ),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text());
    assert_eq!(cleared.json()["max_requests_per_hour"], Value::Null);
    assert_eq!(cleared.json()["tripped"], Value::Null);
    let ok_again = call(
        &app,
        send_json("POST", "/v1/messages", Some(&bg_key), messages_body()),
    )
    .await;
    assert_eq!(ok_again.status, StatusCode::OK, "{}", ok_again.text());

    upstream.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pause_breaker_replicates_to_standby_and_standby_rejects_patch() {
    let (upstream, _log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();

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
    let bot_key = store1
        .mint_client_key("bot")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt1 = store1.key_ring().management_key.expose_secret().to_string();
    let mgmt2 = store2.key_ring().management_key.expose_secret().to_string();

    let c1 = cluster_cfg("hub1", ClusterRole::Primary, &url1, 1, ("hub2", &url2, 10));
    let c2 = cluster_cfg("hub2", ClusterRole::Standby, &url2, 10, ("hub1", &url1, 1));
    let coord1 = Arc::new(
        ClusterCoordinator::new(
            c1.clone(),
            store1.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let coord2 = Arc::new(
        ClusterCoordinator::new(
            c2.clone(),
            store2.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );

    let mut cfg1 = SwitchgearConfig::default();
    cfg1.cluster = c1;
    let mut cfg2 = SwitchgearConfig::default();
    cfg2.cluster = c2;

    let state1 = hub(cfg1, store1.clone(), &upstream.url, Some(coord1));
    let state2 = hub(cfg2, store2.clone(), &upstream.url, Some(coord2));
    let app1 = build_hub_router(state1.clone());
    let app2 = build_hub_router(state2.clone());

    let server1 = Server::start_on(l1, app1.clone());
    let server2 = Server::start_on(l2, app2.clone());
    let tasks1 = spawn_hub_background_tasks(state1.clone());
    let tasks2 = spawn_hub_background_tasks(state2.clone());

    wait_for(10, "initial replication to standby", || {
        store2.verify_client_key(&bot_key).is_some()
    })
    .await;

    // Pause the key on Primary.
    let paused = call(
        &app1,
        send_json(
            "PATCH",
            "/api/v1/keys/bot",
            Some(&mgmt1),
            json!({ "paused": true }),
        ),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    assert_eq!(paused.json()["paused"], true);
    assert!(!paused.text().contains(&bot_key));

    // Primary immediately rejects the paused key with 429 client_key_paused.
    let blocked = call(
        &app1,
        send_json("POST", "/v1/messages", Some(&bot_key), messages_body()),
    )
    .await;
    assert_eq!(
        blocked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        blocked.text()
    );
    assert_eq!(blocked.json()["error"], "client_key_paused");

    // Pause state replicates to Standby and Standby enforces it locally.
    wait_for(10, "paused state replication to standby", || {
        store2
            .client_key_scope("bot")
            .is_some_and(|scope| scope.paused)
    })
    .await;
    let standby_blocked = call(
        &app2,
        send_json("POST", "/v1/messages", Some(&bot_key), messages_body()),
    )
    .await;
    assert_eq!(standby_blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(standby_blocked.json()["error"], "client_key_paused");

    // Standby rejects PATCH /api/v1/keys/{name} with 409 Conflict.
    let standby_patch = call(
        &app2,
        send_json(
            "PATCH",
            "/api/v1/keys/bot",
            Some(&mgmt2),
            json!({ "paused": false }),
        ),
    )
    .await;
    assert_eq!(
        standby_patch.status,
        StatusCode::CONFLICT,
        "{}",
        standby_patch.text()
    );

    // Unpause on Primary restores access.
    let unpaused = call(
        &app1,
        send_json(
            "PATCH",
            "/api/v1/keys/bot",
            Some(&mgmt1),
            json!({ "paused": false }),
        ),
    )
    .await;
    assert_eq!(unpaused.status, StatusCode::OK, "{}", unpaused.text());
    assert_eq!(unpaused.json()["paused"], false);

    let restored = call(
        &app1,
        send_json("POST", "/v1/messages", Some(&bot_key), messages_body()),
    )
    .await;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.text());

    drop(tasks1);
    drop(tasks2);
    server1.stop().await;
    server2.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn recommend_enforces_strict_role_matrix_diversity_sensors_and_key_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-oracle").unwrap());

    let mut anth_work = account("anth-work", 6.5);
    anth_work.provider = ProviderKind::Anthropic;
    anth_work.tags = vec!["work".into()];
    store.upsert_account(anth_work).unwrap();

    let mut openai_personal = account("openai-personal", 6.5);
    openai_personal.provider = ProviderKind::OpenAi;
    openai_personal.tags = vec!["personal".into()];
    store.upsert_account(openai_personal).unwrap();

    let now = Utc::now();
    store
        .update_quota(
            &AccountId::new("anth-work"),
            weekly(0.15, now + Duration::days(3)),
        )
        .unwrap();
    store
        .update_quota(
            &AccountId::new("openai-personal"),
            weekly(0.25, now + Duration::days(3)),
        )
        .unwrap();

    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-oracle".into();
    let state = hub(config, store.clone(), "http://127.0.0.1:9", None);

    // Seed an antigravity read-only CLI sensor reading.
    {
        let mut sensors = state.sensors.lock().unwrap();
        sensors.push(ExternalSensorReading {
            id: "antigravity".into(),
            label: "Antigravity (agy)".into(),
            status: SensorStatus::Ok,
            observed_at: Some(now),
            overall_remaining_pct: Some(92.0),
            buckets: vec![SensorBucket {
                name: "gemini-4-neon weekly".into(),
                remaining_pct: 92.0,
                reset_at: Some(now + Duration::days(2)),
                reset_hint: None,
            }],
            source: "agy".into(),
            raw_summary: None,
            error: None,
        });
    }

    let app = build_hub_router(state.clone());

    // GET /api/v1/status exposes reserve_enabled and oracle_roles.
    let status = call(&app, get("/api/v1/status", Some(&mgmt))).await.json();
    assert_eq!(status["reserve_enabled"], false);
    assert_eq!(
        status["oracle_roles"],
        json!(["author", "reviewer", "fast"])
    );

    // Unauthenticated recommend -> 401.
    let unauth = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            None,
            json!({ "role": "author" }),
        ),
    )
    .await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // Empty role or unknown client_key -> 400.
    let empty_role = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&mgmt),
            json!({ "role": "   " }),
        ),
    )
    .await;
    assert_eq!(empty_role.status, StatusCode::BAD_REQUEST);
    let bad_client = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&mgmt),
            json!({ "role": "author", "client_key": "missing" }),
        ),
    )
    .await;
    assert_eq!(bad_client.status, StatusCode::BAD_REQUEST);

    // Author role: picks only from author role matrix; antigravity sensor bucket is evaluated.
    let author = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&mgmt),
            json!({ "role": "author" }),
        ),
    )
    .await;
    assert_eq!(author.status, StatusCode::OK, "{}", author.text());
    let author_json = author.json();
    assert_eq!(author_json["role"], "author");
    assert!(author_json["recommended"].is_object(), "{author_json}");
    let author_providers: Vec<&str> = author_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["provider"].as_str().unwrap())
        .collect();
    assert_eq!(author_providers, vec!["anthropic", "openai", "antigravity"]);

    // Reviewer role with exclude_providers: ["anthropic"] enforces cross-provider diversity
    // and includes the antigravity sensor bucket.
    let reviewer = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&mgmt),
            json!({
                "role": "reviewer",
                "exclude_providers": ["anthropic"],
            }),
        ),
    )
    .await;
    assert_eq!(reviewer.status, StatusCode::OK, "{}", reviewer.text());
    let rev_json = reviewer.json();
    assert_eq!(rev_json["role"], "reviewer");
    assert_eq!(rev_json["distinct_provider_from"], "author");
    assert_ne!(rev_json["recommended"]["provider"], "anthropic");
    let anth_cand = rev_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "anthropic")
        .unwrap();
    assert_eq!(anth_cand["eligible"], false);
    let agy_cand = rev_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "antigravity")
        .unwrap();
    assert_eq!(agy_cand["eligible"], true);
    assert_eq!(agy_cand["weekly_remaining_pct"], 92.0);

    // Excluding both anthropic and antigravity selects openai/gpt-6.3-astra on openai-personal.
    let rev_openai = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&mgmt),
            json!({
                "role": "reviewer",
                "exclude_providers": ["anthropic", "antigravity"],
            }),
        ),
    )
    .await;
    assert_eq!(rev_openai.status, StatusCode::OK);
    let rev_openai_json = rev_openai.json();
    assert_eq!(rev_openai_json["recommended"]["provider"], "openai");
    assert_eq!(rev_openai_json["recommended"]["model"], "gpt-6.3-astra");
    assert_eq!(
        rev_openai_json["recommended"]["account_id"],
        "openai-personal"
    );

    // Scoped client key calling /api/v1/recommend directly enforces its scope fail-closed:
    // openai-personal (tag "personal") is out of scope for work-only key.
    let minted = call(
        &app,
        send_json(
            "POST",
            "/api/v1/keys",
            Some(&mgmt),
            json!({ "name": "work-only", "allowed_tags": ["work"] }),
        ),
    )
    .await;
    assert_eq!(minted.status, StatusCode::CREATED);
    let work_key = minted.json()["key"].as_str().unwrap().to_string();

    let scoped_rec = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&work_key),
            json!({
                "role": "reviewer",
                "exclude_providers": ["antigravity"],
            }),
        ),
    )
    .await;
    assert_eq!(scoped_rec.status, StatusCode::OK, "{}", scoped_rec.text());
    let scoped_json = scoped_rec.json();
    assert_eq!(scoped_json["recommended"]["provider"], "anthropic");
    assert_eq!(scoped_json["recommended"]["account_id"], "anth-work");
    let openai_cand = scoped_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "openai")
        .unwrap();
    assert_eq!(openai_cand["eligible"], false);

    // If work-only key also excludes anthropic and antigravity, oracle returns null (no fallback).
    let none_rec = call(
        &app,
        send_json(
            "POST",
            "/api/v1/recommend",
            Some(&work_key),
            json!({
                "role": "reviewer",
                "exclude_providers": ["anthropic", "antigravity"],
            }),
        ),
    )
    .await;
    assert_eq!(none_rec.status, StatusCode::OK);
    assert_eq!(none_rec.json()["recommended"], Value::Null);
}
