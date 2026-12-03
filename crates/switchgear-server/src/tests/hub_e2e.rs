//! Hub end to end: OAuth refresh, 429 pre-stream failover, SSE pass-through, quota capture,
//! compat shim and route explain all agree afterwards.

use super::*;
use crate::{NODE_HEADER, build_hub_router};
use switchgear_compat::auth_index;
use switchgear_core::{AccountCredentials, OAuthTokens, SecretString};

#[tokio::test]
async fn hub_fails_over_on_429_streams_sse_and_reports_quota_everywhere() {
    let (upstream, log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-test").unwrap());

    // acct-a: small plan whose weekly window resets soon with quota left (drain it first);
    // its OAuth access token expires in a minute, so the hub refreshes it before use.
    store.upsert_account(account("acct-a", 6.5)).unwrap();
    store.upsert_account(account("acct-b", 20.0)).unwrap();
    let a = AccountId::new("acct-a");
    let b = AccountId::new("acct-b");
    store
        .update_credentials(
            &a,
            AccountCredentials::OAuth(OAuthTokens {
                access_token: SecretString::new("tok-a-old"),
                refresh_token: Some(SecretString::new("ref-a-1")),
                expires_at: Some(Utc::now() + Duration::seconds(60)),
                scopes: vec!["user:inference".into()],
                token_type: "Bearer".into(),
                last_refresh: None,
                chatgpt_account_id: None,
            }),
        )
        .unwrap();
    store
        .update_credentials(&b, AccountCredentials::ApiKey(SecretString::new("key-b")))
        .unwrap();
    store
        .update_quota(&a, weekly(0.30, Utc::now() + Duration::hours(6)))
        .unwrap();
    store
        .update_quota(&b, weekly(0.10, Utc::now() + Duration::days(6)))
        .unwrap();
    let client_key = store.mint_client_key("laptop").unwrap();
    let client_key = client_key.expose_secret().to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-test".into();
    config.compat.cliproxy = true;
    let state = hub(config, store.clone(), &upstream.url, None);
    let app = build_hub_router(state.clone());

    let explain_uri = "/api/v1/route/explain?provider=anthropic&model=claude-opus-5-5";
    let before = call(&app, get(explain_uri, Some(&mgmt))).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    assert_eq!(before.json()["selected"], "acct-a", "{}", before.text());

    // The request: acct-a (refreshed) answers 429 before any bytes; acct-b streams.
    let reply = call(
        &app,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert!(
        reply
            .header("content-type")
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(
        reply.text(),
        SSE_BODY,
        "SSE must pass through byte for byte"
    );
    assert_eq!(reply.header(NODE_HEADER), Some("hub-test"));

    // Upstream saw the refreshed acct-a token, then acct-b; never the stale token.
    assert_eq!(
        *log.messages.lock().unwrap(),
        vec!["tok-a-new".to_string(), "key-b".to_string()]
    );
    assert_eq!(*log.refreshes.lock().unwrap(), vec!["ref-a-1".to_string()]);
    match store.get_credentials(&a).unwrap() {
        AccountCredentials::OAuth(t) => {
            assert_eq!(t.access_token.expose_secret(), "tok-a-new");
            assert_eq!(t.refresh_token.as_ref().unwrap().expose_secret(), "ref-a-2");
        }
        other => panic!("unexpected credentials {}", other.kind_str()),
    }

    // Store: acct-a in cooldown with the 429's quota; acct-b healthy with fresh quota.
    let rec_a = store.get_account(&a).unwrap();
    let until = rec_a.health.cooldown_until.expect("acct-a cooldown");
    assert!(
        until > Utc::now() + Duration::minutes(25),
        "Retry-After honoured"
    );
    assert_eq!(rec_a.health.total_failed, 1);
    assert_eq!(
        rec_a.quota.session_5h.as_ref().unwrap().status,
        WindowStatus::Rejected
    );
    let rec_b = store.get_account(&b).unwrap();
    assert_eq!(rec_b.health.total_success, 1);
    assert!((rec_b.quota.session_5h.as_ref().unwrap().utilization - 0.2).abs() < 1e-9);

    // CLIProxy shim reflects the update.
    let files = call(&app, get("/v0/management/auth-files", Some(&mgmt))).await;
    assert_eq!(files.status, StatusCode::OK);
    let files = files.json();
    let file = |id: &str| {
        files["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .cloned()
            .unwrap()
    };
    let fa = file("acct-a");
    assert_eq!(fa["status"], "cooldown");
    assert_eq!(fa["unavailable"], true);
    assert_eq!(fa["cooldowns"].as_array().unwrap().len(), 1);
    assert_eq!(
        fa["quota"]["signals"]["Anthropic-Ratelimit-Unified-5h-Status"],
        "rejected"
    );
    let fb = file("acct-b");
    assert_eq!(fb["status"], "active");
    assert_eq!(
        fb["quota"]["signals"]["Anthropic-Ratelimit-Unified-5h-Utilization"],
        "0.2"
    );

    let usage = call(
        &app,
        send_json(
            "POST",
            "/v0/management/api-call",
            Some(&mgmt),
            json!({
                "auth_index": auth_index("acct-a"),
                "method": "GET",
                "url": "https://api.anthropic.com/api/oauth/usage",
            }),
        ),
    )
    .await;
    assert_eq!(usage.status, StatusCode::OK, "{}", usage.text());
    let usage_body: Value = serde_json::from_str(usage.json()["body"].as_str().unwrap()).unwrap();
    assert_eq!(usage_body["five_hour"]["utilization"], 100.0);
    assert_eq!(usage_body["seven_day"]["utilization"], 41.0);

    // Route explain: acct-a is in cooldown, acct-b is next.
    let after = call(&app, get(explain_uri, Some(&mgmt))).await.json();
    assert_eq!(after["selected"], "acct-b");
    let cand_a = after["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["account_id"] == "acct-a")
        .unwrap()
        .clone();
    assert_eq!(cand_a["eligible"], false);
    assert_eq!(cand_a["excluded_reason"], "in_cooldown");

    // Native API views agree, and the event feed shows both routing decisions.
    let status = call(&app, get("/api/v1/status", Some(&mgmt))).await.json();
    assert_eq!(status["role"], "standalone");
    assert_eq!(status["accounts_total"], 2);
    assert_eq!(status["accounts_active"], 1);
    assert_eq!(status["policy"], "drain-expiring");
    assert_eq!(status["affinity_count"], 1);
    let events = call(&app, get("/api/v1/events", Some(&mgmt))).await.json();
    let selected: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["selected"].as_str().unwrap())
        .collect();
    assert_eq!(selected, vec!["acct-a", "acct-b"]);

    // No response anywhere carries a credential or key.
    let accounts = call(&app, get("/api/v1/accounts", Some(&mgmt))).await;
    let keys = call(&app, get("/api/v1/keys", Some(&mgmt))).await;
    assert_eq!(keys.json()["keys"], json!(["laptop"]));
    let health = call(&app, get("/healthz", None)).await;
    for body in [
        accounts.text(),
        keys.text(),
        health.text(),
        serde_json::to_string(&files).unwrap(),
        serde_json::to_string(&status).unwrap(),
        serde_json::to_string(&after).unwrap(),
    ] {
        for secret in [
            "tok-a",
            "ref-a",
            "key-b",
            client_key.as_str(),
            mgmt.as_str(),
        ] {
            assert!(!body.contains(secret), "leaked {secret} in {body}");
        }
    }
}

#[tokio::test]
async fn management_api_controls_routing_live() {
    let (upstream, _log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-ops").unwrap());
    store.upsert_account(account("acct-a", 6.5)).unwrap();
    store.upsert_account(account("acct-b", 20.0)).unwrap();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-ops".into();
    let app = build_hub_router(hub(config, store.clone(), &upstream.url, None));

    let r = call(
        &app,
        send_json(
            "PUT",
            "/api/v1/route/policy",
            Some(&mgmt),
            json!({"policy": "fill-first"}),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let bad = call(
        &app,
        send_json(
            "PUT",
            "/api/v1/route/policy",
            Some(&mgmt),
            json!({"policy": "yolo"}),
        ),
    )
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.json()["error"], "bad_request");

    let pin = call(
        &app,
        send_json(
            "POST",
            "/api/v1/route/override",
            Some(&mgmt),
            json!({"account_id": "acct-b", "kind": "pin", "duration_secs": 3600}),
        ),
    )
    .await;
    assert_eq!(pin.status, StatusCode::OK, "{}", pin.text());
    let missing = call(
        &app,
        send_json(
            "POST",
            "/api/v1/route/override",
            Some(&mgmt),
            json!({"account_id": "nope", "kind": "pause", "duration_secs": 60}),
        ),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let explain = call(
        &app,
        get("/api/v1/route/explain?model=claude-sonnet-5-5", Some(&mgmt)),
    )
    .await
    .json();
    assert_eq!(explain["policy"], "fill-first");
    assert_eq!(explain["selected"], "acct-b");

    let accounts = call(&app, get("/api/v1/accounts", Some(&mgmt)))
        .await
        .json();
    let b = accounts["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["config"]["id"] == "acct-b")
        .unwrap()
        .clone();
    assert_eq!(b["override"]["kind"], "pin");
    let status = call(&app, get("/api/v1/status", Some(&mgmt))).await.json();
    assert_eq!(status["overrides"].as_array().unwrap().len(), 1);
    assert_eq!(status["overage_guard_pct"], 98.0);

    let cleared = call(
        &app,
        send_json(
            "DELETE",
            "/api/v1/route/override/acct-b",
            Some(&mgmt),
            json!({}),
        ),
    )
    .await;
    assert_eq!(cleared.json()["cleared"], true);

    let toggled = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/acct-a/toggle",
            Some(&mgmt),
            json!({"enabled": false}),
        ),
    )
    .await;
    assert_eq!(toggled.status, StatusCode::OK);
    assert!(
        !store
            .get_account(&AccountId::new("acct-a"))
            .unwrap()
            .config
            .enabled
    );

    // Standalone hub: peers lists only itself; failback is a clean 409.
    let peers = call(&app, get("/api/v1/cluster/peers", Some(&mgmt)))
        .await
        .json();
    assert_eq!(peers["local"]["id"], "hub-ops");
    assert_eq!(peers["peers"], json!([]));
    let fb = call(
        &app,
        send_json("POST", "/api/v1/cluster/failback", Some(&mgmt), json!({})),
    )
    .await;
    assert_eq!(fb.status, StatusCode::CONFLICT);

    // Keys: mint returns the value once; list shows names only; revoke removes it.
    let minted = call(
        &app,
        send_json("POST", "/api/v1/keys", Some(&mgmt), json!({"name": "ci"})),
    )
    .await;
    assert_eq!(minted.status, StatusCode::CREATED);
    let value = minted.json()["key"].as_str().unwrap().to_string();
    assert!(store.verify_client_key(&value).is_some());
    let list = call(&app, get("/api/v1/keys", Some(&mgmt))).await;
    assert_eq!(list.json()["keys"], json!(["ci"]));
    assert!(!list.text().contains(&value));
    let revoked = call(
        &app,
        send_json("DELETE", "/api/v1/keys/ci", Some(&mgmt), json!({})),
    )
    .await;
    assert_eq!(revoked.json()["revoked"], true);
    assert!(store.verify_client_key(&value).is_none());

    // API-key account creation stores the key only in the vault.
    let created = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts",
            Some(&mgmt),
            json!({"label": "Acct C", "capacity": 5.0, "api_key": "sk-test-c"}),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert!(!created.text().contains("sk-test-c"));
    assert_eq!(created.json()["config"]["id"], "acct-c");
    assert!(store.get_credentials(&AccountId::new("acct-c")).is_some());

    // The PSK endpoint creates a key but never returns it.
    let psk = call(
        &app,
        send_json("POST", "/api/v1/cluster/psk", Some(&mgmt), json!({})),
    )
    .await;
    assert_eq!(psk.json()["created"], true);
    let value = store.key_ring().cluster_psk.unwrap();
    assert!(!psk.text().contains(value.expose_secret()));
}

#[tokio::test]
async fn exhausted_pool_returns_503_without_leaking() {
    let (upstream, log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-dry").unwrap());
    store.upsert_account(account("acct-x", 1.0)).unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-x"),
            AccountCredentials::ApiKey(SecretString::new("unknown-key")),
        )
        .unwrap();
    let key = store
        .mint_client_key("t")
        .unwrap()
        .expose_secret()
        .to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-dry".into();
    let app = build_hub_router(hub(config, store.clone(), &upstream.url, None));

    // Upstream answers 401 for this key: retryable, the only account, then 503.
    let reply = call(
        &app,
        send_json("POST", "/v1/messages", Some(&key), messages_body()),
    )
    .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.json()["error"], "no_account_available");
    assert!(!reply.text().contains("unknown-key"));
    assert_eq!(log.messages.lock().unwrap().len(), 1);
    // The auth failure put the account in cooldown, so the next request does not retry it.
    let again = call(
        &app,
        send_json("POST", "/v1/messages", Some(&key), messages_body()),
    )
    .await;
    assert_eq!(again.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(log.messages.lock().unwrap().len(), 1);
}
