//! Two hubs (Primary + Standby) behind an edge: replication (client keys included), Standby →
//! Primary forwarding, Primary loss, promotion, and edge failover with SSE intact.

use super::*;
use crate::{NODE_HEADER, build_edge_router, build_hub_router, spawn_hub_background_tasks};
use switchgear_cluster::EdgeForwarder;
use switchgear_core::{
    AccountCredentials, ClusterConfig, ClusterRole, EdgeConfig, PeerConfig, SecretString,
};
use switchgear_store::VaultCrypto;

fn cluster(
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

fn hub_config(cluster: ClusterConfig) -> SwitchgearConfig {
    let mut config = SwitchgearConfig::default();
    config.cluster = cluster;
    config.edge.connect_timeout_ms = 500;
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_fails_over_to_promoted_standby_with_sse_intact() {
    let (upstream, log) = mock_upstream().await;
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
    let edge_key = store1
        .mint_client_key("edge-laptop")
        .unwrap()
        .expose_secret()
        .to_string();

    let c1 = cluster("hub1", ClusterRole::Primary, &url1, 1, ("hub2", &url2, 10));
    let c2 = cluster("hub2", ClusterRole::Standby, &url2, 10, ("hub1", &url1, 1));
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
    let state1 = hub(
        hub_config(c1),
        store1.clone(),
        &upstream.url,
        Some(coord1.clone()),
    );
    let state2 = hub(
        hub_config(c2),
        store2.clone(),
        &upstream.url,
        Some(coord2.clone()),
    );

    let server1 = Server::start_on(l1, build_hub_router(state1.clone()));
    let server2 = Server::start_on(l2, build_hub_router(state2.clone()));
    let mut tasks1 = spawn_hub_background_tasks(state1.clone());
    let _tasks2 = spawn_hub_background_tasks(state2.clone());

    // hub2 receives the account, its credentials, and the edge's client key.
    wait_for(10, "replication to hub2", || {
        store2.get_credentials(&AccountId::new("acct-b")).is_some()
            && state2.verify_client_key(&edge_key)
    })
    .await;
    assert_eq!(coord2.role(), ClusterRole::Standby);
    assert_eq!(state2.client_key_names(), vec!["edge-laptop".to_string()]);

    let edge = Arc::new(
        EdgeForwarder::new(EdgeConfig {
            hubs: vec![url1.clone(), url2.clone()],
            connect_timeout_ms: 500,
            health_check_interval_ms: 1000,
        })
        .unwrap(),
    );
    let edge_app = build_edge_router(edge.clone(), "edge-test".into());

    let health = call(&edge_app, get("/healthz", None)).await.json();
    assert_eq!(health["role"], "edge");
    assert_eq!(health["node_id"], "edge-test");
    assert_eq!(health["hubs"].as_array().unwrap().len(), 2);

    // 1. Edge → hub1 (Primary).
    let first = call(
        &edge_app,
        send_json("POST", "/v1/messages", Some(&edge_key), messages_body()),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(first.header(NODE_HEADER), Some("hub1"));
    assert_eq!(first.text(), SSE_BODY);

    // 2. A client of the Standby is served by the Primary (affinity and refresh live there).
    let via_standby = call(
        &build_hub_router(state2.clone()),
        send_json("POST", "/v1/messages", Some(&edge_key), messages_body()),
    )
    .await;
    assert_eq!(via_standby.status, StatusCode::OK, "{}", via_standby.text());
    assert_eq!(via_standby.header(NODE_HEADER), Some("hub1"));

    // 3. hub1 goes away; hub2 promotes itself.
    tasks1.abort();
    server1.stop().await;
    wait_for(15, "hub2 promotion", || {
        coord2.role() == ClusterRole::Primary
    })
    .await;
    assert!(store2.cluster_version().generation > store1.cluster_version().generation);

    // 4. The same edge request now lands on hub2, intact.
    let second = call(
        &edge_app,
        send_json("POST", "/v1/messages", Some(&edge_key), messages_body()),
    )
    .await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(second.header(NODE_HEADER), Some("hub2"));
    assert_eq!(second.text(), SSE_BODY);
    assert_eq!(log.messages.lock().unwrap().len(), 3);

    let health2 = call(&build_hub_router(state2.clone()), get("/healthz", None))
        .await
        .json();
    assert_eq!(health2["role"], "primary");
    let edge_health = call(&edge_app, get("/healthz", None)).await.json();
    assert_eq!(edge_health["hubs"][0]["healthy"], false);
    server2.stop().await;
}

/// Mints a client key through `app`'s management API and returns its value.
async fn mint(app: &Router, mgmt: &str, name: &str) -> String {
    let r = call(
        app,
        send_json("POST", "/api/v1/keys", Some(mgmt), json!({ "name": name })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    r.json()["key"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotated_and_revoked_client_keys_stay_dead_after_failover_and_rejoin() {
    let (upstream, _log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();
    let crypto = VaultCrypto::from_psk(&psk).unwrap();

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

    let c1 = cluster("hub1", ClusterRole::Primary, &url1, 1, ("hub2", &url2, 10));
    let c2 = cluster("hub2", ClusterRole::Standby, &url2, 10, ("hub1", &url1, 1));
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
    let state1 = hub(
        hub_config(c1.clone()),
        store1.clone(),
        &upstream.url,
        Some(coord1.clone()),
    );
    let state2 = hub(
        hub_config(c2),
        store2.clone(),
        &upstream.url,
        Some(coord2.clone()),
    );
    let app1 = build_hub_router(state1.clone());
    let app2 = build_hub_router(state2.clone());
    let server1 = Server::start_on(l1, app1.clone());
    let server2 = Server::start_on(l2, app2.clone());
    let mut tasks1 = spawn_hub_background_tasks(state1.clone());
    let _tasks2 = spawn_hub_background_tasks(state2.clone());

    // 1. Keys minted on the Primary replicate to the Standby inside the snapshot.
    let laptop_v1 = mint(&app1, &mgmt1, "laptop").await;
    let ci = mint(&app1, &mgmt1, "ci").await;
    wait_for(10, "client keys on hub2", || {
        state2.verify_client_key(&laptop_v1) && state2.verify_client_key(&ci)
    })
    .await;
    // The Standby refuses to mint its own.
    let refused = call(
        &app2,
        send_json("POST", "/api/v1/keys", Some(&mgmt2), json!({"name": "x"})),
    )
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text());

    // 2. The Primary dies; hub2 promotes, rotates laptop and revokes ci.
    tasks1.abort();
    server1.stop().await;
    wait_for(15, "hub2 promotion", || {
        coord2.role() == ClusterRole::Primary
    })
    .await;
    let laptop_v2 = mint(&app2, &mgmt2, "laptop").await;
    assert_ne!(laptop_v2, laptop_v1);
    let revoked = call(
        &app2,
        send_json("DELETE", "/api/v1/keys/ci", Some(&mgmt2), json!({})),
    )
    .await;
    assert_eq!(revoked.json()["revoked"], true);

    // 3. A stale snapshot from the old Primary cannot bring either key back on hub2.
    let stale = store1.export_replication_snapshot(&crypto, "hub1").unwrap();
    let outcome = store2.apply_replication_snapshot(&crypto, &stale).unwrap();
    assert!(outcome.client_keys_updated.is_empty(), "{outcome:?}");
    assert!(outcome.sender_is_behind);
    assert!(!state2.verify_client_key(&laptop_v1));
    assert!(!state2.verify_client_key(&ci));

    // 4. The old Primary restarts with its old config and reconciles with hub2.
    let coord1b = Arc::new(
        ClusterCoordinator::new(
            c1.clone(),
            store1.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let state1b = hub(
        hub_config(c1),
        store1.clone(),
        &upstream.url,
        Some(coord1b.clone()),
    );
    coord1b.reconcile_on_startup().await.unwrap();
    assert_eq!(coord1b.role(), ClusterRole::Standby, "outranked by hub2");
    let app1b = build_hub_router(state1b.clone());

    // 5. Both hubs reject the rotated-away and revoked keys at the proxy, and accept the new one.
    for (name, app) in [("hub1", &app1b), ("hub2", &app2)] {
        for dead in [&laptop_v1, &ci] {
            let r = call(
                app,
                send_json("POST", "/v1/messages", Some(dead), messages_body()),
            )
            .await;
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "{name} accepted a dead key"
            );
        }
        let r = call(
            app,
            send_json("POST", "/v1/messages", Some(&laptop_v2), messages_body()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{name}: {}", r.text());
        assert_eq!(r.header(NODE_HEADER), Some("hub2"), "{name}");
    }
    assert_eq!(state1b.client_key_names(), vec!["laptop".to_string()]);
    assert_eq!(state2.client_key_names(), vec!["laptop".to_string()]);
    assert!(
        store1.client_key_registry()["ci"].key.is_none(),
        "the revocation replicated as a tombstone"
    );
    server2.stop().await;
}

#[tokio::test]
async fn edge_injects_stored_key_only_on_proxy_paths_and_reports_no_hub() {
    let (upstream, _log) = mock_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-solo").unwrap());
    store.upsert_account(account("acct-b", 20.0)).unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-b"),
            AccountCredentials::ApiKey(SecretString::new("key-b")),
        )
        .unwrap();
    let key = store.mint_client_key("edge").unwrap();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-solo".into();
    let server = Server::start(build_hub_router(hub(config, store, &upstream.url, None))).await;

    let forwarder = Arc::new(
        EdgeForwarder::new(EdgeConfig {
            hubs: vec![server.url.clone()],
            connect_timeout_ms: 500,
            health_check_interval_ms: 1000,
        })
        .unwrap(),
    );
    let edge = crate::build_edge_router_with_key(forwarder, "edge-1".into(), Some(key));
    // Local agent sends a placeholder token; the edge substitutes the stored key.
    let r = call(
        &edge,
        send_json("POST", "/v1/messages", Some("placeholder"), messages_body()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Management paths keep the caller's own (here: wrong) key.
    let r = call(&edge, get("/api/v1/status", Some("placeholder"))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Paths outside the forwarded prefixes are not proxied.
    let r = call(&edge, get("/", None)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    server.stop().await;
    let r = call(
        &edge,
        send_json("POST", "/v1/messages", Some("placeholder"), messages_body()),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.json()["error"], "no_hub_available");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mirror_parity_flags_missing_oauth_client_id_and_protocol_error_does_not_cooldown() {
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

    // Add an expired Anthropic OAuth account on hub1.
    store1.upsert_account(account("oauth-a", 20.0)).unwrap();
    store1
        .update_credentials(
            &AccountId::new("oauth-a"),
            AccountCredentials::OAuth(OAuthTokens {
                access_token: SecretString::new("expired-access"),
                refresh_token: Some(SecretString::new("refresh-tok")),
                expires_at: Some(Utc::now() - Duration::minutes(10)),
                scopes: vec![],
                token_type: "Bearer".into(),
                last_refresh: None,
                chatgpt_account_id: None,
            }),
        )
        .unwrap();
    let client_key = store1
        .mint_client_key("tester")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt1 = store1.key_ring().management_key.expose_secret().to_string();
    let mgmt2 = store2.key_ring().management_key.expose_secret().to_string();

    let c1 = cluster("hub1", ClusterRole::Primary, &url1, 10, ("hub2", &url2, 20));
    let c2 = cluster("hub2", ClusterRole::Standby, &url2, 20, ("hub1", &url1, 10));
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

    // hub1 has providers.anthropic.oauth_client_id set; hub2 intentionally omits it.
    let mut cfg1 = hub_config(c1);
    cfg1.providers.anthropic.oauth_client_id = Some("test-anthropic-cid".into());
    let cfg2 = hub_config(c2);

    let providers1 =
        Arc::new(switchgear_providers::ProviderRegistry::from_config(&cfg1.providers).unwrap());
    let providers2 =
        Arc::new(switchgear_providers::ProviderRegistry::from_config(&cfg2.providers).unwrap());
    let state1 = Arc::new(HubState::new(cfg1, store1.clone(), providers1, Some(coord1)).unwrap());
    let state2 = Arc::new(HubState::new(cfg2, store2.clone(), providers2, Some(coord2)).unwrap());

    let router1 = build_hub_router(state1.clone());
    let router2 = build_hub_router(state2.clone());
    let srv1 = Server::start_on(l1, router1.clone());
    let srv2 = Server::start_on(l2, router2.clone());
    let mut bg1 = spawn_hub_background_tasks(state1.clone());
    let mut bg2 = spawn_hub_background_tasks(state2.clone());

    // Wait for replication + heartbeat exchange so both hubs know each other's capabilities.
    wait_for(
        5,
        "hub2 replicates oauth-a and hub1 sees mirror drift",
        || !state1.mirror_warnings().is_empty() && !state2.mirror_warnings().is_empty(),
    )
    .await;

    let s1 = call(&router1, get("/api/v1/status", Some(&mgmt1)))
        .await
        .json();
    let w1: Vec<&str> = s1["mirror_warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        w1.iter()
            .any(|w| w.contains("hub2") && w.contains("providers.anthropic.oauth_client_id")),
        "expected hub1 to warn about hub2 drift, got {w1:?}"
    );

    let s2 = call(&router2, get("/api/v1/status", Some(&mgmt2)))
        .await
        .json();
    let w2: Vec<&str> = s2["mirror_warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        w2.iter()
            .any(|w| w.contains("hub2") && w.contains("providers.anthropic.oauth_client_id")),
        "expected hub2 to warn about its own missing client_id, got {w2:?}"
    );

    // Now stop hub1 so hub2 promotes to Primary, then send a request that triggers refresh
    // against hub2's missing client_id: it returns 503 WITHOUT applying a cluster cooldown!
    bg1.abort();
    srv1.stop().await;
    wait_for(5, "hub2 promotes to primary", || {
        state2.role() == ClusterRole::Primary
    })
    .await;

    let resp = call(
        &router2,
        send_json("POST", "/v1/messages", Some(&client_key), messages_body()),
    )
    .await;
    assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
    let acct = store2
        .list_accounts()
        .into_iter()
        .find(|a| a.config.id.as_str() == "oauth-a")
        .unwrap();
    assert!(
        acct.health.cooldown_until.is_none(),
        "local hub Protocol misconfiguration must not poison account cooldown: {:?}",
        acct.health
    );

    bg2.abort();
    srv2.stop().await;
}
