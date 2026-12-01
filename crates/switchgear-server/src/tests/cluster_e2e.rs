//! Two hubs (Primary + Standby) behind an edge: replication, key mirroring, Standby →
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
