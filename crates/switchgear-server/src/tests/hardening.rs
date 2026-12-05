//! Regression tests for the cluster and proxy hardening: fenced single-use OAuth refresh,
//! read-only Standby management API, mid-stream upstream failures, and forwarder timeouts.

use super::*;
use crate::{FORWARD_HEADER_TIMEOUT, build_hub_router, edge_forwarder};
use futures_util::StreamExt;
use std::sync::atomic::Ordering;
use switchgear_cluster::CLUSTER_AUTH_HEADER;
use switchgear_cluster::protocol::{
    HeartbeatMessage, NodeInfo, PATH_HEARTBEAT, PATH_STEP_DOWN, StepDownRequest, StepDownResponse,
};
use switchgear_core::{
    ClusterConfig, ClusterRole, CredentialVersion, EdgeConfig, PeerConfig, ProviderAdapter,
};
use switchgear_store::VaultCrypto;

/// Nothing listens here: pushes and forwards to it fail at once.
const DEAD_PEER: &str = "http://127.0.0.1:9";

struct TestHub {
    state: Arc<HubState>,
    coordinator: Option<Arc<ClusterCoordinator>>,
    store: Arc<FileStore>,
    client_key: String,
    mgmt: String,
    _dir: tempfile::TempDir,
}

fn standalone_hub(node: &str, upstream: &str) -> TestHub {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), node).unwrap());
    let client_key = store
        .mint_client_key("t")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = node.into();
    TestHub {
        state: hub(config, store.clone(), upstream, None),
        coordinator: None,
        store,
        client_key,
        mgmt,
        _dir: dir,
    }
}

/// A clustered hub whose only peer (`hub-peer`) lives at [`DEAD_PEER`].
fn cluster_hub(node: &str, role: ClusterRole, upstream: &str, psk: &SecretString) -> TestHub {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), node).unwrap());
    store.set_cluster_psk(Some(psk.clone())).unwrap();
    let client_key = store
        .mint_client_key("t")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let cluster = ClusterConfig {
        node_id: node.into(),
        role,
        advertise_url: Some(format!("http://{node}.test:8317")),
        priority: 10,
        heartbeat_interval_ms: 100,
        failover_timeout_ms: 3000,
        peers: vec![PeerConfig {
            id: "hub-peer".into(),
            url: DEAD_PEER.into(),
            priority: 20,
        }],
    };
    let coordinator = Arc::new(
        ClusterCoordinator::new(
            cluster.clone(),
            store.clone(),
            VaultCrypto::from_psk(psk).unwrap(),
        )
        .unwrap(),
    );
    let mut config = SwitchgearConfig::default();
    config.cluster = cluster;
    TestHub {
        state: hub(config, store.clone(), upstream, Some(coordinator.clone())),
        coordinator: Some(coordinator),
        store,
        client_key,
        mgmt,
        _dir: dir,
    }
}

fn cluster_post(path: &str, crypto: &VaultCrypto, body: &impl serde::Serialize) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .header(
            CLUSTER_AUTH_HEADER,
            crypto.derive_auth_token().expose_secret(),
        )
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn peer_info(role: ClusterRole, term: u64) -> NodeInfo {
    NodeInfo {
        node_id: "hub-peer".into(),
        url: Some(DEAD_PEER.into()),
        role,
        term,
        priority: 20,
        version: CredentialVersion::new(term, 1),
        oauth_refresh_providers: None,
        software_version: None,
    }
}

fn proxy_request(key: &str) -> Request<Body> {
    send_json("POST", "/v1/messages", Some(key), messages_body())
}

// ----- fenced, single-use OAuth refresh -----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_refresh_an_expiring_token_exactly_once() {
    let (upstream, log) = mock_upstream().await;
    log.refresh_delay_ms.store(200, Ordering::SeqCst);
    let h = standalone_hub("hub-race", &upstream.url);
    h.store.upsert_account(account("acct-c", 1.0)).unwrap();
    h.store
        .update_credentials(&AccountId::new("acct-c"), oauth("tok-c-old", "ref-c-1", 60))
        .unwrap();
    let app = build_hub_router(h.state.clone());

    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let app = app.clone();
            let key = h.client_key.clone();
            tokio::spawn(async move { call(&app, proxy_request(&key)).await })
        })
        .collect();
    for task in tasks {
        let reply = task.await.unwrap();
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert_eq!(reply.text(), SSE_BODY);
    }

    // The single-use mock saw the refresh token exactly once and never a spent one.
    assert_eq!(*log.refreshes.lock().unwrap(), vec!["ref-c-1".to_string()]);
    assert!(log.reused.lock().unwrap().is_empty());
    assert_eq!(stored_refresh(&h.store, "acct-c"), "ref-c-2");
    let messages = log.messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 8);
    assert!(messages.iter().all(|m| m == "tok-c-new"), "{messages:?}");
}

#[tokio::test]
async fn mock_token_endpoint_rejects_reused_refresh_tokens() {
    let (upstream, log) = mock_upstream().await;
    // Exercise the mock through the real provider client.
    let provider = AnthropicProvider::new(AnthropicConfig::single_origin(&upstream.url)).unwrap();
    let tokens = |refresh: &str| OAuthTokens {
        access_token: SecretString::new("unused"),
        refresh_token: Some(SecretString::new(refresh)),
        expires_at: None,
        scopes: vec![],
        token_type: "Bearer".into(),
        last_refresh: None,
        chatgpt_account_id: None,
    };
    let first = provider.refresh_oauth(&tokens("ref-z-1")).await.unwrap();
    assert_eq!(first.refresh_token.unwrap().expose_secret(), "ref-z-2");
    assert!(provider.refresh_oauth(&tokens("ref-z-1")).await.is_err());
    assert_eq!(*log.reused.lock().unwrap(), vec!["ref-z-1".to_string()]);
    // Skipping ahead is refused too; only the newest token works.
    assert!(provider.refresh_oauth(&tokens("ref-z-7")).await.is_err());
    assert!(provider.refresh_oauth(&tokens("ref-z-2")).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_down_waits_for_in_flight_refresh_and_hands_over_rotated_token() {
    let (upstream, log) = mock_upstream().await;
    log.refresh_delay_ms.store(400, Ordering::SeqCst);
    let psk = VaultCrypto::generate_psk();
    let crypto = VaultCrypto::from_psk(&psk).unwrap();
    let h = cluster_hub("hub-old", ClusterRole::Primary, &upstream.url, &psk);
    let coordinator = h.coordinator.clone().unwrap();
    h.store.upsert_account(account("acct-c", 1.0)).unwrap();
    h.store
        .update_credentials(&AccountId::new("acct-c"), oauth("tok-c-old", "ref-c-1", 60))
        .unwrap();
    let app = build_hub_router(h.state.clone());

    let request = {
        let app = app.clone();
        let key = h.client_key.clone();
        tokio::spawn(async move { call(&app, proxy_request(&key)).await })
    };
    wait_for(5, "the refresh to reach the token endpoint", || {
        !log.refreshes.lock().unwrap().is_empty()
    })
    .await;

    // The standby asks for leadership while the rotation is in flight.
    let step = call(
        &app,
        cluster_post(
            PATH_STEP_DOWN,
            &crypto,
            &StepDownRequest {
                from: peer_info(ClusterRole::Standby, 0),
            },
        ),
    )
    .await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.text());
    let resp: StepDownResponse = serde_json::from_slice(&step.body).unwrap();
    assert!(resp.stepped_down);
    assert_eq!(coordinator.role(), ClusterRole::Standby);

    // The handover snapshot carries the rotated token, not the spent one.
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = FileStore::open_or_init(peer_dir.path(), "hub-peer").unwrap();
    peer.apply_replication_snapshot(&crypto, &resp.snapshot.unwrap())
        .unwrap();
    assert_eq!(stored_refresh(&peer, "acct-c"), "ref-c-2");

    let reply = request.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(*log.refreshes.lock().unwrap(), vec!["ref-c-1".to_string()]);
    assert!(log.reused.lock().unwrap().is_empty());

    // Demoted: an expired token is no longer refreshed here; the request fails over.
    h.store
        .update_credentials(
            &AccountId::new("acct-c"),
            oauth("tok-c-old", "ref-c-2", -60),
        )
        .unwrap();
    let reply = call(&app, proxy_request(&h.client_key)).await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text()
    );
    assert_eq!(log.refreshes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn standby_never_spends_a_refresh_token() {
    let (upstream, log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();
    let h = cluster_hub("hub-standby", ClusterRole::Standby, &upstream.url, &psk);
    let id = AccountId::new("acct-c");
    h.store.upsert_account(account("acct-c", 1.0)).unwrap();
    h.store
        .update_credentials(&id, oauth("tok-c-old", "ref-c-1", -60))
        .unwrap();
    let app = build_hub_router(h.state.clone());

    // Expired and not ours to refresh: fail over (no account left → 503), no penalty.
    let reply = call(&app, proxy_request(&h.client_key)).await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text()
    );
    assert_eq!(reply.json()["error"], "no_account_available");
    assert!(log.refreshes.lock().unwrap().is_empty());
    assert!(
        log.messages.lock().unwrap().is_empty(),
        "expired token sent upstream"
    );
    let health = h.store.get_account(&id).unwrap().health;
    assert_eq!(health.total_failed, 0);
    assert!(health.cooldown_until.is_none());

    // Near expiry but still valid: served with the current token, still no refresh.
    h.store
        .update_credentials(&id, oauth("tok-c-old", "ref-c-1", 60))
        .unwrap();
    let reply = call(&app, proxy_request(&h.client_key)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert!(log.refreshes.lock().unwrap().is_empty());
    assert_eq!(*log.messages.lock().unwrap(), vec!["tok-c-old".to_string()]);
}

// ----- read-only Standby ----------------------------------------------------------------

#[tokio::test]
async fn standby_rejects_mutating_management_calls_with_409() {
    let (upstream, _log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();
    let crypto = VaultCrypto::from_psk(&psk).unwrap();
    let h = cluster_hub("hub-ro", ClusterRole::Standby, &upstream.url, &psk);
    let id = AccountId::new("acct-c");
    h.store.upsert_account(account("acct-c", 1.0)).unwrap();
    let app = build_hub_router(h.state.clone());

    // The Primary announces itself, so the Standby can point callers at it.
    let hb = call(
        &app,
        cluster_post(
            PATH_HEARTBEAT,
            &crypto,
            &HeartbeatMessage {
                from: peer_info(ClusterRole::Primary, 1),
                sent_at: Utc::now(),
            },
        ),
    )
    .await;
    assert_eq!(hb.status, StatusCode::OK, "{}", hb.text());

    let before = h.store.cluster_version();
    let mgmt = Some(h.mgmt.as_str());
    let attempts = [
        send_json("POST", "/api/v1/keys", mgmt, json!({"name": "new"})),
        send_json("POST", "/api/v1/keys", mgmt, json!({"name": "t"})),
        send_json("DELETE", "/api/v1/keys/t", mgmt, json!({})),
        send_json(
            "POST",
            "/api/v1/accounts",
            mgmt,
            json!({"label": "Acct D", "api_key": "sk-test-d"}),
        ),
        send_json(
            "POST",
            "/api/v1/accounts/api-key",
            mgmt,
            json!({"label": "Acct E", "api_key": "sk-test-d"}),
        ),
        send_json(
            "POST",
            "/api/v1/accounts/acct-c/toggle",
            mgmt,
            json!({"enabled": false}),
        ),
        send_json("POST", "/api/v1/login/claude/start", mgmt, json!({})),
        send_json(
            "POST",
            "/api/v1/login/claude/finish",
            mgmt,
            json!({"login_id": "x", "code": "y", "label": "z"}),
        ),
    ];
    for req in attempts {
        let what = format!("{} {}", req.method(), req.uri());
        let r = call(&app, req).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{what}: {}", r.text());
        let body = r.json();
        assert_eq!(
            body["error"], "standby node is read-only; send mutations to the active primary",
            "{what}"
        );
        assert_eq!(body["active_primary_url"], DEAD_PEER, "{what}");
        assert!(!r.text().contains("sk-test-d"));
    }

    // Nothing changed, and reads still work.
    assert_eq!(h.store.cluster_version(), before);
    assert!(h.state.verify_client_key(&h.client_key));
    assert!(h.store.get_account(&id).unwrap().config.enabled);
    assert!(h.store.get_account(&AccountId::new("acct-d")).is_none());
    let keys = call(&app, get("/api/v1/keys", mgmt)).await;
    assert_eq!(keys.status, StatusCode::OK);
    assert_eq!(keys.json()["keys"], json!(["t"]));
}

#[tokio::test]
async fn primary_and_standalone_accept_mutations() {
    let (upstream, _log) = mock_upstream().await;
    let psk = VaultCrypto::generate_psk();
    let primary = cluster_hub("hub-rw", ClusterRole::Primary, &upstream.url, &psk);
    let solo = standalone_hub("hub-solo", &upstream.url);
    for h in [&primary, &solo] {
        let app = build_hub_router(h.state.clone());
        let r = call(
            &app,
            send_json("POST", "/api/v1/keys", Some(&h.mgmt), json!({"name": "ok"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        let r = call(
            &app,
            send_json("DELETE", "/api/v1/keys/ok", Some(&h.mgmt), json!({})),
        )
        .await;
        assert_eq!(r.json()["revoked"], true);
    }
}

// ----- streaming ------------------------------------------------------------------------

#[tokio::test]
async fn upstream_failure_after_first_sse_bytes_ends_the_stream_without_retry() {
    let (upstream, log) = mock_upstream().await;
    let h = standalone_hub("hub-stream", &upstream.url);
    // Two accounts: a mid-stream failure must not be "failed over" to the second one.
    h.store.upsert_account(account("acct-x", 20.0)).unwrap();
    h.store.upsert_account(account("acct-y", 1.0)).unwrap();
    h.store
        .update_credentials(
            &AccountId::new("acct-x"),
            AccountCredentials::ApiKey(SecretString::new(BROKEN_STREAM_CREDENTIAL)),
        )
        .unwrap();
    h.store
        .update_credentials(
            &AccountId::new("acct-y"),
            AccountCredentials::ApiKey(SecretString::new("key-b")),
        )
        .unwrap();
    let app = build_hub_router(h.state.clone());
    let pin = |account: &str| {
        send_json(
            "POST",
            "/api/v1/route/override",
            Some(&h.mgmt),
            json!({"account_id": account, "kind": "pin", "duration_secs": 60}),
        )
    };
    assert_eq!(call(&app, pin("acct-x")).await.status, StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(proxy_request(&h.client_key))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.into_body().into_data_stream();
    let mut got = Vec::new();
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => got.extend_from_slice(&chunk),
            Err(_) => break,
        }
    }
    let got = String::from_utf8(got).unwrap();
    assert!(got.starts_with(first_sse_event()), "{got:?}");
    assert!(
        got.len() < SSE_BODY.len(),
        "stream must end at the failure: {got:?} {:?}",
        log.messages.lock().unwrap()
    );
    assert!(!got.contains("hello from the pool"), "no retry spliced in");
    assert_eq!(
        *log.messages.lock().unwrap(),
        vec![BROKEN_STREAM_CREDENTIAL.to_string()],
        "bytes were already sent: no failover mid-stream"
    );

    // The hub is unharmed: the next request is served normally.
    let cleared = call(
        &app,
        send_json(
            "DELETE",
            "/api/v1/route/override/acct-x",
            Some(&h.mgmt),
            json!({}),
        ),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert_eq!(call(&app, pin("acct-y")).await.status, StatusCode::OK);
    let again = call(&app, proxy_request(&h.client_key)).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(again.text(), SSE_BODY);
}

// ----- forwarder timeouts ---------------------------------------------------------------

#[tokio::test]
async fn forwarders_wait_for_slow_headers_but_connect_fast() {
    assert_eq!(FORWARD_HEADER_TIMEOUT, std::time::Duration::from_secs(60));
    let config = EdgeConfig {
        hubs: vec![DEAD_PEER.into()],
        ..EdgeConfig::default()
    };
    let connect_ms = config.connect_timeout_ms;
    let edge = edge_forwarder(config).unwrap();
    assert_eq!(edge.header_timeout(), FORWARD_HEADER_TIMEOUT);
    assert_eq!(edge.config().connect_timeout_ms, connect_ms);

    let psk = VaultCrypto::generate_psk();
    let h = cluster_hub("hub-fwd", ClusterRole::Standby, DEAD_PEER, &psk);
    let to_primary = h.state.forwarder_for(DEAD_PEER).unwrap();
    assert_eq!(to_primary.header_timeout(), FORWARD_HEADER_TIMEOUT);
    assert_eq!(
        to_primary.config().connect_timeout_ms,
        h.state.config.edge.connect_timeout_ms
    );
}
