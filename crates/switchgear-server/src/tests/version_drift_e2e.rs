//! End-to-end tests for passive fleet version drift (hubs, edges, and agent CLIs).

use super::*;
use crate::{EDGE_VERSION_HEADER, build_edge_router_with_key, build_hub_router, edge_forwarder};
use switchgear_cluster::ClusterCoordinator;
use switchgear_cluster::protocol::{HeartbeatMessage, NodeInfo, PATH_HEARTBEAT};
use switchgear_core::{ClusterRole, CredentialVersion, EdgeConfig, PeerConfig};
use switchgear_store::VaultCrypto;
use tempfile::TempDir;

#[tokio::test]
async fn edge_injects_version_header_hub_tracks_drift_and_upstream_strips_it() {
    // Capture exact headers received by the upstream provider so we verify
    // `x-switchgear-edge-version` is never leaked upstream.
    let seen_headers: Arc<Mutex<Vec<HeaderMap>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let upstream_router = Router::new().route(
        "/v1/messages",
        post(move |headers: HeaderMap, _body: Bytes| {
            let seen = Arc::clone(&seen_clone);
            async move {
                seen.lock().unwrap().push(headers);
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(SSE_BODY))
                    .unwrap()
            }
        }),
    );
    let upstream = Server::start(upstream_router).await;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(FileStore::open_or_init(tmp.path(), "hub-primary").unwrap());
    let mgmt_key = store.key_ring().management_key;
    let key_old = store.mint_client_key("laptop-old").unwrap();
    let key_new = store.mint_client_key("workstation-new").unwrap();
    store.upsert_account(account("acct-a", 1.0)).unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-a"),
            AccountCredentials::ApiKey(SecretString::new("key-b")),
        )
        .unwrap();

    let mut cfg = SwitchgearConfig::default();
    cfg.cluster.node_id = "hub-primary".into();
    cfg.cluster.role = ClusterRole::Standalone;
    let state = hub(cfg, store, &upstream.url, None);
    let hub_router = build_hub_router(state.clone());
    let hub_server = Server::start(hub_router.clone()).await;

    // 1. Send a request via a real Edge forwarder for `workstation-new` with newer Codex UA.
    let edge_fwd = Arc::new(
        edge_forwarder(EdgeConfig {
            hubs: vec![hub_server.url.clone()],
            ..EdgeConfig::default()
        })
        .unwrap(),
    );
    let edge_router = build_edge_router_with_key(edge_fwd, "edge-ws".into(), Some(key_new.clone()));
    let edge_req = Request::post("/v1/messages")
        .header("content-type", "application/json")
        .header("user-agent", "codex_cli_rs/0.174.0 (Mac OS 15.6; arm64)")
        .body(Body::from(messages_body().to_string()))
        .unwrap();
    let edge_reply = call(&edge_router, edge_req).await;
    assert_eq!(edge_reply.status, StatusCode::OK);

    // Upstream must NOT have received any `x-switchgear-*` header.
    {
        let recorded = seen_headers.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(
            !recorded[0].contains_key(EDGE_VERSION_HEADER),
            "x-switchgear-edge-version leaked to upstream provider"
        );
    }

    // 2. Send a request for `laptop-old` simulating an older edge (0.1.0) and older Codex alpha
    // plus a Claude CLI request.
    let old_req = Request::post("/v1/messages")
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Bearer {}", key_old.expose_secret()),
        )
        .header(EDGE_VERSION_HEADER, "0.1.0")
        .header(
            "user-agent",
            "codex_cli_rs/0.164.0-alpha.11.1 (Mac OS 15.6; arm64)",
        )
        .body(Body::from(messages_body().to_string()))
        .unwrap();
    let old_reply = call(&hub_router, old_req).await;
    assert_eq!(old_reply.status, StatusCode::OK);

    // Codex catalog probe via GET /v1/models?client_version=... also works cleanly.
    let models_req = Request::get("/v1/models?client_version=0.164.0-alpha.11.1")
        .header(
            "authorization",
            format!("Bearer {}", key_old.expose_secret()),
        )
        .header("user-agent", "claude-cli/2.1.12 (external, cli)")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&hub_router, models_req).await.status, StatusCode::OK);

    // 3. Verify `/api/v1/keys` exposes fleet-relative drift accurately.
    let keys_reply = call(
        &hub_router,
        get("/api/v1/keys", Some(mgmt_key.expose_secret())),
    )
    .await;
    assert_eq!(keys_reply.status, StatusCode::OK);
    let keys_json = keys_reply.json();
    let entries = keys_json["entries"].as_array().unwrap();
    let laptop = entries
        .iter()
        .find(|e| e["name"] == "laptop-old")
        .expect("laptop-old entry");
    let laptop_versions = laptop["versions"].as_array().unwrap();
    let edge_v = laptop_versions
        .iter()
        .find(|v| v["component"] == "edge")
        .expect("edge version");
    assert_eq!(edge_v["version"], "0.1.0");
    assert_eq!(edge_v["behind"], true);
    assert_eq!(edge_v["latest_in_fleet"], env!("CARGO_PKG_VERSION"));

    let codex_v = laptop_versions
        .iter()
        .find(|v| v["component"] == "codex")
        .expect("codex version");
    assert_eq!(codex_v["version"], "0.164.0-alpha.11.1");
    assert_eq!(codex_v["behind"], true);
    assert_eq!(codex_v["latest_in_fleet"], "0.174.0");
    assert_eq!(codex_v["latest_on"], "workstation-new");

    let claude_v = laptop_versions
        .iter()
        .find(|v| v["component"] == "claude")
        .expect("claude version");
    assert_eq!(claude_v["version"], "2.1.12");
    assert_eq!(claude_v["behind"], false);

    // 4. Verify `/api/v1/status` and `/api/v1/telemetry` carry the same fleet_versions summary.
    let status_json = call(
        &hub_router,
        get("/api/v1/status", Some(mgmt_key.expose_secret())),
    )
    .await
    .json();
    assert_eq!(status_json["fleet_versions"]["behind_total"], 2);

    let telemetry_json = call(
        &hub_router,
        get("/api/v1/telemetry", Some(mgmt_key.expose_secret())),
    )
    .await
    .json();
    assert_eq!(telemetry_json["fleet_versions"]["behind_total"], 2);

    hub_server.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn cluster_heartbeat_propagates_peer_software_version_and_hub_drift() {
    let (upstream, _log) = mock_upstream().await;
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(FileStore::open_or_init(tmp.path(), "hub-primary").unwrap());
    let mgmt_key = store.key_ring().management_key;
    let psk = VaultCrypto::generate_psk();
    store.set_cluster_psk(Some(psk.clone())).unwrap();
    let crypto = VaultCrypto::from_psk(&psk).unwrap();

    let mut cfg = SwitchgearConfig::default();
    cfg.cluster.node_id = "hub-primary".into();
    cfg.cluster.role = ClusterRole::Primary;
    cfg.cluster.peers = vec![PeerConfig {
        id: "hub-standby".into(),
        url: "http://127.0.0.1:9".into(),
        priority: 20,
    }];
    let coord = Arc::new(
        ClusterCoordinator::new(
            cfg.cluster.clone(),
            store.clone(),
            VaultCrypto::from_psk(&psk).unwrap(),
        )
        .unwrap(),
    );
    let state = hub(cfg, store, &upstream.url, Some(coord));
    let router = build_hub_router(state);

    // Simulate a heartbeat from a standby running an older version (0.1.0).
    let hb = HeartbeatMessage {
        from: NodeInfo {
            node_id: "hub-standby".into(),
            url: Some("http://127.0.0.1:9".into()),
            role: ClusterRole::Standby,
            term: 0,
            priority: 20,
            version: CredentialVersion::new(1, 0),
            oauth_refresh_providers: None,
            software_version: Some("0.1.0".into()),
        },
        sent_at: Utc::now(),
    };
    let hb_req = Request::post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .header(
            switchgear_cluster::CLUSTER_AUTH_HEADER,
            crypto.derive_auth_token().expose_secret(),
        )
        .body(Body::from(serde_json::to_vec(&hb).unwrap()))
        .unwrap();
    assert_eq!(call(&router, hb_req).await.status, StatusCode::OK);

    // `/api/v1/cluster/peers` must report both hubs' software_version and latest hub version.
    let peers_json = call(
        &router,
        get("/api/v1/cluster/peers", Some(mgmt_key.expose_secret())),
    )
    .await
    .json();
    assert_eq!(
        peers_json["local"]["software_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(peers_json["peers"][0]["software_version"], "0.1.0");
    assert_eq!(peers_json["hub_latest_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(peers_json["hub_latest_on"], "hub-primary");

    // `/api/v1/status` reports 1 behind hub in `fleet_versions`.
    let status_json = call(
        &router,
        get("/api/v1/status", Some(mgmt_key.expose_secret())),
    )
    .await
    .json();
    assert_eq!(status_json["fleet_versions"]["behind_total"], 1);

    upstream.stop().await;
}
