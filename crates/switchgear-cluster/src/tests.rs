//! Real-localhost tests: every hub is an axum server on an ephemeral 127.0.0.1 port.
//! Liveness decisions use a shared `ManualClock`, so nothing depends on sleeps.

use crate::protocol::{PATH_REPLICATE, PATH_STATUS, PATH_STEP_DOWN, StepDownRequest};
use crate::*;
use axum::Router;
use axum::body::Body;
use axum::response::Response;
use axum::routing::{get, post};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, CredentialVersion, OAuthTokens, ProviderKind,
    SecretString,
};
use switchgear_store::{FileStore, VaultCrypto};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const PSK: &str = "cluster-test-psk-not-a-real-secret";

fn crypto() -> VaultCrypto {
    VaultCrypto::from_psk(&SecretString::new(PSK)).unwrap()
}

// ----- servers ----------------------------------------------------------------

async fn listener_at(addr: SocketAddr) -> TcpListener {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(addr).unwrap();
    socket.listen(128).unwrap()
}

async fn ephemeral() -> (TcpListener, SocketAddr, String) {
    let listener = listener_at("127.0.0.1:0".parse().unwrap()).await;
    let addr = listener.local_addr().unwrap();
    (listener, addr, format!("http://{addr}"))
}

struct Server {
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

fn serve(listener: TcpListener, router: Router) -> Server {
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    Server { shutdown: tx, task }
}

impl Server {
    /// Graceful shutdown closes idle keep-alive connections, so the port is truly gone.
    async fn stop(self) {
        let _ = self.shutdown.send(());
        let mut task = self.task;
        if tokio::time::timeout(Duration::from_secs(5), &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }
}

// ----- hubs -------------------------------------------------------------------

struct Hub {
    coord: Arc<ClusterCoordinator>,
    server: Server,
}

fn cluster_config(
    node: &str,
    role: ClusterRole,
    priority: u32,
    url: &str,
    peer: (&str, &str, u32),
) -> ClusterConfig {
    ClusterConfig {
        node_id: node.into(),
        role,
        advertise_url: Some(url.into()),
        priority,
        heartbeat_interval_ms: 1000,
        failover_timeout_ms: 5000,
        peers: vec![PeerConfig {
            id: peer.0.into(),
            url: peer.1.into(),
            priority: peer.2,
        }],
    }
}

fn start_hub(
    dir: &Path,
    config: ClusterConfig,
    clock: &Arc<ManualClock>,
    listener: TcpListener,
) -> Hub {
    let store = Arc::new(FileStore::open_or_init(dir, &config.node_id).unwrap());
    let coord = Arc::new(
        ClusterCoordinator::new(config, store, crypto())
            .unwrap()
            .with_clock(clock.clone() as Arc<dyn Clock>),
    );
    let server = serve(listener, cluster_router(coord.clone()));
    Hub { coord, server }
}

fn account(id: &str) -> AccountConfig {
    AccountConfig {
        id: AccountId::new(id),
        provider: ProviderKind::Anthropic,
        label: id.into(),
        email: None,
        capacity_weight: 1.0,
        priority: 100,
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
    }
}

fn oauth(access: &str, refresh: &str) -> AccountCredentials {
    AccountCredentials::OAuth(OAuthTokens {
        access_token: SecretString::new(access),
        refresh_token: Some(SecretString::new(refresh)),
        expires_at: None,
        scopes: vec!["user:inference".into()],
        token_type: "Bearer".into(),
        last_refresh: None,
    })
}

fn refresh_token(store: &FileStore, id: &AccountId) -> String {
    match store.get_credentials(id).expect("credentials present") {
        AccountCredentials::OAuth(t) => t.refresh_token.unwrap().expose_secret().to_string(),
        AccountCredentials::ApiKey(_) => panic!("expected oauth"),
    }
}

fn auth_header() -> String {
    crypto().derive_auth_token().expose_secret().to_string()
}

fn t0() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
}

// ----- cluster tests ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failover_then_rejoin_adopts_rotated_refresh_token() {
    let clock = Arc::new(ManualClock::new(t0()));
    let (dir1, dir2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (l1, addr1, url1) = ephemeral().await;
    let (l2, _, url2) = ephemeral().await;
    let cfg1 = cluster_config("hub1", ClusterRole::Primary, 1, &url1, ("hub2", &url2, 2));
    let cfg2 = cluster_config("hub2", ClusterRole::Standby, 2, &url2, ("hub1", &url1, 1));
    let hub1 = start_hub(dir1.path(), cfg1.clone(), &clock, l1);
    let hub2 = start_hub(dir2.path(), cfg2, &clock, l2);
    let id = AccountId::new("acct-a");

    // hub1 is Primary at generation 1 and stores an OAuth token.
    assert_eq!(hub1.coord.role(), ClusterRole::Primary);
    assert_eq!(hub1.coord.term(), 1);
    assert!(hub1.coord.can_refresh_credentials());
    assert!(!hub2.coord.can_refresh_credentials());
    let s1 = hub1.coord.store().clone();
    s1.upsert_account(account("acct-a")).unwrap();
    let v1 = s1
        .update_credentials(&id, oauth("at-gen1", "rt-gen1"))
        .unwrap();
    assert_eq!(v1, CredentialVersion::new(1, 3));

    // Replicate to hub2.
    assert_eq!(
        hub1.coord.tick(t0()),
        ClusterAction::Replicate { version: v1 }
    );
    let pushed = hub1.coord.push_snapshot_to_peers().await.unwrap();
    assert_eq!(pushed.len(), 1);
    let outcome = pushed[0].result.as_ref().unwrap();
    assert_eq!(outcome.adopted, vec![id.clone()]);
    assert_eq!(
        hub1.coord.tick(t0()),
        ClusterAction::Heartbeat { version: v1 }
    );
    let s2 = hub2.coord.store().clone();
    assert_eq!(refresh_token(&s2, &id), "rt-gen1");
    assert_eq!(s2.credentials_version(&id), Some(v1));

    let acks = hub1.coord.send_heartbeat().await;
    assert!(acks[0].result.as_ref().unwrap().accepted);
    assert_eq!(hub2.coord.active_primary_url(), Some(url1.clone()));
    let stale_snapshot = s1.export_replication_snapshot(&crypto(), "hub1").unwrap();

    clock.advance(ChronoDuration::seconds(1));
    assert_eq!(
        hub2.coord.tick(clock.now()),
        ClusterAction::Watching {
            primary_id: Some("hub1".into()),
            silent_ms: 1000
        }
    );

    // hub1 goes down.
    let Hub { coord, server } = hub1;
    server.stop().await;
    drop(coord);
    drop(s1);

    let hb = hub2.coord.send_heartbeat().await;
    assert!(hb[0].result.is_err());
    let peer = &hub2.coord.peer_statuses()[0];
    assert_eq!(peer.id, "hub1");
    assert!(!peer.reachable);

    assert!(matches!(
        hub2.coord.tick(t0() + ChronoDuration::milliseconds(4999)),
        ClusterAction::Watching { .. }
    ));
    let promoted = hub2.coord.tick(t0() + ChronoDuration::milliseconds(5000));
    assert_eq!(
        promoted,
        ClusterAction::Promoted {
            version: CredentialVersion::new(2, 1)
        }
    );
    assert_eq!(hub2.coord.role(), ClusterRole::Primary);
    assert!(hub2.coord.can_refresh_credentials());
    assert_eq!(hub2.coord.active_primary_url(), Some(url2.clone()));

    // hub2 rotates the single-use refresh token at generation 2.
    let v2 = s2
        .update_credentials(&id, oauth("at-gen2", "rt-gen2"))
        .unwrap();
    assert_eq!(v2, CredentialVersion::new(2, 2));

    // A late generation-1 snapshot is refused over HTTP and changes nothing.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = http
        .post(format!("{url2}{PATH_REPLICATE}"))
        .header(CLUSTER_AUTH_HEADER, auth_header())
        .json(&stale_snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(refresh_token(&s2, &id), "rt-gen2");

    // hub1 rejoins on the same address, with its old state and Primary config.
    let hub1 = start_hub(dir1.path(), cfg1, &clock, listener_at(addr1).await);
    assert_eq!(hub1.coord.role(), ClusterRole::Primary);
    assert_eq!(hub1.coord.store().cluster_version(), v1);

    let report = hub1.coord.reconcile_on_startup().await.unwrap();
    assert_eq!(report.contacted, vec!["hub2".to_string()]);
    assert!(report.unreachable.is_empty());
    assert_eq!(report.adopted, vec![id.clone()]);
    assert_eq!(report.role, Some(ClusterRole::Standby));
    assert_eq!(report.primary_id.as_deref(), Some("hub2"));
    assert_eq!(report.version, v2);

    // hub1 adopted generation 2 and hub2's rotated token was not clobbered.
    let s1 = hub1.coord.store().clone();
    assert_eq!(refresh_token(&s1, &id), "rt-gen2");
    assert_eq!(s1.credentials_version(&id), Some(v2));
    assert_eq!(refresh_token(&s2, &id), "rt-gen2");
    assert_eq!(s2.credentials_version(&id), Some(v2));
    assert_eq!(hub1.coord.role(), ClusterRole::Standby);
    assert!(!hub1.coord.can_refresh_credentials());
    assert_eq!(hub1.coord.active_primary_url(), Some(url2.clone()));
    assert_eq!(hub2.coord.role(), ClusterRole::Primary);
    let seen = &hub2.coord.peer_statuses()[0];
    assert!(seen.reachable);
    assert_eq!(seen.role, ClusterRole::Standby);

    // Normal replication resumes from the new Primary.
    let v3 = s2
        .update_credentials(&id, oauth("at-gen2b", "rt-gen2b"))
        .unwrap();
    let pushed = hub2.coord.push_snapshot_to_peers().await.unwrap();
    assert!(pushed[0].result.is_ok());
    assert_eq!(refresh_token(&s1, &id), "rt-gen2b");
    assert_eq!(s1.credentials_version(&id), Some(v3));
    assert!(matches!(
        hub1.coord.push_snapshot_to_peers().await,
        Err(ClusterError::NotPrimary(ClusterRole::Standby))
    ));

    hub1.server.stop().await;
    hub2.server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planned_step_down_flushes_and_fails_back() {
    let clock = Arc::new(ManualClock::new(t0()));
    let (dir1, dir2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (l1, _, url1) = ephemeral().await;
    let (l2, _, url2) = ephemeral().await;
    // hub2 is serving as Primary (e.g. after a failover); hub1 is the preferred hub.
    let hub1 = start_hub(
        dir1.path(),
        cluster_config("hub1", ClusterRole::Standby, 1, &url1, ("hub2", &url2, 2)),
        &clock,
        l1,
    );
    let hub2 = start_hub(
        dir2.path(),
        cluster_config("hub2", ClusterRole::Primary, 2, &url2, ("hub1", &url1, 1)),
        &clock,
        l2,
    );
    let id = AccountId::new("acct-a");
    let (s1, s2) = (hub1.coord.store().clone(), hub2.coord.store().clone());

    s2.upsert_account(account("acct-a")).unwrap();
    s2.update_credentials(&id, oauth("at-a", "rt-a")).unwrap();
    hub2.coord.push_snapshot_to_peers().await.unwrap();
    hub2.coord.send_heartbeat().await;
    assert_eq!(refresh_token(&s1, &id), "rt-a");
    assert_eq!(hub1.coord.active_primary_url(), Some(url2.clone()));

    // A rotation that has not been replicated yet: step-down must flush it.
    let unflushed = s2.update_credentials(&id, oauth("at-b", "rt-b")).unwrap();
    assert!(matches!(
        hub2.coord.tick(clock.now()),
        ClusterAction::Replicate { .. }
    ));
    assert!(matches!(
        hub2.coord.request_failback().await,
        Err(ClusterError::NotStandby(ClusterRole::Primary))
    ));

    let version = hub1.coord.request_failback().await.unwrap();
    assert_eq!(version, CredentialVersion::new(2, 1));
    assert_eq!(hub1.coord.role(), ClusterRole::Primary);
    assert_eq!(hub1.coord.term(), 2);
    assert!(hub1.coord.can_refresh_credentials());
    assert_eq!(refresh_token(&s1, &id), "rt-b");
    assert_eq!(s1.credentials_version(&id), Some(unflushed));

    assert_eq!(hub2.coord.role(), ClusterRole::Standby);
    assert!(!hub2.coord.can_refresh_credentials());
    assert_eq!(hub2.coord.active_primary_url(), Some(url1.clone()));
    assert!(matches!(
        hub2.coord.tick(clock.now() + ChronoDuration::seconds(1)),
        ClusterAction::Watching { primary_id: Some(ref p), .. } if p == "hub1"
    ));

    // The old Primary refuses a second step-down: it no longer leads.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let again = http
        .post(format!("{url2}{PATH_STEP_DOWN}"))
        .header(CLUSTER_AUTH_HEADER, auth_header())
        .json(&StepDownRequest {
            from: hub1.coord.status().node,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::CONFLICT);

    // The new Primary's writes replicate back to the old one.
    let v = s1.update_credentials(&id, oauth("at-c", "rt-c")).unwrap();
    assert_eq!(v, CredentialVersion::new(2, 2));
    let pushed = hub1.coord.push_snapshot_to_peers().await.unwrap();
    assert_eq!(pushed[0].result.as_ref().unwrap().adopted, vec![id.clone()]);
    assert_eq!(refresh_token(&s2, &id), "rt-c");

    hub1.server.stop().await;
    hub2.server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_endpoints_require_auth_and_hide_secrets() {
    let clock = Arc::new(ManualClock::new(t0()));
    let dir = tempfile::tempdir().unwrap();
    let (l, _, url) = ephemeral().await;
    let hub = start_hub(
        dir.path(),
        cluster_config(
            "hub1",
            ClusterRole::Primary,
            1,
            &url,
            ("hub2", "http://127.0.0.1:9", 2),
        ),
        &clock,
        l,
    );
    let store = hub.coord.store().clone();
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(
            &AccountId::new("acct-a"),
            oauth("at-secret-x", "rt-secret-y"),
        )
        .unwrap();

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let status_url = format!("{url}{PATH_STATUS}");
    let missing = http.get(&status_url).send().await.unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let wrong = http
        .get(&status_url)
        .header(CLUSTER_AUTH_HEADER, "not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let other_psk = VaultCrypto::from_psk(&SecretString::new("another-cluster-psk-value"))
        .unwrap()
        .derive_auth_token();
    let wrong_psk = http
        .post(format!("{url}{PATH_REPLICATE}"))
        .header(CLUSTER_AUTH_HEADER, other_psk.expose_secret())
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_psk.status(), StatusCode::UNAUTHORIZED);

    let ok = http
        .get(&status_url)
        .header(CLUSTER_AUTH_HEADER, auth_header())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let body = ok.text().await.unwrap();
    let status: protocol::ClusterStatus = serde_json::from_str(&body).unwrap();
    assert_eq!(status.node.node_id, "hub1");
    assert_eq!(status.node.role, ClusterRole::Primary);
    for secret in ["at-secret-x", "rt-secret-y", PSK, &auth_header()] {
        assert!(!body.contains(secret));
    }
    // Snapshots on the wire carry only ciphertext.
    let snap = serde_json::to_string(
        &store
            .export_replication_snapshot(&crypto(), "hub1")
            .unwrap(),
    )
    .unwrap();
    assert!(!snap.contains("rt-secret-y") && !snap.contains("at-secret-x"));
    assert!(!format!("{:?}", hub.coord).contains(&auth_header()));

    hub.server.stop().await;
}

// ----- edge forwarder -------------------------------------------------------------

fn sse_events(hub: &str, echo: &str) -> Vec<String> {
    vec![
        format!("event: message_start\ndata: {{\"hub\":\"{hub}\"}}\n\n"),
        format!("event: echo\ndata: {echo}\n\n"),
        "event: content_block_delta\ndata: {\"text\":\"Hel\"}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"text\":\"lo\"}\n\n".to_string(),
        "event: message_stop\ndata: {}\n\n".to_string(),
    ]
}

fn sse_hub(name: &'static str) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/v1/messages",
            post(move |headers: HeaderMap, body: Bytes| async move {
                let client = headers
                    .get("x-client")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-")
                    .to_string();
                let echo = format!("{client} {}", String::from_utf8_lossy(&body));
                let events = sse_events(name, &echo);
                let stream = futures_util::stream::iter(events).then(|e| async move {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    Ok::<_, Infallible>(Bytes::from(e))
                });
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .header(header::CACHE_CONTROL, "no-cache")
                    .header("x-hub", name)
                    .body(Body::from_stream(stream))
                    .unwrap()
            }),
        )
}

fn unavailable_hub() -> Router {
    Router::new()
        .route(
            "/healthz",
            get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
        .route(
            "/v1/messages",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "draining") }),
        )
}

async fn forward_messages(
    edge: &EdgeForwarder,
) -> Result<(ForwardedResponse, String), ClusterError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert("x-client", HeaderValue::from_static("edge-test"));
    let mut resp = edge
        .forward(
            Method::POST,
            "/v1/messages?beta=true",
            &headers,
            Bytes::from_static(br#"{"model":"m"}"#),
        )
        .await?;
    let mut body = Vec::new();
    let mut stream = std::mem::replace(&mut resp.body, Box::pin(futures_util::stream::empty()));
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
    }
    Ok((resp, String::from_utf8(body).unwrap()))
}

fn edge_config(hubs: Vec<String>) -> EdgeConfig {
    EdgeConfig {
        hubs,
        connect_timeout_ms: 500,
        health_check_interval_ms: 1000,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_fails_over_to_standby_and_streams_sse_intact() {
    let (la, addr_a, url_a) = ephemeral().await;
    let (lb, _, url_b) = ephemeral().await;
    let hub_a = serve(la, sse_hub("hub-a"));
    let hub_b = serve(lb, sse_hub("hub-b"));
    let edge = EdgeForwarder::new(edge_config(vec![url_a.clone(), url_b.clone()])).unwrap();
    let expected = |hub: &str| sse_events(hub, r#"edge-test {"model":"m"}"#).concat();

    // Primary hub serves while healthy.
    let (resp, body) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.hub_url, url_a);
    assert_eq!(resp.headers[header::CONTENT_TYPE], "text/event-stream");
    assert_eq!(resp.headers["x-hub"], "hub-a");
    assert_eq!(body, expected("hub-a"));

    // Primary hub shuts down: the next request fails over transparently.
    hub_a.stop().await;
    let (resp, body) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.hub_url, url_b);
    assert_eq!(resp.headers["x-hub"], "hub-b");
    assert_eq!(resp.headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(body, expected("hub-b"));
    assert_eq!(body.matches("\n\n").count(), 5);
    let health = edge.hub_health();
    assert!(!health[0].healthy);
    assert_eq!(health[0].consecutive_failures, 1);
    assert!(health[0].last_error.is_some());
    assert!(health[1].healthy && health[1].rtt_ms.is_some());

    // The dead hub is now tried last, so it isn't even attempted.
    let (resp, _) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.hub_url, url_b);
    assert_eq!(edge.hub_health()[0].consecutive_failures, 1);

    let probed = edge.probe_hubs().await;
    assert!(!probed[0].healthy && probed[0].consecutive_failures == 2);
    assert!(probed[1].healthy);

    // The primary hub comes back: a health probe restores priority order.
    let hub_a = serve(listener_at(addr_a).await, sse_hub("hub-a"));
    let probed = edge.probe_hubs().await;
    assert!(probed[0].healthy && probed[0].consecutive_failures == 0);
    let (resp, body) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.hub_url, url_a);
    assert_eq!(body, expected("hub-a"));

    // into_response keeps status, headers and the streamed body.
    let resp = edge
        .forward(
            Method::POST,
            "/v1/messages",
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .unwrap()
        .into_response();
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(bytes.starts_with(b"event: message_start"));

    hub_a.stop().await;
    hub_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_retries_past_gateway_errors_and_reports_total_failure() {
    let (lc, _, url_c) = ephemeral().await;
    let (lb, _, url_b) = ephemeral().await;
    let hub_c = serve(lc, unavailable_hub());
    let hub_b = serve(lb, sse_hub("hub-b"));

    let edge = EdgeForwarder::new(edge_config(vec![url_c.clone(), url_b.clone()])).unwrap();
    let (resp, body) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.hub_url, url_b);
    assert!(body.contains("\"hub\":\"hub-b\""));
    let health = edge.hub_health();
    assert!(!health[0].healthy);
    assert!(health[0].last_error.as_deref().unwrap().contains("503"));

    // Only gateway failures left: the client gets the hub's own 503.
    let only_c = EdgeForwarder::new(edge_config(vec![url_c.clone()])).unwrap();
    let (resp, body) = forward_messages(&only_c).await.unwrap();
    assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "draining");

    // Nothing reachable at all.
    let (dead, _, dead_url) = ephemeral().await;
    drop(dead);
    let none = EdgeForwarder::new(edge_config(vec![dead_url])).unwrap();
    assert!(matches!(
        forward_messages(&none).await,
        Err(ClusterError::AllHubsFailed(_))
    ));

    hub_c.stop().await;
    hub_b.stop().await;
}
