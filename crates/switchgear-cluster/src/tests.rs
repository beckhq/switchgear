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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountHealth, AccountId, CredentialVersion, OAuthTokens,
    ProviderKind, QuotaSnapshot, SecretString, WindowState, WindowStatus,
};
use switchgear_store::{FileStore, VaultCrypto};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Notify, oneshot};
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
        tags: Vec::new(),
        base_url: None,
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
        chatgpt_account_id: None,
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

// ----- replication of observations and reconcile (findings 4, 5) -----------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn primary_replicates_quota_and_health_without_credential_changes() {
    let clock = Arc::new(ManualClock::new(t0()));
    let (dir1, dir2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (l1, _, url1) = ephemeral().await;
    let (l2, _, url2) = ephemeral().await;
    let hub1 = start_hub(
        dir1.path(),
        cluster_config("hub1", ClusterRole::Primary, 1, &url1, ("hub2", &url2, 2)),
        &clock,
        l1,
    );
    let hub2 = start_hub(
        dir2.path(),
        cluster_config("hub2", ClusterRole::Standby, 2, &url2, ("hub1", &url1, 1)),
        &clock,
        l2,
    );
    let id = AccountId::new("acct-a");
    let (s1, s2) = (hub1.coord.store().clone(), hub2.coord.store().clone());
    s1.upsert_account(account("acct-a")).unwrap();
    s1.update_credentials(&id, oauth("at-a", "rt-a")).unwrap();
    hub1.coord.push_snapshot_to_peers().await.unwrap();
    let version = s1.cluster_version();
    assert_eq!(hub1.coord.tick(t0()), ClusterAction::Heartbeat { version });

    // The Primary sees the account hit 99% of its session window. No credential changed.
    let now = Utc::now();
    let quota = QuotaSnapshot {
        observed_at: Some(now),
        session_5h: Some(WindowState {
            utilization: 0.99,
            reset_at: Some(now + ChronoDuration::hours(1)),
            status: WindowStatus::AllowedWarning,
            window_secs: 18_000,
        }),
        ..QuotaSnapshot::default()
    };
    s1.update_quota(&id, quota.clone()).unwrap();
    assert_eq!(s1.cluster_version(), version);
    assert_eq!(hub1.coord.tick(t0()), ClusterAction::Replicate { version });
    let pushed = hub1.coord.push_snapshot_to_peers().await.unwrap();
    assert_eq!(
        pushed[0].result.as_ref().unwrap().observations_merged,
        vec![id.clone()]
    );
    let standby_quota = s2.get_account(&id).unwrap().quota;
    assert_eq!(standby_quota.session_5h, quota.session_5h);
    assert_eq!(hub1.coord.tick(t0()), ClusterAction::Heartbeat { version });

    // A cooldown replicates the same way.
    let until = now + ChronoDuration::minutes(10);
    s1.record_health(
        &id,
        AccountHealth {
            cooldown_until: Some(until),
            cooldown_reason: Some("rate limited".into()),
            ..AccountHealth::default()
        },
    )
    .unwrap();
    assert_eq!(hub1.coord.tick(t0()), ClusterAction::Replicate { version });
    hub1.coord.push_snapshot_to_peers().await.unwrap();
    assert_eq!(
        s2.get_account(&id).unwrap().health.cooldown_until,
        Some(until)
    );
    assert_eq!(hub1.coord.tick(t0()), ClusterAction::Heartbeat { version });

    hub1.server.stop().await;
    hub2.server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_returns_newer_account_when_global_versions_tie() {
    let clock = Arc::new(ManualClock::new(t0()));
    let (dir_r, dir_p) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let id = AccountId::new("acct-a");
    {
        // The receiver led generation 2 and rotated acct-a up to (2,10); the peer only
        // saw (2,5) before a partition, then promoted itself to generation 3.
        let receiver = FileStore::open_or_init(dir_r.path(), "hub-r").unwrap();
        let peer = FileStore::open_or_init(dir_p.path(), "hub-p").unwrap();
        receiver.bump_generation().unwrap();
        receiver.bump_generation().unwrap();
        receiver.upsert_account(account("acct-a")).unwrap();
        for n in 3..=5 {
            receiver
                .update_credentials(&id, oauth(&format!("at-{n}"), &format!("rt-{n}")))
                .unwrap();
        }
        assert_eq!(
            receiver.credentials_version(&id),
            Some(CredentialVersion::new(2, 5))
        );
        peer.apply_replication_snapshot(
            &crypto(),
            &receiver
                .export_replication_snapshot(&crypto(), "hub-r")
                .unwrap(),
        )
        .unwrap();
        for n in 6..=10 {
            receiver
                .update_credentials(&id, oauth(&format!("at-{n}"), &format!("rt-{n}")))
                .unwrap();
        }
        assert_eq!(
            peer.bump_generation().unwrap(),
            CredentialVersion::new(3, 1)
        );
    }
    let (lr, _, url_r) = ephemeral().await;
    let (lp, _, url_p) = ephemeral().await;
    let receiver = start_hub(
        dir_r.path(),
        cluster_config(
            "hub-r",
            ClusterRole::Standby,
            2,
            &url_r,
            ("hub-p", &url_p, 1),
        ),
        &clock,
        lr,
    );
    let peer = start_hub(
        dir_p.path(),
        cluster_config(
            "hub-p",
            ClusterRole::Primary,
            1,
            &url_p,
            ("hub-r", &url_r, 2),
        ),
        &clock,
        lp,
    );
    let (sr, sp) = (receiver.coord.store().clone(), peer.coord.store().clone());
    assert_eq!(sp.cluster_version(), CredentialVersion::new(3, 1));

    let report = peer.coord.reconcile_on_startup().await.unwrap();
    assert_eq!(report.contacted, vec!["hub-r".to_string()]);
    // The receiver kept (2,10) and sent it back although both now report (3,1).
    assert_eq!(sr.cluster_version(), CredentialVersion::new(3, 1));
    assert_eq!(
        sr.credentials_version(&id),
        Some(CredentialVersion::new(2, 10))
    );
    assert_eq!(refresh_token(&sr, &id), "rt-10");
    assert_eq!(report.adopted, vec![id.clone()]);
    assert_eq!(
        sp.credentials_version(&id),
        Some(CredentialVersion::new(2, 10))
    );
    assert_eq!(refresh_token(&sp, &id), "rt-10");
    assert_eq!(peer.coord.role(), ClusterRole::Primary);

    receiver.server.stop().await;
    peer.server.stop().await;
}

// ----- planned step-down drains refreshes (finding 7) ------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_down_waits_for_in_flight_refresh_and_hands_over_its_token() {
    let clock = Arc::new(ManualClock::new(t0()));
    let (dir1, dir2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (l1, _, url1) = ephemeral().await;
    let (l2, _, url2) = ephemeral().await;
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
    assert!(hub2.coord.last_peer_ack().is_none());
    hub2.coord.push_snapshot_to_peers().await.unwrap();
    hub2.coord.send_heartbeat().await;
    assert_eq!(hub2.coord.last_peer_ack(), Some(t0()));
    assert!(
        hub2.coord
            .primary_lease_visible(t0() + ChronoDuration::seconds(4))
    );
    assert!(
        !hub2
            .coord
            .primary_lease_visible(t0() + ChronoDuration::seconds(5))
    );
    assert!(!hub1.coord.primary_lease_visible(t0()));

    // A refresh is in flight on the Primary (e.g. waiting on the OAuth server).
    assert!(hub1.coord.begin_credential_refresh().await.is_none());
    let (acquired_tx, acquired_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let refresher = {
        let coord = hub2.coord.clone();
        let release = release.clone();
        tokio::spawn(async move {
            let guard = coord
                .begin_credential_refresh()
                .await
                .expect("primary may refresh");
            acquired_tx.send(()).unwrap();
            release.notified().await;
            let v = coord
                .store()
                .update_credentials(&AccountId::new("acct-a"), oauth("at-rotated", "rt-rotated"))
                .unwrap();
            drop(guard);
            v
        })
    };
    acquired_rx.await.unwrap();

    let failback = {
        let coord = hub1.coord.clone();
        tokio::spawn(async move { coord.request_failback().await })
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !hub2.coord.is_stepping_down() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "step-down never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Draining: no new refresh may start, and the handoff waits for the running one.
    assert!(!hub2.coord.can_refresh_credentials());
    assert!(hub2.coord.begin_credential_refresh().await.is_none());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!failback.is_finished());
    assert_eq!(hub2.coord.role(), ClusterRole::Primary);

    release.notify_one();
    let rotated = refresher.await.unwrap();
    let version = failback.await.unwrap().unwrap();
    assert_eq!(version.generation, rotated.generation + 1);
    // The rotated token made it into the final handoff snapshot.
    assert_eq!(refresh_token(&s1, &id), "rt-rotated");
    assert_eq!(s1.credentials_version(&id), Some(rotated));
    assert_eq!(hub1.coord.role(), ClusterRole::Primary);
    assert_eq!(hub2.coord.role(), ClusterRole::Standby);
    assert!(!hub2.coord.is_stepping_down());
    assert!(hub2.coord.begin_credential_refresh().await.is_none());
    assert!(hub1.coord.begin_credential_refresh().await.is_some());
    assert!(hub1.coord.last_peer_ack().is_some());

    hub1.server.stop().await;
    hub2.server.stop().await;
}

// ----- redirects are never followed (finding 8) ------------------------------------

/// Answers `path` with a `307` to `/elsewhere`, and records whether `/elsewhere` was hit.
fn redirecting_server(path: &'static str, base: String, hit: Arc<AtomicBool>) -> Router {
    Router::new()
        .route(
            path,
            post(move || {
                let base = base.clone();
                async move {
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header(header::LOCATION, format!("{base}/elsewhere"))
                        .body(Body::empty())
                        .unwrap()
                }
            }),
        )
        .route(
            "/elsewhere",
            post(move || {
                hit.store(true, Ordering::SeqCst);
                async { "followed" }
            }),
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_and_edge_clients_do_not_follow_redirects() {
    let clock = Arc::new(ManualClock::new(t0()));
    let dir = tempfile::tempdir().unwrap();
    let (lr, _, url_r) = ephemeral().await;
    let peer_hit = Arc::new(AtomicBool::new(false));
    let peer = serve(
        lr,
        redirecting_server(
            crate::protocol::PATH_HEARTBEAT,
            url_r.clone(),
            peer_hit.clone(),
        ),
    );
    let (lh, _, url_h) = ephemeral().await;
    let hub = start_hub(
        dir.path(),
        cluster_config("hub1", ClusterRole::Primary, 1, &url_h, ("hub2", &url_r, 2)),
        &clock,
        lh,
    );
    let results = hub.coord.send_heartbeat().await;
    assert!(
        matches!(
            results[0].result,
            Err(ClusterError::PeerRejected { status: 307, .. })
        ),
        "{:?}",
        results[0].result
    );
    assert!(!peer_hit.load(Ordering::SeqCst));

    let (le, _, url_e) = ephemeral().await;
    let edge_hit = Arc::new(AtomicBool::new(false));
    let hub_e = serve(
        le,
        redirecting_server("/v1/messages", url_e.clone(), edge_hit.clone()),
    );
    let edge = EdgeForwarder::new(edge_config(vec![url_e.clone()])).unwrap();
    let (resp, body) = forward_messages(&edge).await.unwrap();
    assert_eq!(resp.status, StatusCode::TEMPORARY_REDIRECT);
    assert!(!body.contains("followed"));
    assert!(!edge_hit.load(Ordering::SeqCst));

    hub.server.stop().await;
    peer.stop().await;
    hub_e.stop().await;
}

// ----- SSE streams incrementally through the edge (finding 9) ----------------------

const EVENT_1: &str = "event: message_start\ndata: {\"n\":1}\n\n";
const EVENT_2: &str = "event: message_stop\ndata: {\"n\":2}\n\n";

/// Sends event 1, then holds the stream open until `release` fires before event 2.
fn gated_sse_hub(release: Arc<Notify>) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move || {
            let release = release.clone();
            async move {
                let first =
                    futures_util::stream::once(async { Ok::<_, Infallible>(Bytes::from(EVENT_1)) });
                let second = futures_util::stream::once(async move {
                    release.notified().await;
                    Ok::<_, Infallible>(Bytes::from(EVENT_2))
                });
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(first.chain(second)))
                    .unwrap()
            }
        }),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_delivers_each_sse_event_before_the_next_is_sent() {
    let (dead, _, dead_url) = ephemeral().await;
    drop(dead);
    let release = Arc::new(Notify::new());
    let (lg, _, url_g) = ephemeral().await;
    let hub = serve(lg, gated_sse_hub(release.clone()));
    // A short header timeout proves it doesn't cut off a body that outlives it.
    let edge = EdgeForwarder::new(edge_config(vec![dead_url, url_g.clone()]))
        .unwrap()
        .with_header_timeout(Duration::from_millis(200));

    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        edge.forward(
            Method::POST,
            "/v1/messages",
            &HeaderMap::new(),
            Bytes::new(),
        ),
    )
    .await
    .expect("response head should arrive before the stream ends")
    .unwrap();
    assert_eq!(resp.hub_url, url_g);
    assert_eq!(resp.status, StatusCode::OK);
    let mut body = resp.body;

    // Event 1 reaches the client while the hub is still holding event 2 back.
    let mut received = Vec::new();
    while !received.ends_with(b"\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
            .await
            .expect("event 1 should be forwarded before event 2 is released")
            .expect("stream ended early")
            .unwrap();
        received.extend_from_slice(&chunk);
    }
    assert_eq!(String::from_utf8(received.clone()).unwrap(), EVENT_1);

    tokio::time::sleep(Duration::from_millis(400)).await;
    release.notify_one();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("event 2 should follow its release")
    {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(
        String::from_utf8(received).unwrap(),
        format!("{EVENT_1}{EVENT_2}")
    );

    hub.stop().await;
}

// ----- a connected but silent hub (finding 10) -------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_fails_over_from_a_hub_that_never_sends_headers() {
    // Accepts connections and reads nothing back: TCP is up, HTTP never answers.
    let (silent, _, silent_url) = ephemeral().await;
    let holder = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((sock, _)) = silent.accept().await {
            open.push(sock);
        }
    });
    let (lb, _, url_b) = ephemeral().await;
    let standby = serve(lb, sse_hub("hub-b"));
    let edge = EdgeForwarder::new(edge_config(vec![silent_url.clone(), url_b.clone()])).unwrap();
    assert_eq!(edge.header_timeout(), Duration::from_millis(1000));

    let (resp, body) = tokio::time::timeout(Duration::from_secs(10), forward_messages(&edge))
        .await
        .expect("edge must not wait forever on a silent hub")
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.hub_url, url_b);
    assert!(body.contains("\"hub\":\"hub-b\""));
    let health = edge.hub_health();
    assert!(!health[0].healthy);
    assert!(
        health[0]
            .last_error
            .as_deref()
            .unwrap()
            .contains("no response headers")
    );
    assert!(health[1].healthy);

    holder.abort();
    standby.stop().await;
}
