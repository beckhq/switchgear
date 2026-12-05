//! Primary/Standby coordination: liveness, promotion, replication and failback.

use crate::ClusterError;
use crate::clock::{Clock, SystemClock};
use crate::protocol::*;
use crate::router::Rejection;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use switchgear_core::{
    AccountId, ClusterConfig, ClusterRole, CredentialVersion, PeerStatus, ProviderKind,
    SecretString,
};
use switchgear_store::{FileStore, ReconcileOutcome, ReplicatedSnapshot, VaultCrypto};
use tokio::sync::{RwLock, RwLockReadGuard};

/// Proof that a credential refresh may proceed. While any guard is alive a planned
/// step-down waits, so the rotated token lands in the final handoff snapshot.
///
/// Obtain one with [`ClusterCoordinator::begin_credential_refresh`], hold it across the
/// whole refresh (network call and store write), then drop it.
#[derive(Debug)]
pub struct RefreshGuard<'a> {
    _gate: RwLockReadGuard<'a, ()>,
}

/// What the caller's cluster loop should do after [`ClusterCoordinator::tick`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ClusterAction {
    /// Standalone or Edge: nothing to coordinate.
    Idle,
    /// Primary with nothing new to replicate: send heartbeats.
    Heartbeat { version: CredentialVersion },
    /// Primary whose state changed since the last full replication: push a snapshot.
    Replicate { version: CredentialVersion },
    /// Standby still within the failover window.
    Watching {
        primary_id: Option<String>,
        silent_ms: u64,
    },
    /// Standby promoted itself to Primary at a new generation.
    Promoted { version: CredentialVersion },
    /// Promotion was due but persisting the new generation failed; still Standby.
    PromotionFailed { error: String },
}

/// Per-peer result of a fan-out request.
#[derive(Debug)]
pub struct PeerResult<T> {
    pub peer_id: String,
    pub result: Result<T, ClusterError>,
}

/// Summary of [`ClusterCoordinator::reconcile_on_startup`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub contacted: Vec<String>,
    pub unreachable: Vec<String>,
    /// Accounts whose credentials this node adopted from peers.
    pub adopted: Vec<AccountId>,
    pub role: Option<ClusterRole>,
    pub version: CredentialVersion,
    pub primary_id: Option<String>,
}

#[derive(Debug, Clone)]
struct KnownPrimary {
    id: String,
    url: Option<String>,
    last_seen: DateTime<Utc>,
}

struct Inner {
    role: ClusterRole,
    /// Generation this node leads while Primary; 0 otherwise.
    term: u64,
    peers: BTreeMap<String, PeerStatus>,
    primary: Option<KnownPrimary>,
    /// Standby: when the failover clock started if no Primary has been heard from.
    silent_since: Option<DateTime<Utc>>,
    /// `(cluster_version, observation_rev)` every peer last acknowledged.
    last_replicated: Option<(CredentialVersion, u64)>,
    /// When a peer last answered one of our requests.
    last_peer_ack: Option<DateTime<Utc>>,
    /// Providers for which this node has OAuth token refresh configured.
    oauth_refresh_providers: Option<Vec<ProviderKind>>,
}

/// Coordinates this hub's role within a Primary/Standby pair (or larger peer set).
///
/// Only a Primary (or Standalone) hub may refresh OAuth credentials; every write it
/// makes carries a `(generation, seq)` version, and peers only accept strictly newer
/// versions, so a returning ex-Primary can never clobber a rotated refresh token.
pub struct ClusterCoordinator {
    config: ClusterConfig,
    store: Arc<FileStore>,
    crypto: VaultCrypto,
    auth_token: SecretString,
    clock: Arc<dyn Clock>,
    http: reqwest::Client,
    inner: Mutex<Inner>,
    /// Credential refreshes hold it shared; a planned step-down takes it exclusively.
    refresh_gate: RwLock<()>,
    /// Set while a planned step-down drains refreshes; no new refresh may start.
    stepping_down: AtomicBool,
}

impl std::fmt::Debug for ClusterCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterCoordinator")
            .field("node_id", &self.config.node_id)
            .field("role", &self.role())
            .finish_non_exhaustive()
    }
}

impl ClusterCoordinator {
    /// Builds a coordinator. A node configured as Primary with no generation yet starts generation 1.
    pub fn new(
        config: ClusterConfig,
        store: Arc<FileStore>,
        crypto: VaultCrypto,
    ) -> Result<Self, ClusterError> {
        if config.node_id.trim().is_empty() {
            return Err(ClusterError::Config("node_id must not be empty".into()));
        }
        if config.peers.iter().any(|p| p.id == config.node_id) {
            return Err(ClusterError::Config(
                "a node cannot list itself as a peer".into(),
            ));
        }
        let role = config.role;
        let term = if role == ClusterRole::Primary {
            let mut version = store.cluster_version();
            if version.generation == 0 {
                version = store.bump_generation()?;
            }
            version.generation
        } else {
            0
        };
        let peers = config
            .peers
            .iter()
            .map(|p| {
                (
                    p.id.clone(),
                    PeerStatus {
                        id: p.id.clone(),
                        url: p.url.clone(),
                        role: ClusterRole::Standby,
                        reachable: false,
                        generation: 0,
                        seq: 0,
                        last_seen: None,
                        rtt_ms: None,
                        sync_lag_ms: None,
                        oauth_refresh_providers: None,
                        software_version: None,
                    },
                )
            })
            .collect();
        let timeout = Duration::from_millis(config.failover_timeout_ms.max(1000));
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(config.heartbeat_interval_ms.max(500)))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| ClusterError::Config(e.to_string()))?;
        Ok(Self {
            auth_token: crypto.derive_auth_token(),
            config,
            store,
            crypto,
            clock: Arc::new(SystemClock),
            http,
            inner: Mutex::new(Inner {
                role,
                term,
                peers,
                primary: None,
                silent_since: None,
                last_replicated: None,
                last_peer_ack: None,
                oauth_refresh_providers: None,
            }),
            refresh_gate: RwLock::new(()),
            stepping_down: AtomicBool::new(false),
        })
    }

    /// Replaces the clock used for liveness bookkeeping in HTTP handlers and replies.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Advertises which providers can refresh OAuth tokens on this node (non-secret flags).
    pub fn set_oauth_refresh_providers(&self, mut providers: Vec<ProviderKind>) {
        providers.sort();
        providers.dedup();
        self.lock().oauth_refresh_providers = Some(providers);
    }

    pub fn config(&self) -> &ClusterConfig {
        &self.config
    }

    pub fn node_id(&self) -> &str {
        &self.config.node_id
    }

    pub fn store(&self) -> &Arc<FileStore> {
        &self.store
    }

    pub fn role(&self) -> ClusterRole {
        self.lock().role
    }

    /// Generation this node leads while Primary (0 otherwise).
    pub fn term(&self) -> u64 {
        self.lock().term
    }

    /// Only the single writer may refresh OAuth tokens (refresh tokens are single-use).
    ///
    /// False while a planned step-down is draining. Prefer
    /// [`begin_credential_refresh`](Self::begin_credential_refresh), which also makes a
    /// step-down wait for the refresh to finish.
    pub fn can_refresh_credentials(&self) -> bool {
        matches!(self.role(), ClusterRole::Primary | ClusterRole::Standalone)
            && !self.stepping_down.load(Ordering::SeqCst)
    }

    /// Starts a credential refresh if this node may refresh, returning a guard to hold
    /// until the refreshed credentials are stored. `None` means "don't refresh": this node
    /// is not the writer, or it is handing leadership over.
    pub async fn begin_credential_refresh(&self) -> Option<RefreshGuard<'_>> {
        if !self.can_refresh_credentials() {
            return None;
        }
        let gate = self.refresh_gate.read().await;
        // A step-down may have started (or finished) while we waited for the gate.
        if !self.can_refresh_credentials() {
            return None;
        }
        Some(RefreshGuard { _gate: gate })
    }

    /// True while a planned step-down is waiting for in-flight refreshes.
    pub fn is_stepping_down(&self) -> bool {
        self.stepping_down.load(Ordering::SeqCst)
    }

    /// When a peer last answered a request from this node (heartbeat, replication,
    /// reconcile or step-down), as measured by this node's clock.
    pub fn last_peer_ack(&self) -> Option<DateTime<Utc>> {
        self.lock().last_peer_ack
    }

    /// True while this node is Primary and some peer has acknowledged it within the
    /// failover window, i.e. no Standby should have promoted itself yet.
    pub fn primary_lease_visible(&self, now: DateTime<Utc>) -> bool {
        let inner = self.lock();
        inner.role == ClusterRole::Primary
            && inner.last_peer_ack.is_some_and(|ack| {
                u64::try_from((now - ack).num_milliseconds())
                    .is_ok_and(|ms| ms < self.config.failover_timeout_ms)
            })
    }

    /// URL of the hub currently acting as Primary, as far as this node knows.
    pub fn active_primary_url(&self) -> Option<String> {
        let inner = self.lock();
        if inner.role == ClusterRole::Primary {
            return self.config.advertise_url.clone();
        }
        if let Some(p) = &inner.primary {
            return p.url.clone().or_else(|| self.peer_url(&p.id));
        }
        inner
            .peers
            .values()
            .find(|p| p.role == ClusterRole::Primary && p.reachable)
            .map(|p| p.url.clone())
    }

    pub fn peer_statuses(&self) -> Vec<PeerStatus> {
        self.lock().peers.values().cloned().collect()
    }

    pub fn status(&self) -> ClusterStatus {
        let inner = self.lock();
        let node = self.node_info(&inner);
        let (primary_id, primary_url) = if inner.role == ClusterRole::Primary {
            (
                Some(self.config.node_id.clone()),
                self.config.advertise_url.clone(),
            )
        } else {
            match &inner.primary {
                Some(p) => (
                    Some(p.id.clone()),
                    p.url.clone().or_else(|| self.peer_url(&p.id)),
                ),
                None => (None, None),
            }
        };
        ClusterStatus {
            node,
            primary_id,
            primary_url,
            peers: inner.peers.values().cloned().collect(),
        }
    }

    /// Advances the role state machine at `now`.
    ///
    /// A Standby that has not heard from a Primary for `failover_timeout_ms` promotes
    /// itself (new generation). The failover clock starts at the first tick if no
    /// Primary has been seen yet.
    pub fn tick(&self, now: DateTime<Utc>) -> ClusterAction {
        let mut inner = self.lock();
        match inner.role {
            ClusterRole::Standalone | ClusterRole::Edge => ClusterAction::Idle,
            ClusterRole::Primary => {
                // Quota/health observations don't bump the version; they bump the
                // observation counter, so both must match what peers last acknowledged.
                let mark = self.store.replication_mark();
                let version = mark.0;
                if inner.last_replicated == Some(mark) {
                    ClusterAction::Heartbeat { version }
                } else {
                    ClusterAction::Replicate { version }
                }
            }
            ClusterRole::Standby => {
                let primary_id = inner.primary.as_ref().map(|p| p.id.clone());
                let last = inner
                    .primary
                    .as_ref()
                    .map(|p| p.last_seen)
                    .or(inner.silent_since);
                let Some(last) = last else {
                    inner.silent_since = Some(now);
                    return ClusterAction::Watching {
                        primary_id,
                        silent_ms: 0,
                    };
                };
                let silent_ms = u64::try_from((now - last).num_milliseconds()).unwrap_or(0);
                if silent_ms < self.config.failover_timeout_ms {
                    return ClusterAction::Watching {
                        primary_id,
                        silent_ms,
                    };
                }
                tracing::warn!(
                    node = %self.config.node_id,
                    silent_ms,
                    "primary unreachable past failover timeout; promoting"
                );
                match self.promote_locked(&mut inner) {
                    Ok(version) => ClusterAction::Promoted { version },
                    Err(e) => ClusterAction::PromotionFailed {
                        error: e.to_string(),
                    },
                }
            }
        }
    }

    // ----- outbound requests ----------------------------------------------

    /// Sends a heartbeat to every peer and folds the replies into peer status.
    pub async fn send_heartbeat(&self) -> Vec<PeerResult<HeartbeatAck>> {
        let msg = {
            let inner = self.lock();
            HeartbeatMessage {
                from: self.node_info(&inner),
                sent_at: self.clock.now(),
            }
        };
        let mut results = Vec::new();
        for peer in &self.config.peers {
            let result = match self.post(&peer.id, &peer.url, PATH_HEARTBEAT, &msg).await {
                Ok((status, body, rtt)) if status.is_success() => {
                    parse::<HeartbeatAck>(&peer.id, &body).inspect(|ack| {
                        self.on_peer_reply(&ack.node, Some(rtt));
                    })
                }
                Ok((status, _, _)) => Err(self.rejected(&peer.id, status)),
                Err(e) => Err(self.unreachable(&peer.id, e)),
            };
            results.push(PeerResult {
                peer_id: peer.id.clone(),
                result,
            });
        }
        results
    }

    /// Primary only: pushes a full encrypted snapshot to every peer.
    pub async fn push_snapshot_to_peers(
        &self,
    ) -> Result<Vec<PeerResult<ReconcileOutcome>>, ClusterError> {
        let role = self.role();
        if role != ClusterRole::Primary {
            return Err(ClusterError::NotPrimary(role));
        }
        let snapshot = self
            .store
            .export_replication_snapshot(&self.crypto, &self.config.node_id)?;
        let mut results = Vec::new();
        for peer in &self.config.peers {
            let result = match self
                .post(&peer.id, &peer.url, PATH_REPLICATE, &snapshot)
                .await
            {
                Ok((status, body, rtt)) => match parse::<ReplicateResponse>(&peer.id, &body) {
                    Ok(resp) => {
                        self.on_peer_reply(&resp.node, Some(rtt));
                        match resp.outcome {
                            Some(outcome) if status.is_success() && resp.accepted => Ok(outcome),
                            _ => Err(self.rejected(&peer.id, status)),
                        }
                    }
                    Err(_) => Err(self.rejected(&peer.id, status)),
                },
                Err(e) => Err(self.unreachable(&peer.id, e)),
            };
            results.push(PeerResult {
                peer_id: peer.id.clone(),
                result,
            });
        }
        if results.iter().all(|r| r.result.is_ok()) {
            let mut inner = self.lock();
            if inner.role == ClusterRole::Primary {
                inner.last_replicated = Some((snapshot.version, snapshot.observation_rev));
            }
        }
        Ok(results)
    }

    /// Run once at startup: exchange snapshots with every peer in both directions.
    ///
    /// Peers adopt our strictly newer accounts and return their snapshot when they hold
    /// a higher version, which we adopt the same way. If a peer is a Primary that
    /// outranks us (e.g. it was promoted while we were down), we become its Standby.
    pub async fn reconcile_on_startup(&self) -> Result<ReconcileReport, ClusterError> {
        let mut report = ReconcileReport::default();
        for peer in &self.config.peers {
            let request = {
                let inner = self.lock();
                ReconcileRequest {
                    from: self.node_info(&inner),
                    snapshot: self
                        .store
                        .export_replication_snapshot(&self.crypto, &self.config.node_id)?,
                }
            };
            let resp = match self
                .post(&peer.id, &peer.url, PATH_RECONCILE, &request)
                .await
            {
                Ok((status, body, rtt)) if status.is_success() => {
                    match parse::<ReconcileResponse>(&peer.id, &body) {
                        Ok(resp) => {
                            self.on_peer_reply(&resp.node, Some(rtt));
                            resp
                        }
                        Err(e) => {
                            tracing::warn!(peer = %peer.id, error = %e, "reconcile reply unreadable");
                            report.unreachable.push(peer.id.clone());
                            continue;
                        }
                    }
                }
                Ok((status, _, _)) => {
                    tracing::warn!(peer = %peer.id, %status, "peer refused reconcile");
                    report.unreachable.push(peer.id.clone());
                    continue;
                }
                Err(e) => {
                    let _ = self.unreachable(&peer.id, e);
                    report.unreachable.push(peer.id.clone());
                    continue;
                }
            };
            report.contacted.push(peer.id.clone());
            if let Some(snapshot) = &resp.snapshot {
                if snapshot.hub_id != resp.node.node_id {
                    return Err(ClusterError::InvalidResponse {
                        peer: peer.id.clone(),
                        message: "snapshot origin does not match responder".into(),
                    });
                }
                let outcome = self
                    .store
                    .apply_replication_snapshot(&self.crypto, snapshot)?;
                report.adopted.extend(outcome.adopted);
            }
        }
        report.adopted.sort();
        report.adopted.dedup();
        if !report.contacted.is_empty() {
            // Tell peers the role we settled on (e.g. that we stepped down).
            self.send_heartbeat().await;
        }
        let status = self.status();
        report.role = Some(status.node.role);
        report.version = status.node.version;
        report.primary_id = status.primary_id;
        Ok(report)
    }

    /// Standby only: asks the current Primary to step down, adopts its final flushed
    /// snapshot, promotes this node at a new generation, and announces it.
    pub async fn request_failback(&self) -> Result<CredentialVersion, ClusterError> {
        let request = {
            let inner = self.lock();
            if inner.role != ClusterRole::Standby {
                return Err(ClusterError::NotStandby(inner.role));
            }
            StepDownRequest {
                from: self.node_info(&inner),
            }
        };

        // Known Primary first, then any other peer.
        let mut targets: Vec<(String, String)> = Vec::new();
        let known = self.lock().primary.clone();
        if let Some(p) = known
            && let Some(url) = p.url.or_else(|| self.peer_url(&p.id))
        {
            targets.push((p.id, url));
        }
        for peer in &self.config.peers {
            if !targets.iter().any(|(id, _)| id == &peer.id) {
                targets.push((peer.id.clone(), peer.url.clone()));
            }
        }

        for (peer_id, url) in targets {
            let resp = match self.post(&peer_id, &url, PATH_STEP_DOWN, &request).await {
                Ok((status, body, rtt)) if status.is_success() => {
                    match parse::<StepDownResponse>(&peer_id, &body) {
                        Ok(resp) => {
                            self.on_peer_reply(&resp.node, Some(rtt));
                            resp
                        }
                        Err(_) => continue,
                    }
                }
                Ok(_) => continue,
                Err(e) => {
                    let _ = self.unreachable(&peer_id, e);
                    continue;
                }
            };
            if !resp.stepped_down {
                continue;
            }
            let version = {
                let mut inner = self.lock();
                if let Some(snapshot) = &resp.snapshot {
                    self.store
                        .apply_replication_snapshot(&self.crypto, snapshot)?;
                }
                self.promote_locked(&mut inner)?
            };
            tracing::info!(node = %self.config.node_id, from = %peer_id, ?version, "failback complete");
            self.send_heartbeat().await;
            return Ok(version);
        }
        Err(ClusterError::NoPrimary)
    }

    // ----- inbound handlers (called by the router) ------------------------

    pub(crate) fn handle_heartbeat(&self, msg: HeartbeatMessage) -> HeartbeatAck {
        let now = self.clock.now();
        let mut inner = self.lock();
        self.observe_peer(&mut inner, &msg.from, None, now);
        let mut accepted = true;
        if msg.from.role == ClusterRole::Primary {
            match inner.role {
                ClusterRole::Standby => self.follow(&mut inner, &msg.from, now),
                ClusterRole::Primary => {
                    if self.outranked_by(&inner, &msg.from) {
                        self.step_down_locked(&mut inner, Some(&msg.from), now);
                    } else {
                        accepted = false;
                    }
                }
                ClusterRole::Standalone | ClusterRole::Edge => {}
            }
        }
        HeartbeatAck {
            node: self.node_info(&inner),
            accepted,
        }
    }

    pub(crate) fn handle_replicate(
        &self,
        snapshot: ReplicatedSnapshot,
    ) -> Result<ReplicateResponse, Rejection> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let incoming_term = snapshot.version.generation;
        match inner.role {
            ClusterRole::Standby => {}
            ClusterRole::Primary if incoming_term > inner.term => {
                let sender = self.peer_info_from_snapshot(&snapshot);
                self.step_down_locked(&mut inner, Some(&sender), now);
            }
            _ => {
                return Err(Rejection::conflict(&ReplicateResponse {
                    node: self.node_info(&inner),
                    accepted: false,
                    outcome: None,
                }));
            }
        }
        let outcome = self
            .store
            .apply_replication_snapshot(&self.crypto, &snapshot)
            .map_err(Rejection::from_store)?;
        if !outcome.snapshot_was_stale() {
            let sender = self.peer_info_from_snapshot(&snapshot);
            self.follow(&mut inner, &sender, now);
            if let Some(p) = inner.peers.get_mut(&snapshot.hub_id) {
                p.generation = snapshot.version.generation;
                p.seq = snapshot.version.seq;
                p.sync_lag_ms = Some(0);
            }
        }
        Ok(ReplicateResponse {
            node: self.node_info(&inner),
            accepted: true,
            outcome: Some(outcome),
        })
    }

    pub(crate) fn handle_reconcile(
        &self,
        req: ReconcileRequest,
    ) -> Result<ReconcileResponse, Rejection> {
        if req.snapshot.hub_id != req.from.node_id {
            return Err(Rejection::bad_request(
                "snapshot origin does not match sender",
            ));
        }
        let now = self.clock.now();
        let mut inner = self.lock();
        if inner.role == ClusterRole::Edge {
            return Err(Rejection::conflict(&self.node_info(&inner)));
        }
        let outcome = self
            .store
            .apply_replication_snapshot(&self.crypto, &req.snapshot)
            .map_err(Rejection::from_store)?;
        self.observe_peer(&mut inner, &req.from, None, now);
        if req.from.role == ClusterRole::Primary {
            match inner.role {
                ClusterRole::Primary if self.outranked_by(&inner, &req.from) => {
                    self.step_down_locked(&mut inner, Some(&req.from), now);
                }
                ClusterRole::Standby => self.follow(&mut inner, &req.from, now),
                _ => {}
            }
        }
        // Answer with our state whenever the caller is missing anything we hold, not just
        // when our global version is higher: after a partition the globals can tie while
        // one account's credentials or quota on this side are newer.
        let local = self.store.cluster_version();
        let snapshot = if outcome.sender_is_behind || local > req.snapshot.version {
            Some(
                self.store
                    .export_replication_snapshot(&self.crypto, &self.config.node_id)
                    .map_err(Rejection::from_store)?,
            )
        } else {
            None
        };
        Ok(ReconcileResponse {
            node: self.node_info(&inner),
            outcome,
            snapshot,
        })
    }

    /// Planned failback: stop starting refreshes, wait for in-flight ones to store their
    /// rotated tokens, then hand over a final snapshot that includes them.
    pub(crate) async fn handle_step_down(
        &self,
        req: StepDownRequest,
    ) -> Result<StepDownResponse, Rejection> {
        if self.peer_url(&req.from.node_id).is_none() {
            return Err(Rejection::forbidden(
                "step-down requester is not a configured peer",
            ));
        }
        if self.role() != ClusterRole::Primary {
            return Err(self.step_down_refused());
        }
        if self.stepping_down.swap(true, Ordering::SeqCst) {
            // Another step-down is already draining.
            return Err(self.step_down_refused());
        }
        let drain = Duration::from_millis(self.config.failover_timeout_ms.max(1000));
        let Ok(_drained) = tokio::time::timeout(drain, self.refresh_gate.write()).await else {
            self.stepping_down.store(false, Ordering::SeqCst);
            tracing::warn!(node = %self.config.node_id, "step-down aborted: credential refresh still running");
            return Err(Rejection::unavailable(
                "credential refresh in progress; retry",
            ));
        };
        let result = (|| {
            let now = self.clock.now();
            let mut inner = self.lock();
            if inner.role != ClusterRole::Primary {
                return Err(Rejection::conflict(&StepDownResponse {
                    node: self.node_info(&inner),
                    stepped_down: false,
                    snapshot: None,
                }));
            }
            // Flush: no refresh is running or can start, so this is our final state.
            let snapshot = self
                .store
                .export_replication_snapshot(&self.crypto, &self.config.node_id)
                .map_err(Rejection::from_store)?;
            self.step_down_locked(&mut inner, Some(&req.from), now);
            tracing::info!(node = %self.config.node_id, to = %req.from.node_id, "stepped down for planned failback");
            Ok(StepDownResponse {
                node: self.node_info(&inner),
                stepped_down: true,
                snapshot: Some(snapshot),
            })
        })();
        // Now Standby (refreshes stay refused by role) or still Primary after an error.
        self.stepping_down.store(false, Ordering::SeqCst);
        result
    }

    fn step_down_refused(&self) -> Rejection {
        let inner = self.lock();
        Rejection::conflict(&StepDownResponse {
            node: self.node_info(&inner),
            stepped_down: false,
            snapshot: None,
        })
    }

    pub(crate) fn auth_token(&self) -> &SecretString {
        &self.auth_token
    }

    // ----- internals ------------------------------------------------------

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn node_info(&self, inner: &Inner) -> NodeInfo {
        NodeInfo {
            node_id: self.config.node_id.clone(),
            url: self.config.advertise_url.clone(),
            role: inner.role,
            term: inner.term,
            priority: self.config.priority,
            version: self.store.cluster_version(),
            oauth_refresh_providers: inner.oauth_refresh_providers.clone(),
            software_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        }
    }

    fn peer_url(&self, id: &str) -> Option<String> {
        self.config
            .peers
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.url.clone())
    }

    fn peer_info_from_snapshot(&self, snapshot: &ReplicatedSnapshot) -> NodeInfo {
        let peer = self.config.peers.iter().find(|p| p.id == snapshot.hub_id);
        NodeInfo {
            node_id: snapshot.hub_id.clone(),
            url: peer.map(|p| p.url.clone()),
            role: ClusterRole::Primary,
            term: snapshot.version.generation,
            priority: peer.map_or(u32::MAX, |p| p.priority),
            version: snapshot.version,
            oauth_refresh_providers: None,
            software_version: None,
        }
    }

    /// True if `other` (a Primary) should win over this node's own Primary claim.
    fn outranked_by(&self, inner: &Inner, other: &NodeInfo) -> bool {
        let mine = (
            inner.term,
            Reverse(self.config.priority),
            Reverse(self.config.node_id.as_str()),
        );
        let theirs = (
            other.term,
            Reverse(other.priority),
            Reverse(other.node_id.as_str()),
        );
        theirs > mine
    }

    fn promote_locked(&self, inner: &mut Inner) -> Result<CredentialVersion, ClusterError> {
        let version = self.store.bump_generation()?;
        inner.role = ClusterRole::Primary;
        inner.term = version.generation;
        inner.primary = None;
        inner.silent_since = None;
        inner.last_replicated = None;
        tracing::info!(node = %self.config.node_id, ?version, "promoted to primary");
        Ok(version)
    }

    fn step_down_locked(
        &self,
        inner: &mut Inner,
        new_primary: Option<&NodeInfo>,
        now: DateTime<Utc>,
    ) {
        tracing::info!(
            node = %self.config.node_id,
            to = new_primary.map(|p| p.node_id.as_str()),
            "stepping down to standby"
        );
        inner.role = ClusterRole::Standby;
        inner.term = 0;
        inner.last_replicated = None;
        inner.primary = None;
        inner.silent_since = Some(now);
        if let Some(p) = new_primary {
            self.follow(inner, p, now);
        }
    }

    /// Standby: record `primary` as alive at `now`.
    fn follow(&self, inner: &mut Inner, primary: &NodeInfo, now: DateTime<Utc>) {
        if inner.role != ClusterRole::Standby {
            return;
        }
        inner.primary = Some(KnownPrimary {
            id: primary.node_id.clone(),
            url: primary
                .url
                .clone()
                .or_else(|| self.peer_url(&primary.node_id)),
            last_seen: now,
        });
    }

    fn observe_peer(
        &self,
        inner: &mut Inner,
        info: &NodeInfo,
        rtt_ms: Option<u64>,
        now: DateTime<Utc>,
    ) {
        let local = self.store.cluster_version();
        let entry = inner
            .peers
            .entry(info.node_id.clone())
            .or_insert_with(|| PeerStatus {
                id: info.node_id.clone(),
                url: info.url.clone().unwrap_or_default(),
                role: info.role,
                reachable: true,
                generation: 0,
                seq: 0,
                last_seen: None,
                rtt_ms: None,
                sync_lag_ms: None,
                oauth_refresh_providers: None,
                software_version: None,
            });
        entry.role = info.role;
        entry.reachable = true;
        entry.generation = info.version.generation;
        entry.seq = info.version.seq;
        entry.last_seen = Some(now);
        if rtt_ms.is_some() {
            entry.rtt_ms = rtt_ms;
        }
        entry.sync_lag_ms = (info.version == local).then_some(0);
        if let Some(providers) = &info.oauth_refresh_providers {
            entry.oauth_refresh_providers = Some(providers.clone());
        }
        if let Some(ver) = &info.software_version {
            entry.software_version = Some(ver.clone());
        }
    }

    /// Folds a peer's reply into our view, resolving dual-Primary claims.
    fn on_peer_reply(&self, node: &NodeInfo, rtt_ms: Option<u64>) {
        let now = self.clock.now();
        let mut inner = self.lock();
        inner.last_peer_ack = Some(now);
        self.observe_peer(&mut inner, node, rtt_ms, now);
        if node.role != ClusterRole::Primary {
            return;
        }
        match inner.role {
            ClusterRole::Standby => self.follow(&mut inner, node, now),
            ClusterRole::Primary if self.outranked_by(&inner, node) => {
                self.step_down_locked(&mut inner, Some(node), now);
            }
            _ => {}
        }
    }

    fn unreachable(&self, peer_id: &str, err: ClusterError) -> ClusterError {
        if let Some(p) = self.lock().peers.get_mut(peer_id) {
            p.reachable = false;
            p.rtt_ms = None;
        }
        err
    }

    fn rejected(&self, peer_id: &str, status: StatusCode) -> ClusterError {
        ClusterError::PeerRejected {
            peer: peer_id.to_string(),
            status: status.as_u16(),
        }
    }

    async fn post<B: Serialize>(
        &self,
        peer_id: &str,
        base_url: &str,
        path: &str,
        body: &B,
    ) -> Result<(StatusCode, Bytes, u64), ClusterError> {
        let url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let started = Instant::now();
        let resp = self
            .http
            .post(url)
            .header(CLUSTER_AUTH_HEADER, self.auth_token.expose_secret())
            .json(body)
            .send()
            .await
            .map_err(|e| ClusterError::Transport(format!("{peer_id}: {}", e.without_url())))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ClusterError::Transport(format!("{peer_id}: {}", e.without_url())))?;
        let rtt = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok((status, bytes, rtt))
    }
}

fn parse<T: DeserializeOwned>(peer: &str, body: &[u8]) -> Result<T, ClusterError> {
    serde_json::from_slice(body).map_err(|e| ClusterError::InvalidResponse {
        peer: peer.to_string(),
        message: e.to_string(),
    })
}
