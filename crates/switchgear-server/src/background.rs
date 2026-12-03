//! Background loops (cluster heartbeat/replication, housekeeping) and shutdown signal.

use crate::state::HubState;
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use switchgear_cluster::ClusterAction;
use switchgear_core::{AccountCredentials, AccountId, LiveFlowEvent};
use tokio::task::JoinHandle;

const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(30);
const QUOTA_POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);
const INITIAL_QUOTA_POLL_DELAY: Duration = Duration::from_secs(2);

/// Polls an OAuth account's upstream usage endpoint once and merges the snapshot into the store.
pub async fn poll_account_quota(state: &Arc<HubState>, id: &AccountId) {
    if !state.is_active_writer() {
        return;
    }
    let Some(record) = state.store.get_account(id) else {
        return;
    };
    if !record.config.enabled {
        return;
    }
    let Some(creds) = state.store.get_credentials(id) else {
        return;
    };
    if !matches!(creds, AccountCredentials::OAuth(_)) {
        return;
    }
    let Some(adapter) = state.providers.get(record.config.provider) else {
        return;
    };
    match adapter.poll_quota(&creds).await {
        Ok(snapshot) => {
            if let Err(e) = state.store.update_quota(id, snapshot.clone()) {
                tracing::warn!(account = %id, error = %e, "could not store polled quota");
            } else {
                state
                    .telemetry()
                    .record_quota_observation(id, &snapshot, Utc::now());
                state.push_snapshot_soon();
            }
        }
        Err(e) => {
            tracing::debug!(account = %id, error = %e, "background quota poll skipped");
        }
    }
}

/// Polls all enabled OAuth accounts on the active writer hub.
pub async fn poll_all_account_quotas(state: &Arc<HubState>) {
    if !state.is_active_writer() {
        return;
    }
    for account in state.store.list_accounts() {
        if account.config.enabled {
            poll_account_quota(state, &account.config.id).await;
        }
    }
}

/// Handles to a hub's background tasks. Dropping it aborts them.
#[derive(Debug, Default)]
pub struct BackgroundTasks {
    handles: Vec<JoinHandle<()>>,
}

impl BackgroundTasks {
    /// Stops every task.
    pub fn abort(&mut self) {
        for h in self.handles.drain(..) {
            h.abort();
        }
    }
}

impl Drop for BackgroundTasks {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Starts the cluster loop (when a coordinator is present) and housekeeping.
///
/// The cluster loop runs `reconcile_on_startup` once, then every `heartbeat_interval_ms`
/// calls `tick` and acts on it: heartbeats or snapshot pushes while Primary, promotion
/// while Standby. Client keys replicate inside the snapshots, like accounts.
pub fn spawn_hub_background_tasks(state: Arc<HubState>) -> BackgroundTasks {
    let mut handles = Vec::new();
    if let Some(coordinator) = state.coordinator.clone() {
        let state = state.clone();
        handles.push(tokio::spawn(async move {
            match coordinator.reconcile_on_startup().await {
                Ok(report) => tracing::info!(
                    role = ?report.role,
                    contacted = report.contacted.len(),
                    unreachable = report.unreachable.len(),
                    adopted = report.adopted.len(),
                    "cluster reconcile finished"
                ),
                Err(e) => tracing::warn!(error = %e, "cluster reconcile failed"),
            }
            let interval = Duration::from_millis(state.config.cluster.heartbeat_interval_ms.max(50));
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let action = coordinator.tick(Utc::now());
                match action {
                    ClusterAction::Heartbeat { .. } => {
                        coordinator.send_heartbeat().await;
                    }
                    ClusterAction::Replicate { version } => {
                        match coordinator.push_snapshot_to_peers().await {
                            Ok(results) => {
                                for r in results.iter().filter(|r| r.result.is_err()) {
                                    tracing::debug!(peer = %r.peer_id, ?version, "replication pending");
                                }
                            }
                            Err(e) => tracing::debug!(error = %e, "replication skipped"),
                        }
                    }
                    ClusterAction::Promoted { version } => {
                        tracing::warn!(?version, "promoted to primary");
                        state.emit_flow(LiveFlowEvent::TopologyChanged {
                            timestamp: Utc::now(),
                            active_primary: state.node_id().to_string(),
                            role: coordinator.role().to_string(),
                            generation: version.generation,
                            seq: version.seq,
                        });
                        coordinator.send_heartbeat().await;
                    }
                    ClusterAction::PromotionFailed { error } => {
                        tracing::error!(%error, "promotion failed");
                    }
                    ClusterAction::Watching { .. } | ClusterAction::Idle => {}
                }
            }
        }));
    }
    let housekeeping = state.clone();
    handles.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(HOUSEKEEPING_INTERVAL);
        loop {
            ticker.tick().await;
            let now = Utc::now();
            housekeeping.scheduler().prune_expired(now);
            housekeeping.prune_logins(now);
        }
    }));
    let poller = state.clone();
    handles.push(tokio::spawn(async move {
        tokio::time::sleep(INITIAL_QUOTA_POLL_DELAY).await;
        let mut ticker = tokio::time::interval(QUOTA_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            poll_all_account_quotas(&poller).await;
        }
    }));
    if state.config.sensors.antigravity.enabled {
        let sensor_state = state;
        let interval = Duration::from_secs(
            sensor_state
                .config
                .sensors
                .antigravity
                .interval_secs
                .max(30),
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let readings = crate::state::refresh_sensors(&sensor_state).await;
                for r in &readings {
                    tracing::debug!(
                        sensor = %r.id,
                        status = ?r.status,
                        buckets = r.buckets.len(),
                        "external CLI sensor refreshed"
                    );
                }
            }
        }));
    }
    BackgroundTasks { handles }
}

/// Resolves on Ctrl-C or (on Unix) SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
