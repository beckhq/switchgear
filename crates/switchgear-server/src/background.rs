//! Background loops (cluster heartbeat/replication, housekeeping) and shutdown signal.

use crate::keysync::push_client_keys;
use crate::state::HubState;
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use switchgear_cluster::ClusterAction;
use tokio::task::JoinHandle;

/// Push client keys to peers at least this often (in cluster ticks) even if unchanged,
/// so a restarted Standby catches up.
const KEY_SYNC_EVERY_TICKS: u64 = 30;
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(30);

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
/// while Standby. Client keys are mirrored to peers whenever they change.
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
            let mut ticks: u64 = 0;
            loop {
                ticker.tick().await;
                ticks = ticks.wrapping_add(1);
                let action = coordinator.tick(Utc::now());
                let mut sync_keys =
                    state.take_keys_dirty() || ticks % KEY_SYNC_EVERY_TICKS == 1;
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
                        sync_keys = true;
                    }
                    ClusterAction::Promoted { version } => {
                        tracing::warn!(?version, "promoted to primary");
                        coordinator.send_heartbeat().await;
                        sync_keys = true;
                    }
                    ClusterAction::PromotionFailed { error } => {
                        tracing::error!(%error, "promotion failed");
                    }
                    ClusterAction::Watching { .. } | ClusterAction::Idle => {}
                }
                if sync_keys {
                    push_client_keys(&state).await;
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
