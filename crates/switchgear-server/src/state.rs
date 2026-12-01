//! Shared hub state handed to every handler.

use crate::error::ServerError;
use crate::keysync::KeyMirror;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use switchgear_cluster::{ClusterCoordinator, EdgeForwarder};
use switchgear_core::{ClusterRole, EdgeConfig, SwitchgearConfig};
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_providers::{AnthropicProvider, ProviderRegistry};
use switchgear_scheduler::Scheduler;
use switchgear_store::{FileStore, VaultCrypto};

/// Pending browser logins are dropped after this long.
pub(crate) const LOGIN_TTL_SECS: i64 = 15 * 60;
/// At most this many logins may be pending at once.
pub(crate) const MAX_PENDING_LOGINS: usize = 8;

pub(crate) struct PendingLogin {
    pub(crate) pkce: PkceChallenge,
    pub(crate) created_at: DateTime<Utc>,
}

/// Everything a hub's handlers share.
pub struct HubState {
    pub config: SwitchgearConfig,
    pub store: Arc<FileStore>,
    pub scheduler: Arc<Mutex<Scheduler>>,
    pub providers: Arc<ProviderRegistry>,
    pub coordinator: Option<Arc<ClusterCoordinator>>,
    pub(crate) cluster_crypto: Option<Arc<VaultCrypto>>,
    pub(crate) key_mirror: KeyMirror,
    /// Set when local client keys change, so the cluster loop pushes them promptly.
    pub(crate) keys_dirty: AtomicBool,
    /// Serializes OAuth refreshes: refresh tokens are single-use.
    pub(crate) refresh_lock: tokio::sync::Mutex<()>,
    forwarders: Mutex<HashMap<String, Arc<EdgeForwarder>>>,
    pub(crate) logins: Mutex<HashMap<String, PendingLogin>>,
    pub(crate) login_provider: Arc<AnthropicProvider>,
    pub(crate) started_at: DateTime<Utc>,
}

impl fmt::Debug for HubState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubState")
            .field("node_id", &self.config.cluster.node_id)
            .field("role", &self.role())
            .finish_non_exhaustive()
    }
}

impl HubState {
    /// Assembles hub state. `coordinator` must be present for Primary/Standby roles.
    pub fn new(
        config: SwitchgearConfig,
        store: Arc<FileStore>,
        providers: Arc<ProviderRegistry>,
        coordinator: Option<Arc<ClusterCoordinator>>,
    ) -> Result<Self, ServerError> {
        if matches!(
            config.cluster.role,
            ClusterRole::Primary | ClusterRole::Standby
        ) && coordinator.is_none()
        {
            return Err(ServerError::Config(format!(
                "role {} needs a cluster coordinator",
                config.cluster.role
            )));
        }
        let cluster_crypto = match (&coordinator, store.key_ring().cluster_psk) {
            (Some(_), Some(psk)) => Some(Arc::new(VaultCrypto::from_psk(&psk)?)),
            (Some(_), None) => {
                return Err(ServerError::Config(
                    "cluster mode needs a cluster PSK (run `switchgear peer init` or `init --psk-stdin`)"
                        .into(),
                ));
            }
            (None, _) => None,
        };
        let key_mirror = KeyMirror::load(
            store.state_dir(),
            &config.cluster.node_id,
            cluster_crypto.as_deref(),
        );
        let scheduler = Scheduler::with_event_capacity(
            config.routing.clone(),
            config.observability.routing_event_buffer,
        );
        let login_provider = AnthropicProvider::new(Default::default())
            .map_err(|e| ServerError::Config(format!("http client: {e}")))?;
        Ok(Self {
            config,
            store,
            scheduler: Arc::new(Mutex::new(scheduler)),
            providers,
            coordinator,
            cluster_crypto,
            key_mirror,
            keys_dirty: AtomicBool::new(false),
            refresh_lock: tokio::sync::Mutex::new(()),
            forwarders: Mutex::new(HashMap::new()),
            logins: Mutex::new(HashMap::new()),
            login_provider: Arc::new(login_provider),
            started_at: Utc::now(),
        })
    }

    /// Uses `provider` for `switchgear login` code exchanges (tests point it at a mock).
    pub fn with_login_provider(mut self, provider: AnthropicProvider) -> Self {
        self.login_provider = Arc::new(provider);
        self
    }

    /// This hub's current role (Standalone without a coordinator).
    pub fn role(&self) -> ClusterRole {
        self.coordinator
            .as_ref()
            .map_or(ClusterRole::Standalone, |c| c.role())
    }

    pub fn node_id(&self) -> &str {
        &self.config.cluster.node_id
    }

    /// True if this hub may refresh OAuth tokens (Primary or Standalone).
    pub fn can_refresh_credentials(&self) -> bool {
        self.coordinator
            .as_ref()
            .is_none_or(|c| c.can_refresh_credentials())
    }

    /// Constant-time check against local client keys and the cluster mirror.
    pub fn verify_client_key(&self, candidate: &str) -> bool {
        let local = self.store.verify_client_key(candidate).is_some();
        let mirrored = self.key_mirror.verify(candidate);
        local | mirrored
    }

    /// Names of every accepted client key (local and mirrored). Never values.
    pub fn client_key_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.store.key_ring().client_keys.keys().cloned().collect();
        names.extend(self.key_mirror.names());
        names.sort();
        names.dedup();
        names
    }

    pub(crate) fn mark_keys_dirty(&self) {
        self.keys_dirty.store(true, Ordering::Release);
    }

    pub(crate) fn take_keys_dirty(&self) -> bool {
        self.keys_dirty.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn scheduler(&self) -> MutexGuard<'_, Scheduler> {
        self.scheduler.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Cached single-hub forwarder for a peer URL (Standby → Primary, key sync).
    pub(crate) fn forwarder_for(&self, url: &str) -> Option<Arc<EdgeForwarder>> {
        let key = url.trim_end_matches('/').to_string();
        let mut map = self.forwarders.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = map.get(&key) {
            return Some(f.clone());
        }
        let forwarder = EdgeForwarder::new(EdgeConfig {
            hubs: vec![key.clone()],
            connect_timeout_ms: self.config.edge.connect_timeout_ms,
            health_check_interval_ms: self.config.edge.health_check_interval_ms,
        })
        .map_err(|e| tracing::warn!(error = %e, "cannot build peer forwarder"))
        .ok()?;
        let forwarder = Arc::new(forwarder);
        map.insert(key, forwarder.clone());
        Some(forwarder)
    }

    /// Primary only: replicate now instead of waiting for the next tick.
    pub(crate) fn push_snapshot_soon(self: &Arc<Self>) {
        let Some(coordinator) = self.coordinator.clone() else {
            return;
        };
        if coordinator.role() != ClusterRole::Primary {
            return;
        }
        tokio::spawn(async move {
            if let Err(e) = coordinator.push_snapshot_to_peers().await {
                tracing::debug!(error = %e, "snapshot push skipped");
            }
        });
    }

    pub(crate) fn prune_logins(&self, now: DateTime<Utc>) {
        let mut logins = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        logins.retain(|_, l| (now - l.created_at).num_seconds() < LOGIN_TTL_SECS);
    }
}
