//! Shared hub state handed to every handler.

use crate::FORWARD_HEADER_TIMEOUT;
use crate::error::ServerError;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use switchgear_cluster::{ClusterCoordinator, EdgeForwarder};
use switchgear_core::{
    AccountCredentials, AccountId, ClusterRole, EdgeConfig, ExternalSensorReading, LiveFlowEvent,
    ProviderKind, SecretString, SwitchgearConfig,
};
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_providers::{AnthropicProvider, OpenAiConfig, ProviderRegistry};
use switchgear_scheduler::{ClientBreakerTracker, Scheduler, TelemetryTracker};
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
    pub telemetry: Arc<Mutex<TelemetryTracker>>,
    pub breakers: Arc<Mutex<ClientBreakerTracker>>,
    pub sensors: Arc<Mutex<Vec<ExternalSensorReading>>>,
    pub flow_tx: tokio::sync::broadcast::Sender<LiveFlowEvent>,
    pub providers: Arc<ProviderRegistry>,
    pub coordinator: Option<Arc<ClusterCoordinator>>,
    /// Derived from the cluster PSK when `coordinator` is present, for peer-to-peer internal calls.
    pub(crate) cluster_auth_token: Option<SecretString>,
    /// One lock per account serializes its OAuth refreshes: refresh tokens are single-use.
    refresh_locks: Mutex<HashMap<AccountId, Arc<tokio::sync::Mutex<()>>>>,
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
        let cluster_auth_token = match (&coordinator, store.key_ring().cluster_psk) {
            // Fail at startup, not on first replication, if the stored PSK is unusable.
            (Some(_), Some(psk)) => Some(VaultCrypto::from_psk(&psk)?.derive_auth_token()),
            (Some(_), None) => {
                return Err(ServerError::Config(
                    "cluster mode needs a cluster PSK (run `switchgear peer init` or `init --psk-stdin`)"
                        .into(),
                ));
            }
            (None, _) => None,
        };
        let scheduler = Scheduler::with_event_capacity(
            config.routing.clone(),
            config.observability.routing_event_buffer,
        );
        let (flow_tx, _rx) = tokio::sync::broadcast::channel(256);
        let login_provider = AnthropicProvider::from_config(&config.providers.anthropic)
            .map_err(|e| ServerError::Config(format!("anthropic provider: {e}")))?;
        let refresh_providers =
            compute_oauth_refresh_providers(&login_provider, &config.providers.openai);
        if let Some(coord) = &coordinator {
            coord.set_oauth_refresh_providers(refresh_providers);
        }
        Ok(Self {
            config,
            store,
            scheduler: Arc::new(Mutex::new(scheduler)),
            telemetry: Arc::new(Mutex::new(TelemetryTracker::new())),
            breakers: Arc::new(Mutex::new(ClientBreakerTracker::new())),
            sensors: Arc::new(Mutex::new(Vec::new())),
            flow_tx,
            providers,
            coordinator,
            cluster_auth_token,
            refresh_locks: Mutex::new(HashMap::new()),
            forwarders: Mutex::new(HashMap::new()),
            logins: Mutex::new(HashMap::new()),
            login_provider: Arc::new(login_provider),
            started_at: Utc::now(),
        })
    }

    /// Uses `provider` for `switchgear login` code exchanges (tests point it at a mock).
    pub fn with_login_provider(mut self, provider: AnthropicProvider) -> Self {
        self.login_provider = Arc::new(provider);
        if let Some(coord) = &self.coordinator {
            coord.set_oauth_refresh_providers(self.oauth_refresh_providers());
        }
        self
    }

    /// Providers for which this hub has OAuth refresh configured (non-secret capability flags).
    pub fn oauth_refresh_providers(&self) -> Vec<ProviderKind> {
        compute_oauth_refresh_providers(&self.login_provider, &self.config.providers.openai)
    }

    /// Actionable HA mirror parity and OAuth refresh readiness warnings for this hub and its peers.
    pub fn mirror_warnings(&self) -> Vec<String> {
        let local_refresh = self.oauth_refresh_providers();
        let mut oauth_accounts_by_provider: BTreeMap<ProviderKind, Vec<String>> = BTreeMap::new();
        for account in self.store.list_accounts() {
            if !account.config.enabled {
                continue;
            }
            if matches!(
                self.store.get_credentials(&account.config.id),
                Some(AccountCredentials::OAuth(_))
            ) {
                oauth_accounts_by_provider
                    .entry(account.config.provider)
                    .or_default()
                    .push(account.config.id.to_string());
            }
        }

        let mut warnings = Vec::new();
        let peers = self
            .coordinator
            .as_ref()
            .map(|c| c.status().peers)
            .unwrap_or_default();

        for (provider, ids) in &oauth_accounts_by_provider {
            let Some(cfg_key) = oauth_client_id_config_key(*provider) else {
                continue;
            };
            if !local_refresh.contains(provider) {
                warnings.push(format!(
                    "this hub ({}) is missing `{cfg_key}` needed to refresh OAuth account(s): {}",
                    self.node_id(),
                    ids.join(", ")
                ));
            }
            for peer in &peers {
                if !peer.reachable {
                    continue;
                }
                if let Some(peer_refresh) = &peer.oauth_refresh_providers
                    && !peer_refresh.contains(provider)
                {
                    warnings.push(format!(
                        "peer '{}' ({}) is missing `{cfg_key}` — OAuth refresh for {} will fail on failover",
                        peer.id,
                        peer.role,
                        ids.join(", ")
                    ));
                }
            }
        }

        // Flag capability asymmetry even before an OAuth account for that provider is imported.
        for peer in &peers {
            if !peer.reachable {
                continue;
            }
            let Some(peer_refresh) = &peer.oauth_refresh_providers else {
                continue;
            };
            for provider in &local_refresh {
                if oauth_accounts_by_provider.contains_key(provider) {
                    continue;
                }
                if !peer_refresh.contains(provider)
                    && let Some(cfg_key) = oauth_client_id_config_key(*provider)
                {
                    warnings.push(format!(
                        "peer '{}' ({}) is missing `{cfg_key}` configured on this hub ({})",
                        peer.id,
                        peer.role,
                        self.node_id()
                    ));
                }
            }
            for provider in peer_refresh {
                if oauth_accounts_by_provider.contains_key(provider) {
                    continue;
                }
                if !local_refresh.contains(provider)
                    && let Some(cfg_key) = oauth_client_id_config_key(*provider)
                {
                    warnings.push(format!(
                        "this hub ({}) is missing `{cfg_key}` configured on peer '{}' ({})",
                        self.node_id(),
                        peer.id,
                        peer.role
                    ));
                }
            }
        }

        warnings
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

    /// True if this hub is the single writer for replicated state: Standalone, or a
    /// Primary that is not handing leadership over.
    pub fn is_active_writer(&self) -> bool {
        self.coordinator
            .as_ref()
            .is_none_or(|c| c.role() == ClusterRole::Primary && !c.is_stepping_down())
    }

    /// Constant-time check against the store's replicated client-key registry (the single
    /// authority: rotated and revoked keys replicate as newer versions and tombstones).
    pub fn verify_client_key(&self, candidate: &str) -> bool {
        self.store.verify_client_key(candidate).is_some()
    }

    /// Names of every active client key. Never values.
    pub fn client_key_names(&self) -> Vec<String> {
        self.store.client_key_names()
    }

    /// The lock serializing OAuth refreshes of account `id`.
    pub(crate) fn refresh_lock(&self, id: &AccountId) -> Arc<tokio::sync::Mutex<()>> {
        self.refresh_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.clone())
            .or_default()
            .clone()
    }

    pub(crate) fn scheduler(&self) -> MutexGuard<'_, Scheduler> {
        self.scheduler.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn telemetry(&self) -> MutexGuard<'_, TelemetryTracker> {
        self.telemetry.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn breakers(&self) -> MutexGuard<'_, ClientBreakerTracker> {
        self.breakers.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn emit_flow(&self, event: LiveFlowEvent) {
        let _ = self.flow_tx.send(event);
    }

    /// Cached single-hub forwarder for a peer URL (Standby → Primary), waiting up to
    /// [`FORWARD_HEADER_TIMEOUT`] for the Primary's response headers.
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
        let forwarder = Arc::new(forwarder.with_header_timeout(FORWARD_HEADER_TIMEOUT));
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

/// Polls configured read-only external CLI quota sensors and updates `state.sensors`.
pub async fn refresh_sensors(state: &Arc<HubState>) -> Vec<ExternalSensorReading> {
    let readings = if state.config.sensors.antigravity.enabled {
        vec![switchgear_providers::poll_antigravity_sensor(&state.config.sensors.antigravity).await]
    } else {
        Vec::new()
    };
    let mut guard = state.sensors.lock().unwrap_or_else(|e| e.into_inner());
    *guard = readings.clone();
    readings
}

fn compute_oauth_refresh_providers(
    anthropic: &AnthropicProvider,
    openai_cfg: &switchgear_core::OpenAiProviderConfig,
) -> Vec<ProviderKind> {
    let mut providers = Vec::new();
    if anthropic.has_oauth_client_id() {
        providers.push(ProviderKind::Anthropic);
    }
    if !OpenAiConfig::from_provider_config(openai_cfg)
        .oauth_client_id
        .trim()
        .is_empty()
    {
        providers.push(ProviderKind::OpenAi);
    }
    providers
}

fn oauth_client_id_config_key(provider: ProviderKind) -> Option<&'static str> {
    match provider {
        ProviderKind::Anthropic => Some("providers.anthropic.oauth_client_id"),
        ProviderKind::OpenAi => Some("providers.openai.oauth_client_id"),
        _ => None,
    }
}
