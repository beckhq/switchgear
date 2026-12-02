//! `switchgear hub` and `switchgear edge`: the long-running daemons.

use crate::util::{CliError, Result, err, state_dir};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use switchgear_cluster::ClusterCoordinator;
use switchgear_core::{ClusterRole, SecretString, SwitchgearConfig};
use switchgear_providers::ProviderRegistry;
use switchgear_server::{
    HubState, build_edge_router_with_key, build_hub_router, edge_forwarder, is_loopback_host,
    serve, shutdown_signal, spawn_hub_background_tasks,
};
use switchgear_store::{FileStore, VaultCrypto, ensure_private_dir};
use tokio::net::TcpListener;

type ShutdownFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// File (inside the state dir, mode `0600`) holding an edge's client key.
pub const EDGE_KEY_FILE: &str = "edge.key";

pub fn init_tracing(config: &SwitchgearConfig) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .or_else(|_| tracing_subscriber::EnvFilter::try_new(&config.observability.log_level))
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .try_init();
}

async fn bind(config: &SwitchgearConfig) -> Result<TcpListener> {
    let addr = format!("{}:{}", config.server.host, config.server.port);
    TcpListener::bind(&addr)
        .await
        .map_err(|e| CliError(format!("cannot listen on {addr}: {e}")))
}

/// Serves until a shutdown signal, then drains for at most `shutdown_timeout_secs`.
async fn run_until_shutdown<F, Fut>(config: &SwitchgearConfig, start: F) -> Result<()>
where
    F: FnOnce(ShutdownFuture) -> Fut,
    Fut: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(start(Box::pin(async move {
        shutdown_signal().await;
        let _ = tx.send(true);
    })));
    let drain = Duration::from_secs(config.server.shutdown_timeout_secs.max(1));
    tokio::select! {
        res = server => {
            res.map_err(|e| CliError(format!("server task failed: {e}")))??;
        }
        () = async {
            let _ = rx.wait_for(|stopping| *stopping).await;
            tokio::time::sleep(drain).await;
        } => {
            tracing::warn!("in-flight requests did not finish within {}s; exiting", drain.as_secs());
        }
    }
    Ok(())
}

pub async fn run_hub(config_path: &Path, config: SwitchgearConfig) -> Result<()> {
    init_tracing(&config);
    let dir = state_dir(&config)?;
    let store = Arc::new(FileStore::open_or_init(&dir, &config.cluster.node_id)?);
    let coordinator = match config.cluster.role {
        ClusterRole::Edge => {
            return err(format!(
                "{} configures an edge; run `switchgear edge`",
                config_path.display()
            ));
        }
        ClusterRole::Standalone => None,
        ClusterRole::Primary | ClusterRole::Standby => {
            let psk = store.key_ring().cluster_psk.ok_or_else(|| {
                CliError(
                    "cluster role set but no cluster PSK stored; run `switchgear peer init` (primary) \
                     or `switchgear init --role standby --psk-stdin`"
                        .into(),
                )
            })?;
            let crypto = VaultCrypto::from_psk(&psk)?;
            Some(Arc::new(ClusterCoordinator::new(
                config.cluster.clone(),
                store.clone(),
                crypto,
            )?))
        }
    };
    let providers = Arc::new(ProviderRegistry::from_config(&config.providers)?);
    let state = Arc::new(HubState::new(
        config.clone(),
        store.clone(),
        providers,
        coordinator,
    )?);
    let listener = bind(&config).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        node = %config.cluster.node_id,
        role = %state.role(),
        addr = %local_addr,
        accounts = store.list_accounts().len(),
        passthrough = config.server.passthrough,
        state_dir = %dir.display(),
        "switchgear hub listening"
    );
    if config.server.passthrough {
        if is_loopback_host(&config.server.host) {
            tracing::info!(
                addr = %local_addr,
                "Transparent Pass-Through Mode active on loopback (zero-vault local CLI telemetry)"
            );
        } else {
            tracing::warn!(
                host = %config.server.host,
                "server.passthrough is enabled on a non-loopback bind host; passthrough requests will be refused (401) for safety"
            );
        }
    }
    let _tasks = spawn_hub_background_tasks(state.clone());
    let router = build_hub_router(state);
    run_until_shutdown(&config, |shutdown| serve(listener, router, shutdown)).await
}

pub fn read_edge_key(config: &SwitchgearConfig) -> Result<Option<SecretString>> {
    let path = state_dir(config)?.join(EDGE_KEY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let raw = SecretString::new(raw);
            let key = raw.expose_secret().trim();
            Ok((!key.is_empty()).then(|| SecretString::new(key)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => err(format!("cannot read {}: {e}", path.display())),
    }
}

pub async fn run_edge(config: SwitchgearConfig) -> Result<()> {
    init_tracing(&config);
    if config.edge.hubs.is_empty() {
        return err("no hubs configured; run `switchgear init --role edge --hub <url>`");
    }
    ensure_private_dir(&state_dir(&config)?)?;
    let key = read_edge_key(&config)?;
    if key.is_none() {
        tracing::warn!("no edge key stored; clients must present their own hub client key");
    }
    let forwarder = Arc::new(edge_forwarder(config.edge.clone())?);
    let _health = forwarder.spawn_health_checks();
    let listener = bind(&config).await?;
    tracing::info!(
        node = %config.cluster.node_id,
        addr = %listener.local_addr()?,
        hubs = config.edge.hubs.len(),
        "switchgear edge listening"
    );
    let router = build_edge_router_with_key(forwarder, config.cluster.node_id.clone(), key);
    run_until_shutdown(&config, |shutdown| serve(listener, router, shutdown)).await
}
