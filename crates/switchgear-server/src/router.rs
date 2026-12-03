//! Hub router assembly and the serve helper shared by the CLI and tests.

use crate::compat_source::HubCompatSource;
use crate::state::HubState;
use crate::{MAX_PROXY_BODY_BYTES, api, assets, proxy};
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::future::Future;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Builds the hub's full HTTP surface. See the crate docs for the route list.
pub fn build_hub_router(state: Arc<HubState>) -> Router {
    let mut proxy_routes = Router::new()
        .route("/v1/messages", post(proxy::proxy))
        .route("/v1/messages/count_tokens", post(proxy::proxy))
        .route("/v1/responses", post(proxy::proxy_openai_wire))
        .route("/v1/chat/completions", post(proxy::proxy_openai_wire))
        .route("/v1beta/{*rest}", any(proxy::proxy_gemini))
        .route("/v1/typesafe/{*rest}", any(proxy::proxy_typesafe));
    // The compat shim owns `GET /v1/models` when enabled; never register it twice.
    if !state.config.compat.cliproxy {
        proxy_routes = proxy_routes.route("/v1/models", get(proxy::list_models));
    }
    let proxy_routes = proxy_routes
        .layer(DefaultBodyLimit::max(MAX_PROXY_BODY_BYTES))
        .with_state(state.clone());

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .with_state(state.clone())
        .merge(proxy_routes)
        .merge(api::router(state.clone()));

    if state.config.compat.cliproxy {
        app = app.merge(switchgear_compat::compat_router(Arc::new(HubCompatSource(
            state.clone(),
        ))));
    }
    if let Some(coordinator) = &state.coordinator {
        app = app
            .merge(switchgear_cluster::cluster_router(coordinator.clone()))
            .merge(api::internal_cluster_router(state.clone()));
    }
    app.fallback(assets::fallback)
}

/// `GET /healthz`: unauthenticated liveness. Carries no secrets and no account data.
async fn healthz(State(state): State<Arc<HubState>>) -> Json<Value> {
    let version = state.store.cluster_version();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "node_id": state.node_id(),
        "role": state.role(),
        "generation": version.generation,
        "seq": version.seq,
    }))
}

/// Serves `router` on `listener` until `shutdown` resolves, then drains in-flight requests.
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
