//! Stateless edge forwarder: streams requests to the first healthy hub, failing over
//! to the next one before any response bytes reach the client.

use crate::ClusterError;
use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, TryStreamExt};
use http::header::{self, HeaderName};
use http::{HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use switchgear_core::EdgeConfig;

/// Response body streamed straight from the hub, chunk for chunk.
pub type ForwardBody = Pin<Box<dyn Stream<Item = Result<Bytes, ClusterError>> + Send + 'static>>;

/// Observed health of one hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubHealth {
    pub url: String,
    pub healthy: bool,
    pub last_error: Option<String>,
    pub rtt_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub last_checked: Option<DateTime<Utc>>,
}

/// A hub's response whose head has arrived; the body has not been read yet.
pub struct ForwardedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// Which hub answered.
    pub hub_url: String,
    pub body: ForwardBody,
}

impl fmt::Debug for ForwardedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardedResponse")
            .field("status", &self.status)
            .field("hub_url", &self.hub_url)
            .finish_non_exhaustive()
    }
}

impl ForwardedResponse {
    /// Converts into an axum response that streams the hub's body unchanged.
    pub fn into_response(self) -> axum::response::Response {
        let mut resp = axum::response::Response::new(Body::from_stream(self.body));
        *resp.status_mut() = self.status;
        *resp.headers_mut() = self.headers;
        resp
    }
}

/// Edge-mode reverse proxy over an ordered list of hubs. Holds no credentials.
pub struct EdgeForwarder {
    config: EdgeConfig,
    client: reqwest::Client,
    /// Longest wait for a hub's response head before failing over to the next hub.
    header_timeout: Duration,
    health: Mutex<Vec<HubHealth>>,
}

impl fmt::Debug for EdgeForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeForwarder")
            .field("hubs", &self.config.hubs)
            .finish_non_exhaustive()
    }
}

impl EdgeForwarder {
    pub fn new(config: EdgeConfig) -> Result<Self, ClusterError> {
        if config.hubs.is_empty() {
            return Err(ClusterError::NoHubs);
        }
        // No overall timeout: SSE responses stay open for as long as the model streams.
        // Only the wait for the response head is bounded (see `forward`).
        // Redirects are never followed: a hub has no reason to send one, and following it
        // would re-send the client's request (and its credentials) somewhere else.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(config.connect_timeout_ms.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| ClusterError::Config(e.to_string()))?;
        let health = config
            .hubs
            .iter()
            .map(|url| HubHealth {
                url: url.trim_end_matches('/').to_string(),
                healthy: true,
                last_error: None,
                rtt_ms: None,
                consecutive_failures: 0,
                last_checked: None,
            })
            .collect();
        Ok(Self {
            header_timeout: Duration::from_millis(config.connect_timeout_ms.max(1000)),
            config,
            client,
            health: Mutex::new(health),
        })
    }

    /// Overrides how long `forward` waits for a hub's response head (status and headers)
    /// before failing over. Defaults to `max(connect_timeout_ms, 1s)`.
    ///
    /// A hub passes upstream headers through as they arrive, so for a non-streaming
    /// request the head only comes once the model has finished: set this above the
    /// longest such request you expect, or it will be abandoned and retried elsewhere.
    pub fn with_header_timeout(mut self, timeout: Duration) -> Self {
        self.header_timeout = timeout;
        self
    }

    pub fn header_timeout(&self) -> Duration {
        self.header_timeout
    }

    pub fn config(&self) -> &EdgeConfig {
        &self.config
    }

    pub fn hub_health(&self) -> Vec<HubHealth> {
        self.lock().clone()
    }

    /// Checks `GET <hub>/healthz` on every hub concurrently and records the results.
    pub async fn probe_hubs(&self) -> Vec<HubHealth> {
        let urls: Vec<String> = self.lock().iter().map(|h| h.url.clone()).collect();
        let timeout = Duration::from_millis(self.config.connect_timeout_ms.max(1) * 2);
        let probes = urls.iter().map(|url| async move {
            let started = Instant::now();
            let result = self
                .client
                .get(format!("{url}/healthz"))
                .timeout(timeout)
                .send()
                .await;
            (started.elapsed(), result)
        });
        let results = futures_util::future::join_all(probes).await;
        for (idx, (elapsed, result)) in results.into_iter().enumerate() {
            match result {
                Ok(resp) if resp.status().is_success() => self.mark_success(idx, elapsed),
                Ok(resp) => {
                    self.mark_failure(idx, format!("health check returned {}", resp.status()))
                }
                Err(e) => self.mark_failure(idx, e.without_url().to_string()),
            }
        }
        self.hub_health()
    }

    /// Probes every `health_check_interval_ms` until the returned task is aborted.
    pub fn spawn_health_checks(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        let interval = Duration::from_millis(this.config.health_check_interval_ms.max(100));
        tokio::spawn(async move {
            loop {
                this.probe_hubs().await;
                tokio::time::sleep(interval).await;
            }
        })
    }

    /// Forwards one request, trying healthy hubs in priority order, then the rest.
    ///
    /// A transport error, no response head within the header timeout (a hub that accepts
    /// the connection but never answers), or a `502`/`503`/`504` head marks that hub
    /// unhealthy and the request is retried on the next hub. Once a hub answers otherwise, its body is
    /// streamed through unchanged (no buffering), so SSE events arrive as sent.
    /// If every hub fails and at least one answered with a gateway error, that last
    /// answer is returned so the client sees the upstream status.
    pub async fn forward(
        &self,
        method: Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<ForwardedResponse, ClusterError> {
        if !path_and_query.starts_with('/') {
            return Err(ClusterError::Config("path must start with '/'".into()));
        }
        let request_headers = strip_hop_by_hop(headers);
        let order = self.attempt_order();
        let mut last_error = String::from("no hub attempted");
        let mut last_gateway: Option<(String, reqwest::Response)> = None;

        for idx in order {
            let hub = self.lock()[idx].url.clone();
            let started = Instant::now();
            let send = self
                .client
                .request(method.clone(), format!("{hub}{path_and_query}"))
                .headers(request_headers.clone())
                .body(body.clone())
                .send();
            // Bounds only the response head; the body below streams for as long as it lasts.
            let Ok(result) = tokio::time::timeout(self.header_timeout, send).await else {
                last_error = format!(
                    "{hub}: no response headers within {} ms",
                    self.header_timeout.as_millis()
                );
                self.mark_failure(idx, last_error.clone());
                tracing::warn!(%hub, error = %last_error, "hub silent; trying next");
                continue;
            };
            match result {
                Ok(resp) if is_gateway_failure(resp.status()) => {
                    last_error = format!("{hub} answered {}", resp.status());
                    self.mark_failure(idx, last_error.clone());
                    tracing::warn!(%hub, status = %resp.status(), "hub unavailable; trying next");
                    last_gateway = Some((hub, resp));
                }
                Ok(resp) => {
                    self.mark_success(idx, started.elapsed());
                    return Ok(into_forwarded(hub, resp));
                }
                Err(e) => {
                    last_error = format!("{hub}: {}", e.without_url());
                    self.mark_failure(idx, last_error.clone());
                    tracing::warn!(%hub, error = %last_error, "hub unreachable; trying next");
                }
            }
        }
        match last_gateway {
            Some((hub, resp)) => Ok(into_forwarded(hub, resp)),
            None => Err(ClusterError::AllHubsFailed(last_error)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<HubHealth>> {
        self.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn attempt_order(&self) -> Vec<usize> {
        let health = self.lock();
        let healthy = (0..health.len()).filter(|&i| health[i].healthy);
        let unhealthy = (0..health.len()).filter(|&i| !health[i].healthy);
        healthy.chain(unhealthy).collect()
    }

    fn mark_success(&self, idx: usize, rtt: Duration) {
        let mut health = self.lock();
        let h = &mut health[idx];
        h.healthy = true;
        h.consecutive_failures = 0;
        h.last_error = None;
        h.rtt_ms = Some(u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX));
        h.last_checked = Some(Utc::now());
    }

    fn mark_failure(&self, idx: usize, error: String) {
        let mut health = self.lock();
        let h = &mut health[idx];
        h.healthy = false;
        h.consecutive_failures = h.consecutive_failures.saturating_add(1);
        h.last_error = Some(error);
        h.rtt_ms = None;
        h.last_checked = Some(Utc::now());
    }
}

fn is_gateway_failure(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

fn into_forwarded(hub_url: String, resp: reqwest::Response) -> ForwardedResponse {
    let status = resp.status();
    let headers = strip_hop_by_hop(resp.headers());
    let body = resp
        .bytes_stream()
        .map_err(|e| ClusterError::Stream(e.without_url().to_string()));
    ForwardedResponse {
        status,
        headers,
        hub_url,
        body: Box::pin(body),
    }
}

/// Copies `headers` minus hop-by-hop ones (RFC 9110 §7.6.1), `Host` and
/// `Content-Length` (recomputed by the client/server), and anything named in `Connection`.
fn strip_hop_by_hop(headers: &HeaderMap) -> HeaderMap {
    const HOP: [HeaderName; 8] = [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::HOST,
    ];
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        if HOP.contains(name)
            || name == header::CONTENT_LENGTH
            || name.as_str() == "keep-alive"
            || name.as_str() == "proxy-connection"
            || named.iter().any(|n| n == name.as_str())
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-private"),
        );
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-private", HeaderValue::from_static("1"));
        h.insert(header::HOST, HeaderValue::from_static("edge.example"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        h.append("x-multi", HeaderValue::from_static("a"));
        h.append("x-multi", HeaderValue::from_static("b"));
        let out = strip_hop_by_hop(&h);
        assert_eq!(out.len(), 3);
        assert_eq!(out[header::CONTENT_TYPE], "application/json");
        assert_eq!(out.get_all("x-multi").iter().count(), 2);
    }

    #[test]
    fn requires_hubs() {
        assert!(matches!(
            EdgeForwarder::new(EdgeConfig::default()),
            Err(ClusterError::NoHubs)
        ));
    }

    #[test]
    fn unhealthy_hubs_go_last() {
        let edge = EdgeForwarder::new(EdgeConfig {
            hubs: vec!["http://a".into(), "http://b/".into(), "http://c".into()],
            ..EdgeConfig::default()
        })
        .unwrap();
        assert_eq!(edge.attempt_order(), vec![0, 1, 2]);
        edge.mark_failure(0, "down".into());
        assert_eq!(edge.attempt_order(), vec![1, 2, 0]);
        edge.mark_success(0, Duration::from_millis(3));
        assert_eq!(edge.attempt_order(), vec![0, 1, 2]);
        assert_eq!(edge.hub_health()[1].url, "http://b");
    }
}
