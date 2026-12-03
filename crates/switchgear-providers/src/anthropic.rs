//! Anthropic native pass-through adapter (Messages API, subscription OAuth and API keys).

use crate::anthropic_oauth;
use crate::http_util::{
    CONTROL_BODY_CAP, check_failover_status, read_body_limited, require_success, transport_err,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use http::header::{self, HeaderName};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;
use switchgear_core::{
    AccountCredentials, AnthropicProviderConfig, ModelInfo, OAuthTokens, OverageState,
    ProviderAdapter, ProviderError, ProviderKind, ProxyRequest, ProxyResponse, QuotaSnapshot,
    WindowState, WindowStatus,
};

/// Environment variable supplying an explicit Anthropic OAuth client ID when not set in config.
pub const ANTHROPIC_OAUTH_CLIENT_ID_ENV: &str = "SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID";

/// Length of the 5-hour session window, in seconds.
pub const SESSION_WINDOW_SECS: u64 = 5 * 60 * 60;
/// Length of the 7-day weekly window, in seconds.
pub const WEEKLY_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

/// Beta flag Anthropic requires alongside an OAuth bearer token.
pub const OAUTH_BETA: &str = "oauth-2025-04-20";
/// `anthropic-version` sent when the client didn't send one.
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// Models reported by [`AnthropicProvider::list_models`] when upstream can't list them.
pub const FALLBACK_MODELS: &[&str] = &[
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-fable-5-2",
    "claude-opus-5",
    "claude-sonnet-5",
    "claude-opus-4-8",
    "claude-haiku-4-5",
];

const ANTHROPIC_BETA: HeaderName = HeaderName::from_static("anthropic-beta");
const ANTHROPIC_VERSION: HeaderName = HeaderName::from_static("anthropic-version");
const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

/// Endpoints, OAuth client settings and timeouts. Every URL can point at a local mock.
#[derive(Debug, Clone)]
pub struct AnthropicConfig {
    /// API origin; requests go to `{base_url}{path_and_query}`.
    pub base_url: String,
    /// Browser page that starts the OAuth login.
    pub authorize_url: String,
    /// OAuth token endpoint (code exchange and refresh).
    pub token_url: String,
    /// Subscription usage endpoint polled by [`AnthropicProvider::poll_quota`].
    pub usage_url: String,
    /// Public OAuth client ID.
    pub client_id: String,
    /// Scopes requested at login.
    pub scopes: Vec<String>,
    /// Redirect URI for the manual copy-the-code flow.
    pub redirect_uri: String,
    /// `anthropic-version` added when the client sent none.
    pub anthropic_version: String,
    /// Beta flag merged into `anthropic-beta` for OAuth requests.
    pub oauth_beta: String,
    /// TCP + TLS connect timeout for every request.
    pub connect_timeout: Duration,
    /// Whole-request timeout for control-plane calls (tokens, usage, models).
    pub request_timeout: Duration,
    /// Longest gap between two reads of a proxied response; `None` disables it.
    /// (No total timeout applies to proxied requests: long generations stream for minutes.)
    pub stream_idle_timeout: Option<Duration>,
}

impl Default for AnthropicConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.anthropic.com".into(),
            authorize_url: "https://claude.ai/oauth/authorize".into(),
            token_url: "https://console.anthropic.com/v1/oauth/token".into(),
            usage_url: "https://api.anthropic.com/api/oauth/usage".into(),
            client_id: String::new(),
            scopes: ["org:create_api_key", "user:profile", "user:inference"]
                .map(String::from)
                .to_vec(),
            redirect_uri: "https://console.anthropic.com/oauth/code/callback".into(),
            anthropic_version: DEFAULT_ANTHROPIC_VERSION.into(),
            oauth_beta: OAUTH_BETA.into(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            stream_idle_timeout: Some(Duration::from_secs(300)),
        }
    }
}

impl AnthropicConfig {
    /// Builds an [`AnthropicConfig`] from user configuration, falling back to
    /// [`ANTHROPIC_OAUTH_CLIENT_ID_ENV`] when `cfg.oauth_client_id` is unset or blank.
    pub fn from_provider_config(cfg: &AnthropicProviderConfig) -> Self {
        let mut out = Self::default();
        if let Some(id) = cfg
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var(ANTHROPIC_OAUTH_CLIENT_ID_ENV)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        {
            out.client_id = id;
        }
        if let Some(base) = cfg
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.base_url = base.trim_end_matches('/').to_string();
        }
        out
    }

    /// Default settings with every endpoint served from one origin (a mock or test server):
    /// `{origin}/oauth/authorize`, `{origin}/v1/oauth/token`, `{origin}/api/oauth/usage`.
    pub fn single_origin(origin: &str) -> Self {
        let origin = origin.trim_end_matches('/');
        Self {
            base_url: origin.to_string(),
            authorize_url: format!("{origin}/oauth/authorize"),
            token_url: format!("{origin}/v1/oauth/token"),
            usage_url: format!("{origin}/api/oauth/usage"),
            client_id: "test-client-id".into(),
            ..Self::default()
        }
    }
}

/// Anthropic adapter: streaming pass-through, quota sniffing, OAuth refresh, usage polling.
#[derive(Debug, Clone)]
pub struct AnthropicProvider {
    config: AnthropicConfig,
    client: reqwest::Client,
}

impl Default for AnthropicProvider {
    fn default() -> Self {
        Self::new(AnthropicConfig::default()).expect("default reqwest client builds")
    }
}

impl AnthropicProvider {
    pub fn new(config: AnthropicConfig) -> Result<Self, ProviderError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            // Never follow redirects: they could carry account credentials to another host.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("switchgear/", env!("CARGO_PKG_VERSION")));
        if let Some(idle) = config.stream_idle_timeout {
            builder = builder.read_timeout(idle);
        }
        let client = builder.build().map_err(transport_err)?;
        Ok(Self { config, client })
    }

    /// Builds a provider from `[providers.anthropic]` config plus `SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID`.
    pub fn from_config(cfg: &AnthropicProviderConfig) -> Result<Self, ProviderError> {
        Self::new(AnthropicConfig::from_provider_config(cfg))
    }

    /// True when an Anthropic OAuth `client_id` is configured on this provider.
    pub fn has_oauth_client_id(&self) -> bool {
        !self.config.client_id.trim().is_empty()
    }

    /// Uses a caller-supplied client (shared pools, custom TLS). It should not follow redirects.
    pub fn with_client(config: AnthropicConfig, client: reqwest::Client) -> Self {
        Self { config, client }
    }

    /// Transparent Pass-Through Mode: forwards the caller's request and exact upstream auth
    /// headers (`authorization` / `x-api-key`) to `{base_url}{req.path_and_query}` without
    /// storing or logging the caller's credentials. Preserves streaming SSE and non-streaming
    /// responses and passively parses `Anthropic-Ratelimit-Unified-*` quota headers.
    pub async fn proxy_passthrough(
        &self,
        req: ProxyRequest,
        upstream_auth: &HeaderMap,
    ) -> Result<ProxyResponse, ProviderError> {
        let url = self.upstream_url(&req.path_and_query)?;
        let mut headers = forward_request_headers(&req.headers);
        if !headers.contains_key(&ANTHROPIC_VERSION) {
            if let Some(version) = upstream_auth.get(&ANTHROPIC_VERSION) {
                headers.insert(ANTHROPIC_VERSION, version.clone());
            } else {
                headers.insert(
                    ANTHROPIC_VERSION,
                    header_value(&self.config.anthropic_version)?,
                );
            }
        }
        if !headers.contains_key(&ANTHROPIC_BETA) {
            for beta in upstream_auth.get_all(&ANTHROPIC_BETA) {
                headers.append(ANTHROPIC_BETA, beta.clone());
            }
        }

        let mut has_auth = false;
        if let Some(auth) = upstream_auth.get(header::AUTHORIZATION) {
            let mut sensitive = auth.clone();
            sensitive.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, sensitive);
            has_auth = true;
        }
        if let Some(key) = upstream_auth.get(&X_API_KEY) {
            let mut sensitive = key.clone();
            sensitive.set_sensitive(true);
            headers.insert(X_API_KEY, sensitive);
            has_auth = true;
        }
        if !has_auth {
            return Err(ProviderError::AuthFailed {
                message: "passthrough request is missing authorization or x-api-key header".into(),
            });
        }

        let resp = self
            .client
            .request(req.method, url)
            .headers(headers)
            .body(req.body)
            .send()
            .await
            .map_err(transport_err)?;

        let quota = parse_quota_headers(resp.headers(), req.model.as_deref());
        let status = resp.status();
        let headers = forward_response_headers(resp.headers());
        let body = resp
            .bytes_stream()
            .map(|chunk| chunk.map_err(transport_err))
            .boxed();
        Ok(ProxyResponse {
            status,
            headers,
            body,
            observed_quota: quota,
        })
    }

    pub fn config(&self) -> &AnthropicConfig {
        &self.config
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Browser URL for a login with `pkce`, using the configured redirect URI.
    pub fn authorize_url(
        &self,
        pkce: &anthropic_oauth::PkceChallenge,
    ) -> Result<String, ProviderError> {
        anthropic_oauth::build_authorize_url(&self.config, pkce, &self.config.redirect_uri)
    }

    /// Completes a login started with [`authorize_url`](Self::authorize_url).
    pub async fn exchange_code(
        &self,
        code: &str,
        pkce: &anthropic_oauth::PkceChallenge,
    ) -> Result<OAuthTokens, ProviderError> {
        anthropic_oauth::exchange_authorization_code(
            &self.client,
            &self.config,
            code,
            &pkce.code_verifier,
            &self.config.redirect_uri,
        )
        .await
    }

    /// `{base_url}{path_and_query}`, refusing anything that would leave the configured origin.
    fn upstream_url(&self, path_and_query: &str) -> Result<reqwest::Url, ProviderError> {
        let invalid = || {
            ProviderError::Unsupported(format!(
                "refusing to proxy non-relative path {path_and_query:?}"
            ))
        };
        if !path_and_query.starts_with('/') || path_and_query.starts_with("//") {
            return Err(invalid());
        }
        let base = reqwest::Url::parse(&self.config.base_url).map_err(|e| {
            ProviderError::Unsupported(format!("invalid Anthropic base URL in config: {e}"))
        })?;
        let joined = format!(
            "{}{}",
            self.config.base_url.trim_end_matches('/'),
            path_and_query
        );
        let url = reqwest::Url::parse(&joined).map_err(|_| invalid())?;
        if url.origin() != base.origin() {
            return Err(invalid());
        }
        Ok(url)
    }

    fn control_headers(&self, creds: &AccountCredentials) -> Result<HeaderMap, ProviderError> {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            ANTHROPIC_VERSION,
            header_value(&self.config.anthropic_version)?,
        );
        apply_auth(&mut headers, creds, &self.config.oauth_beta)?;
        Ok(headers)
    }

    async fn get_json(
        &self,
        url: &str,
        creds: &AccountCredentials,
    ) -> Result<Value, ProviderError> {
        let headers = self.control_headers(creds)?;
        let resp = self
            .client
            .get(url)
            .timeout(self.config.request_timeout)
            .headers(headers)
            .send()
            .await
            .map_err(transport_err)?;
        let secrets = [credential_secret(creds)];
        let quota = parse_quota_headers(resp.headers(), None);
        let resp = check_failover_status(resp, quota, &secrets).await?;
        let resp = require_success(resp, &secrets).await?;
        let bytes = read_body_limited(resp, CONTROL_BODY_CAP).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ProviderError::Transport(format!("unreadable JSON from upstream: {e}")))
    }
}

#[async_trait]
impl ProviderAdapter for AnthropicProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }

    fn parse_quota_headers(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
    ) -> Option<QuotaSnapshot> {
        parse_quota_headers(headers, model)
    }

    async fn refresh_oauth(&self, current: &OAuthTokens) -> Result<OAuthTokens, ProviderError> {
        anthropic_oauth::refresh_oauth_tokens(&self.client, &self.config, current).await
    }

    async fn poll_quota(&self, creds: &AccountCredentials) -> Result<QuotaSnapshot, ProviderError> {
        if !matches!(creds, AccountCredentials::OAuth(_)) {
            return Err(ProviderError::Unsupported(
                "usage polling needs a subscription (OAuth) account".into(),
            ));
        }
        let json = self.get_json(&self.config.usage_url, creds).await?;
        Ok(parse_oauth_usage(&json, Utc::now()))
    }

    async fn proxy_request(
        &self,
        creds: &AccountCredentials,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProviderError> {
        let url = self.upstream_url(&req.path_and_query)?;
        let mut headers = forward_request_headers(&req.headers);
        if !headers.contains_key(&ANTHROPIC_VERSION) {
            headers.insert(
                ANTHROPIC_VERSION,
                header_value(&self.config.anthropic_version)?,
            );
        }
        apply_auth(&mut headers, creds, &self.config.oauth_beta)?;

        let resp = self
            .client
            .request(req.method, url)
            .headers(headers)
            .body(req.body)
            .send()
            .await
            .map_err(transport_err)?;

        let quota = parse_quota_headers(resp.headers(), req.model.as_deref());
        let resp = check_failover_status(resp, quota.clone(), &[credential_secret(creds)]).await?;

        let status = resp.status();
        let headers = forward_response_headers(resp.headers());
        let body = resp
            .bytes_stream()
            .map(|chunk| chunk.map_err(transport_err))
            .boxed();
        Ok(ProxyResponse {
            status,
            headers,
            body,
            observed_quota: quota,
        })
    }

    async fn proxy_passthrough(
        &self,
        req: ProxyRequest,
        upstream_auth: &HeaderMap,
    ) -> Result<ProxyResponse, ProviderError> {
        Self::proxy_passthrough(self, req, upstream_auth).await
    }

    async fn list_models(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Vec<ModelInfo>, ProviderError> {
        let url = format!(
            "{}/v1/models?limit=1000",
            self.config.base_url.trim_end_matches('/')
        );
        match self.get_json(&url, creds).await {
            Ok(json) => {
                let models = parse_models(&json);
                Ok(if models.is_empty() {
                    fallback_models()
                } else {
                    models
                })
            }
            // Some account types can't list models; the static list still lets clients pick one.
            Err(ProviderError::UpstreamClientError { status, .. })
                if matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND) =>
            {
                tracing::debug!(%status, "model listing unavailable; using static list");
                Ok(fallback_models())
            }
            Err(ProviderError::AuthFailed { .. })
                if matches!(creds, AccountCredentials::OAuth(_)) =>
            {
                tracing::debug!("OAuth model listing refused; using static list");
                Ok(fallback_models())
            }
            Err(other) => Err(other),
        }
    }
}

// ---------------------------------------------------------------------------
// Headers and auth
// ---------------------------------------------------------------------------

fn header_value(value: &str) -> Result<HeaderValue, ProviderError> {
    HeaderValue::from_str(value)
        .map_err(|_| ProviderError::Unsupported("configured header value is not valid".into()))
}

fn credential_secret(creds: &AccountCredentials) -> &str {
    match creds {
        AccountCredentials::OAuth(tokens) => tokens.access_token.expose_secret(),
        AccountCredentials::ApiKey(key) => key.expose_secret(),
    }
}

/// Request headers never forwarded upstream: hop-by-hop, framing, the client's own auth
/// to switchgear, and client network details.
fn is_stripped_request_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            // Upstream must answer uncompressed so the usage tap can read the stream.
            | "accept-encoding"
            | "authorization"
            | "x-api-key"
            | "cookie"
            | "forwarded"
            | "x-real-ip"
    ) || name.as_str().starts_with("x-forwarded-")
        || name.as_str().starts_with("x-switchgear-")
}

/// Headers named in the `Connection` header are hop-by-hop too (RFC 9110 §7.6.1).
fn connection_listed(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The client's headers minus everything in [`is_stripped_request_header`].
pub fn forward_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let listed = connection_listed(incoming);
    let mut out = HeaderMap::with_capacity(incoming.len());
    for (name, value) in incoming {
        if is_stripped_request_header(name) || listed.iter().any(|l| l == name.as_str()) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Upstream response headers minus hop-by-hop and framing headers (the server re-frames).
fn forward_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let listed = connection_listed(upstream);
    let mut out = HeaderMap::with_capacity(upstream.len());
    for (name, value) in upstream {
        let stripped = matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "set-cookie"
        ) || listed.iter().any(|l| l == name.as_str());
        if !stripped {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

/// Adds account auth: a bearer token plus the OAuth beta flag, or `x-api-key`.
pub fn apply_auth(
    headers: &mut HeaderMap,
    creds: &AccountCredentials,
    oauth_beta: &str,
) -> Result<(), ProviderError> {
    headers.remove(header::AUTHORIZATION);
    headers.remove(&X_API_KEY);
    let invalid = || ProviderError::AuthFailed {
        message: "stored credential is not a valid HTTP header value".into(),
    };
    match creds {
        AccountCredentials::OAuth(tokens) => {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {}", tokens.access_token.expose_secret()))
                    .map_err(|_| invalid())?;
            value.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, value);
            merge_beta(headers, oauth_beta);
        }
        AccountCredentials::ApiKey(key) => {
            let mut value = HeaderValue::from_str(key.expose_secret()).map_err(|_| invalid())?;
            value.set_sensitive(true);
            headers.insert(X_API_KEY, value);
        }
    }
    Ok(())
}

/// Ensures `anthropic-beta` lists `flag` once, keeping the client's flags in order and
/// folding repeated `anthropic-beta` headers into one comma-separated value.
pub fn merge_beta(headers: &mut HeaderMap, flag: &str) {
    let mut flags: Vec<String> = Vec::new();
    for value in headers.get_all(&ANTHROPIC_BETA) {
        let Ok(value) = value.to_str() else { continue };
        for f in value.split(',').map(str::trim).filter(|f| !f.is_empty()) {
            if !flags.iter().any(|existing| existing == f) {
                flags.push(f.to_string());
            }
        }
    }
    if !flags.iter().any(|f| f == flag) {
        flags.push(flag.to_string());
    }
    if let Ok(value) = HeaderValue::from_str(&flags.join(",")) {
        headers.insert(ANTHROPIC_BETA, value);
    }
}

// ---------------------------------------------------------------------------
// Quota header sniffing
// ---------------------------------------------------------------------------

const RATELIMIT_PREFIX: &str = "anthropic-ratelimit-";
const UNIFIED_PREFIX: &str = "anthropic-ratelimit-unified-";

#[derive(Default)]
struct WindowParts {
    utilization: Option<f64>,
    reset_at: Option<DateTime<Utc>>,
    status: Option<WindowStatus>,
}

impl WindowParts {
    /// The observed window, or `None` when neither a usable utilization nor a status was
    /// parsed (absent, or only unparseable or reset-only headers). A synthesized `0.0`
    /// window would otherwise read as a fresh cap, e.g. flip `inferred_has_session_limit`.
    fn into_window(self, window_secs: u64) -> Option<WindowState> {
        if self.utilization.is_none() && self.status.is_none() {
            return None;
        }
        let status = self.status.unwrap_or(WindowStatus::Unknown);
        let utilization = self
            .utilization
            .unwrap_or(if status.is_exhausted() { 1.0 } else { 0.0 });
        Some(WindowState {
            utilization,
            reset_at: self.reset_at,
            status,
            window_secs,
        })
    }
}

/// Parses Anthropic's rate-limit headers into a [`QuotaSnapshot`] observed now.
///
/// See [`parse_quota_headers_at`].
pub fn parse_quota_headers(headers: &HeaderMap, model: Option<&str>) -> Option<QuotaSnapshot> {
    parse_quota_headers_at(headers, model, Utc::now())
}

/// Parses Anthropic's rate-limit headers, case-insensitively, into a [`QuotaSnapshot`].
///
/// * `…-unified-5h-{utilization,reset,status}` → `session_5h` (absent on accounts with
///   no 5-hour cap, so `session_5h` stays `None`).
/// * `…-unified-7d-*` → `weekly_7d`.
/// * `…-unified-7d-<family>-*` (or `7d_<family>`) → `model_buckets[<family>]`, e.g. `opus`;
///   when `model` belongs to a family with a bucket, the bucket is also stored under `model`.
/// * `…-unified-overage-{status,utilization,reset,disabled-reason}` → `overage`.
/// * `…-unified-representative-claim` → `representative_claim`.
/// * Every `anthropic-ratelimit-*` header → `raw_signals`, keyed in Title-Case.
///
/// Returns `None` when the response carried no `anthropic-ratelimit-*` header.
pub fn parse_quota_headers_at(
    headers: &HeaderMap,
    model: Option<&str>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    let mut raw_signals = BTreeMap::new();
    let mut windows: BTreeMap<String, WindowParts> = BTreeMap::new();
    let mut representative_claim = None;
    let mut overage_disabled_reason = None;

    for (name, value) in headers {
        // `HeaderName`s are always lowercase, which makes matching case-insensitive.
        let name = name.as_str();
        if !name.starts_with(RATELIMIT_PREFIX) {
            continue;
        }
        let Ok(value) = value.to_str() else { continue };
        let value = value.trim();
        raw_signals.insert(title_case(name), value.to_string());

        let Some(rest) = name.strip_prefix(UNIFIED_PREFIX) else {
            continue;
        };
        match rest {
            "representative-claim" => representative_claim = Some(value.to_string()),
            "overage-disabled-reason" => overage_disabled_reason = Some(value.to_string()),
            _ => {
                if let Some(window) = rest.strip_suffix("-utilization") {
                    windows.entry(window.to_string()).or_default().utilization =
                        value.parse::<f64>().ok().filter(|v| v.is_finite());
                } else if let Some(window) = rest.strip_suffix("-reset") {
                    windows.entry(window.to_string()).or_default().reset_at = parse_reset(value);
                } else if let Some(window) = rest.strip_suffix("-status") {
                    windows.entry(window.to_string()).or_default().status =
                        Some(WindowStatus::parse(value));
                }
            }
        }
    }

    if raw_signals.is_empty() {
        return None;
    }

    let session_5h = windows
        .remove("5h")
        .and_then(|w| w.into_window(SESSION_WINDOW_SECS));
    let weekly_7d = windows
        .remove("7d")
        .and_then(|w| w.into_window(WEEKLY_WINDOW_SECS));

    let overage_parts = windows.remove("overage");
    let overage = if overage_parts.is_some() || overage_disabled_reason.is_some() {
        let parts = overage_parts.unwrap_or_default();
        Some(OverageState {
            status: parts.status.unwrap_or(WindowStatus::Unknown),
            utilization: parts.utilization,
            reset_at: parts.reset_at,
            disabled_reason: overage_disabled_reason,
        })
    } else {
        None
    };

    let mut model_buckets = BTreeMap::new();
    for (window, parts) in windows {
        let family = window
            .strip_prefix("7d-")
            .or_else(|| window.strip_prefix("7d_"));
        if let Some(family) = family.filter(|f| !f.is_empty())
            && let Some(window) = parts.into_window(WEEKLY_WINDOW_SECS)
        {
            model_buckets.insert(family.to_string(), window);
        }
    }
    alias_model_bucket(&mut model_buckets, model);

    Some(QuotaSnapshot {
        observed_at: Some(now),
        session_5h,
        weekly_7d,
        model_buckets,
        overage,
        representative_claim,
        raw_signals,
    })
}

/// Also files the requested model's family bucket under the exact model id.
fn alias_model_bucket(buckets: &mut BTreeMap<String, WindowState>, model: Option<&str>) {
    let Some(model) = model.map(str::trim).filter(|m| !m.is_empty()) else {
        return;
    };
    let Some(family) = model_family(model) else {
        return;
    };
    if model == family {
        return;
    }
    if let Some(bucket) = buckets.get(family).cloned() {
        buckets.insert(model.to_string(), bucket);
    }
}

/// The model family (`opus`, `sonnet`, `haiku`, `fable`, `mythos`) a model id belongs to.
///
/// Re-exported from `switchgear_core` so the buckets recorded here match the ones the
/// scheduler checks.
pub use switchgear_core::model_family;

/// Unix seconds (integer or fractional), or RFC 3339.
fn parse_reset(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(secs) = value.parse::<i64>() {
        return DateTime::from_timestamp(secs, 0);
    }
    if let Ok(secs) = value.parse::<f64>()
        && secs.is_finite()
    {
        return DateTime::from_timestamp(secs.floor() as i64, 0);
    }
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// `anthropic-ratelimit-unified-7d-utilization` → `Anthropic-Ratelimit-Unified-7d-Utilization`.
pub fn title_case(name: &str) -> String {
    name.split('-')
        .map(|segment| {
            let mut chars = segment.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

// ---------------------------------------------------------------------------
// OAuth usage endpoint
// ---------------------------------------------------------------------------

/// Parses the OAuth usage endpoint's JSON into a [`QuotaSnapshot`] observed at `now`.
///
/// The endpoint reports utilization in percent (`37.0` = 37 % used); the snapshot stores
/// fractions like the headers do. `five_hour` → `session_5h`, `seven_day` → `weekly_7d`,
/// every other `seven_day_<name>` object → `model_buckets[<name>]`, `extra_usage` →
/// `overage`. `raw_signals` gets the header-shaped equivalents (`Anthropic-Ratelimit-Unified-…`).
pub fn parse_oauth_usage(json: &Value, now: DateTime<Utc>) -> QuotaSnapshot {
    let mut snapshot = QuotaSnapshot {
        observed_at: Some(now),
        ..QuotaSnapshot::default()
    };
    let Some(obj) = json.as_object() else {
        return snapshot;
    };

    if let Some(window) = obj
        .get("five_hour")
        .and_then(|v| usage_window(v, SESSION_WINDOW_SECS))
    {
        add_window_signals(&mut snapshot.raw_signals, "5h", &window);
        snapshot.session_5h = Some(window);
    }
    if let Some(window) = obj
        .get("seven_day")
        .and_then(|v| usage_window(v, WEEKLY_WINDOW_SECS))
    {
        add_window_signals(&mut snapshot.raw_signals, "7d", &window);
        snapshot.weekly_7d = Some(window);
    }
    for (key, value) in obj {
        let Some(name) = key.strip_prefix("seven_day_") else {
            continue;
        };
        if let Some(window) = usage_window(value, WEEKLY_WINDOW_SECS) {
            let name = name.to_ascii_lowercase();
            add_window_signals(
                &mut snapshot.raw_signals,
                &format!("7d-{}", name.replace('_', "-")),
                &window,
            );
            snapshot.model_buckets.insert(name, window);
        }
    }
    if let Some(limits) = obj.get("limits").and_then(Value::as_array) {
        for item in limits {
            if item.get("kind").and_then(Value::as_str) != Some("weekly_scoped") {
                continue;
            }
            let Some(name) = item
                .get("scope")
                .and_then(|s| s.get("model"))
                .and_then(|m| m.get("display_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(percent) = item.get("percent").and_then(Value::as_f64) else {
                continue;
            };
            let utilization = percent / 100.0;
            let reset_at = item
                .get("resets_at")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc));
            let status = if utilization >= 1.0 {
                WindowStatus::Rejected
            } else {
                WindowStatus::Allowed
            };
            let bucket = name.to_ascii_lowercase();
            let window = WindowState {
                utilization,
                reset_at,
                status,
                window_secs: WEEKLY_WINDOW_SECS,
            };
            add_window_signals(
                &mut snapshot.raw_signals,
                &format!("7d-{}", bucket.replace('_', "-")),
                &window,
            );
            snapshot.model_buckets.entry(bucket).or_insert(window);
        }
    }
    if let Some(extra) = obj.get("extra_usage").filter(|v| v.is_object()) {
        let enabled = extra.get("is_enabled").and_then(Value::as_bool);
        let utilization = extra
            .get("utilization")
            .and_then(Value::as_f64)
            .map(|pct| pct / 100.0);
        let (status, disabled_reason) = match enabled {
            Some(false) => (
                WindowStatus::Rejected,
                Some("extra_usage_disabled".to_string()),
            ),
            Some(true) if utilization.is_some_and(|u| u >= 1.0) => (WindowStatus::Rejected, None),
            Some(true) => (WindowStatus::Allowed, None),
            None => (WindowStatus::Unknown, None),
        };
        let raw = &mut snapshot.raw_signals;
        raw.insert(
            "Anthropic-Ratelimit-Unified-Overage-Status".into(),
            status_str(status).into(),
        );
        if let Some(u) = utilization {
            raw.insert(
                "Anthropic-Ratelimit-Unified-Overage-Utilization".into(),
                format_fraction(u),
            );
        }
        if let Some(reason) = &disabled_reason {
            raw.insert(
                "Anthropic-Ratelimit-Unified-Overage-Disabled-Reason".into(),
                reason.clone(),
            );
        }
        snapshot.overage = Some(OverageState {
            status,
            utilization,
            reset_at: None,
            disabled_reason,
        });
    }
    snapshot
}

fn usage_window(value: &Value, window_secs: u64) -> Option<WindowState> {
    let utilization = value.get("utilization")?.as_f64()? / 100.0;
    let reset_at = value
        .get("resets_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc));
    let status = if utilization >= 1.0 {
        WindowStatus::Rejected
    } else {
        WindowStatus::Allowed
    };
    Some(WindowState {
        utilization,
        reset_at,
        status,
        window_secs,
    })
}

fn add_window_signals(raw: &mut BTreeMap<String, String>, window: &str, state: &WindowState) {
    let prefix = title_case(&format!("{UNIFIED_PREFIX}{window}"));
    raw.insert(
        format!("{prefix}-Utilization"),
        format_fraction(state.utilization),
    );
    raw.insert(format!("{prefix}-Status"), status_str(state.status).into());
    if let Some(reset) = state.reset_at {
        raw.insert(format!("{prefix}-Reset"), reset.timestamp().to_string());
    }
}

fn format_fraction(value: f64) -> String {
    let s = format!("{value:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() { "0".into() } else { s.into() }
}

fn status_str(status: WindowStatus) -> &'static str {
    match status {
        WindowStatus::Allowed => "allowed",
        WindowStatus::AllowedWarning => "allowed_warning",
        WindowStatus::Rejected => "rejected",
        WindowStatus::Unknown => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

fn parse_models(json: &Value) -> Vec<ModelInfo> {
    json.get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let id = entry.get("id")?.as_str()?.to_string();
            let created = entry
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.timestamp())
                .unwrap_or(0);
            Some(ModelInfo {
                id,
                provider: ProviderKind::Anthropic,
                owned_by: "anthropic".into(),
                created,
            })
        })
        .collect()
}

fn fallback_models() -> Vec<ModelInfo> {
    FALLBACK_MODELS
        .iter()
        .map(|id| ModelInfo {
            id: (*id).to_string(),
            provider: ProviderKind::Anthropic,
            owned_by: "anthropic".into(),
            created: 0,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_case_keys() {
        assert_eq!(
            title_case("anthropic-ratelimit-unified-7d-utilization"),
            "Anthropic-Ratelimit-Unified-7d-Utilization"
        );
        assert_eq!(
            title_case("anthropic-ratelimit-unified-overage-disabled-reason"),
            "Anthropic-Ratelimit-Unified-Overage-Disabled-Reason"
        );
    }

    #[test]
    fn beta_merge_appends_once_and_folds_duplicates() {
        let mut headers = HeaderMap::new();
        merge_beta(&mut headers, OAUTH_BETA);
        assert_eq!(headers[&ANTHROPIC_BETA], OAUTH_BETA);

        let mut headers = HeaderMap::new();
        headers.append(
            &ANTHROPIC_BETA,
            HeaderValue::from_static("a-1, oauth-2025-04-20"),
        );
        headers.append(&ANTHROPIC_BETA, HeaderValue::from_static("b-2,a-1"));
        merge_beta(&mut headers, OAUTH_BETA);
        assert_eq!(headers.get_all(&ANTHROPIC_BETA).iter().count(), 1);
        assert_eq!(headers[&ANTHROPIC_BETA], "a-1,oauth-2025-04-20,b-2");
    }

    #[test]
    fn request_header_filtering() {
        let mut incoming = HeaderMap::new();
        for (k, v) in [
            ("host", "localhost:8317"),
            ("connection", "keep-alive, x-hop"),
            ("x-hop", "1"),
            ("content-length", "12"),
            ("transfer-encoding", "chunked"),
            ("authorization", "Bearer client-proxy-key"),
            ("x-api-key", "client-proxy-key"),
            ("accept-encoding", "gzip"),
            ("x-forwarded-for", "10.0.0.1"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "prompt-caching-2024-07-31"),
            ("content-type", "application/json"),
            ("accept", "text/event-stream"),
            ("user-agent", "claude-cli/test"),
            ("x-stainless-lang", "js"),
        ] {
            incoming.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        let out = forward_request_headers(&incoming);
        let mut names: Vec<_> = out.keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept",
                "anthropic-beta",
                "anthropic-version",
                "content-type",
                "user-agent",
                "x-stainless-lang"
            ]
        );
    }

    #[test]
    fn upstream_url_stays_on_base_origin() {
        let provider =
            AnthropicProvider::new(AnthropicConfig::single_origin("http://127.0.0.1:9/pfx/"))
                .unwrap();
        assert_eq!(
            provider
                .upstream_url("/v1/messages?beta=true")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9/pfx/v1/messages?beta=true"
        );
        for bad in [
            "v1/messages",
            "//evil.example/v1",
            "https://evil.example/v1",
        ] {
            assert!(matches!(
                provider.upstream_url(bad),
                Err(ProviderError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn model_families() {
        assert_eq!(model_family("claude-opus-5-5"), Some("opus"));
        assert_eq!(model_family("Claude-Sonnet-5-5"), Some("sonnet"));
        assert_eq!(model_family("gpt-x"), None);
    }

    #[test]
    fn fraction_formatting() {
        assert_eq!(format_fraction(0.37), "0.37");
        assert_eq!(format_fraction(1.0), "1");
        assert_eq!(format_fraction(0.0), "0");
    }
}
