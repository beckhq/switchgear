//! Shared OpenAI-wire pass-through adapter engine.
//!
//! Powers every OpenAI-compatible provider (`openai`, `xai`, `openrouter`, `vercel`,
//! `typesafe`, and custom `openai-compat` endpoints such as Ollama/vLLM/LiteLLM).

use crate::anthropic::title_case;
use crate::http_util::{
    CONTROL_BODY_CAP, build_http_client, check_provider_status, credential_secret,
    forward_request_headers, forward_response_headers, join_upstream_url, read_body_limited,
    transport_err, validate_base_url,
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
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig, WindowState, WindowStatus,
};

/// Default base URL for custom OpenAI-compatible endpoints (local Ollama default).
pub const OPENAI_COMPAT_DEFAULT_BASE_URL: &str = "http://127.0.0.1:11434";

/// Default short-horizon window duration (seconds) when OpenAI rate-limit headers omit a reset duration.
const DEFAULT_RATELIMIT_WINDOW_SECS: u64 = 60;

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

/// Configuration for an OpenAI-wire pass-through provider.
#[derive(Debug, Clone)]
pub struct OpenAiCompatConfig {
    pub kind: ProviderKind,
    pub default_base_url: String,
    /// Static `(model_id, owned_by)` fallback list used when `/v1/models` is empty or unavailable.
    pub fallback_models: &'static [(&'static str, &'static str)],
    /// TCP + TLS connect timeout for every request.
    pub connect_timeout: Duration,
    /// Whole-request timeout for control-plane calls (`/v1/models`).
    pub request_timeout: Duration,
    /// Longest idle gap between reads of a proxied stream; `None` disables it.
    pub stream_idle_timeout: Option<Duration>,
}

impl Default for OpenAiCompatConfig {
    fn default() -> Self {
        Self::new(
            ProviderKind::OpenAiCompat,
            OPENAI_COMPAT_DEFAULT_BASE_URL,
            &[],
        )
    }
}

impl OpenAiCompatConfig {
    pub fn new(
        kind: ProviderKind,
        default_base_url: impl Into<String>,
        fallback_models: &'static [(&'static str, &'static str)],
    ) -> Self {
        Self {
            kind,
            default_base_url: default_base_url.into().trim_end_matches('/').to_string(),
            fallback_models,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            stream_idle_timeout: Some(Duration::from_secs(300)),
        }
    }

    /// Applies an optional `base_url` override from `[providers.<name>]`.
    pub fn with_upstream_config(mut self, cfg: &UpstreamProviderConfig) -> Self {
        if let Some(base) = cfg
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.default_base_url = base.trim_end_matches('/').to_string();
        }
        self
    }
}

/// Reusable OpenAI-wire native pass-through adapter.
#[derive(Debug, Clone)]
pub struct OpenAiCompatProvider {
    config: OpenAiCompatConfig,
    client: reqwest::Client,
}

impl Default for OpenAiCompatProvider {
    fn default() -> Self {
        Self::new(OpenAiCompatConfig::default()).expect("default reqwest client builds")
    }
}

impl OpenAiCompatProvider {
    pub fn new(config: OpenAiCompatConfig) -> Result<Self, ProviderError> {
        validate_base_url(&config.default_base_url)?;
        let client = build_http_client(config.connect_timeout, config.stream_idle_timeout)?;
        Ok(Self { config, client })
    }

    /// Builds a generic `openai-compat` provider from `[providers.openai_compat]`.
    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        Self::new(OpenAiCompatConfig::default().with_upstream_config(cfg))
    }

    /// Builds a concrete OpenAI-wire provider using its kind, default URL, fallbacks, and config.
    pub fn for_provider(
        kind: ProviderKind,
        default_base_url: &str,
        fallback_models: &'static [(&'static str, &'static str)],
        cfg: &UpstreamProviderConfig,
    ) -> Result<Self, ProviderError> {
        Self::new(
            OpenAiCompatConfig::new(kind, default_base_url, fallback_models)
                .with_upstream_config(cfg),
        )
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        &self.config
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    fn effective_base_url<'a>(&'a self, override_url: Option<&'a str>) -> &'a str {
        override_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.default_base_url)
    }

    fn upstream_url(
        &self,
        override_base_url: Option<&str>,
        path_and_query: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        let base = self.effective_base_url(override_base_url);
        join_upstream_url(base, path_and_query, true)
    }

    fn fallback_models(&self) -> Vec<ModelInfo> {
        self.config
            .fallback_models
            .iter()
            .map(|(id, owned_by)| ModelInfo {
                id: (*id).to_string(),
                provider: self.config.kind,
                owned_by: (*owned_by).to_string(),
                created: 0,
            })
            .collect()
    }
}

#[async_trait]
impl ProviderAdapter for OpenAiCompatProvider {
    fn kind(&self) -> ProviderKind {
        self.config.kind
    }

    fn parse_quota_headers(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
    ) -> Option<QuotaSnapshot> {
        parse_openai_quota_headers(headers, model)
    }

    async fn refresh_oauth(&self, _current: &OAuthTokens) -> Result<OAuthTokens, ProviderError> {
        Err(ProviderError::Unsupported(
            "not applicable for API-key accounts".into(),
        ))
    }

    async fn poll_quota(
        &self,
        _creds: &AccountCredentials,
    ) -> Result<QuotaSnapshot, ProviderError> {
        Err(ProviderError::Unsupported(
            "not applicable for API-key accounts".into(),
        ))
    }

    async fn proxy_request(
        &self,
        creds: &AccountCredentials,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProviderError> {
        let url = self.upstream_url(req.base_url.as_deref(), &req.path_and_query)?;
        let mut headers = forward_request_headers(&req.headers);
        apply_bearer_auth(&mut headers, creds)?;

        let resp = self
            .client
            .request(req.method, url)
            .headers(headers)
            .body(req.body)
            .send()
            .await
            .map_err(transport_err)?;

        let quota = parse_openai_quota_headers(resp.headers(), req.model.as_deref());
        let resp = check_provider_status(resp, quota.clone(), &[credential_secret(creds)]).await?;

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
        let url = self.upstream_url(req.base_url.as_deref(), &req.path_and_query)?;
        let mut headers = forward_request_headers(&req.headers);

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
                message: "passthrough request is missing authorization header".into(),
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

        let quota = parse_openai_quota_headers(resp.headers(), req.model.as_deref());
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

    async fn list_models(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Vec<ModelInfo>, ProviderError> {
        let url = self.upstream_url(None, "/v1/models")?;
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        apply_bearer_auth(&mut headers, creds)?;

        let resp = match self
            .client
            .get(url)
            .timeout(self.config.request_timeout)
            .headers(headers)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if !self.config.fallback_models.is_empty() {
                    tracing::debug!(provider = %self.config.kind, error = %err, "model listing transport error; using fallback list");
                    return Ok(self.fallback_models());
                }
                return Err(transport_err(err));
            }
        };

        let quota = parse_openai_quota_headers(resp.headers(), None);
        let resp = match check_provider_status(resp, quota, &[credential_secret(creds)]).await {
            Ok(resp) => resp,
            Err(ProviderError::UpstreamClientError { status, .. })
                if matches!(
                    status,
                    StatusCode::BAD_REQUEST
                        | StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                        | StatusCode::NOT_IMPLEMENTED
                ) =>
            {
                tracing::debug!(provider = %self.config.kind, %status, "model listing unavailable; using fallback list");
                return Ok(self.fallback_models());
            }
            Err(ProviderError::Overloaded { status })
                if !self.config.fallback_models.is_empty() =>
            {
                tracing::debug!(provider = %self.config.kind, %status, "model listing overloaded; using fallback list");
                return Ok(self.fallback_models());
            }
            Err(other) => return Err(other),
        };

        let bytes = read_body_limited(resp, CONTROL_BODY_CAP).await?;
        let json: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(err) => {
                if !self.config.fallback_models.is_empty() {
                    tracing::debug!(provider = %self.config.kind, error = %err, "model listing invalid JSON; using fallback list");
                    return Ok(self.fallback_models());
                }
                return Err(ProviderError::Transport(format!(
                    "unreadable JSON from upstream: {err}"
                )));
            }
        };
        let models = parse_openai_models(&json, self.config.kind);
        if models.is_empty() {
            Ok(self.fallback_models())
        } else {
            Ok(models)
        }
    }
}

fn apply_bearer_auth(
    headers: &mut HeaderMap,
    creds: &AccountCredentials,
) -> Result<(), ProviderError> {
    headers.remove(header::AUTHORIZATION);
    headers.remove(&X_API_KEY);
    let secret = credential_secret(creds);
    if secret.trim().is_empty() {
        return Err(ProviderError::AuthFailed {
            message: "stored credential is empty".into(),
        });
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|_| {
        ProviderError::AuthFailed {
            message: "stored credential is not a valid HTTP header value".into(),
        }
    })?;
    value.set_sensitive(true);
    headers.insert(header::AUTHORIZATION, value);
    Ok(())
}

fn parse_openai_models(json: &Value, kind: ProviderKind) -> Vec<ModelInfo> {
    json.get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let id = entry.get("id")?.as_str()?.trim();
            if id.is_empty() {
                return None;
            }
            let owned_by = entry
                .get("owned_by")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| kind.as_str())
                .to_string();
            let created = entry
                .get("created")
                .and_then(Value::as_i64)
                .or_else(|| {
                    entry
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|t| t.timestamp())
                })
                .unwrap_or(0);
            Some(ModelInfo {
                id: id.to_string(),
                provider: kind,
                owned_by,
                created,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Passive x-ratelimit-* quota header sniffing
// ---------------------------------------------------------------------------

const RATELIMIT_PREFIX: &str = "x-ratelimit-";

/// Parses OpenAI-style `x-ratelimit-*` headers into a [`QuotaSnapshot`] observed now.
pub fn parse_openai_quota_headers(
    headers: &HeaderMap,
    model: Option<&str>,
) -> Option<QuotaSnapshot> {
    parse_openai_quota_headers_at(headers, model, Utc::now())
}

/// Parses OpenAI-style `x-ratelimit-*` headers at an explicit observation time `now`.
///
/// Supports:
/// - `x-ratelimit-limit-requests`, `x-ratelimit-remaining-requests`, `x-ratelimit-reset-requests`
/// - `x-ratelimit-limit-tokens`, `x-ratelimit-remaining-tokens`, `x-ratelimit-reset-tokens`
///
/// Utilization is computed as `1.0 - remaining / limit`, clamped to `[0.0, 1.0]`. When both
/// request and token windows are present, the tighter (higher-utilization) window populates
/// `session_5h` and sets `representative_claim` (`"tokens"` or `"requests"`).
pub fn parse_openai_quota_headers_at(
    headers: &HeaderMap,
    _model: Option<&str>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    let mut raw_signals = BTreeMap::new();
    let mut limit_requests: Option<f64> = None;
    let mut remaining_requests: Option<f64> = None;
    let mut reset_requests: Option<(DateTime<Utc>, u64)> = None;
    let mut limit_tokens: Option<f64> = None;
    let mut remaining_tokens: Option<f64> = None;
    let mut reset_tokens: Option<(DateTime<Utc>, u64)> = None;

    for (name, value) in headers {
        let name = name.as_str();
        if !name.starts_with(RATELIMIT_PREFIX) {
            continue;
        }
        let Ok(value) = value.to_str() else { continue };
        let value = value.trim();
        raw_signals.insert(title_case(name), value.to_string());

        match name {
            "x-ratelimit-limit-requests" => {
                limit_requests = parse_non_negative_f64(value).filter(|&v| v > 0.0);
            }
            "x-ratelimit-remaining-requests" => {
                remaining_requests = parse_non_negative_f64(value);
            }
            "x-ratelimit-reset-requests" => {
                reset_requests = parse_reset_hint(value, now);
            }
            "x-ratelimit-limit-tokens" => {
                limit_tokens = parse_non_negative_f64(value).filter(|&v| v > 0.0);
            }
            "x-ratelimit-remaining-tokens" => {
                remaining_tokens = parse_non_negative_f64(value);
            }
            "x-ratelimit-reset-tokens" => {
                reset_tokens = parse_reset_hint(value, now);
            }
            _ => {}
        }
    }

    if raw_signals.is_empty() {
        return None;
    }

    let req_window = build_window(limit_requests, remaining_requests, reset_requests);
    let tok_window = build_window(limit_tokens, remaining_tokens, reset_tokens);

    let (session_5h, representative_claim) = match (req_window, tok_window) {
        (Some(req_w), Some(tok_w)) => {
            if tok_w.utilization >= req_w.utilization {
                (Some(tok_w), Some("tokens".to_string()))
            } else {
                (Some(req_w), Some("requests".to_string()))
            }
        }
        (None, Some(tok_w)) => (Some(tok_w), Some("tokens".to_string())),
        (Some(req_w), None) => (Some(req_w), Some("requests".to_string())),
        (None, None) => (None, None),
    };

    Some(QuotaSnapshot {
        observed_at: Some(now),
        session_5h,
        weekly_7d: None,
        model_buckets: BTreeMap::new(),
        overage: None,
        representative_claim,
        raw_signals,
    })
}

fn parse_non_negative_f64(raw: &str) -> Option<f64> {
    raw.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn build_window(
    limit: Option<f64>,
    remaining: Option<f64>,
    reset: Option<(DateTime<Utc>, u64)>,
) -> Option<WindowState> {
    let limit = limit?;
    let remaining = remaining?;
    if limit <= 0.0 {
        return None;
    }
    let utilization = (1.0 - (remaining / limit)).clamp(0.0, 1.0);
    let status = if remaining <= 0.0 || utilization >= 1.0 {
        WindowStatus::Rejected
    } else if utilization >= 0.85 {
        WindowStatus::AllowedWarning
    } else {
        WindowStatus::Allowed
    };
    let (reset_at, window_secs) = match reset {
        Some((at, secs)) => (Some(at), secs.max(DEFAULT_RATELIMIT_WINDOW_SECS)),
        None => (None, DEFAULT_RATELIMIT_WINDOW_SECS),
    };
    Some(WindowState {
        utilization,
        reset_at,
        status,
        window_secs,
    })
}

/// Parses a rate-limit reset value: duration strings (`"12m30s"`, `"1h2m"`, `"600ms"`, `"45s"`),
/// RFC 3339 timestamps, Unix epoch seconds/milliseconds, or bare relative seconds.
pub(crate) fn parse_reset_hint(raw: &str, now: DateTime<Utc>) -> Option<(DateTime<Utc>, u64)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(dur) = parse_duration_str(raw) {
        let delta = chrono::Duration::from_std(dur).ok()?;
        let secs = dur
            .as_secs()
            .max(if dur.subsec_nanos() > 0 { 1 } else { 0 });
        return Some((now + delta, secs));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        let at = dt.with_timezone(&Utc);
        let secs = (at - now).num_seconds().max(0) as u64;
        return Some((at, secs));
    }
    if let Ok(val) = raw.parse::<i64>()
        && val >= 0
    {
        if val >= 1_000_000_000_000 {
            let at = DateTime::from_timestamp_millis(val)?;
            let secs = (at - now).num_seconds().max(0) as u64;
            return Some((at, secs));
        }
        if val >= 1_000_000_000 {
            let at = DateTime::from_timestamp(val, 0)?;
            let secs = (at - now).num_seconds().max(0) as u64;
            return Some((at, secs));
        }
        let at = now + chrono::Duration::seconds(val);
        return Some((at, val as u64));
    }
    if let Ok(val) = raw.parse::<f64>()
        && val.is_finite()
        && val >= 0.0
    {
        if val >= 1_000_000_000.0 {
            let at = DateTime::from_timestamp(val.floor() as i64, 0)?;
            let secs = (at - now).num_seconds().max(0) as u64;
            return Some((at, secs));
        }
        let millis = (val * 1000.0).round() as i64;
        let at = now + chrono::Duration::milliseconds(millis);
        return Some((at, val.ceil() as u64));
    }
    None
}

/// Parses composite duration strings like `"600ms"`, `"45s"`, `"12m30s"`, `"1h2m"`, `"1d3h15m"`,
/// or space-separated forms like `"3h 15m"`.
pub(crate) fn parse_duration_str(raw: &str) -> Option<Duration> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut total_ms: f64 = 0.0;
    let mut parsed_any = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let num_start = i;
        let mut saw_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || (!saw_dot && bytes[i] == b'.')) {
            if bytes[i] == b'.' {
                saw_dot = true;
            }
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num: f64 = raw[num_start..i].parse().ok()?;
        if !num.is_finite() || num < 0.0 {
            return None;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == unit_start {
            return None;
        }
        let unit = raw[unit_start..i].to_ascii_lowercase();
        let mult_ms = match unit.as_str() {
            "ms" => 1.0,
            "s" | "sec" | "secs" | "second" | "seconds" => 1_000.0,
            "m" | "min" | "mins" | "minute" | "minutes" => 60_000.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000.0,
            "d" | "day" | "days" => 86_400_000.0,
            _ => return None,
        };
        total_ms += num * mult_ms;
        parsed_any = true;
    }

    if !parsed_any || !total_ms.is_finite() || total_ms < 0.0 {
        return None;
    }
    Some(Duration::from_millis(total_ms.round() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::tap_usage;
    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::response::Response;
    use axum::routing::{get, post};
    use bytes::Bytes;
    use chrono::TimeZone;
    use http::{Method, Uri};
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use switchgear_core::SecretString;

    async fn spawn(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn duration_string_parsing() {
        assert_eq!(
            parse_duration_str("600ms"),
            Some(Duration::from_millis(600))
        );
        assert_eq!(parse_duration_str("45s"), Some(Duration::from_secs(45)));
        assert_eq!(
            parse_duration_str("12m30s"),
            Some(Duration::from_secs(12 * 60 + 30))
        );
        assert_eq!(
            parse_duration_str("1h2m"),
            Some(Duration::from_secs(3600 + 120))
        );
        assert_eq!(
            parse_duration_str("3h 15m"),
            Some(Duration::from_secs(3 * 3600 + 15 * 60))
        );
        assert_eq!(
            parse_duration_str("1d2h"),
            Some(Duration::from_secs(86400 + 7200))
        );
        assert_eq!(parse_duration_str("1764518400"), None);
        assert_eq!(parse_duration_str("nonsense"), None);
        assert_eq!(parse_duration_str(""), None);
    }

    #[test]
    fn parses_openai_ratelimit_headers_with_durations_and_epochs() {
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-ratelimit-limit-requests", "100".parse().unwrap());
        headers.insert("x-ratelimit-remaining-requests", "80".parse().unwrap());
        headers.insert("x-ratelimit-reset-requests", "12m30s".parse().unwrap());
        headers.insert("x-ratelimit-limit-tokens", "10000".parse().unwrap());
        headers.insert("x-ratelimit-remaining-tokens", "1000".parse().unwrap());
        headers.insert("x-ratelimit-reset-tokens", "45s".parse().unwrap());

        let snap = parse_openai_quota_headers_at(&headers, Some("gpt-5"), now).unwrap();
        assert_eq!(snap.observed_at, Some(now));
        // Token utilization (0.90) is tighter than request utilization (0.20).
        assert_eq!(snap.representative_claim.as_deref(), Some("tokens"));
        let session = snap.session_5h.unwrap();
        assert!((session.utilization - 0.90).abs() < 1e-6);
        assert_eq!(session.status, WindowStatus::AllowedWarning);
        assert_eq!(session.reset_at, Some(now + chrono::Duration::seconds(45)));
        assert_eq!(snap.raw_signals["X-Ratelimit-Limit-Tokens"], "10000");

        // Epoch seconds reset + exhausted window.
        let mut exhausted = HeaderMap::new();
        exhausted.insert("x-ratelimit-limit-requests", "50".parse().unwrap());
        exhausted.insert("x-ratelimit-remaining-requests", "0".parse().unwrap());
        exhausted.insert("x-ratelimit-reset-requests", "1796213400".parse().unwrap());
        let snap = parse_openai_quota_headers_at(&exhausted, None, now).unwrap();
        assert_eq!(snap.representative_claim.as_deref(), Some("requests"));
        let session = snap.session_5h.unwrap();
        assert!((session.utilization - 1.0).abs() < 1e-6);
        assert_eq!(session.status, WindowStatus::Rejected);
        assert_eq!(session.reset_at, DateTime::from_timestamp(1_796_213_400, 0));

        // Sub-second duration (`600ms`) + `1h2m`.
        let mut subsec = HeaderMap::new();
        subsec.insert("x-ratelimit-limit-tokens", "1000".parse().unwrap());
        subsec.insert("x-ratelimit-remaining-tokens", "500".parse().unwrap());
        subsec.insert("x-ratelimit-reset-tokens", "600ms".parse().unwrap());
        let snap = parse_openai_quota_headers_at(&subsec, None, now).unwrap();
        assert_eq!(
            snap.session_5h.unwrap().reset_at,
            Some(now + chrono::Duration::milliseconds(600))
        );

        let mut hourly = HeaderMap::new();
        hourly.insert("x-ratelimit-limit-requests", "100".parse().unwrap());
        hourly.insert("x-ratelimit-remaining-requests", "50".parse().unwrap());
        hourly.insert("x-ratelimit-reset-requests", "1h2m".parse().unwrap());
        let snap = parse_openai_quota_headers_at(&hourly, None, now).unwrap();
        assert_eq!(
            snap.session_5h.unwrap().reset_at,
            Some(now + chrono::Duration::seconds(3720))
        );

        // No ratelimit headers -> None.
        assert!(parse_openai_quota_headers_at(&HeaderMap::new(), None, now).is_none());
    }

    #[test]
    fn upstream_url_deduplicates_v1_and_validates_scheme() {
        let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::OpenRouter,
            "https://openrouter.ai/api",
            &[],
        ))
        .unwrap();

        assert_eq!(
            provider
                .upstream_url(None, "/v1/chat/completions?stream=true")
                .unwrap()
                .as_str(),
            "https://openrouter.ai/api/v1/chat/completions?stream=true"
        );
        assert_eq!(
            provider
                .upstream_url(
                    Some("https://openrouter.ai/api/v1"),
                    "/v1/chat/completions?stream=true"
                )
                .unwrap()
                .as_str(),
            "https://openrouter.ai/api/v1/chat/completions?stream=true"
        );
        assert_eq!(
            provider
                .upstream_url(Some("https://openrouter.ai/api/v1/"), "/v1/models")
                .unwrap()
                .as_str(),
            "https://openrouter.ai/api/v1/models"
        );

        for bad_base in ["ftp://example.com", "file:///etc/passwd", "not-a-url"] {
            assert!(matches!(
                provider.upstream_url(Some(bad_base), "/v1/models"),
                Err(ProviderError::Unsupported(_))
            ));
        }
        for bad_path in ["v1/models", "//evil.example/v1/models"] {
            assert!(matches!(
                provider.upstream_url(None, bad_path),
                Err(ProviderError::Unsupported(_))
            ));
        }
    }

    #[tokio::test]
    async fn proxies_responses_chat_completions_base_url_override_and_passthrough() {
        #[derive(Default)]
        struct Seen {
            paths: Vec<String>,
            auths: Vec<Option<String>>,
            api_keys: Vec<Option<String>>,
        }
        let seen = Arc::new(Mutex::new(Seen::default()));

        let router = Router::new()
            .route(
                "/v1/responses",
                post(|State(seen): State<Arc<Mutex<Seen>>>, uri: Uri, headers: HeaderMap| async move {
                    let mut s = seen.lock().unwrap();
                    s.paths.push(uri.to_string());
                    s.auths.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                    s.api_keys.push(headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(str::to_string));
                    let sse = concat!(
                        "event: response.created\n",
                        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\"}}\n\n",
                        "event: response.completed\n",
                        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.3-codex\",\"usage\":{\"input_tokens\":500,\"output_tokens\":80,\"input_tokens_details\":{\"cached_tokens\":300}}}}\n\n",
                    );
                    Response::builder()
                        .header("content-type", "text/event-stream")
                        .header("x-ratelimit-limit-tokens", "10000")
                        .header("x-ratelimit-remaining-tokens", "7500")
                        .header("x-ratelimit-reset-tokens", "30s")
                        .body(Body::from(sse))
                        .unwrap()
                }),
            )
            .route(
                "/api/v1/chat/completions",
                post(|State(seen): State<Arc<Mutex<Seen>>>, uri: Uri, headers: HeaderMap| async move {
                    let mut s = seen.lock().unwrap();
                    s.paths.push(uri.to_string());
                    s.auths.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                    s.api_keys.push(headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(str::to_string));
                    let body = json!({
                        "id": "chatcmpl-1",
                        "model": "openai/gpt-5",
                        "usage": {
                            "prompt_tokens": 200,
                            "completion_tokens": 40,
                            "prompt_tokens_details": {"cached_tokens": 50}
                        }
                    });
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/models",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer sk-upstream");
                    let body = json!({
                        "data": [
                            {"id": "gpt-5", "owned_by": "openai", "created": 1760000000}
                        ]
                    });
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap()
                }),
            )
            .with_state(seen.clone());

        let origin = spawn(router).await;
        let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::OpenAi,
            &origin,
            &[("fallback-model", "openai")],
        ))
        .unwrap();
        let creds = AccountCredentials::ApiKey(SecretString::new("sk-upstream"));

        // 1. /v1/responses streaming + auth stripping + quota header + SSE tap.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::AUTHORIZATION, "Bearer client-key".parse().unwrap());
        req_headers.insert("x-api-key", "client-x-key".parse().unwrap());
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/responses?store=false".into(),
                    headers: req_headers,
                    body: Bytes::from_static(br#"{"model":"gpt-5.3-codex"}"#),
                    model: Some("gpt-5.3-codex".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        let quota = resp.observed_quota.unwrap();
        assert!((quota.session_5h.unwrap().utilization - 0.25).abs() < 1e-6);

        let (mut stream, handle) = tap_usage(resp.body);
        while let Some(chunk) = stream.next().await {
            chunk.unwrap();
        }
        {
            let tap = handle.lock();
            assert_eq!(tap.model(), Some("gpt-5.3-codex"));
            assert_eq!(tap.usage().input_tokens, 200);
            assert_eq!(tap.usage().cache_read_input_tokens, 300);
            assert_eq!(tap.usage().output_tokens, 80);
        }

        // 2. Per-account base_url override with /v1 suffix deduplicated against /v1/chat/completions.
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/chat/completions".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"model":"openai/gpt-5"}"#),
                    model: Some("openai/gpt-5".into()),
                    base_url: Some(format!("{origin}/api/v1")),
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);

        // 3. proxy_passthrough forwards caller's Authorization untouched.
        let mut caller_auth = HeaderMap::new();
        caller_auth.insert(
            header::AUTHORIZATION,
            "Bearer caller-passthrough-token".parse().unwrap(),
        );
        let resp = provider
            .proxy_passthrough(
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/responses".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{}"#),
                    model: None,
                    base_url: None,
                },
                &caller_auth,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert!(resp.observed_quota.is_some());

        // 4. list_models.
        let models = provider.list_models(&creds).await.unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "gpt-5");

        let s = seen.lock().unwrap();
        assert_eq!(
            s.paths,
            vec![
                "/v1/responses?store=false",
                "/api/v1/chat/completions",
                "/v1/responses"
            ]
        );
        assert_eq!(
            s.auths,
            vec![
                Some("Bearer sk-upstream".to_string()),
                Some("Bearer sk-upstream".to_string()),
                Some("Bearer caller-passthrough-token".to_string()),
            ]
        );
        assert_eq!(s.api_keys, vec![None, None, None]);
    }

    #[tokio::test]
    async fn classifies_429_401_5xx_4xx_and_unsupported_ops() {
        let router = Router::new()
            .route(
                "/v1/rate-limited",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header("retry-after", "19")
                        .header("x-ratelimit-limit-requests", "10")
                        .header("x-ratelimit-remaining-requests", "0")
                        .header("x-ratelimit-reset-requests", "19s")
                        .body(Body::from(r#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#))
                        .unwrap()
                }),
            )
            .route(
                "/v1/auth-fail",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(Body::from(
                            r#"{"error":{"type":"invalid_api_key","message":"bad key sk-secret-123"}}"#,
                        ))
                        .unwrap()
                }),
            )
            .route("/v1/server-err", post(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .route(
                "/v1/bad-req",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Body::from(r#"{"error":{"type":"invalid_request_error","message":"bad param"}}"#))
                        .unwrap()
                }),
            )
            .route("/v1/models", get(|| async { StatusCode::NOT_FOUND }));

        let origin = spawn(router).await;
        let provider = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::OpenAi,
            &origin,
            &[("gpt-5", "openai")],
        ))
        .unwrap();
        let creds = AccountCredentials::ApiKey(SecretString::new("sk-secret-123"));

        let req = |path: &str| ProxyRequest {
            method: Method::POST,
            path_and_query: path.into(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            model: None,
            base_url: None,
        };

        match provider
            .proxy_request(&creds, req("/v1/rate-limited"))
            .await
            .err()
            .unwrap()
        {
            ProviderError::RateLimited {
                retry_after_secs,
                quota,
            } => {
                assert_eq!(retry_after_secs, Some(19));
                assert_eq!(
                    quota.unwrap().session_5h.unwrap().status,
                    WindowStatus::Rejected
                );
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }

        match provider
            .proxy_request(&creds, req("/v1/auth-fail"))
            .await
            .err()
            .unwrap()
        {
            ProviderError::AuthFailed { message } => {
                assert!(
                    !message.contains("sk-secret-123"),
                    "secret leaked: {message}"
                );
                assert!(message.contains("[REDACTED]"));
            }
            other => panic!("expected AuthFailed, got {other:?}"),
        }

        assert!(matches!(
            provider.proxy_request(&creds, req("/v1/server-err")).await,
            Err(ProviderError::Overloaded { status }) if status == StatusCode::INTERNAL_SERVER_ERROR
        ));

        assert!(matches!(
            provider.proxy_request(&creds, req("/v1/bad-req")).await,
            Err(ProviderError::UpstreamClientError { status, .. }) if status == StatusCode::BAD_REQUEST
        ));

        // list_models falls back cleanly on 404.
        let models = provider.list_models(&creds).await.unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "gpt-5");

        // poll_quota and refresh_oauth return non-retryable Unsupported.
        let poll_err = provider.poll_quota(&creds).await.err().unwrap();
        assert!(matches!(poll_err, ProviderError::Unsupported(_)));
        assert!(!poll_err.is_retryable_failover());

        let refresh_err = provider
            .refresh_oauth(&OAuthTokens {
                access_token: SecretString::new("tok"),
                refresh_token: None,
                expires_at: None,
                scopes: vec![],
                token_type: "Bearer".into(),
                last_refresh: None,
                chatgpt_account_id: None,
            })
            .await
            .err()
            .unwrap();
        assert!(matches!(refresh_err, ProviderError::Unsupported(_)));
        assert!(!refresh_err.is_retryable_failover());
    }
}
