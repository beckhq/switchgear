use crate::{AccountCredentials, ModelInfo, OAuthTokens, ProviderKind, QuotaSnapshot, UsageTotals};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, Method, StatusCode};
use std::pin::Pin;
use thiserror::Error;

pub type ProxyBodyStream =
    Pin<Box<dyn Stream<Item = Result<Bytes, ProviderError>> + Send + 'static>>;

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("rate limited by upstream (retry_after_secs={retry_after_secs:?})")]
    RateLimited {
        retry_after_secs: Option<u64>,
        quota: Option<Box<QuotaSnapshot>>,
    },
    #[error("upstream overloaded (status={status})")]
    Overloaded { status: StatusCode },
    #[error("authentication failed or expired: {message}")]
    AuthFailed { message: String },
    #[error("upstream returned client error {status}: {message}")]
    UpstreamClientError { status: StatusCode, message: String },
    #[error("upstream transport error: {0}")]
    Transport(String),
    #[error("provider protocol error: {0}")]
    Protocol(String),
    #[error("provider operation not supported: {0}")]
    Unsupported(String),
}

impl ProviderError {
    /// True when the router should fail over to another account before bytes flow.
    pub fn is_retryable_failover(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. }
                | Self::Overloaded { .. }
                | Self::AuthFailed { .. }
                | Self::Transport(_)
        )
    }
}

/// Incoming native HTTP request forwarded to a provider adapter.
#[derive(Debug, Clone)]
pub struct ProxyRequest {
    pub method: Method,
    /// Relative API path + optional query (e.g. `/v1/messages` or `/v1/messages?beta=true`).
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub model: Option<String>,
    /// Optional per-account upstream base URL override (e.g. for custom `openai-compat` endpoints).
    pub base_url: Option<String>,
}

/// Streaming response returned from an upstream provider adapter.
pub struct ProxyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ProxyBodyStream,
    /// Quota headers passively parsed from the upstream HTTP response.
    pub observed_quota: Option<QuotaSnapshot>,
}

/// Optional usage update extracted from SSE chunks (`message_start` / `message_delta`).
#[derive(Debug, Clone, Default)]
pub struct SseUsageEvent {
    pub model: Option<String>,
    pub usage: UsageTotals,
}

/// Unified native pass-through interface implemented by each provider
/// (Anthropic in v0.1; OpenAI/Codex, Gemini, xAI/Grok in v0.2).
#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn kind(&self) -> ProviderKind;

    /// Parse rate-limit / quota headers passively from an upstream HTTP response.
    fn parse_quota_headers(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
    ) -> Option<QuotaSnapshot>;

    /// Refresh an expiring OAuth token bundle. Only invoked on the active Primary hub.
    async fn refresh_oauth(&self, current: &OAuthTokens) -> Result<OAuthTokens, ProviderError>;

    /// Actively poll provider usage/quota endpoint (used for idle accounts & reset wakeups).
    async fn poll_quota(&self, creds: &AccountCredentials) -> Result<QuotaSnapshot, ProviderError>;

    /// Forward a native API request with streaming pass-through.
    async fn proxy_request(
        &self,
        creds: &AccountCredentials,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProviderError>;

    /// Forward a native API request using the caller's own upstream auth headers untouched
    /// (Transparent Pass-Through Mode). Never stores or logs the caller's auth headers.
    async fn proxy_passthrough(
        &self,
        _req: ProxyRequest,
        _upstream_auth: &HeaderMap,
    ) -> Result<ProxyResponse, ProviderError> {
        Err(ProviderError::Unsupported(format!(
            "transparent pass-through is not supported for provider {}",
            self.kind()
        )))
    }

    /// Return models supported by this provider.
    async fn list_models(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Vec<ModelInfo>, ProviderError>;
}
