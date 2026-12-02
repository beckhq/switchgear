//! Native pass-through provider adapters (Anthropic v0.1; OpenAI/Codex, Gemini, xAI/Grok v0.2).
//!
//! Each adapter forwards the provider's own wire protocol unchanged: there is no
//! cross-protocol translation layer. The adapters only add account auth, classify
//! upstream failures before any bytes reach the client (so the router can fail over),
//! and passively observe quota headers and token usage.

pub mod anthropic;
pub mod anthropic_oauth;
pub mod gemini;
mod http_util;
pub mod openai;
pub mod registry;
pub mod sse;
pub mod xai;

pub use anthropic::{
    ANTHROPIC_OAUTH_CLIENT_ID_ENV, AnthropicConfig, AnthropicProvider, FALLBACK_MODELS,
    model_family, parse_oauth_usage, parse_quota_headers,
};
pub use anthropic_oauth::{
    PkceChallenge, build_authorize_url, exchange_authorization_code, refresh_oauth_tokens,
    split_pasted_code,
};
pub use gemini::GeminiProvider;
pub use openai::OpenAiProvider;
pub use registry::{ProviderRegistry, default_registry};
pub use sse::{SseUsageTap, TappedBody, UsageHandle, tap_usage, usage_from_message_json};
pub use switchgear_core::{ProviderAdapter, ProviderError, ProviderKind};
pub use xai::XaiProvider;

/// Message carried by [`ProviderError::Unsupported`] from every v0.2 stub adapter.
pub const SCHEDULED_FOR_V02: &str = "provider adapter scheduled for v0.2";

/// Implements [`ProviderAdapter`] for a unit struct whose provider lands in v0.2:
/// it reports its kind, observes no quota, and refuses every operation cleanly.
macro_rules! v02_stub_adapter {
    ($ty:ident, $kind:expr) => {
        #[async_trait::async_trait]
        impl switchgear_core::ProviderAdapter for $ty {
            fn kind(&self) -> switchgear_core::ProviderKind {
                $kind
            }

            fn parse_quota_headers(
                &self,
                _headers: &http::HeaderMap,
                _model: Option<&str>,
            ) -> Option<switchgear_core::QuotaSnapshot> {
                None
            }

            async fn refresh_oauth(
                &self,
                _current: &switchgear_core::OAuthTokens,
            ) -> Result<switchgear_core::OAuthTokens, switchgear_core::ProviderError> {
                Err(crate::scheduled_for_v02())
            }

            async fn poll_quota(
                &self,
                _creds: &switchgear_core::AccountCredentials,
            ) -> Result<switchgear_core::QuotaSnapshot, switchgear_core::ProviderError> {
                Err(crate::scheduled_for_v02())
            }

            async fn proxy_request(
                &self,
                _creds: &switchgear_core::AccountCredentials,
                _req: switchgear_core::ProxyRequest,
            ) -> Result<switchgear_core::ProxyResponse, switchgear_core::ProviderError> {
                Err(crate::scheduled_for_v02())
            }

            async fn list_models(
                &self,
                _creds: &switchgear_core::AccountCredentials,
            ) -> Result<Vec<switchgear_core::ModelInfo>, switchgear_core::ProviderError> {
                Err(crate::scheduled_for_v02())
            }
        }
    };
}
pub(crate) use v02_stub_adapter;

pub(crate) fn scheduled_for_v02() -> ProviderError {
    ProviderError::Unsupported(SCHEDULED_FOR_V02.to_string())
}

#[cfg(test)]
mod anthropic_tests;
