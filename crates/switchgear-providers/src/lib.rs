//! Native pass-through provider adapters (Anthropic, OpenAI/Codex, Gemini, xAI/Grok,
//! OpenRouter, Vercel AI Gateway, TypeSafe Jev, OpenAI-compatible gateways) and the
//! Section-6-compliant Antigravity read-only CLI usage sensor.
//!
//! Each adapter forwards the provider's own wire protocol unchanged: there is no
//! cross-protocol translation layer. The adapters only add account auth, classify
//! upstream failures before any bytes reach the client (so the router can fail over),
//! and passively observe quota headers and token usage.

pub mod anthropic;
pub mod anthropic_oauth;
pub mod antigravity_sensor;
pub mod gemini;
mod http_util;
pub mod openai;
pub mod openai_compat;
pub mod openrouter;
pub mod registry;
pub mod sse;
pub mod typesafe;
pub mod vercel;
pub mod xai;

pub use anthropic::{
    ANTHROPIC_OAUTH_CLIENT_ID_ENV, AnthropicConfig, AnthropicProvider, FALLBACK_MODELS,
    model_family, parse_oauth_usage, parse_quota_headers,
};
pub use anthropic_oauth::{
    PkceChallenge, build_authorize_url, exchange_authorization_code, refresh_oauth_tokens,
    split_pasted_code,
};
pub use antigravity_sensor::{
    ANTIGRAVITY_SENSOR_ID, parse_antigravity_usage_output, poll_antigravity_sensor,
};
pub use gemini::{GEMINI_DEFAULT_BASE_URL, GEMINI_FALLBACK_MODELS, GeminiConfig, GeminiProvider};
pub use openai::{
    CODEX_PRIMARY_DEFAULT_WINDOW_SECS, CODEX_SECONDARY_DEFAULT_WINDOW_SECS,
    OPENAI_CODEX_DEFAULT_BASE_URL, OPENAI_DEFAULT_BASE_URL, OPENAI_FALLBACK_MODELS,
    OPENAI_OAUTH_CLIENT_ID_ENV, OPENAI_OAUTH_TOKEN_DEFAULT_URL, OpenAiConfig, OpenAiProvider,
    ParsedCodexAuth, decode_jwt_claims, parse_codex_auth_json, parse_codex_quota_headers,
    parse_codex_quota_headers_at, parse_openai_or_codex_quota_headers_at, rewrite_codex_path,
};
pub use openai_compat::{
    OPENAI_COMPAT_DEFAULT_BASE_URL, OpenAiCompatConfig, OpenAiCompatProvider,
    parse_openai_quota_headers, parse_openai_quota_headers_at,
};
pub use openrouter::{OPENROUTER_DEFAULT_BASE_URL, OPENROUTER_FALLBACK_MODELS, OpenRouterProvider};
pub use registry::{ProviderRegistry, default_registry};
pub use sse::{SseUsageTap, TappedBody, UsageHandle, tap_usage, usage_from_message_json};
pub use switchgear_core::{ProviderAdapter, ProviderError, ProviderKind};
pub use typesafe::{TYPESAFE_DEFAULT_BASE_URL, TYPESAFE_FALLBACK_MODELS, TypesafeProvider};
pub use vercel::{VERCEL_DEFAULT_BASE_URL, VERCEL_FALLBACK_MODELS, VercelProvider};
pub use xai::{XAI_DEFAULT_BASE_URL, XAI_FALLBACK_MODELS, XaiProvider};

#[cfg(test)]
mod anthropic_tests;
