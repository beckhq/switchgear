//! OpenRouter native pass-through adapter (`/v1/chat/completions`, `/v1/responses`, `/v1/models`).

use crate::openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};
use async_trait::async_trait;
use http::HeaderMap;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default OpenRouter API base URL (`/v1/...` appends cleanly to `https://openrouter.ai/api/v1/...`,
/// and a configured `/v1` suffix is automatically deduplicated).
pub const OPENROUTER_DEFAULT_BASE_URL: &str = "https://openrouter.ai/api";

/// Static fallback models returned when `/v1/models` is empty or unavailable.
pub const OPENROUTER_FALLBACK_MODELS: &[(&str, &str)] = &[
    ("anthropic/claude-opus-4.5", "openrouter"),
    ("anthropic/claude-sonnet-4.5", "openrouter"),
    ("openai/gpt-5", "openrouter"),
    ("google/gemini-2.5-pro", "openrouter"),
    ("x-ai/grok-4", "openrouter"),
];

/// OpenRouter native pass-through provider.
#[derive(Debug, Clone)]
pub struct OpenRouterProvider {
    inner: OpenAiCompatProvider,
}

impl Default for OpenRouterProvider {
    fn default() -> Self {
        Self::new(OPENROUTER_DEFAULT_BASE_URL).expect("default OpenRouter provider builds")
    }
}

impl OpenRouterProvider {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::OpenRouter,
            base_url,
            OPENROUTER_FALLBACK_MODELS,
        ))?;
        Ok(Self { inner })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::for_provider(
            ProviderKind::OpenRouter,
            OPENROUTER_DEFAULT_BASE_URL,
            OPENROUTER_FALLBACK_MODELS,
            cfg,
        )?;
        Ok(Self { inner })
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        self.inner.config()
    }
}

#[async_trait]
impl ProviderAdapter for OpenRouterProvider {
    fn kind(&self) -> ProviderKind {
        self.inner.kind()
    }

    fn parse_quota_headers(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
    ) -> Option<QuotaSnapshot> {
        self.inner.parse_quota_headers(headers, model)
    }

    async fn refresh_oauth(&self, current: &OAuthTokens) -> Result<OAuthTokens, ProviderError> {
        self.inner.refresh_oauth(current).await
    }

    async fn poll_quota(&self, creds: &AccountCredentials) -> Result<QuotaSnapshot, ProviderError> {
        self.inner.poll_quota(creds).await
    }

    async fn proxy_request(
        &self,
        creds: &AccountCredentials,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProviderError> {
        self.inner.proxy_request(creds, req).await
    }

    async fn proxy_passthrough(
        &self,
        req: ProxyRequest,
        upstream_auth: &HeaderMap,
    ) -> Result<ProxyResponse, ProviderError> {
        self.inner.proxy_passthrough(req, upstream_auth).await
    }

    async fn list_models(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Vec<ModelInfo>, ProviderError> {
        self.inner.list_models(creds).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::response::Response;
    use axum::routing::post;
    use bytes::Bytes;
    use http::{Method, StatusCode, Uri, header};
    use std::sync::{Arc, Mutex};
    use switchgear_core::SecretString;

    #[tokio::test]
    async fn openrouter_deduplicates_v1_prefix_with_and_without_v1_base() {
        let paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = paths.clone();
        let router = Router::new().route(
            "/api/v1/chat/completions",
            post(move |uri: Uri, headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer sk-or-v1-test");
                    seen.lock().unwrap().push(uri.to_string());
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"id":"gen-1","choices":[]}"#))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let creds = AccountCredentials::ApiKey(SecretString::new("sk-or-v1-test"));
        for base in [format!("{origin}/api"), format!("{origin}/api/v1")] {
            let provider = OpenRouterProvider::new(&base).unwrap();
            let resp = provider
                .proxy_request(
                    &creds,
                    ProxyRequest {
                        method: Method::POST,
                        path_and_query: "/v1/chat/completions".into(),
                        headers: HeaderMap::new(),
                        body: Bytes::from_static(br#"{"model":"openai/gpt-5"}"#),
                        model: Some("openai/gpt-5".into()),
                        base_url: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(resp.status, StatusCode::OK);
        }

        assert_eq!(
            *paths.lock().unwrap(),
            vec!["/api/v1/chat/completions", "/api/v1/chat/completions"]
        );
    }
}
