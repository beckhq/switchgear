//! Vercel AI Gateway native pass-through adapter (`/v1/chat/completions`, `/v1/responses`, `/v1/models`).

use crate::openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};
use async_trait::async_trait;
use http::HeaderMap;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default Vercel AI Gateway base URL.
pub const VERCEL_DEFAULT_BASE_URL: &str = "https://ai-gateway.vercel.sh";

/// Static fallback models returned when `/v1/models` is empty or unavailable.
pub const VERCEL_FALLBACK_MODELS: &[(&str, &str)] = &[
    ("anthropic/claude-sonnet-4.5", "vercel"),
    ("openai/gpt-5", "vercel"),
    ("google/gemini-2.5-pro", "vercel"),
    ("xai/grok-4", "vercel"),
];

/// Vercel AI Gateway native pass-through provider.
#[derive(Debug, Clone)]
pub struct VercelProvider {
    inner: OpenAiCompatProvider,
}

impl Default for VercelProvider {
    fn default() -> Self {
        Self::new(VERCEL_DEFAULT_BASE_URL).expect("default Vercel provider builds")
    }
}

impl VercelProvider {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::Vercel,
            base_url,
            VERCEL_FALLBACK_MODELS,
        ))?;
        Ok(Self { inner })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::for_provider(
            ProviderKind::Vercel,
            VERCEL_DEFAULT_BASE_URL,
            VERCEL_FALLBACK_MODELS,
            cfg,
        )?;
        Ok(Self { inner })
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        self.inner.config()
    }
}

#[async_trait]
impl ProviderAdapter for VercelProvider {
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
    async fn vercel_gateway_deduplicates_v1_prefix() {
        let paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = paths.clone();
        let router = Router::new().route(
            "/v1/responses",
            post(move |uri: Uri, headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer vck_test_123");
                    seen.lock().unwrap().push(uri.to_string());
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"id":"resp_v1"}"#))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let creds = AccountCredentials::ApiKey(SecretString::new("vck_test_123"));
        for base in [origin.clone(), format!("{origin}/v1")] {
            let provider = VercelProvider::new(&base).unwrap();
            assert_eq!(provider.kind(), ProviderKind::Vercel);
            let resp = provider
                .proxy_request(
                    &creds,
                    ProxyRequest {
                        method: Method::POST,
                        path_and_query: "/v1/responses".into(),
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
            vec!["/v1/responses", "/v1/responses"]
        );
    }
}
