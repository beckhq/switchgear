//! xAI / Grok native pass-through adapter (`/v1/chat/completions`, `/v1/responses`, `/v1/models`).

use crate::openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};
use async_trait::async_trait;
use http::HeaderMap;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default xAI API origin.
pub const XAI_DEFAULT_BASE_URL: &str = "https://api.x.ai";

/// Static fallback Grok models returned when `/v1/models` is empty or unavailable.
pub const XAI_FALLBACK_MODELS: &[(&str, &str)] = &[
    ("grok-4", "xai"),
    ("grok-4-fast", "xai"),
    ("grok-3", "xai"),
    ("grok-3-mini", "xai"),
    ("grok-code-fast-1", "xai"),
];

/// xAI / Grok native pass-through provider.
#[derive(Debug, Clone)]
pub struct XaiProvider {
    inner: OpenAiCompatProvider,
}

impl Default for XaiProvider {
    fn default() -> Self {
        Self::new(XAI_DEFAULT_BASE_URL).expect("default xAI provider builds")
    }
}

impl XaiProvider {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::Xai,
            base_url,
            XAI_FALLBACK_MODELS,
        ))?;
        Ok(Self { inner })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::for_provider(
            ProviderKind::Xai,
            XAI_DEFAULT_BASE_URL,
            XAI_FALLBACK_MODELS,
            cfg,
        )?;
        Ok(Self { inner })
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        self.inner.config()
    }
}

#[async_trait]
impl ProviderAdapter for XaiProvider {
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
    use http::{Method, StatusCode, header};
    use serde_json::json;
    use switchgear_core::SecretString;

    #[tokio::test]
    async fn xai_grok_chat_completions_passthrough() {
        let router = Router::new().route(
            "/v1/chat/completions",
            post(|headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer xai-key-123");
                let body = json!({
                    "id": "chatcmpl-grok-1",
                    "model": "grok-4",
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30}
                });
                Response::builder()
                    .header("content-type", "application/json")
                    .header("x-ratelimit-limit-requests", "60")
                    .header("x-ratelimit-remaining-requests", "45")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let provider = XaiProvider::new(&origin).unwrap();
        assert_eq!(provider.kind(), ProviderKind::Xai);
        let creds = AccountCredentials::ApiKey(SecretString::new("xai-key-123"));
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/chat/completions".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"model":"grok-4","messages":[]}"#),
                    model: Some("grok-4".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        let quota = resp.observed_quota.unwrap();
        assert!((quota.session_5h.unwrap().utilization - 0.25).abs() < 1e-6);
    }
}
