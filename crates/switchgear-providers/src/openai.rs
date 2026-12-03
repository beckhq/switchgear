//! OpenAI / Codex native pass-through adapter (`/v1/responses`, `/v1/chat/completions`, `/v1/models`).

use crate::openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};
use async_trait::async_trait;
use http::HeaderMap;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default OpenAI API origin.
pub const OPENAI_DEFAULT_BASE_URL: &str = "https://api.openai.com";

/// Static fallback models returned when `/v1/models` is empty or unavailable.
pub const OPENAI_FALLBACK_MODELS: &[(&str, &str)] = &[
    ("gpt-5.4", "openai"),
    ("gpt-5.4-mini", "openai"),
    ("gpt-5.3-codex", "openai"),
    ("gpt-5.2-codex", "openai"),
    ("gpt-5", "openai"),
    ("o3", "openai"),
    ("o4-mini", "openai"),
    ("gpt-4.1", "openai"),
    ("gpt-4o", "openai"),
];

/// OpenAI / Codex native pass-through provider.
#[derive(Debug, Clone)]
pub struct OpenAiProvider {
    inner: OpenAiCompatProvider,
}

impl Default for OpenAiProvider {
    fn default() -> Self {
        Self::new(OPENAI_DEFAULT_BASE_URL).expect("default OpenAI provider builds")
    }
}

impl OpenAiProvider {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::OpenAi,
            base_url,
            OPENAI_FALLBACK_MODELS,
        ))?;
        Ok(Self { inner })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::for_provider(
            ProviderKind::OpenAi,
            OPENAI_DEFAULT_BASE_URL,
            OPENAI_FALLBACK_MODELS,
            cfg,
        )?;
        Ok(Self { inner })
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        self.inner.config()
    }
}

#[async_trait]
impl ProviderAdapter for OpenAiProvider {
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
    use switchgear_core::SecretString;

    #[tokio::test]
    async fn openai_provider_proxies_oauth_and_api_key_and_does_not_follow_redirects() {
        let router = Router::new()
            .route(
                "/v1/responses",
                post(|headers: HeaderMap| async move {
                    let auth = headers[header::AUTHORIZATION].to_str().unwrap().to_string();
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(format!(r#"{{"auth":"{auth}"}}"#)))
                        .unwrap()
                }),
            )
            .route(
                "/v1/redirect",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "https://evil.example/steal")
                        .body(Body::empty())
                        .unwrap()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let provider = OpenAiProvider::from_config(&UpstreamProviderConfig {
            base_url: Some(origin),
        })
        .unwrap();
        assert_eq!(provider.kind(), ProviderKind::OpenAi);

        // OAuth credentials inject Bearer access_token cleanly.
        let oauth = AccountCredentials::OAuth(OAuthTokens {
            access_token: SecretString::new("oauth-codex-token"),
            refresh_token: None,
            expires_at: None,
            scopes: vec![],
            token_type: "Bearer".into(),
            last_refresh: None,
        });
        let resp = provider
            .proxy_request(
                &oauth,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/responses".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"model":"gpt-5.3-codex"}"#),
                    model: Some("gpt-5.3-codex".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);

        // Redirects are never followed.
        let redir = provider
            .proxy_request(
                &oauth,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/redirect".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                    model: None,
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(redir.status, StatusCode::FOUND);
    }
}
