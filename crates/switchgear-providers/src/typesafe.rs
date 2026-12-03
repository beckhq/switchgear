//! TypeSafe AI (**Jev**) native pass-through adapter (`@typesafe-ai/sdk`, `Bearer jv_live_...`).

use crate::openai_compat::{OpenAiCompatConfig, OpenAiCompatProvider};
use async_trait::async_trait;
use http::HeaderMap;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default TypeSafe AI (Jev) API base URL.
pub const TYPESAFE_DEFAULT_BASE_URL: &str = "https://api.typesafe.ai";

/// Static fallback model returned when `/v1/models` is empty or unavailable.
pub const TYPESAFE_FALLBACK_MODELS: &[(&str, &str)] = &[("jev-latest", "typesafe")];

/// TypeSafe AI (**Jev**) native pass-through provider.
#[derive(Debug, Clone)]
pub struct TypesafeProvider {
    inner: OpenAiCompatProvider,
}

impl Default for TypesafeProvider {
    fn default() -> Self {
        Self::new(TYPESAFE_DEFAULT_BASE_URL).expect("default TypeSafe provider builds")
    }
}

impl TypesafeProvider {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::new(OpenAiCompatConfig::new(
            ProviderKind::Typesafe,
            base_url,
            TYPESAFE_FALLBACK_MODELS,
        ))?;
        Ok(Self { inner })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        let inner = OpenAiCompatProvider::for_provider(
            ProviderKind::Typesafe,
            TYPESAFE_DEFAULT_BASE_URL,
            TYPESAFE_FALLBACK_MODELS,
            cfg,
        )?;
        Ok(Self { inner })
    }

    pub fn config(&self) -> &OpenAiCompatConfig {
        self.inner.config()
    }
}

#[async_trait]
impl ProviderAdapter for TypesafeProvider {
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
    use axum::routing::{get, post};
    use bytes::Bytes;
    use futures_util::StreamExt;
    use http::{Method, StatusCode, header};
    use serde_json::json;
    use switchgear_core::SecretString;

    async fn spawn(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn typesafe_jev_bearer_auth_passthrough_429_and_fallback_models() {
        let router = Router::new()
            .route(
                "/v1/runs",
                post(|headers: HeaderMap| async move {
                    let auth = headers[header::AUTHORIZATION].to_str().unwrap().to_string();
                    let body = json!({"run_id": "run_1", "seen_auth": auth, "model": "jev-latest"});
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/rate-limited",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header("retry-after", "25")
                        .body(Body::from(
                            r#"{"error":{"type":"rate_limit","message":"quota exceeded"}}"#,
                        ))
                        .unwrap()
                }),
            )
            .route("/v1/models", get(|| async { StatusCode::NOT_FOUND }));

        let origin = spawn(router).await;
        let provider = TypesafeProvider::new(&origin).unwrap();
        assert_eq!(provider.kind(), ProviderKind::Typesafe);

        let creds = AccountCredentials::ApiKey(SecretString::new("jv_live_test_token_123"));
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/runs?stream=false".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"prompt":"hello"}"#),
                    model: Some("jev-latest".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        let mut raw = Vec::new();
        let mut body = resp.body;
        while let Some(chunk) = body.next().await {
            raw.extend_from_slice(&chunk.unwrap());
        }
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["seen_auth"], "Bearer jv_live_test_token_123");

        // Transparent passthrough preserves caller's own jv_live_ token untouched.
        let mut caller_auth = HeaderMap::new();
        caller_auth.insert(
            header::AUTHORIZATION,
            "Bearer jv_live_caller_own".parse().unwrap(),
        );
        let pass = provider
            .proxy_passthrough(
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/runs".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{}"#),
                    model: None,
                    base_url: None,
                },
                &caller_auth,
            )
            .await
            .unwrap();
        assert_eq!(pass.status, StatusCode::OK);
        let mut raw = Vec::new();
        let mut body = pass.body;
        while let Some(chunk) = body.next().await {
            raw.extend_from_slice(&chunk.unwrap());
        }
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["seen_auth"], "Bearer jv_live_caller_own");

        // 429 classifies as RateLimited with Retry-After.
        match provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/rate-limited".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                    model: None,
                    base_url: None,
                },
            )
            .await
            .err()
            .unwrap()
        {
            ProviderError::RateLimited {
                retry_after_secs, ..
            } => assert_eq!(retry_after_secs, Some(25)),
            other => panic!("expected RateLimited, got {other:?}"),
        }

        // Fallback model is jev-latest when /v1/models returns 404.
        let models = provider.list_models(&creds).await.unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "jev-latest");
        assert_eq!(models[0].owned_by, "typesafe");
    }
}
