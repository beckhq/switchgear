//! Google Gemini native pass-through adapter (official API keys via `x-goog-api-key` ONLY).
//!
//! 100% ToS-clean official Gemini Developer API pass-through: never extracts Antigravity OAuth
//! tokens or calls undocumented internal Google endpoints.

use crate::http_util::{
    CONTROL_BODY_CAP, build_http_client, check_provider_status, forward_request_headers,
    forward_response_headers, join_upstream_url, read_body_limited, transport_err,
    validate_base_url,
};
use crate::openai_compat::parse_openai_quota_headers;
use async_trait::async_trait;
use futures_util::StreamExt;
use http::header::{self, HeaderName};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::Value;
use std::time::Duration;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, ProviderAdapter, ProviderError, ProviderKind,
    ProxyRequest, ProxyResponse, QuotaSnapshot, UpstreamProviderConfig,
};

/// Default official Google Gemini API origin.
pub const GEMINI_DEFAULT_BASE_URL: &str = "https://generativelanguage.googleapis.com";

/// Static fallback models returned when `GET /v1beta/models` is empty or unavailable.
pub const GEMINI_FALLBACK_MODELS: &[(&str, &str)] = &[
    ("gemini-2.5-pro", "google"),
    ("gemini-2.5-flash", "google"),
    ("gemini-2.5-flash-lite", "google"),
    ("gemini-2.0-flash", "google"),
];

const X_GOOG_API_KEY: HeaderName = HeaderName::from_static("x-goog-api-key");

/// Configuration for [`GeminiProvider`].
#[derive(Debug, Clone)]
pub struct GeminiConfig {
    pub base_url: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub stream_idle_timeout: Option<Duration>,
}

impl Default for GeminiConfig {
    fn default() -> Self {
        Self {
            base_url: GEMINI_DEFAULT_BASE_URL.to_string(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            stream_idle_timeout: Some(Duration::from_secs(300)),
        }
    }
}

impl GeminiConfig {
    pub fn from_upstream_config(cfg: &UpstreamProviderConfig) -> Self {
        let mut out = Self::default();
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
}

/// Official Google Gemini Developer API pass-through adapter (`x-goog-api-key` only).
#[derive(Debug, Clone)]
pub struct GeminiProvider {
    config: GeminiConfig,
    client: reqwest::Client,
}

impl Default for GeminiProvider {
    fn default() -> Self {
        Self::new(GeminiConfig::default()).expect("default Gemini provider builds")
    }
}

impl GeminiProvider {
    pub fn new(config: GeminiConfig) -> Result<Self, ProviderError> {
        validate_base_url(&config.base_url)?;
        let client = build_http_client(config.connect_timeout, config.stream_idle_timeout)?;
        Ok(Self { config, client })
    }

    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        Self::new(GeminiConfig {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            ..GeminiConfig::default()
        })
    }

    pub fn from_config(cfg: &UpstreamProviderConfig) -> Result<Self, ProviderError> {
        Self::new(GeminiConfig::from_upstream_config(cfg))
    }

    pub fn config(&self) -> &GeminiConfig {
        &self.config
    }

    fn effective_base_url<'a>(&'a self, override_url: Option<&'a str>) -> &'a str {
        override_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.base_url)
    }

    fn upstream_url(
        &self,
        override_base_url: Option<&str>,
        path_and_query: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        let base = self.effective_base_url(override_base_url);
        join_upstream_url(base, path_and_query, false)
    }
}

fn require_api_key(creds: &AccountCredentials) -> Result<&str, ProviderError> {
    match creds {
        AccountCredentials::ApiKey(key) => {
            let raw = key.expose_secret();
            if raw.trim().is_empty() {
                Err(ProviderError::AuthFailed {
                    message: "stored Gemini API key is empty".into(),
                })
            } else {
                Ok(raw)
            }
        }
        AccountCredentials::OAuth(_) => Err(ProviderError::Unsupported(
            "Gemini adapter supports official API key credentials only".into(),
        )),
    }
}

fn apply_goog_api_key(headers: &mut HeaderMap, api_key: &str) -> Result<(), ProviderError> {
    headers.remove(&X_GOOG_API_KEY);
    headers.remove(header::AUTHORIZATION);
    let mut value = HeaderValue::from_str(api_key).map_err(|_| ProviderError::AuthFailed {
        message: "stored Gemini API key is not a valid HTTP header value".into(),
    })?;
    value.set_sensitive(true);
    headers.insert(X_GOOG_API_KEY, value);
    Ok(())
}

/// Removes any `?key=` query parameter from `url` and returns removed values so they can
/// be redacted from error messages if upstream echoes anything back.
fn strip_key_query_param(url: &mut reqwest::Url) -> Vec<String> {
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("key") {
            removed.push(v.into_owned());
        } else {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }
    if removed.is_empty() {
        return removed;
    }
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(kept);
    }
    removed
}

fn fallback_models() -> Vec<ModelInfo> {
    GEMINI_FALLBACK_MODELS
        .iter()
        .map(|(id, owned_by)| ModelInfo {
            id: (*id).to_string(),
            provider: ProviderKind::Gemini,
            owned_by: (*owned_by).to_string(),
            created: 0,
        })
        .collect()
}

fn parse_gemini_models(json: &Value) -> Vec<ModelInfo> {
    json.get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let raw_name = entry.get("name")?.as_str()?.trim();
            let id = raw_name.strip_prefix("models/").unwrap_or(raw_name).trim();
            if id.is_empty() {
                return None;
            }
            Some(ModelInfo {
                id: id.to_string(),
                provider: ProviderKind::Gemini,
                owned_by: "google".to_string(),
                created: 0,
            })
        })
        .collect()
}

#[async_trait]
impl ProviderAdapter for GeminiProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Gemini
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
        let api_key = require_api_key(creds)?;
        let mut url = self.upstream_url(req.base_url.as_deref(), &req.path_and_query)?;
        let stripped_query_keys = strip_key_query_param(&mut url);

        let mut headers = forward_request_headers(&req.headers);
        apply_goog_api_key(&mut headers, api_key)?;

        let resp = self
            .client
            .request(req.method, url)
            .headers(headers)
            .body(req.body)
            .send()
            .await
            .map_err(transport_err)?;

        let mut secrets: Vec<&str> = Vec::with_capacity(1 + stripped_query_keys.len());
        secrets.push(api_key);
        for k in &stripped_query_keys {
            secrets.push(k.as_str());
        }

        let quota = parse_openai_quota_headers(resp.headers(), req.model.as_deref());
        let resp = check_provider_status(resp, quota.clone(), &secrets).await?;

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
        let mut url = self.upstream_url(req.base_url.as_deref(), &req.path_and_query)?;
        let query_keys = strip_key_query_param(&mut url);
        let mut headers = forward_request_headers(&req.headers);

        let mut has_auth = false;
        if let Some(key) = upstream_auth.get(&X_GOOG_API_KEY) {
            let mut sensitive = key.clone();
            sensitive.set_sensitive(true);
            headers.insert(X_GOOG_API_KEY, sensitive);
            has_auth = true;
        } else if let Some(query_key) = query_keys.iter().find(|k| !k.trim().is_empty()) {
            apply_goog_api_key(&mut headers, query_key)?;
            has_auth = true;
        }
        if let Some(auth) = upstream_auth.get(header::AUTHORIZATION) {
            let mut sensitive = auth.clone();
            sensitive.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, sensitive);
            has_auth = true;
        }
        if !has_auth {
            return Err(ProviderError::AuthFailed {
                message: "passthrough request is missing x-goog-api-key or authorization header"
                    .into(),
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
        let api_key = require_api_key(creds)?;
        let url = self.upstream_url(None, "/v1beta/models")?;
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        apply_goog_api_key(&mut headers, api_key)?;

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
                tracing::debug!(error = %err, "Gemini model listing transport error; using fallback list");
                return Ok(fallback_models());
            }
        };

        let quota = parse_openai_quota_headers(resp.headers(), None);
        let resp = match check_provider_status(resp, quota, &[api_key]).await {
            Ok(resp) => resp,
            Err(ProviderError::UpstreamClientError { status, .. })
                if matches!(
                    status,
                    StatusCode::BAD_REQUEST
                        | StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                ) =>
            {
                tracing::debug!(%status, "Gemini model listing unavailable; using fallback list");
                return Ok(fallback_models());
            }
            Err(ProviderError::Overloaded { status }) => {
                tracing::debug!(%status, "Gemini model listing overloaded; using fallback list");
                return Ok(fallback_models());
            }
            Err(other) => return Err(other),
        };

        let bytes = read_body_limited(resp, CONTROL_BODY_CAP).await?;
        let json: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => return Ok(fallback_models()),
        };
        let models = parse_gemini_models(&json);
        if models.is_empty() {
            Ok(fallback_models())
        } else {
            Ok(models)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::{tap_usage, usage_from_message_json};
    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::response::Response;
    use axum::routing::{get, post};
    use bytes::Bytes;
    use http::{Method, Uri};
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use switchgear_core::SecretString;

    async fn spawn(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn gemini_generate_and_stream_with_x_goog_api_key_and_usage_metadata() {
        #[derive(Default)]
        struct Seen {
            uris: Vec<String>,
            goog_keys: Vec<Option<String>>,
            auths: Vec<Option<String>>,
        }
        let seen = Arc::new(Mutex::new(Seen::default()));

        let router = Router::new()
            .route(
                "/v1beta/models/gemini-2.5-pro:generateContent",
                post(|State(seen): State<Arc<Mutex<Seen>>>, uri: Uri, headers: HeaderMap| async move {
                    let mut s = seen.lock().unwrap();
                    s.uris.push(uri.to_string());
                    s.goog_keys.push(headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).map(str::to_string));
                    s.auths.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                    let body = json!({
                        "candidates": [{"content": {"parts": [{"text": "hello"}]}, "finishReason": "STOP"}],
                        "modelVersion": "gemini-2.5-pro",
                        "usageMetadata": {
                            "promptTokenCount": 500,
                            "candidatesTokenCount": 90,
                            "cachedContentTokenCount": 350,
                            "totalTokenCount": 590
                        }
                    });
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap()
                }),
            )
            .route(
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
                post(|State(seen): State<Arc<Mutex<Seen>>>, uri: Uri, headers: HeaderMap| async move {
                    let mut s = seen.lock().unwrap();
                    s.uris.push(uri.to_string());
                    s.goog_keys.push(headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).map(str::to_string));
                    s.auths.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                    let sse = concat!(
                        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi\"}]}}],\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":400,\"cachedContentTokenCount\":250}}\n\n",
                        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"!\"}]},\"finishReason\":\"STOP\"}],\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":400,\"candidatesTokenCount\":55,\"cachedContentTokenCount\":250}}\n\n",
                    );
                    Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(Body::from(sse))
                        .unwrap()
                }),
            )
            .route(
                "/v1beta/models",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers["x-goog-api-key"], "AIza-managed-key");
                    let body = json!({
                        "models": [
                            {"name": "models/gemini-2.5-pro"},
                            {"name": "models/gemini-2.5-flash"}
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
        let provider = GeminiProvider::with_base_url(&origin).unwrap();
        assert_eq!(provider.kind(), ProviderKind::Gemini);
        let creds = AccountCredentials::ApiKey(SecretString::new("AIza-managed-key"));

        // 1. Non-streaming :generateContent strips client headers & ?key= query param.
        let mut req_headers = HeaderMap::new();
        req_headers.insert("x-goog-api-key", "client-dummy-key".parse().unwrap());
        req_headers.insert(
            header::AUTHORIZATION,
            "Bearer client-token".parse().unwrap(),
        );
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query:
                        "/v1beta/models/gemini-2.5-pro:generateContent?key=client-q-key".into(),
                    headers: req_headers,
                    body: Bytes::from_static(br#"{"contents":[]}"#),
                    model: Some("gemini-2.5-pro".into()),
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
        let usage = usage_from_message_json(&raw).unwrap();
        assert_eq!(usage.model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(usage.usage.input_tokens, 150); // 500 - 350 cached
        assert_eq!(usage.usage.cache_read_input_tokens, 350);
        assert_eq!(usage.usage.output_tokens, 90);

        // 2. Streaming :streamGenerateContent?alt=sse with SSE usage tap.
        let resp = provider
            .proxy_request(
                &creds,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query:
                        "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=strip-me"
                            .into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"contents":[]}"#),
                    model: Some("gemini-2.5-pro".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        let (mut stream, handle) = tap_usage(resp.body);
        while let Some(chunk) = stream.next().await {
            chunk.unwrap();
        }
        {
            let tap = handle.lock();
            assert_eq!(tap.model(), Some("gemini-2.5-pro"));
            assert_eq!(tap.usage().input_tokens, 150); // 400 - 250 cached
            assert_eq!(tap.usage().cache_read_input_tokens, 250);
            assert_eq!(tap.usage().output_tokens, 55);
            assert_eq!(tap.stop_reason(), Some("STOP"));
        }

        // 3. proxy_passthrough preserves caller's x-goog-api-key untouched.
        let mut caller_auth = HeaderMap::new();
        caller_auth.insert("x-goog-api-key", "AIza-caller-own".parse().unwrap());
        let pass = provider
            .proxy_passthrough(
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1beta/models/gemini-2.5-pro:generateContent".into(),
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

        // 4. list_models strips `models/` prefix.
        let models = provider.list_models(&creds).await.unwrap();
        let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["gemini-2.5-pro", "gemini-2.5-flash"]);

        let s = seen.lock().unwrap();
        assert_eq!(
            s.uris,
            vec![
                "/v1beta/models/gemini-2.5-pro:generateContent",
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
                "/v1beta/models/gemini-2.5-pro:generateContent",
            ]
        );
        assert_eq!(
            s.goog_keys,
            vec![
                Some("AIza-managed-key".to_string()),
                Some("AIza-managed-key".to_string()),
                Some("AIza-caller-own".to_string()),
            ]
        );
        assert_eq!(s.auths, vec![None, None, None]);
    }

    #[tokio::test]
    async fn gemini_classifies_errors_and_rejects_oauth_credentials() {
        let router = Router::new()
            .route(
                "/v1beta/429",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header("retry-after", "11")
                        .body(Body::from(r#"{"error":{"status":"RESOURCE_EXHAUSTED","message":"quota"}}"#))
                        .unwrap()
                }),
            )
            .route(
                "/v1beta/403",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Body::from(
                            r#"{"error":{"status":"PERMISSION_DENIED","message":"bad key AIza-secret-999"}}"#,
                        ))
                        .unwrap()
                }),
            )
            .route("/v1beta/503", post(|| async { StatusCode::SERVICE_UNAVAILABLE }))
            .route(
                "/v1beta/400",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Body::from(r#"{"error":{"status":"INVALID_ARGUMENT","message":"bad body"}}"#))
                        .unwrap()
                }),
            );

        let origin = spawn(router).await;
        let provider = GeminiProvider::with_base_url(&origin).unwrap();
        let creds = AccountCredentials::ApiKey(SecretString::new("AIza-secret-999"));

        let req = |path: &str| ProxyRequest {
            method: Method::POST,
            path_and_query: path.into(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            model: None,
            base_url: None,
        };

        assert!(matches!(
            provider.proxy_request(&creds, req("/v1beta/429")).await,
            Err(ProviderError::RateLimited {
                retry_after_secs: Some(11),
                ..
            })
        ));
        match provider
            .proxy_request(&creds, req("/v1beta/403"))
            .await
            .err()
            .unwrap()
        {
            ProviderError::AuthFailed { message } => {
                assert!(!message.contains("AIza-secret-999"));
                assert!(message.contains("PERMISSION_DENIED"));
            }
            other => panic!("expected AuthFailed, got {other:?}"),
        }
        assert!(matches!(
            provider.proxy_request(&creds, req("/v1beta/503")).await,
            Err(ProviderError::Overloaded { status }) if status == StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(matches!(
            provider.proxy_request(&creds, req("/v1beta/400")).await,
            Err(ProviderError::UpstreamClientError { status, .. }) if status == StatusCode::BAD_REQUEST
        ));

        // OAuth credentials are explicitly rejected (official API key only).
        let oauth = AccountCredentials::OAuth(OAuthTokens {
            access_token: SecretString::new("ya29.forbidden"),
            refresh_token: None,
            expires_at: None,
            scopes: vec![],
            token_type: "Bearer".into(),
            last_refresh: None,
            chatgpt_account_id: None,
        });
        assert!(matches!(
            provider.proxy_request(&oauth, req("/v1beta/400")).await,
            Err(ProviderError::Unsupported(_))
        ));
    }
}
