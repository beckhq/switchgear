//! OpenAI / Codex native pass-through adapter (`/v1/responses`, `/v1/chat/completions`, `/v1/models`).
//!
//! - API-key accounts route through [`OpenAiCompatProvider`] to `base_url` (default `https://api.openai.com`).
//! - ChatGPT/Codex OAuth subscription accounts route to `codex_base_url`
//!   (default `https://chatgpt.com/backend-api/codex`), rewrite `/v1/{responses,models,chat/completions}`
//!   to `/{responses,models,chat/completions}`, inject `Authorization: Bearer` and `ChatGPT-Account-Id`,
//!   parse `x-codex-*` 5h/7d quota headers, and support Primary-fenced refresh token rotation when an
//!   explicit `oauth_client_id` is configured.

use crate::anthropic::title_case;
use crate::http_util::{
    CONTROL_BODY_CAP, check_failover_status, check_provider_status, forward_request_headers,
    forward_response_headers, join_upstream_url, read_body_limited, transport_err,
    upstream_error_message, validate_base_url,
};
use crate::openai_compat::{
    OpenAiCompatConfig, OpenAiCompatProvider, parse_openai_quota_headers,
    parse_openai_quota_headers_at,
};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use http::header::{self, HeaderName};
use http::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use switchgear_core::{
    AccountCredentials, ModelInfo, OAuthTokens, OpenAiProviderConfig, ProviderAdapter,
    ProviderError, ProviderKind, ProxyRequest, ProxyResponse, QuotaSnapshot, SecretString,
    WindowState, WindowStatus,
};

/// Default OpenAI API origin for official API-key accounts.
pub const OPENAI_DEFAULT_BASE_URL: &str = "https://api.openai.com";

/// Default ChatGPT/Codex backend base URL for subscription OAuth accounts.
pub const OPENAI_CODEX_DEFAULT_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";

/// Default OpenAI OAuth token endpoint for refresh token rotation.
pub const OPENAI_OAUTH_TOKEN_DEFAULT_URL: &str = "https://auth.openai.com/oauth/token";

/// Environment variable supplying an explicit OpenAI OAuth client ID when not set in config.
pub const OPENAI_OAUTH_CLIENT_ID_ENV: &str = "SWITCHGEAR_OPENAI_OAUTH_CLIENT_ID";

/// Default primary (short) window duration for Codex subscriptions (5 hours).
pub const CODEX_PRIMARY_DEFAULT_WINDOW_SECS: u64 = 5 * 3600;

/// Default secondary (long) window duration for Codex subscriptions (7 days).
pub const CODEX_SECONDARY_DEFAULT_WINDOW_SECS: u64 = 7 * 86_400;

const CHATGPT_ACCOUNT_ID_HEADER: HeaderName = HeaderName::from_static("chatgpt-account-id");
const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const CODEX_HEADER_PREFIX: &str = "x-codex-";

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

/// Configuration for [`OpenAiProvider`]. Every URL can point at a local mock for testing.
#[derive(Debug, Clone)]
pub struct OpenAiConfig {
    /// API origin for official API-key accounts (`https://api.openai.com`).
    pub base_url: String,
    /// Backend origin for ChatGPT/Codex OAuth accounts (`https://chatgpt.com/backend-api/codex`).
    pub codex_base_url: String,
    /// OAuth token endpoint for refresh token rotation (`https://auth.openai.com/oauth/token`).
    pub oauth_token_url: String,
    /// Explicit OAuth client ID opt-in (empty disables OAuth token refresh).
    pub oauth_client_id: String,
    /// TCP + TLS connect timeout for every request.
    pub connect_timeout: Duration,
    /// Whole-request timeout for control-plane calls (token refresh, `/models`).
    pub request_timeout: Duration,
    /// Longest idle gap between reads of a proxied stream; `None` disables it.
    pub stream_idle_timeout: Option<Duration>,
}

impl Default for OpenAiConfig {
    fn default() -> Self {
        Self {
            base_url: OPENAI_DEFAULT_BASE_URL.into(),
            codex_base_url: OPENAI_CODEX_DEFAULT_BASE_URL.into(),
            oauth_token_url: OPENAI_OAUTH_TOKEN_DEFAULT_URL.into(),
            oauth_client_id: String::new(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            stream_idle_timeout: Some(Duration::from_secs(300)),
        }
    }
}

impl OpenAiConfig {
    /// Builds an [`OpenAiConfig`] from `[providers.openai]`, falling back to
    /// [`OPENAI_OAUTH_CLIENT_ID_ENV`] when `cfg.oauth_client_id` is unset or blank.
    pub fn from_provider_config(cfg: &OpenAiProviderConfig) -> Self {
        let mut out = Self::default();
        if let Some(base) = cfg
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.base_url = base.trim_end_matches('/').to_string();
        }
        if let Some(codex) = cfg
            .codex_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.codex_base_url = codex.trim_end_matches('/').to_string();
        }
        if let Some(token_url) = cfg
            .oauth_token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.oauth_token_url = token_url.trim_end_matches('/').to_string();
        }
        if let Some(id) = cfg
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var(OPENAI_OAUTH_CLIENT_ID_ENV)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        {
            out.oauth_client_id = id;
        }
        out
    }

    /// Test helper pointing every OpenAI/Codex endpoint at a single mock origin:
    /// `{origin}`, `{origin}/backend-api/codex`, and `{origin}/oauth/token`,
    /// with `oauth_client_id = "test-client-id"`.
    pub fn single_origin(origin: &str) -> Self {
        let origin = origin.trim_end_matches('/');
        Self {
            base_url: origin.to_string(),
            codex_base_url: format!("{origin}/backend-api/codex"),
            oauth_token_url: format!("{origin}/oauth/token"),
            oauth_client_id: "test-client-id".into(),
            ..Self::default()
        }
    }
}

/// OpenAI / Codex native pass-through provider.
#[derive(Debug, Clone)]
pub struct OpenAiProvider {
    config: OpenAiConfig,
    inner: OpenAiCompatProvider,
}

impl Default for OpenAiProvider {
    fn default() -> Self {
        Self::new(OpenAiConfig::default()).expect("default OpenAI provider builds")
    }
}

impl OpenAiProvider {
    pub fn new(config: OpenAiConfig) -> Result<Self, ProviderError> {
        validate_base_url(&config.base_url)?;
        validate_base_url(&config.codex_base_url)?;
        validate_base_url(&config.oauth_token_url)?;
        let mut compat_cfg = OpenAiCompatConfig::new(
            ProviderKind::OpenAi,
            config.base_url.clone(),
            OPENAI_FALLBACK_MODELS,
        );
        compat_cfg.connect_timeout = config.connect_timeout;
        compat_cfg.request_timeout = config.request_timeout;
        compat_cfg.stream_idle_timeout = config.stream_idle_timeout;
        let inner = OpenAiCompatProvider::new(compat_cfg)?;
        Ok(Self { config, inner })
    }

    pub fn from_config(cfg: &OpenAiProviderConfig) -> Result<Self, ProviderError> {
        Self::new(OpenAiConfig::from_provider_config(cfg))
    }

    pub fn config(&self) -> &OpenAiConfig {
        &self.config
    }

    /// True when an explicit OpenAI OAuth `client_id` is configured on this provider.
    pub fn has_oauth_client_id(&self) -> bool {
        !self.config.oauth_client_id.trim().is_empty()
    }

    fn fallback_models(&self) -> Vec<ModelInfo> {
        OPENAI_FALLBACK_MODELS
            .iter()
            .map(|(id, owned_by)| ModelInfo {
                id: (*id).to_string(),
                provider: ProviderKind::OpenAi,
                owned_by: (*owned_by).to_string(),
                created: 0,
            })
            .collect()
    }
}

#[async_trait]
impl ProviderAdapter for OpenAiProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::OpenAi
    }

    fn parse_quota_headers(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
    ) -> Option<QuotaSnapshot> {
        parse_codex_quota_headers(headers, model)
            .or_else(|| parse_openai_quota_headers(headers, model))
    }

    async fn refresh_oauth(&self, current: &OAuthTokens) -> Result<OAuthTokens, ProviderError> {
        let client_id = self.config.oauth_client_id.trim();
        if client_id.is_empty() {
            return Err(ProviderError::Protocol(
                "OpenAI Codex OAuth refresh requires an explicit client_id: set \
                 `providers.openai.oauth_client_id` in config.toml or \
                 `SWITCHGEAR_OPENAI_OAUTH_CLIENT_ID` in the environment."
                    .into(),
            ));
        }
        let refresh = current
            .refresh_token
            .as_ref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ProviderError::AuthFailed {
                message: "account has no refresh token; re-import Codex credentials".into(),
            })?;

        let body = json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh.expose_secret(),
            "client_id": client_id,
        });
        let secrets = [
            refresh.expose_secret(),
            current.access_token.expose_secret(),
        ];

        let resp = self
            .inner
            .http_client()
            .post(&self.config.oauth_token_url)
            .timeout(self.config.request_timeout)
            .header(header::ACCEPT, "application/json")
            .json(&body)
            .send()
            .await
            .map_err(transport_err)?;

        let resp = check_failover_status(resp, None, &secrets).await?;
        let status = resp.status();
        if status.is_server_error() {
            return Err(ProviderError::Overloaded { status });
        }
        if !status.is_success() {
            let detail = upstream_error_message(resp, &secrets).await;
            return Err(ProviderError::AuthFailed {
                message: format!("OpenAI OAuth token endpoint returned {status}: {detail}"),
            });
        }

        let bytes = read_body_limited(resp, CONTROL_BODY_CAP).await?;
        let token: OpenAiTokenResponse =
            serde_json::from_slice(&bytes).map_err(|e| ProviderError::AuthFailed {
                message: format!("OpenAI OAuth token endpoint returned an unreadable body: {e}"),
            })?;
        if token.access_token.trim().is_empty() {
            return Err(ProviderError::AuthFailed {
                message: "OpenAI OAuth token endpoint returned an empty access token".into(),
            });
        }

        let now = Utc::now();
        let refresh_token = match token.refresh_token.filter(|t| !t.trim().is_empty()) {
            Some(rotated) => Some(SecretString::new(rotated)),
            None => current.refresh_token.clone(),
        };
        let expires_at = token
            .expires_in
            .filter(|secs| *secs > 0)
            .map(|secs| now + ChronoDuration::seconds(secs))
            .or_else(|| jwt_exp(&token.access_token));
        let chatgpt_account_id = current
            .chatgpt_account_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| jwt_chatgpt_account_id(&token.access_token));
        let scopes = token
            .scope
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_else(|| current.scopes.clone());
        let token_type = token
            .token_type
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| current.token_type.clone());

        Ok(OAuthTokens {
            access_token: SecretString::new(token.access_token),
            refresh_token,
            expires_at,
            scopes,
            token_type,
            last_refresh: Some(now),
            chatgpt_account_id,
        })
    }

    async fn poll_quota(&self, creds: &AccountCredentials) -> Result<QuotaSnapshot, ProviderError> {
        self.inner.poll_quota(creds).await
    }

    async fn proxy_request(
        &self,
        creds: &AccountCredentials,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProviderError> {
        match creds {
            AccountCredentials::ApiKey(_) => self.inner.proxy_request(creds, req).await,
            AccountCredentials::OAuth(tokens) => {
                let base = req
                    .base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.config.codex_base_url);
                let rewritten_path = rewrite_codex_path(&req.path_and_query);
                let url = join_upstream_url(base, rewritten_path, true)?;

                let mut headers = forward_request_headers(&req.headers);
                apply_codex_oauth_headers(&mut headers, tokens)?;

                let resp = self
                    .inner
                    .http_client()
                    .request(req.method, url)
                    .headers(headers)
                    .body(req.body)
                    .send()
                    .await
                    .map_err(transport_err)?;

                let quota = self.parse_quota_headers(resp.headers(), req.model.as_deref());
                let resp = check_provider_status(
                    resp,
                    quota.clone(),
                    &[tokens.access_token.expose_secret()],
                )
                .await?;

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
        }
    }

    async fn proxy_passthrough(
        &self,
        req: ProxyRequest,
        upstream_auth: &HeaderMap,
    ) -> Result<ProxyResponse, ProviderError> {
        let mut resp = self.inner.proxy_passthrough(req, upstream_auth).await?;
        if resp.observed_quota.is_none() {
            resp.observed_quota = parse_codex_quota_headers(&resp.headers, None);
        }
        Ok(resp)
    }

    async fn list_models(
        &self,
        creds: &AccountCredentials,
    ) -> Result<Vec<ModelInfo>, ProviderError> {
        match creds {
            AccountCredentials::ApiKey(_) => self.inner.list_models(creds).await,
            AccountCredentials::OAuth(tokens) => {
                let url = join_upstream_url(&self.config.codex_base_url, "/models", true)?;
                let mut headers = HeaderMap::new();
                headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
                apply_codex_oauth_headers(&mut headers, tokens)?;

                let resp = match self
                    .inner
                    .http_client()
                    .get(url)
                    .timeout(self.config.request_timeout)
                    .headers(headers)
                    .send()
                    .await
                {
                    Ok(resp) => resp,
                    Err(err) => {
                        tracing::debug!(error = %err, "codex model listing transport error; using fallback list");
                        return Ok(self.fallback_models());
                    }
                };
                if !resp.status().is_success() {
                    tracing::debug!(status = %resp.status(), "codex model listing unavailable; using fallback list");
                    return Ok(self.fallback_models());
                }
                let Ok(bytes) = read_body_limited(resp, CONTROL_BODY_CAP).await else {
                    return Ok(self.fallback_models());
                };
                let Ok(json) = serde_json::from_slice::<Value>(&bytes) else {
                    return Ok(self.fallback_models());
                };
                let models = parse_models_json(&json);
                if models.is_empty() {
                    Ok(self.fallback_models())
                } else {
                    Ok(models)
                }
            }
        }
    }
}

/// Token endpoint response. Deliberately not `Debug`: it holds raw tokens.
#[derive(Deserialize)]
struct OpenAiTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
}

/// Rewrites `/v1/responses`, `/v1/models`, and `/v1/chat/completions` to strip the leading
/// `/v1` segment (preserving subpaths and query strings) for `chatgpt.com/backend-api/codex`.
pub fn rewrite_codex_path(path_and_query: &str) -> &str {
    for prefix in ["/v1/responses", "/v1/models", "/v1/chat/completions"] {
        if let Some(rest) = path_and_query.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with('?') || rest.starts_with('/'))
        {
            return &path_and_query[3..];
        }
    }
    path_and_query
}

fn apply_codex_oauth_headers(
    headers: &mut HeaderMap,
    tokens: &OAuthTokens,
) -> Result<(), ProviderError> {
    headers.remove(header::AUTHORIZATION);
    headers.remove(&X_API_KEY);
    headers.remove(&CHATGPT_ACCOUNT_ID_HEADER);

    let secret = tokens.access_token.expose_secret();
    if secret.trim().is_empty() {
        return Err(ProviderError::AuthFailed {
            message: "stored OpenAI OAuth access token is empty".into(),
        });
    }
    let mut auth = HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|_| {
        ProviderError::AuthFailed {
            message: "stored OpenAI OAuth access token is not a valid HTTP header value".into(),
        }
    })?;
    auth.set_sensitive(true);
    headers.insert(header::AUTHORIZATION, auth);

    if let Some(account_id) = tokens
        .chatgpt_account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let value = HeaderValue::from_str(account_id).map_err(|_| ProviderError::AuthFailed {
            message: "stored chatgpt_account_id is not a valid HTTP header value".into(),
        })?;
        headers.insert(CHATGPT_ACCOUNT_ID_HEADER, value);
    }
    Ok(())
}

fn parse_models_json(json: &Value) -> Vec<ModelInfo> {
    json.get("data")
        .or_else(|| json.get("models"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let id = entry
                .get("id")
                .or_else(|| entry.get("slug"))
                .and_then(Value::as_str)?
                .trim();
            if id.is_empty() {
                return None;
            }
            let owned_by = entry
                .get("owned_by")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("openai")
                .to_string();
            let created = entry.get("created").and_then(Value::as_i64).unwrap_or(0);
            Some(ModelInfo {
                id: id.to_string(),
                provider: ProviderKind::OpenAi,
                owned_by,
                created,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// JWT claim decoding & Codex auth.json extraction
// ---------------------------------------------------------------------------

/// Safely base64url-decodes a JWT's payload segment as JSON without verifying the signature.
///
/// Used only to extract non-security display/routing hints (`exp`, `email`, and fallback
/// `https://api.openai.com/auth.chatgpt_account_id`). Returns `None` on any malformed token.
pub fn decode_jwt_claims(jwt: &str) -> Option<Value> {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    value.is_object().then_some(value)
}

fn jwt_exp(jwt: &str) -> Option<DateTime<Utc>> {
    let claims = decode_jwt_claims(jwt)?;
    let exp = claims.get("exp")?;
    if let Some(secs) = exp.as_i64() {
        return DateTime::from_timestamp(secs, 0);
    }
    if let Some(secs) = exp.as_f64()
        && secs.is_finite()
    {
        return DateTime::from_timestamp(secs.floor() as i64, 0);
    }
    None
}

fn jwt_chatgpt_account_id(jwt: &str) -> Option<String> {
    let claims = decode_jwt_claims(jwt)?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn jwt_email(claims: &Value) -> Option<String> {
    claims
        .get("email")
        .and_then(Value::as_str)
        .or_else(|| {
            claims
                .get("https://api.openai.com/profile")
                .and_then(|p| p.get("email"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn jwt_scopes(claims: &Value) -> Vec<String> {
    if let Some(arr) = claims.get("scp").and_then(Value::as_array) {
        return arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(s) = claims.get("scope").and_then(Value::as_str) {
        return s.split_whitespace().map(str::to_string).collect();
    }
    Vec::new()
}

/// Extracted credentials and optional email from Codex CLI's `auth.json`.
#[derive(Debug, Clone)]
pub struct ParsedCodexAuth {
    pub tokens: OAuthTokens,
    pub email: Option<String>,
}

/// Extracts [`OAuthTokens`] and optional `email` from a Codex CLI `auth.json` payload
/// (supports both `{ "tokens": { ... }, "last_refresh": ... }` and flat `{ "access_token": ... }`).
pub fn parse_codex_auth_json(auth_json: &Value) -> Result<ParsedCodexAuth, String> {
    if !auth_json.is_object() {
        return Err("auth_json must be a JSON object".into());
    }
    let tokens_obj = auth_json
        .get("tokens")
        .filter(|v| v.is_object())
        .unwrap_or(auth_json);

    let access_token = tokens_obj
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "auth_json is missing a non-empty access_token".to_string())?;

    let refresh_token = tokens_obj
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    let access_claims = decode_jwt_claims(access_token);
    let id_claims = tokens_obj
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(decode_jwt_claims);

    let chatgpt_account_id = tokens_obj
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            access_claims
                .as_ref()
                .and_then(|c| c.get("https://api.openai.com/auth"))
                .and_then(|a| a.get("chatgpt_account_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            id_claims
                .as_ref()
                .and_then(|c| c.get("https://api.openai.com/auth"))
                .and_then(|a| a.get("chatgpt_account_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let email = id_claims
        .as_ref()
        .and_then(jwt_email)
        .or_else(|| access_claims.as_ref().and_then(jwt_email));

    let expires_at = access_claims.as_ref().and_then(|c| {
        let exp = c.get("exp")?;
        if let Some(secs) = exp.as_i64() {
            DateTime::from_timestamp(secs, 0)
        } else if let Some(secs) = exp.as_f64()
            && secs.is_finite()
        {
            DateTime::from_timestamp(secs.floor() as i64, 0)
        } else {
            None
        }
    });

    let last_refresh = auth_json
        .get("last_refresh")
        .or_else(|| tokens_obj.get("last_refresh"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let scopes = access_claims.as_ref().map(jwt_scopes).unwrap_or_default();

    Ok(ParsedCodexAuth {
        tokens: OAuthTokens {
            access_token: SecretString::new(access_token),
            refresh_token,
            expires_at,
            scopes,
            token_type: "Bearer".into(),
            last_refresh,
            chatgpt_account_id,
        },
        email,
    })
}

// ---------------------------------------------------------------------------
// Passive x-codex-* 5h / 7d quota header parsing
// ---------------------------------------------------------------------------

/// Parses Codex subscription `x-codex-*` quota headers observed now.
pub fn parse_codex_quota_headers(
    headers: &HeaderMap,
    model: Option<&str>,
) -> Option<QuotaSnapshot> {
    parse_codex_quota_headers_at(headers, model, Utc::now())
}

/// Parses Codex subscription `x-codex-*` quota headers at an explicit observation time `now`.
///
/// - `x-codex-primary-used-percent` (`0.0..=100.0` -> `/ 100.0`) -> `session_5h`
///   with `x-codex-primary-window-minutes` (default 5h) and `x-codex-primary-reset-at` /
///   `x-codex-primary-reset-after-seconds`.
/// - `x-codex-secondary-used-percent` (`0.0..=100.0` -> `/ 100.0`) -> `weekly_7d`
///   with `x-codex-secondary-window-minutes` (default 7d) and `x-codex-secondary-reset-at` /
///   `x-codex-secondary-reset-after-seconds`.
///
/// Returns `None` if neither primary nor secondary Codex quota window was present, allowing
/// callers to fall back to standard `x-ratelimit-*` parsing.
pub fn parse_codex_quota_headers_at(
    headers: &HeaderMap,
    _model: Option<&str>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    let mut raw_signals = BTreeMap::new();
    let mut primary = CodexWindowParts::default();
    let mut secondary = CodexWindowParts::default();

    for (name, value) in headers {
        let name = name.as_str();
        if !name.starts_with(CODEX_HEADER_PREFIX) {
            continue;
        }
        let Ok(value) = value.to_str() else { continue };
        let value = value.trim();
        // Never persist opaque turn-state session tokens in raw quota signals.
        if name != "x-codex-turn-state" {
            raw_signals.insert(title_case(name), value.to_string());
        }

        match name {
            "x-codex-primary-used-percent" => primary.used_percent = parse_percent(value),
            "x-codex-primary-window-minutes" => primary.set_window_minutes(value),
            "x-codex-primary-reset-at" => primary.reset_at = parse_codex_reset_at(value),
            "x-codex-primary-reset-after-seconds" => {
                primary.reset_after_secs = parse_non_negative_f64(value);
            }
            "x-codex-secondary-used-percent" => secondary.used_percent = parse_percent(value),
            "x-codex-secondary-window-minutes" => secondary.set_window_minutes(value),
            "x-codex-secondary-reset-at" => secondary.reset_at = parse_codex_reset_at(value),
            "x-codex-secondary-reset-after-seconds" => {
                secondary.reset_after_secs = parse_non_negative_f64(value);
            }
            _ => {}
        }
    }

    // Classify each present Codex window by its actual duration (>= 24h -> weekly_7d, < 24h -> session_5h).
    // Weekly-only plans (e.g. business/prolite) report their 7-day cap (10080m) in `primary`
    // with `secondary-window-minutes: 0`, whereas 5h+7d plans report 300m in `primary` and 10080m in `secondary`.
    const WEEKLY_THRESHOLD_SECS: u64 = 24 * 3600;
    let primary_win = primary.into_window(CODEX_PRIMARY_DEFAULT_WINDOW_SECS, now);
    let secondary_win = secondary.into_window(CODEX_SECONDARY_DEFAULT_WINDOW_SECS, now);

    let mut session_5h: Option<WindowState> = None;
    let mut weekly_7d: Option<WindowState> = None;
    for win in [primary_win, secondary_win].into_iter().flatten() {
        if win.window_secs >= WEEKLY_THRESHOLD_SECS {
            if weekly_7d.is_none() {
                weekly_7d = Some(win);
            }
        } else if session_5h.is_none() {
            session_5h = Some(win);
        }
    }

    if session_5h.is_none() && weekly_7d.is_none() {
        return None;
    }

    let representative_claim = match (&session_5h, &weekly_7d) {
        (Some(p), Some(s)) => {
            if p.utilization >= s.utilization {
                Some("five_hour".to_string())
            } else {
                Some("seven_day".to_string())
            }
        }
        (Some(_), None) => Some("five_hour".to_string()),
        (None, Some(_)) => Some("seven_day".to_string()),
        (None, None) => None,
    };

    Some(QuotaSnapshot {
        observed_at: Some(now),
        session_5h,
        weekly_7d,
        model_buckets: BTreeMap::new(),
        overage: None,
        representative_claim,
        raw_signals,
    })
}

/// Parses Codex `x-codex-*` headers first, falling back to OpenAI `x-ratelimit-*` headers at `now`.
pub fn parse_openai_or_codex_quota_headers_at(
    headers: &HeaderMap,
    model: Option<&str>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    parse_codex_quota_headers_at(headers, model, now)
        .or_else(|| parse_openai_quota_headers_at(headers, model, now))
}

#[derive(Default)]
struct CodexWindowParts {
    used_percent: Option<f64>,
    window_minutes: Option<f64>,
    disabled: bool,
    reset_at: Option<DateTime<Utc>>,
    reset_after_secs: Option<f64>,
}

impl CodexWindowParts {
    fn set_window_minutes(&mut self, raw: &str) {
        if let Ok(v) = raw.trim().parse::<f64>()
            && v.is_finite()
        {
            if v <= 0.0 {
                self.disabled = true;
                self.window_minutes = None;
            } else {
                self.disabled = false;
                self.window_minutes = Some(v);
            }
        }
    }

    fn into_window(self, default_window_secs: u64, now: DateTime<Utc>) -> Option<WindowState> {
        if self.disabled {
            return None;
        }
        let used_percent = self.used_percent?;
        let utilization = (used_percent / 100.0).clamp(0.0, 1.0);
        let status = if utilization >= 1.0 {
            WindowStatus::Rejected
        } else if utilization >= 0.85 {
            WindowStatus::AllowedWarning
        } else {
            WindowStatus::Allowed
        };
        let window_secs = self
            .window_minutes
            .map(|m| (m * 60.0).round() as u64)
            .filter(|&s| s > 0)
            .unwrap_or(default_window_secs);
        let reset_at = self.reset_at.or_else(|| {
            self.reset_after_secs
                .filter(|&secs| secs > 0.0)
                .map(|secs| now + ChronoDuration::milliseconds((secs * 1000.0).round() as i64))
        });
        Some(WindowState {
            utilization,
            reset_at,
            status,
            window_secs,
        })
    }
}

fn parse_percent(raw: &str) -> Option<f64> {
    let raw = raw.trim().trim_end_matches('%').trim();
    raw.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn parse_non_negative_f64(raw: &str) -> Option<f64> {
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn parse_codex_reset_at(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(val) = raw.parse::<i64>() {
        if val >= 1_000_000_000_000 {
            return DateTime::from_timestamp_millis(val);
        }
        return DateTime::from_timestamp(val, 0);
    }
    if let Ok(val) = raw.parse::<f64>()
        && val.is_finite()
    {
        return DateTime::from_timestamp(val.floor() as i64, 0);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::tap_usage;
    use axum::Router;
    use axum::body::Body;
    use axum::response::Response;
    use axum::routing::post;
    use bytes::Bytes;
    use chrono::TimeZone;
    use http::{Method, StatusCode, Uri};
    use std::sync::{Arc, Mutex};

    fn fake_jwt(payload: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        format!("{header}.{body}.signature")
    }

    #[test]
    fn decode_jwt_claims_and_parse_codex_auth_json() {
        let access = fake_jwt(&json!({
            "exp": 1_800_000_000i64,
            "scp": ["openid", "profile", "offline_access"],
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-from-jwt"
            }
        }));
        let id_tok = fake_jwt(&json!({
            "email": "user@example.test"
        }));

        let claims = decode_jwt_claims(&access).unwrap();
        assert_eq!(claims["exp"], 1_800_000_000i64);
        assert!(decode_jwt_claims("not-a-jwt").is_none());
        assert!(decode_jwt_claims("a.!!!.c").is_none());
        assert!(decode_jwt_claims("a.b.c.d").is_none());

        // Nested `tokens` format (Codex CLI auth.json).
        let nested = json!({
            "tokens": {
                "access_token": access,
                "refresh_token": "rt-codex-1",
                "id_token": id_tok,
                "account_id": "acct-explicit"
            },
            "last_refresh": "2026-12-02T10:00:00Z"
        });
        let parsed = parse_codex_auth_json(&nested).unwrap();
        assert_eq!(parsed.tokens.access_token.expose_secret(), access);
        assert_eq!(
            parsed.tokens.refresh_token.unwrap().expose_secret(),
            "rt-codex-1"
        );
        assert_eq!(
            parsed.tokens.chatgpt_account_id.as_deref(),
            Some("acct-explicit")
        );
        assert_eq!(parsed.email.as_deref(), Some("user@example.test"));
        assert_eq!(
            parsed.tokens.expires_at,
            DateTime::from_timestamp(1_800_000_000, 0)
        );
        assert_eq!(
            parsed.tokens.last_refresh,
            Some(Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap())
        );
        assert_eq!(
            parsed.tokens.scopes,
            vec!["openid", "profile", "offline_access"]
        );

        // Flat fallback without explicit `account_id` falls back to JWT auth claim.
        let flat = json!({
            "access_token": access,
        });
        let parsed = parse_codex_auth_json(&flat).unwrap();
        assert_eq!(
            parsed.tokens.chatgpt_account_id.as_deref(),
            Some("acct-from-jwt")
        );
        assert!(parsed.tokens.refresh_token.is_none());

        // Missing access_token fails cleanly.
        assert!(parse_codex_auth_json(&json!({"tokens": {}})).is_err());
    }

    #[test]
    fn rewrite_codex_path_strips_v1_and_preserves_query() {
        assert_eq!(rewrite_codex_path("/v1/responses"), "/responses");
        assert_eq!(
            rewrite_codex_path("/v1/responses?stream=true"),
            "/responses?stream=true"
        );
        assert_eq!(
            rewrite_codex_path("/v1/responses/resp_123"),
            "/responses/resp_123"
        );
        assert_eq!(rewrite_codex_path("/v1/models"), "/models");
        assert_eq!(
            rewrite_codex_path("/v1/models?limit=10"),
            "/models?limit=10"
        );
        assert_eq!(
            rewrite_codex_path("/v1/chat/completions"),
            "/chat/completions"
        );
        assert_eq!(
            rewrite_codex_path("/v1/chat/completions?foo=bar"),
            "/chat/completions?foo=bar"
        );
        assert_eq!(rewrite_codex_path("/responses"), "/responses");
        assert_eq!(rewrite_codex_path("/v1/other"), "/v1/other");
    }

    #[test]
    fn parses_codex_primary_and_secondary_quota_headers_and_falls_back_to_ratelimit() {
        let now = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-codex-primary-used-percent", "42.5".parse().unwrap());
        headers.insert("x-codex-primary-window-minutes", "300".parse().unwrap());
        headers.insert("x-codex-primary-reset-at", "1796224200".parse().unwrap());
        headers.insert("x-codex-secondary-used-percent", "88".parse().unwrap());
        headers.insert("x-codex-secondary-window-minutes", "10080".parse().unwrap());
        headers.insert(
            "x-codex-secondary-reset-after-seconds",
            "86400".parse().unwrap(),
        );
        headers.insert("x-codex-plan-type", "plus".parse().unwrap());

        let snap =
            parse_openai_or_codex_quota_headers_at(&headers, Some("gpt-5.3-codex"), now).unwrap();
        assert_eq!(snap.observed_at, Some(now));
        let p = snap.session_5h.unwrap();
        assert!((p.utilization - 0.425).abs() < 1e-6);
        assert_eq!(p.window_secs, 18_000);
        assert_eq!(p.status, WindowStatus::Allowed);
        assert_eq!(p.reset_at, DateTime::from_timestamp(1_796_224_200, 0));

        let s = snap.weekly_7d.unwrap();
        assert!((s.utilization - 0.88).abs() < 1e-6);
        assert_eq!(s.window_secs, 604_800);
        assert_eq!(s.status, WindowStatus::AllowedWarning);
        assert_eq!(s.reset_at, Some(now + ChronoDuration::seconds(86_400)));

        assert_eq!(snap.representative_claim.as_deref(), Some("seven_day"));
        assert_eq!(snap.raw_signals["X-Codex-Primary-Used-Percent"], "42.5");
        assert_eq!(snap.raw_signals["X-Codex-Plan-Type"], "plus");

        // Defaults when window-minutes omitted + RFC3339 reset-at + 100% exhausted.
        let mut exhausted = HeaderMap::new();
        exhausted.insert("x-codex-primary-used-percent", "100".parse().unwrap());
        exhausted.insert(
            "x-codex-primary-reset-at",
            "2026-12-02T17:00:00Z".parse().unwrap(),
        );
        let snap = parse_openai_or_codex_quota_headers_at(&exhausted, None, now).unwrap();
        let p = snap.session_5h.unwrap();
        assert!((p.utilization - 1.0).abs() < 1e-6);
        assert_eq!(p.status, WindowStatus::Rejected);
        assert_eq!(p.window_secs, CODEX_PRIMARY_DEFAULT_WINDOW_SECS);
        assert_eq!(
            p.reset_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 2, 17, 0, 0).unwrap())
        );
        assert!(snap.weekly_7d.is_none());
        assert_eq!(snap.representative_claim.as_deref(), Some("five_hour"));

        // Falls back to x-ratelimit-* when no x-codex-* quota window headers exist.
        let mut rl = HeaderMap::new();
        rl.insert("x-ratelimit-limit-tokens", "10000".parse().unwrap());
        rl.insert("x-ratelimit-remaining-tokens", "2500".parse().unwrap());
        rl.insert("x-ratelimit-reset-tokens", "30s".parse().unwrap());
        let snap = parse_openai_or_codex_quota_headers_at(&rl, None, now).unwrap();
        assert_eq!(snap.representative_claim.as_deref(), Some("tokens"));
        assert!((snap.session_5h.unwrap().utilization - 0.75).abs() < 1e-6);
        assert!(snap.weekly_7d.is_none());
    }

    #[tokio::test]
    async fn openai_provider_routes_oauth_to_codex_with_headers_sse_and_refresh() {
        #[derive(Default)]
        struct Seen {
            uris: Vec<String>,
            auth: Option<String>,
            account_id: Option<String>,
            originator: Option<String>,
            openai_beta: Option<String>,
            session_id: Option<String>,
            refresh_body: Option<Value>,
        }
        let seen = Arc::new(Mutex::new(Seen::default()));
        let s1 = seen.clone();
        let s2 = seen.clone();
        let s3 = seen.clone();

        let new_access = fake_jwt(&json!({
            "exp": 1_900_000_000i64,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-codex-99"
            }
        }));
        let new_access_resp = new_access.clone();

        let router = Router::new()
            .route(
                "/backend-api/codex/responses",
                post(move |uri: Uri, headers: HeaderMap| {
                    let s = s1.clone();
                    async move {
                        let mut g = s.lock().unwrap();
                        g.uris.push(uri.to_string());
                        g.auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        g.account_id = headers
                            .get("chatgpt-account-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        g.originator = headers
                            .get("originator")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        g.openai_beta = headers
                            .get("openai-beta")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        g.session_id = headers
                            .get("session_id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);

                        let sse = concat!(
                            "event: response.created\n",
                            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_codex\",\"model\":\"gpt-5.3-codex\"}}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_codex\",\"model\":\"gpt-5.3-codex\",\"status\":\"completed\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":80,\"input_tokens_details\":{\"cached_tokens\":750}}}}\n\n",
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .header("x-codex-primary-used-percent", "35")
                            .header("x-codex-primary-window-minutes", "300")
                            .header("x-codex-secondary-used-percent", "12")
                            .header("x-codex-secondary-window-minutes", "10080")
                            .body(Body::from(sse))
                            .unwrap()
                    }
                }),
            )
            .route(
                "/v1/responses",
                post(move |uri: Uri, headers: HeaderMap| {
                    let s = s2.clone();
                    async move {
                        let mut g = s.lock().unwrap();
                        g.uris.push(uri.to_string());
                        let auth = headers[header::AUTHORIZATION].to_str().unwrap().to_string();
                        Response::builder()
                            .header("content-type", "application/json")
                            .body(Body::from(format!(r#"{{"auth":"{auth}"}}"#)))
                            .unwrap()
                    }
                }),
            )
            .route(
                "/backend-api/codex/redirect",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "https://evil.example/steal")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/oauth/token",
                post(move |body: Bytes| {
                    let s = s3.clone();
                    let tok = new_access_resp.clone();
                    async move {
                        let parsed: Value = serde_json::from_slice(&body).unwrap();
                        s.lock().unwrap().refresh_body = Some(parsed);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                json!({
                                    "access_token": tok,
                                    "refresh_token": "rt-codex-rotated-2",
                                    "token_type": "Bearer"
                                })
                                .to_string(),
                            ))
                            .unwrap()
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let provider = OpenAiProvider::new(OpenAiConfig::single_origin(&origin)).unwrap();
        assert_eq!(provider.kind(), ProviderKind::OpenAi);

        // 1. OAuth request routes to /backend-api/codex/responses with Bearer + ChatGPT-Account-Id
        //    and preserves native Codex headers.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::AUTHORIZATION, "Bearer client-sgk".parse().unwrap());
        req_headers.insert("originator", "codex_cli_rs".parse().unwrap());
        req_headers.insert("openai-beta", "responses=experimental".parse().unwrap());
        req_headers.insert("session_id", "sess-123".parse().unwrap());

        let oauth = AccountCredentials::OAuth(OAuthTokens {
            access_token: SecretString::new("oauth-codex-token"),
            refresh_token: Some(SecretString::new("rt-codex-1")),
            expires_at: None,
            scopes: vec!["openid".into()],
            token_type: "Bearer".into(),
            last_refresh: None,
            chatgpt_account_id: Some("acct-codex-99".into()),
        });
        let resp = provider
            .proxy_request(
                &oauth,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/responses?foo=bar".into(),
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
        assert!((quota.session_5h.unwrap().utilization - 0.35).abs() < 1e-6);
        assert!((quota.weekly_7d.unwrap().utilization - 0.12).abs() < 1e-6);

        // Drain SSE through SseUsageTap and verify cached_tokens extraction.
        let (mut stream, handle) = tap_usage(resp.body);
        while let Some(chunk) = stream.next().await {
            chunk.unwrap();
        }
        let usage = handle.snapshot().usage;
        assert_eq!(usage.input_tokens, 250);
        assert_eq!(usage.cache_read_input_tokens, 750);
        assert_eq!(usage.output_tokens, 80);

        {
            let g = seen.lock().unwrap();
            assert_eq!(g.uris, vec!["/backend-api/codex/responses?foo=bar"]);
            assert_eq!(g.auth.as_deref(), Some("Bearer oauth-codex-token"));
            assert_eq!(g.account_id.as_deref(), Some("acct-codex-99"));
            assert_eq!(g.originator.as_deref(), Some("codex_cli_rs"));
            assert_eq!(g.openai_beta.as_deref(), Some("responses=experimental"));
            assert_eq!(g.session_id.as_deref(), Some("sess-123"));
        }

        // 2. API-key request still routes to {base_url}/v1/responses.
        let api_key = AccountCredentials::ApiKey(SecretString::new("sk-official-key"));
        let api_resp = provider
            .proxy_request(
                &api_key,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/v1/responses".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"model":"gpt-5"}"#),
                    model: Some("gpt-5".into()),
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(api_resp.status, StatusCode::OK);
        assert_eq!(
            seen.lock().unwrap().uris.last().map(String::as_str),
            Some("/v1/responses")
        );

        // 3. Redirects are never followed.
        let redir = provider
            .proxy_request(
                &oauth,
                ProxyRequest {
                    method: Method::POST,
                    path_and_query: "/redirect".into(),
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                    model: None,
                    base_url: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(redir.status, StatusCode::FOUND);

        // 4. refresh_oauth rotates refresh token and derives exp from JWT when expires_in omitted.
        let AccountCredentials::OAuth(tokens) = oauth else {
            unreachable!()
        };
        let refreshed = provider.refresh_oauth(&tokens).await.unwrap();
        assert_eq!(refreshed.access_token.expose_secret(), new_access);
        assert_eq!(
            refreshed.refresh_token.unwrap().expose_secret(),
            "rt-codex-rotated-2"
        );
        assert_eq!(
            refreshed.expires_at,
            DateTime::from_timestamp(1_900_000_000, 0)
        );
        assert_eq!(
            refreshed.chatgpt_account_id.as_deref(),
            Some("acct-codex-99")
        );
        assert_eq!(refreshed.scopes, vec!["openid"]);
        let req_body = seen.lock().unwrap().refresh_body.clone().unwrap();
        assert_eq!(req_body["grant_type"], "refresh_token");
        assert_eq!(req_body["refresh_token"], "rt-codex-1");
        assert_eq!(req_body["client_id"], "test-client-id");

        // 5. Empty oauth_client_id refuses refresh with actionable Protocol error.
        let default_provider = OpenAiProvider::default();
        assert!(!default_provider.has_oauth_client_id());
        let err = default_provider.refresh_oauth(&tokens).await.err().unwrap();
        match err {
            ProviderError::Protocol(msg) => {
                assert!(msg.contains("providers.openai.oauth_client_id"));
                assert!(msg.contains("SWITCHGEAR_OPENAI_OAUTH_CLIENT_ID"));
            }
            other => panic!("expected ProviderError::Protocol, got {other:?}"),
        }
    }

    #[test]
    fn weekly_only_codex_plan_maps_primary_10080m_to_weekly_and_strips_turn_state() {
        let now = DateTime::from_timestamp(1_796_279_500, 0).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-codex-plan-type",
            HeaderValue::from_static("self_serve_business_prolite"),
        );
        headers.insert(
            "x-codex-primary-used-percent",
            HeaderValue::from_static("3"),
        );
        headers.insert(
            "x-codex-primary-window-minutes",
            HeaderValue::from_static("10080"),
        );
        headers.insert(
            "x-codex-primary-reset-at",
            HeaderValue::from_static("1796791661"),
        );
        headers.insert(
            "x-codex-primary-reset-after-seconds",
            HeaderValue::from_static("512159"),
        );
        headers.insert(
            "x-codex-secondary-used-percent",
            HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-codex-secondary-window-minutes",
            HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-codex-secondary-reset-after-seconds",
            HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-codex-turn-state",
            HeaderValue::from_static("gAAAAABrSecretTurnStateBlob"),
        );

        let snap = parse_codex_quota_headers_at(&headers, None, now).expect("parsed quota");
        assert!(snap.session_5h.is_none(), "weekly-only plan has no 5h cap");
        let weekly = snap.weekly_7d.expect("weekly_7d present");
        assert!((weekly.utilization - 0.03).abs() < 1e-6);
        assert_eq!(weekly.window_secs, 604_800);
        assert_eq!(weekly.reset_at, DateTime::from_timestamp(1_796_791_661, 0));
        assert_eq!(snap.representative_claim.as_deref(), Some("seven_day"));
        assert!(!snap.raw_signals.contains_key("X-Codex-Turn-State"));
    }
}
