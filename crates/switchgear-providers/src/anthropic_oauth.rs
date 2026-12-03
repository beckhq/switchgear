//! Anthropic subscription OAuth: PKCE authorization-code login and token refresh.
//!
//! Anthropic's token endpoint takes JSON bodies (not form-encoded) and may rotate the
//! refresh token on every refresh.

use crate::AnthropicConfig;
use crate::http_util::{
    CONTROL_BODY_CAP, check_failover_status, read_body_limited, transport_err,
    upstream_error_message,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use switchgear_core::{OAuthTokens, ProviderError, SecretString};

/// PKCE (RFC 7636, `S256`) parameters for one authorization attempt.
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    /// High-entropy secret kept by the client until the code exchange.
    pub code_verifier: SecretString,
    /// `BASE64URL(SHA256(code_verifier))`, sent in the authorize URL.
    pub code_challenge: String,
    /// Anti-CSRF value echoed back with the authorization code.
    pub state: String,
}

impl PkceChallenge {
    /// Fresh verifier and state, 32 random bytes each (43 base64url characters).
    pub fn generate() -> Self {
        Self::from_verifier(random_token(), random_token())
    }

    /// Builds the challenge for a known verifier (deterministic; for tests and resumed logins).
    pub fn from_verifier(code_verifier: impl Into<String>, state: impl Into<String>) -> Self {
        let code_verifier = SecretString::new(code_verifier);
        let code_challenge = s256_challenge(code_verifier.expose_secret());
        Self {
            code_verifier,
            code_challenge,
            state: state.into(),
        }
    }

    /// Always `S256`.
    pub fn method(&self) -> &'static str {
        "S256"
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Ensures Anthropic OAuth has an explicitly configured `client_id`.
pub fn require_oauth_client_id(config: &AnthropicConfig) -> Result<&str, ProviderError> {
    let client_id = config.client_id.trim();
    if client_id.is_empty() {
        return Err(ProviderError::Protocol(
            "Anthropic OAuth requires an explicit client_id: set `providers.anthropic.oauth_client_id` \
             in config.toml or `SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID` in the environment. \
             For official API keys use `switchgear accounts add-key`, or enable \
             `server.passthrough = true` (`switchgear hub --passthrough`) for zero-vault local CLI telemetry."
                .into(),
        ));
    }
    Ok(client_id)
}

/// The URL to open in a browser to start the login.
pub fn build_authorize_url(
    config: &AnthropicConfig,
    pkce: &PkceChallenge,
    redirect_uri: &str,
) -> Result<String, ProviderError> {
    let client_id = require_oauth_client_id(config)?;
    let mut url = url::Url::parse(&config.authorize_url).map_err(|e| {
        ProviderError::Unsupported(format!("invalid OAuth authorize URL in config: {e}"))
    })?;
    url.query_pairs_mut()
        // Makes the callback page display the code for pasting back into the CLI.
        .append_pair("code", "true")
        .append_pair("client_id", client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &config.scopes.join(" "))
        .append_pair("code_challenge", &pkce.code_challenge)
        .append_pair("code_challenge_method", pkce.method())
        .append_pair("state", &pkce.state);
    Ok(url.into())
}

/// Splits the `code#state` string the callback page shows into its parts.
pub fn split_pasted_code(pasted: &str) -> (&str, Option<&str>) {
    let pasted = pasted.trim();
    match pasted.split_once('#') {
        Some((code, state)) if !state.is_empty() => (code, Some(state)),
        Some((code, _)) => (code, None),
        None => (pasted, None),
    }
}

/// Exchanges an authorization code (bare, or the pasted `code#state`) for tokens.
pub async fn exchange_authorization_code(
    client: &reqwest::Client,
    config: &AnthropicConfig,
    code: &str,
    verifier: &SecretString,
    redirect_uri: &str,
) -> Result<OAuthTokens, ProviderError> {
    let client_id = require_oauth_client_id(config)?;
    let (code, state) = split_pasted_code(code);
    if code.is_empty() {
        return Err(ProviderError::AuthFailed {
            message: "authorization code is empty".into(),
        });
    }
    let mut body = json!({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier.expose_secret(),
    });
    if let Some(state) = state {
        body["state"] = json!(state);
    }
    let secrets = [code, verifier.expose_secret()];
    let token = post_token_request(client, config, &body, &secrets).await?;
    let now = Utc::now();
    let refresh_token = token.refresh_token.filter(|t| !t.is_empty());
    Ok(OAuthTokens {
        access_token: SecretString::new(token.access_token),
        refresh_token: refresh_token.map(SecretString::new),
        expires_at: expires_at(now, token.expires_in),
        scopes: token
            .scope
            .map(|s| split_scopes(&s))
            .unwrap_or_else(|| config.scopes.clone()),
        token_type: token.token_type.unwrap_or_else(|| "Bearer".into()),
        last_refresh: Some(now),
        chatgpt_account_id: None,
    })
}

/// Refreshes `current`, keeping its refresh token unless upstream rotates it.
pub async fn refresh_oauth_tokens(
    client: &reqwest::Client,
    config: &AnthropicConfig,
    current: &OAuthTokens,
) -> Result<OAuthTokens, ProviderError> {
    let client_id = require_oauth_client_id(config)?;
    let refresh = current
        .refresh_token
        .as_ref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ProviderError::AuthFailed {
            message: "account has no refresh token; log in again".into(),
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
    let token = post_token_request(client, config, &body, &secrets).await?;
    let now = Utc::now();
    let refresh_token = match token.refresh_token.filter(|t| !t.is_empty()) {
        Some(rotated) => Some(SecretString::new(rotated)),
        None => current.refresh_token.clone(),
    };
    Ok(OAuthTokens {
        access_token: SecretString::new(token.access_token),
        refresh_token,
        expires_at: expires_at(now, token.expires_in),
        scopes: token
            .scope
            .map(|s| split_scopes(&s))
            .unwrap_or_else(|| current.scopes.clone()),
        token_type: token
            .token_type
            .unwrap_or_else(|| current.token_type.clone()),
        last_refresh: Some(now),
        chatgpt_account_id: current.chatgpt_account_id.clone(),
    })
}

/// Token endpoint response. Deliberately not `Debug`: it holds raw tokens.
#[derive(Deserialize)]
struct TokenResponse {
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

async fn post_token_request(
    client: &reqwest::Client,
    config: &AnthropicConfig,
    body: &serde_json::Value,
    secrets: &[&str],
) -> Result<TokenResponse, ProviderError> {
    let resp = client
        .post(&config.token_url)
        .timeout(config.request_timeout)
        .header(http::header::ACCEPT, "application/json")
        .json(body)
        .send()
        .await
        .map_err(transport_err)?;
    let resp = check_failover_status(resp, None, secrets).await?;
    let status = resp.status();
    if status.is_server_error() {
        return Err(ProviderError::Overloaded { status });
    }
    if !status.is_success() {
        // 400 `invalid_grant` etc.: the grant is unusable; retrying elsewhere won't help it.
        let detail = upstream_error_message(resp, secrets).await;
        return Err(ProviderError::AuthFailed {
            message: format!("OAuth token endpoint returned {status}: {detail}"),
        });
    }
    let bytes = read_body_limited(resp, CONTROL_BODY_CAP).await?;
    let token: TokenResponse =
        serde_json::from_slice(&bytes).map_err(|e| ProviderError::AuthFailed {
            message: format!("OAuth token endpoint returned an unreadable body: {e}"),
        })?;
    if token.access_token.is_empty() {
        return Err(ProviderError::AuthFailed {
            message: "OAuth token endpoint returned an empty access token".into(),
        });
    }
    Ok(token)
}

fn expires_at(now: DateTime<Utc>, expires_in: Option<i64>) -> Option<DateTime<Utc>> {
    expires_in
        .filter(|secs| *secs > 0)
        .map(|secs| now + ChronoDuration::seconds(secs))
}

fn split_scopes(scope: &str) -> Vec<String> {
    scope.split_whitespace().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s256_matches_independent_implementation() {
        // Expected value from `openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d =`.
        let pkce =
            PkceChallenge::from_verifier("dBjjvRzMbJbWsfZ-Ez1kgJzdTOkTYbRDNAMiW8ADY5", "state");
        assert_eq!(
            pkce.code_challenge,
            "QHfhyMW2U_9Ev3tugPR64yYxE3Vkx7-R-7g3MTutT1U"
        );
        assert_eq!(pkce.method(), "S256");
    }

    #[test]
    fn generated_pkce_is_well_formed_and_unique() {
        let a = PkceChallenge::generate();
        let b = PkceChallenge::generate();
        for p in [&a, &b] {
            assert_eq!(p.code_verifier.expose_secret().len(), 43);
            assert_eq!(p.code_challenge.len(), 43);
            assert_eq!(p.state.len(), 43);
            let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            assert!(p.code_verifier.expose_secret().chars().all(allowed));
            assert!(p.code_challenge.chars().all(allowed));
            assert_eq!(
                p.code_challenge,
                s256_challenge(p.code_verifier.expose_secret())
            );
            assert!(!format!("{p:?}").contains(p.code_verifier.expose_secret()));
        }
        assert_ne!(
            a.code_verifier.expose_secret(),
            b.code_verifier.expose_secret()
        );
        assert_ne!(a.state, b.state);
    }

    #[test]
    fn authorize_url_carries_pkce_params() {
        let config = AnthropicConfig {
            client_id: "test-client-id".into(),
            ..AnthropicConfig::default()
        };
        let pkce = PkceChallenge::from_verifier("verifier-value", "state-value");
        let url = build_authorize_url(&config, &pkce, "http://localhost:54545/callback").unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["client_id"], "test-client-id");
        assert_eq!(params["redirect_uri"], "http://localhost:54545/callback");
        assert_eq!(params["code_challenge"], pkce.code_challenge);
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["state"], "state-value");
        assert_eq!(params["scope"], config.scopes.join(" "));
        assert!(!url.contains("verifier-value"));
    }

    #[test]
    fn default_config_rejects_oauth_without_explicit_client_id() {
        let config = AnthropicConfig::default();
        assert!(config.client_id.is_empty());
        let pkce = PkceChallenge::from_verifier("verifier-value", "state-value");
        let err = build_authorize_url(&config, &pkce, "http://localhost:54545/callback")
            .err()
            .unwrap();
        match err {
            ProviderError::Protocol(msg) => {
                assert!(msg.contains("providers.anthropic.oauth_client_id"));
                assert!(msg.contains("SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID"));
                assert!(msg.contains("switchgear accounts add-key"));
                assert!(msg.contains("server.passthrough = true"));
            }
            other => panic!("expected ProviderError::Protocol, got {other:?}"),
        }
    }

    #[test]
    fn pasted_code_splitting() {
        assert_eq!(split_pasted_code(" abc#xyz \n"), ("abc", Some("xyz")));
        assert_eq!(split_pasted_code("abc#"), ("abc", None));
        assert_eq!(split_pasted_code("abc"), ("abc", None));
    }
}
