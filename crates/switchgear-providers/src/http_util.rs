//! Shared upstream HTTP helpers: error classification, capped body reads, redaction.

use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use http::header::{self, HeaderName};
use http::{HeaderMap, StatusCode};
use std::error::Error as StdError;
use std::time::Duration;
use switchgear_core::{AccountCredentials, ProviderError, QuotaSnapshot};

/// Largest error body read when building an error message.
const ERROR_BODY_CAP: usize = 16 * 1024;
/// Longest upstream error message carried in a `ProviderError`.
const ERROR_MESSAGE_CAP: usize = 300;
/// Largest JSON body accepted from a control-plane endpoint (token, usage, models).
pub(crate) const CONTROL_BODY_CAP: usize = 2 * 1024 * 1024;

pub(crate) fn transport_err(err: reqwest::Error) -> ProviderError {
    // Never include the request URL in transport error strings: URLs may contain
    // query credentials (such as Gemini `?key=...`) that must never reach logs.
    let err = err.without_url();
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    ProviderError::Transport(message)
}

/// `Retry-After` as seconds: delta-seconds (integer or fractional) or an HTTP date.
pub(crate) fn parse_retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<u64> {
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(secs) = raw.parse::<f64>() {
        return (secs.is_finite() && secs >= 0.0).then(|| secs.ceil() as u64);
    }
    let at = DateTime::parse_from_rfc2822(raw).ok()?.with_timezone(&Utc);
    Some((at - now).num_seconds().max(0) as u64)
}

/// The statuses a router should treat as "try another account" before any bytes stream.
pub(crate) fn is_overloaded(status: StatusCode) -> bool {
    matches!(status.as_u16(), 502 | 503 | 504 | 529)
}

/// Turns 429 / overloaded / 401 / 403 into failover errors; every other status passes through.
pub(crate) async fn check_failover_status(
    resp: reqwest::Response,
    quota: Option<QuotaSnapshot>,
    secrets: &[&str],
) -> Result<reqwest::Response, ProviderError> {
    let status = resp.status();
    if status == StatusCode::TOO_MANY_REQUESTS {
        let retry_after_secs = parse_retry_after(resp.headers(), Utc::now());
        return Err(ProviderError::RateLimited {
            retry_after_secs,
            quota: quota.map(Box::new),
        });
    }
    if is_overloaded(status) {
        return Err(ProviderError::Overloaded { status });
    }
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        let detail = upstream_error_message(resp, secrets).await;
        return Err(ProviderError::AuthFailed {
            message: format!("upstream returned {status}: {detail}"),
        });
    }
    Ok(resp)
}

/// For control-plane calls: any non-2xx left after [`check_failover_status`] is an error.
pub(crate) async fn require_success(
    resp: reqwest::Response,
    secrets: &[&str],
) -> Result<reqwest::Response, ProviderError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    if status.is_server_error() {
        return Err(ProviderError::Overloaded { status });
    }
    let message = upstream_error_message(resp, secrets).await;
    Err(ProviderError::UpstreamClientError { status, message })
}

/// Full status classification for v0.2 pass-through providers:
/// - `429` -> [`ProviderError::RateLimited`]
/// - `401`/`403` -> [`ProviderError::AuthFailed`]
/// - `5xx` -> [`ProviderError::Overloaded`]
/// - other `4xx` -> [`ProviderError::UpstreamClientError`]
pub(crate) async fn check_provider_status(
    resp: reqwest::Response,
    quota: Option<QuotaSnapshot>,
    secrets: &[&str],
) -> Result<reqwest::Response, ProviderError> {
    let status = resp.status();
    if status == StatusCode::TOO_MANY_REQUESTS {
        let retry_after_secs = parse_retry_after(resp.headers(), Utc::now());
        return Err(ProviderError::RateLimited {
            retry_after_secs,
            quota: quota.map(Box::new),
        });
    }
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        let detail = upstream_error_message(resp, secrets).await;
        return Err(ProviderError::AuthFailed {
            message: format!("upstream returned {status}: {detail}"),
        });
    }
    if status.is_server_error() {
        return Err(ProviderError::Overloaded { status });
    }
    if status.is_client_error() {
        let message = upstream_error_message(resp, secrets).await;
        return Err(ProviderError::UpstreamClientError { status, message });
    }
    Ok(resp)
}

/// Builds a hardened upstream `reqwest::Client`: never follows redirects and never honors
/// ambient HTTP proxy env vars (which could exfiltrate account credentials).
pub(crate) fn build_http_client(
    connect_timeout: Duration,
    stream_idle_timeout: Option<Duration>,
) -> Result<reqwest::Client, ProviderError> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("switchgear/", env!("CARGO_PKG_VERSION")));
    if let Some(idle) = stream_idle_timeout {
        builder = builder.read_timeout(idle);
    }
    builder.build().map_err(transport_err)
}

/// Extracts the raw secret string from [`AccountCredentials`] for header injection or redaction.
pub(crate) fn credential_secret(creds: &AccountCredentials) -> &str {
    match creds {
        AccountCredentials::OAuth(tokens) => tokens.access_token.expose_secret(),
        AccountCredentials::ApiKey(key) => key.expose_secret(),
    }
}

/// Validates an upstream base URL: must be `http://` or `https://` with a host and no
/// embedded credentials, query string, or fragment.
pub(crate) fn validate_base_url(raw: &str) -> Result<reqwest::Url, ProviderError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProviderError::Unsupported(
            "upstream base URL is empty".into(),
        ));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| ProviderError::Unsupported(format!("invalid upstream base URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ProviderError::Unsupported(format!(
            "unsupported upstream base URL scheme {:?}; expected http or https",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(ProviderError::Unsupported(
            "upstream base URL is missing a host".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProviderError::Unsupported(
            "upstream base URL must not embed credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ProviderError::Unsupported(
            "upstream base URL must not contain query parameters or fragments".into(),
        ));
    }
    Ok(url)
}

/// Joins `{base_url}` with a relative `path_and_query`, refusing anything that escapes the
/// base origin. When `dedup_v1` is true and `base_url` ends with `/v1`, a leading `/v1`
/// segment in `path_and_query` is stripped so `/v1/v1` never duplicates.
pub(crate) fn join_upstream_url(
    base_url: &str,
    path_and_query: &str,
    dedup_v1: bool,
) -> Result<reqwest::Url, ProviderError> {
    let invalid = || {
        ProviderError::Unsupported(format!(
            "refusing to proxy non-relative path {path_and_query:?}"
        ))
    };
    if !path_and_query.starts_with('/') || path_and_query.starts_with("//") {
        return Err(invalid());
    }
    let base = validate_base_url(base_url)?;
    let base_trimmed = base.as_str().trim_end_matches('/');
    let effective_path = if dedup_v1
        && base_trimmed.ends_with("/v1")
        && (path_and_query == "/v1"
            || path_and_query.starts_with("/v1/")
            || path_and_query.starts_with("/v1?"))
    {
        &path_and_query[3..]
    } else {
        path_and_query
    };
    let joined = format!("{base_trimmed}{effective_path}");
    let url = reqwest::Url::parse(&joined).map_err(|_| invalid())?;
    if url.origin() != base.origin() {
        return Err(invalid());
    }
    Ok(url)
}

fn is_stripped_request_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            // Upstream must answer uncompressed so the usage tap can read the stream.
            | "accept-encoding"
            | "authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "cookie"
            | "forwarded"
            | "x-real-ip"
    ) || name.as_str().starts_with("x-forwarded-")
        || name.as_str().starts_with("x-switchgear-")
}

fn connection_listed(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Client request headers minus hop-by-hop, framing, auth, and proxy-routing headers.
pub(crate) fn forward_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let listed = connection_listed(incoming);
    let mut out = HeaderMap::with_capacity(incoming.len());
    for (name, value) in incoming {
        if is_stripped_request_header(name) || listed.iter().any(|l| l == name.as_str()) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Upstream response headers minus hop-by-hop, framing, and cookie headers.
pub(crate) fn forward_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let listed = connection_listed(upstream);
    let mut out = HeaderMap::with_capacity(upstream.len());
    for (name, value) in upstream {
        let stripped = matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "set-cookie"
        ) || listed.iter().any(|l| l == name.as_str());
        if !stripped {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

/// Reads at most `cap` bytes of the body, ignoring the rest (best effort, for error messages).
async fn read_prefix(resp: reqwest::Response, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let take = (cap - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// Reads a whole body, failing if it exceeds `cap` bytes.
pub(crate) async fn read_body_limited(
    resp: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>, ProviderError> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(transport_err)?;
        if out.len() + chunk.len() > cap {
            return Err(ProviderError::Transport(format!(
                "upstream response body exceeded {cap} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// A short, secret-free description of an upstream error body.
///
/// Understands Anthropic's `{"error":{"type","message"}}` and OAuth's
/// `{"error","error_description"}` shapes; anything else is shown as truncated text.
pub(crate) async fn upstream_error_message(resp: reqwest::Response, secrets: &[&str]) -> String {
    let body = read_prefix(resp, ERROR_BODY_CAP).await;
    let message = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(json) => describe_error_json(&json),
        Err(_) => None,
    }
    .unwrap_or_else(|| String::from_utf8_lossy(&body).trim().to_string());
    let message = if message.is_empty() {
        "(empty body)".to_string()
    } else {
        message
    };
    truncate_chars(&redact(&message, secrets), ERROR_MESSAGE_CAP)
}

fn describe_error_json(json: &serde_json::Value) -> Option<String> {
    if let Some(error) = json.get("error") {
        if let Some(kind) = error.as_str() {
            let description = json.get("error_description").and_then(|d| d.as_str());
            return Some(match description {
                Some(d) => format!("{kind}: {d}"),
                None => kind.to_string(),
            });
        }
        let kind = error
            .get("type")
            .and_then(|t| t.as_str())
            .or_else(|| error.get("status").and_then(|s| s.as_str()));
        let message = error.get("message").and_then(|m| m.as_str());
        return match (kind, message) {
            (Some(k), Some(m)) => Some(format!("{k}: {m}")),
            (Some(k), None) => Some(k.to_string()),
            (None, Some(m)) => Some(m.to_string()),
            (None, None) => None,
        };
    }
    json.get("message")
        .and_then(|m| m.as_str())
        .map(str::to_string)
}

/// Replaces every non-empty secret in `text` with `[REDACTED]`.
pub(crate) fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(secret, "[REDACTED]");
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}…", &text[..idx]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn retry_after_formats() {
        let now = Utc.with_ymd_and_hms(2015, 10, 21, 7, 27, 0).unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(parse_retry_after(&headers, now), None);
        headers.insert("retry-after", "42".parse().unwrap());
        assert_eq!(parse_retry_after(&headers, now), Some(42));
        headers.insert("retry-after", "1.2".parse().unwrap());
        assert_eq!(parse_retry_after(&headers, now), Some(2));
        headers.insert(
            "retry-after",
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(parse_retry_after(&headers, now), Some(60));
        headers.insert("retry-after", "soon".parse().unwrap());
        assert_eq!(parse_retry_after(&headers, now), None);
    }

    #[test]
    fn error_json_shapes_and_redaction() {
        let anthropic = serde_json::json!({
            "type": "error",
            "error": {"type": "authentication_error", "message": "bad token tok-123"}
        });
        assert_eq!(
            describe_error_json(&anthropic).unwrap(),
            "authentication_error: bad token tok-123"
        );
        let oauth = serde_json::json!({"error": "invalid_grant", "error_description": "revoked"});
        assert_eq!(
            describe_error_json(&oauth).unwrap(),
            "invalid_grant: revoked"
        );
        assert_eq!(
            redact("bad token tok-123", &["tok-123", ""]),
            "bad token [REDACTED]"
        );
        assert_eq!(truncate_chars("héllo", 2), "hé…");
    }

    #[tokio::test]
    async fn transport_err_strips_query_secrets_from_url() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(250))
            .build()
            .unwrap();
        let err = client
            .get("http://127.0.0.1:1/v1beta/models?key=secret-gemini-api-key-12345")
            .send()
            .await
            .unwrap_err();
        let msg = transport_err(err).to_string();
        assert!(
            !msg.contains("secret-gemini-api-key-12345"),
            "transport error leaked query secret: {msg}"
        );
    }
}
