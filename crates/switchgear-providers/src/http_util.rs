//! Shared upstream HTTP helpers: error classification, capped body reads, redaction.

use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use http::{HeaderMap, StatusCode};
use std::error::Error as StdError;
use switchgear_core::{ProviderError, QuotaSnapshot};

/// Largest error body read when building an error message.
const ERROR_BODY_CAP: usize = 16 * 1024;
/// Longest upstream error message carried in a `ProviderError`.
const ERROR_MESSAGE_CAP: usize = 300;
/// Largest JSON body accepted from a control-plane endpoint (token, usage, models).
pub(crate) const CONTROL_BODY_CAP: usize = 2 * 1024 * 1024;

pub(crate) fn transport_err(err: reqwest::Error) -> ProviderError {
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
    let error = json.get("error")?;
    if let Some(kind) = error.as_str() {
        let description = json.get("error_description").and_then(|d| d.as_str());
        return Some(match description {
            Some(d) => format!("{kind}: {d}"),
            None => kind.to_string(),
        });
    }
    let kind = error.get("type").and_then(|t| t.as_str());
    let message = error.get("message").and_then(|m| m.as_str());
    match (kind, message) {
        (Some(k), Some(m)) => Some(format!("{k}: {m}")),
        (Some(k), None) => Some(k.to_string()),
        (None, Some(m)) => Some(m.to_string()),
        (None, None) => None,
    }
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
}
