//! Constant-time client / management key checks.

use crate::state::HubState;
use http::{HeaderMap, header};

/// `Authorization: Bearer <token>` (scheme matched case-insensitively).
pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// `x-api-key: <token>`.
pub(crate) fn api_key(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("x-api-key")?.to_str().ok()?.trim();
    (!value.is_empty()).then_some(value)
}

/// Proxy routes accept a client key or the management key, as a bearer token or `x-api-key`.
/// Every presented key is checked against every stored key, without stopping early.
pub(crate) fn is_client(state: &HubState, headers: &HeaderMap) -> bool {
    let mut ok = false;
    for key in [bearer(headers), api_key(headers)].into_iter().flatten() {
        let matched = state.verify_client_key(key) | state.store.verify_management_key(key);
        ok |= matched;
    }
    ok
}

/// The management API accepts only the management key, as a bearer token.
pub(crate) fn is_management(state: &HubState, headers: &HeaderMap) -> bool {
    bearer(headers).is_some_and(|key| state.store.verify_management_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn bearer_and_api_key_extraction() {
        let mut h = HeaderMap::new();
        assert!(bearer(&h).is_none());
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bEaReR  tok-1 "),
        );
        assert_eq!(bearer(&h), Some("tok-1"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(bearer(&h).is_none());
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert!(bearer(&h).is_none());
        h.insert("x-api-key", HeaderValue::from_static(" k2 "));
        assert_eq!(api_key(&h), Some("k2"));
    }
}
