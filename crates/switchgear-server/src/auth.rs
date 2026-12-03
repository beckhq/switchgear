//! Constant-time client / management key checks.

use crate::state::HubState;
use http::{HeaderMap, header};
use std::net::{IpAddr, SocketAddr};
use switchgear_core::ClientKeyScope;

/// Who is calling a proxy route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Caller {
    /// The management key: every account.
    Management,
    /// A client key, with the scope it was minted with (possibly unrestricted).
    Client { name: String, scope: ClientKeyScope },
}

impl Caller {
    /// The scope to route this caller under: `None` for every account.
    pub(crate) fn routing_scope(&self) -> Option<&ClientKeyScope> {
        match self {
            Self::Client { scope, .. } if !scope.is_unrestricted() => Some(scope),
            _ => None,
        }
    }

    /// The client key name when the caller is scoped, for isolating its affinity keys.
    pub(crate) fn scoped_name(&self) -> Option<&str> {
        match self {
            Self::Client { name, scope } if !scope.is_unrestricted() => Some(name),
            _ => None,
        }
    }

    /// `(client_name, scope_summary, restricted)` for telemetry and live flow events.
    pub(crate) fn telemetry_identity(&self) -> (String, String, bool) {
        match self {
            Self::Management => ("management".to_string(), "all".to_string(), false),
            Self::Client { name, scope } => {
                (name.clone(), scope.summary(), !scope.is_unrestricted())
            }
        }
    }

    fn is_scoped(&self) -> bool {
        self.routing_scope().is_some()
    }
}

/// Resolves the caller of a proxy route from a client key or the management key, sent as
/// a bearer token or `x-api-key`. Every presented key is checked against every stored key.
///
/// Fails closed when the headers disagree: a scoped client key outranks the management
/// key or an unrestricted key presented alongside it, and two different scoped keys are
/// refused outright (`None`).
pub(crate) fn client_caller(state: &HubState, headers: &HeaderMap) -> Option<Caller> {
    let mut found: Option<Caller> = None;
    let mut conflict = false;
    for key in [bearer(headers), api_key(headers)].into_iter().flatten() {
        let client = state.store.verify_client_key_scoped(key);
        let management = state.store.verify_management_key(key);
        let caller = match (client, management) {
            (Some((name, scope)), _) => Caller::Client { name, scope },
            (None, true) => Caller::Management,
            (None, false) => continue,
        };
        found = match found {
            None => Some(caller),
            Some(prev) if prev == caller => Some(prev),
            Some(prev) => match (prev.is_scoped(), caller.is_scoped()) {
                (true, true) => {
                    conflict = true;
                    Some(prev)
                }
                (true, false) => Some(prev),
                (false, true) => Some(caller),
                (false, false) => Some(prev),
            },
        };
    }
    if conflict { None } else { found }
}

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

/// `x-goog-api-key: <token>`.
pub(crate) fn goog_api_key(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("x-goog-api-key")?.to_str().ok()?.trim();
    (!value.is_empty()).then_some(value)
}

/// Proxy routes accept a client key or the management key, as a bearer token or `x-api-key`.
/// Every presented key is checked against every stored key, without stopping early.
pub(crate) fn is_client(state: &HubState, headers: &HeaderMap) -> bool {
    client_caller(state, headers).is_some()
}

/// The management API accepts only the management key, as a bearer token.
pub(crate) fn is_management(state: &HubState, headers: &HeaderMap) -> bool {
    bearer(headers).is_some_and(|key| state.store.verify_management_key(key))
}

/// True when `host` is a loopback address (`127.0.0.1`, `localhost`, `::1`, or any loopback IP).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if stripped.eq_ignore_ascii_case("localhost") {
        return true;
    }
    stripped.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// True when the request carries an upstream provider auth header
/// (`Authorization: Bearer …`, `x-api-key`, or `x-goog-api-key`).
pub(crate) fn has_upstream_auth(headers: &HeaderMap) -> bool {
    bearer(headers).is_some() || api_key(headers).is_some() || goog_api_key(headers).is_some()
}

/// True if any presented `Authorization: Bearer`, `x-api-key`, or `x-goog-api-key` value
/// matches a switchgear client key or the management key. Used so conflicting or misplaced
/// switchgear keys fail closed (401) instead of being forwarded upstream in passthrough mode.
pub(crate) fn presents_switchgear_key(state: &HubState, headers: &HeaderMap) -> bool {
    [bearer(headers), api_key(headers), goog_api_key(headers)]
        .into_iter()
        .flatten()
        .any(|key| {
            state.store.verify_client_key_scoped(key).is_some()
                || state.store.verify_management_key(key)
        })
}

/// Safety gate for Transparent Pass-Through Mode. Never permits a remote open proxy:
/// - `server.passthrough` must be enabled,
/// - configured `server.host` must be loopback (`127.0.0.1`, `localhost`, `::1`),
/// - if peer `SocketAddr` is available, `peer.ip().is_loopback()` must hold,
/// - the request must carry an upstream provider auth header (`Authorization: Bearer` or `x-api-key`),
/// - and no presented token may be a switchgear key.
pub(crate) fn can_passthrough(
    state: &HubState,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> bool {
    if !state.config.server.passthrough {
        return false;
    }
    if !is_loopback_host(&state.config.server.host) {
        return false;
    }
    if let Some(addr) = peer_addr
        && !addr.ip().is_loopback()
    {
        return false;
    }
    // Reject reverse-proxied traffic (e.g. Tailscale Serve / nginx forwarding a remote caller
    // onto 127.0.0.1) so passthrough remains strictly local-process-only.
    if headers.contains_key("x-forwarded-for") || headers.contains_key("forwarded") {
        return false;
    }
    has_upstream_auth(headers) && !presents_switchgear_key(state, headers)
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
        assert!(has_upstream_auth(&h));

        let mut g = HeaderMap::new();
        assert!(!has_upstream_auth(&g));
        g.insert("x-goog-api-key", HeaderValue::from_static("  "));
        assert!(goog_api_key(&g).is_none());
        assert!(!has_upstream_auth(&g));
        g.insert("x-goog-api-key", HeaderValue::from_static(" AIza-test "));
        assert_eq!(goog_api_key(&g), Some("AIza-test"));
        assert!(has_upstream_auth(&g));
    }

    #[test]
    fn loopback_host_detection() {
        for ok in [
            "127.0.0.1",
            "127.0.1.1",
            "localhost",
            "LOCALHOST",
            "::1",
            "[::1]",
        ] {
            assert!(is_loopback_host(ok), "{ok:?} should be loopback");
        }
        for bad in [
            "0.0.0.0",
            "::",
            "192.168.1.5",
            "100.64.0.1",
            "hub.ts.net",
            "",
        ] {
            assert!(!is_loopback_host(bad), "{bad:?} must not be loopback");
        }
    }
}
