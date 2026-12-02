//! Constant-time client / management key checks.

use crate::state::HubState;
use http::{HeaderMap, header};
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

/// Proxy routes accept a client key or the management key, as a bearer token or `x-api-key`.
/// Every presented key is checked against every stored key, without stopping early.
pub(crate) fn is_client(state: &HubState, headers: &HeaderMap) -> bool {
    client_caller(state, headers).is_some()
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
