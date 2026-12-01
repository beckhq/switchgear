//! Client-key mirroring between clustered hubs.
//!
//! Account credentials replicate through `switchgear-cluster`'s snapshots, but the store's
//! key ring (client keys minted with `switchgear keys mint`) is local to each hub. Without
//! this mirror an edge's key would stop working the moment a Standby takes over, so the
//! Primary pushes its client keys to every peer, AEAD-encrypted under the cluster PSK and
//! authenticated with the PSK-derived cluster token. A Standby keeps the mirror encrypted at
//! rest (`client-keys.mirror.enc`, `0600`) so it survives restarts.

use crate::error::{ServerError, bad_request, conflict, json_error, unauthorized};
use crate::state::HubState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use switchgear_cluster::CLUSTER_AUTH_HEADER;
use switchgear_core::{ClusterRole, SecretString};
use switchgear_store::{EncryptedEnvelope, VaultCrypto, atomic_write};

/// Internal route a Primary posts its client keys to.
pub const KEY_SYNC_PATH: &str = "/internal/switchgear/client-keys";
/// Mirror file inside the state directory.
pub const MIRROR_FILE: &str = "client-keys.mirror.enc";

const MIRROR_AAD_PREFIX: &str = "switchgear:client-key-mirror:v1:";
const SYNC_AAD_PREFIX: &str = "switchgear:client-key-sync:v1:";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct KeySyncMessage {
    pub(crate) from: String,
    pub(crate) envelope: EncryptedEnvelope,
}

#[derive(Serialize, Deserialize)]
struct KeyPayload {
    keys: BTreeMap<String, String>,
}

fn seal(
    crypto: &VaultCrypto,
    aad: &str,
    keys: &BTreeMap<String, SecretString>,
) -> Result<EncryptedEnvelope, ServerError> {
    let payload = KeyPayload {
        keys: keys
            .iter()
            .map(|(k, v)| (k.clone(), v.expose_secret().to_string()))
            .collect(),
    };
    let plain = serde_json::to_vec(&payload)
        .map_err(|e| ServerError::Config(format!("encode key payload: {e}")))?;
    Ok(crypto.encrypt(&plain, aad.as_bytes())?)
}

fn open(
    crypto: &VaultCrypto,
    aad: &str,
    envelope: &EncryptedEnvelope,
) -> Result<BTreeMap<String, SecretString>, ServerError> {
    let plain = crypto.decrypt(envelope, aad.as_bytes())?;
    let payload: KeyPayload = serde_json::from_slice(&plain)
        .map_err(|_| ServerError::Config("client key payload could not be decoded".into()))?;
    Ok(payload
        .keys
        .into_iter()
        .map(|(k, v)| (k, SecretString::new(v)))
        .collect())
}

/// Client keys received from the cluster's Primary.
#[derive(Debug)]
pub(crate) struct KeyMirror {
    keys: RwLock<BTreeMap<String, SecretString>>,
    path: PathBuf,
    node_id: String,
}

impl KeyMirror {
    /// Loads the mirror from `state_dir`. A missing file, or no cluster key, is an empty mirror.
    pub(crate) fn load(state_dir: &Path, node_id: &str, crypto: Option<&VaultCrypto>) -> Self {
        let path = state_dir.join(MIRROR_FILE);
        let mut keys = BTreeMap::new();
        if let Some(crypto) = crypto
            && let Ok(raw) = std::fs::read_to_string(&path)
        {
            let aad = format!("{MIRROR_AAD_PREFIX}{node_id}");
            match EncryptedEnvelope::from_json(&raw)
                .map_err(ServerError::from)
                .and_then(|env| open(crypto, &aad, &env))
            {
                Ok(loaded) => keys = loaded,
                Err(e) => tracing::warn!(error = %e, "ignoring unreadable client key mirror"),
            }
        }
        Self {
            keys: RwLock::new(keys),
            path,
            node_id: node_id.to_string(),
        }
    }

    /// Constant-time per key; checks every key without stopping early.
    pub(crate) fn verify(&self, candidate: &str) -> bool {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        for key in keys.values() {
            found |= key.ct_eq(candidate);
        }
        found
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<String, SecretString> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Persists `keys` (encrypted, atomic, `0600`) and then makes them live.
    pub(crate) fn replace(
        &self,
        keys: BTreeMap<String, SecretString>,
        crypto: &VaultCrypto,
    ) -> Result<(), ServerError> {
        let aad = format!("{MIRROR_AAD_PREFIX}{}", self.node_id);
        let envelope = seal(crypto, &aad, &keys)?;
        atomic_write(&self.path, envelope.to_json().as_bytes())?;
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = keys;
        Ok(())
    }

    /// Drops `name` from the mirror. Returns whether it was present.
    pub(crate) fn remove(&self, name: &str, crypto: Option<&VaultCrypto>) -> bool {
        let mut keys = self.snapshot();
        if keys.remove(name).is_none() {
            return false;
        }
        match crypto {
            Some(crypto) => {
                if let Err(e) = self.replace(keys, crypto) {
                    tracing::warn!(error = %e, "failed to persist client key mirror");
                }
            }
            None => *self.keys.write().unwrap_or_else(|e| e.into_inner()) = keys,
        }
        true
    }
}

/// `POST /internal/switchgear/client-keys`: a Standby adopts the Primary's client keys.
pub(crate) async fn handle_key_sync(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (Some(coordinator), Some(crypto)) = (&state.coordinator, &state.cluster_crypto) else {
        return unauthorized();
    };
    let authorized = headers
        .get(CLUSTER_AUTH_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crypto.derive_auth_token().ct_eq(v));
    if !authorized {
        return unauthorized();
    }
    let Ok(msg) = serde_json::from_slice::<KeySyncMessage>(&body) else {
        return bad_request("invalid key sync body");
    };
    if !state.config.cluster.peers.iter().any(|p| p.id == msg.from) {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "sender is not a configured peer",
        );
    }
    if coordinator.role() != ClusterRole::Standby {
        return conflict("only a standby adopts client keys from a peer");
    }
    let aad = format!("{SYNC_AAD_PREFIX}{}", msg.from);
    let keys = match open(crypto, &aad, &msg.envelope) {
        Ok(keys) => keys,
        Err(_) => return bad_request("key sync rejected: failed authentication or decoding"),
    };
    let count = keys.len();
    if let Err(e) = state.key_mirror.replace(keys, crypto) {
        tracing::error!(error = %e, "failed to persist client key mirror");
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage_error",
            "failed to persist client keys",
        );
    }
    Json(json!({ "accepted": true, "count": count })).into_response()
}

/// Primary only: pushes local client keys plus the mirror to every configured peer.
pub(crate) async fn push_client_keys(state: &HubState) {
    let (Some(coordinator), Some(crypto)) = (&state.coordinator, &state.cluster_crypto) else {
        return;
    };
    if coordinator.role() != ClusterRole::Primary {
        return;
    }
    let mut keys = state.key_mirror.snapshot();
    keys.extend(state.store.key_ring().client_keys);
    let aad = format!("{SYNC_AAD_PREFIX}{}", state.config.cluster.node_id);
    let envelope = match seal(crypto, &aad, &keys) {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(error = %e, "failed to seal client keys for peers");
            return;
        }
    };
    let body = match serde_json::to_vec(&KeySyncMessage {
        from: state.config.cluster.node_id.clone(),
        envelope,
    }) {
        Ok(body) => Bytes::from(body),
        Err(_) => return,
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(crypto.derive_auth_token().expose_secret()) {
        headers.insert(CLUSTER_AUTH_HEADER, v);
    }
    for peer in &state.config.cluster.peers {
        let Some(forwarder) = state.forwarder_for(&peer.url) else {
            continue;
        };
        match forwarder
            .forward(Method::POST, KEY_SYNC_PATH, &headers, body.clone())
            .await
        {
            Ok(resp) if resp.status.is_success() => {
                tracing::debug!(peer = %peer.id, "client keys mirrored");
            }
            Ok(resp) => {
                tracing::debug!(peer = %peer.id, status = %resp.status, "peer refused client keys")
            }
            Err(e) => tracing::debug!(peer = %peer.id, error = %e, "peer unreachable for key sync"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto() -> VaultCrypto {
        VaultCrypto::from_psk(&SecretString::new("unit-test-psk-0123456789abcdef")).unwrap()
    }

    #[test]
    fn mirror_round_trips_encrypted_and_never_plaintext_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let crypto = crypto();
        let mirror = KeyMirror::load(dir.path(), "node-a", Some(&crypto));
        assert!(!mirror.verify("sgk_value"));
        let mut keys = BTreeMap::new();
        keys.insert("laptop".to_string(), SecretString::new("sgk_value"));
        mirror.replace(keys, &crypto).unwrap();
        assert!(mirror.verify("sgk_value"));
        assert!(!mirror.verify("sgk_valuX"));

        let raw = std::fs::read_to_string(dir.path().join(MIRROR_FILE)).unwrap();
        assert!(!raw.contains("sgk_value"));
        assert!(!raw.contains("laptop"));

        let reloaded = KeyMirror::load(dir.path(), "node-a", Some(&crypto));
        assert!(reloaded.verify("sgk_value"));
        assert_eq!(reloaded.names(), vec!["laptop".to_string()]);
        // Bound to the node id: another node's AAD cannot open it.
        let other = KeyMirror::load(dir.path(), "node-b", Some(&crypto));
        assert!(!other.verify("sgk_value"));

        assert!(reloaded.remove("laptop", Some(&crypto)));
        assert!(!reloaded.verify("sgk_value"));
        assert!(!reloaded.remove("laptop", Some(&crypto)));
    }

    #[test]
    fn sync_envelope_is_bound_to_sender() {
        let crypto = crypto();
        let mut keys = BTreeMap::new();
        keys.insert("k".to_string(), SecretString::new("sgk_x"));
        let env = seal(&crypto, &format!("{SYNC_AAD_PREFIX}hub1"), &keys).unwrap();
        assert!(open(&crypto, &format!("{SYNC_AAD_PREFIX}hub1"), &env).is_ok());
        assert!(open(&crypto, &format!("{SYNC_AAD_PREFIX}hub2"), &env).is_err());
    }
}
