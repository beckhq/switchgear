//! `FileStore`: atomic local persistence plus the encrypted credential vault.

use crate::StoreError;
use crate::crypto::{EncryptedEnvelope, VaultCrypto, random_token};
use crate::fsutil::{atomic_write, ensure_private_dir, is_too_open};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountHealth, AccountId, AccountRecord, CredentialVersion,
    OAuthTokens, QuotaSnapshot, SecretString,
};
use zeroize::{Zeroize, Zeroizing};

pub const ACCOUNTS_FILE: &str = "accounts.json";
pub const VAULT_FILE: &str = "vault.enc";
pub const KEYS_FILE: &str = "keys.enc";
pub const CLUSTER_FILE: &str = "cluster.json";
/// Local at-rest key for `vault.enc` and `keys.enc` (never replicated).
pub const MASTER_KEY_FILE: &str = "master.key";

const VAULT_AAD: &[u8] = b"switchgear-local:vault.enc";
const KEYS_AAD: &[u8] = b"switchgear-local:keys.enc";
const MANAGEMENT_KEY_PREFIX: &str = "sgm_";
const CLIENT_KEY_PREFIX: &str = "sgk_";

/// Secret key material held by a hub. `Debug` output is redacted by `SecretString`.
#[derive(Debug, Clone)]
pub struct KeyRing {
    pub management_key: SecretString,
    pub client_keys: BTreeMap<String, SecretString>,
    pub cluster_psk: Option<SecretString>,
}

/// Contents of `cluster.json`: this node's id and its credential version high-water mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterState {
    pub node_id: String,
    pub version: CredentialVersion,
}

/// Replication payload: non-secret account records plus AEAD-encrypted credentials.
///
/// The ciphertext is bound (AAD) to `version` and `hub_id`, so neither can be altered
/// in transit without the receiving hub rejecting the snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicatedSnapshot {
    pub hub_id: String,
    pub version: CredentialVersion,
    pub exported_at: DateTime<Utc>,
    pub accounts: Vec<AccountRecord>,
    pub credentials: EncryptedEnvelope,
}

/// Result of applying a replicated snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    pub incoming_version: CredentialVersion,
    pub local_version_before: CredentialVersion,
    pub local_version_after: CredentialVersion,
    /// Accounts whose credentials were replaced by strictly newer incoming ones.
    pub adopted: Vec<AccountId>,
    /// Accounts whose non-secret record was replaced by a strictly newer one.
    pub records_updated: Vec<AccountId>,
    /// Accounts where the incoming credentials were older than ours and were ignored.
    pub rejected_stale: Vec<AccountId>,
}

impl ReconcileOutcome {
    /// True if the snapshot as a whole was older than what this node already held.
    pub fn snapshot_was_stale(&self) -> bool {
        self.incoming_version < self.local_version_before
    }

    pub fn changed_anything(&self) -> bool {
        !self.adopted.is_empty() || !self.records_updated.is_empty()
    }
}

/// AAD binding a replicated credential bundle to its version and origin hub.
pub fn snapshot_aad(version: CredentialVersion, hub_id: &str) -> String {
    format!(
        "gen={};seq={};hub={}",
        version.generation, version.seq, hub_id
    )
}

#[derive(Clone)]
struct State {
    accounts: BTreeMap<AccountId, AccountRecord>,
    vault: BTreeMap<AccountId, (CredentialVersion, AccountCredentials)>,
    keys: KeyRing,
    cluster: ClusterState,
}

#[derive(Default, Clone, Copy)]
struct Dirty {
    accounts: bool,
    vault: bool,
    keys: bool,
    cluster: bool,
}

impl Dirty {
    const NONE: Self = Self {
        accounts: false,
        vault: false,
        keys: false,
        cluster: false,
    };
}

/// Local hub state rooted at a private (`0700`) directory.
///
/// Every mutation is persisted before it becomes visible: the new state is written with
/// [`atomic_write`] and only then swapped in, so a failed write leaves memory and disk agreeing.
pub struct FileStore {
    dir: PathBuf,
    local: VaultCrypto,
    state: Mutex<State>,
}

impl fmt::Debug for FileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("FileStore")
            .field("dir", &self.dir)
            .field("node_id", &state.cluster.node_id)
            .field("version", &state.cluster.version)
            .field("accounts", &state.accounts.len())
            .finish_non_exhaustive()
    }
}

impl FileStore {
    /// Opens the state directory, creating it (and a fresh management key) on first use.
    ///
    /// `node_id` comes from configuration and overwrites the stored one if it changed.
    pub fn open_or_init(dir: impl AsRef<Path>, node_id: &str) -> Result<Self, StoreError> {
        if node_id.trim().is_empty() {
            return Err(StoreError::InvalidInput("node_id must not be empty".into()));
        }
        let dir = dir.as_ref().to_path_buf();
        ensure_private_dir(&dir)?;
        let local = VaultCrypto::from_psk(&load_or_create_master_key(&dir)?)?;

        let accounts: BTreeMap<AccountId, AccountRecord> =
            match read_optional(&dir.join(ACCOUNTS_FILE))? {
                Some(raw) => serde_json::from_slice::<Vec<AccountRecord>>(&raw)
                    .map_err(|e| malformed(ACCOUNTS_FILE, e))?
                    .into_iter()
                    .map(|r| (r.config.id.clone(), r))
                    .collect(),
                None => BTreeMap::new(),
            };

        let vault = match read_optional(&dir.join(VAULT_FILE))? {
            Some(raw) => decode_vault(&local, &raw, VAULT_AAD, VAULT_FILE)?,
            None => BTreeMap::new(),
        };

        let (keys, keys_new) = match read_optional(&dir.join(KEYS_FILE))? {
            Some(raw) => {
                let env = parse_envelope(&raw, KEYS_FILE)?;
                let plain = Zeroizing::new(local.decrypt(&env, KEYS_AAD)?);
                let stored: StoredKeyRing = serde_json::from_slice(&plain)
                    .map_err(|_| StoreError::SecretPayload(KEYS_FILE))?;
                (stored.to_key_ring(), false)
            }
            None => (
                KeyRing {
                    management_key: prefixed_token(MANAGEMENT_KEY_PREFIX),
                    client_keys: BTreeMap::new(),
                    cluster_psk: None,
                },
                true,
            ),
        };

        let (mut cluster, cluster_new) = match read_optional(&dir.join(CLUSTER_FILE))? {
            Some(raw) => (
                serde_json::from_slice::<ClusterState>(&raw)
                    .map_err(|e| malformed(CLUSTER_FILE, e))?,
                false,
            ),
            None => (
                ClusterState {
                    node_id: node_id.to_string(),
                    version: CredentialVersion::default(),
                },
                true,
            ),
        };

        // The high-water mark must never trail what is already on disk (e.g. a crash
        // between writing vault.enc and cluster.json).
        let floor = vault
            .values()
            .map(|(v, _)| *v)
            .chain(accounts.values().map(|r| r.version))
            .max()
            .unwrap_or_default();
        let mut cluster_dirty = cluster_new;
        if floor > cluster.version {
            cluster.version = floor;
            cluster_dirty = true;
        }
        if cluster.node_id != node_id {
            cluster.node_id = node_id.to_string();
            cluster_dirty = true;
        }

        let store = Self {
            dir,
            local,
            state: Mutex::new(State {
                accounts,
                vault,
                keys,
                cluster,
            }),
        };
        let dirty = Dirty {
            keys: keys_new,
            cluster: cluster_dirty,
            ..Dirty::NONE
        };
        store.persist(&store.lock(), dirty)?;
        Ok(store)
    }

    pub fn state_dir(&self) -> &Path {
        &self.dir
    }

    pub fn node_id(&self) -> String {
        self.lock().cluster.node_id.clone()
    }

    // ----- accounts -------------------------------------------------------

    pub fn list_accounts(&self) -> Vec<AccountRecord> {
        self.lock().accounts.values().cloned().collect()
    }

    pub fn get_account(&self, id: &AccountId) -> Option<AccountRecord> {
        self.lock().accounts.get(id).cloned()
    }

    /// Creates or updates an account's configuration. Bumps the cluster `seq`.
    pub fn upsert_account(&self, config: AccountConfig) -> Result<AccountRecord, StoreError> {
        if config.id.as_str().trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "account id must not be empty".into(),
            ));
        }
        let now = Utc::now();
        self.mutate(|s| {
            let version = s.cluster.version.next_seq();
            s.cluster.version = version;
            let auth_type = s
                .vault
                .get(&config.id)
                .map(|(_, c)| c.kind_str().to_string())
                .unwrap_or_else(|| "none".to_string());
            let record = match s.accounts.remove(&config.id) {
                Some(mut existing) => {
                    existing.config = config;
                    existing.version = version;
                    existing.updated_at = now;
                    existing
                }
                None => AccountRecord {
                    config,
                    quota: QuotaSnapshot::default(),
                    health: AccountHealth::default(),
                    version,
                    created_at: now,
                    updated_at: now,
                    last_refresh: None,
                    auth_type,
                },
            };
            s.accounts.insert(record.config.id.clone(), record.clone());
            Ok((
                record,
                Dirty {
                    accounts: true,
                    cluster: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    /// Enables or disables an account. Bumps the cluster `seq`.
    pub fn set_account_enabled(
        &self,
        id: &AccountId,
        enabled: bool,
    ) -> Result<AccountRecord, StoreError> {
        let now = Utc::now();
        self.mutate(|s| {
            let version = s.cluster.version.next_seq();
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.config.enabled = enabled;
            record.version = version;
            record.updated_at = now;
            let out = record.clone();
            s.cluster.version = version;
            Ok((
                out,
                Dirty {
                    accounts: true,
                    cluster: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    /// Records an observed quota snapshot. Local observation: does not bump the version.
    pub fn update_quota(&self, id: &AccountId, quota: QuotaSnapshot) -> Result<(), StoreError> {
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.quota = quota;
            record.updated_at = Utc::now();
            Ok((
                (),
                Dirty {
                    accounts: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    /// Records runtime health/cooldown. Local observation: does not bump the version.
    pub fn record_health(&self, id: &AccountId, health: AccountHealth) -> Result<(), StoreError> {
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.health = health;
            record.updated_at = Utc::now();
            Ok((
                (),
                Dirty {
                    accounts: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    // ----- credentials ----------------------------------------------------

    pub fn get_credentials(&self, id: &AccountId) -> Option<AccountCredentials> {
        self.lock().vault.get(id).map(|(_, c)| c.clone())
    }

    pub fn credentials_version(&self, id: &AccountId) -> Option<CredentialVersion> {
        self.lock().vault.get(id).map(|(v, _)| *v)
    }

    /// Stores new credentials for an existing account, stamping them with the next `seq`.
    pub fn update_credentials(
        &self,
        id: &AccountId,
        credentials: AccountCredentials,
    ) -> Result<CredentialVersion, StoreError> {
        let now = Utc::now();
        self.mutate(|s| {
            let version = s.cluster.version.next_seq();
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.version = version;
            record.updated_at = now;
            record.auth_type = credentials.kind_str().to_string();
            if let AccountCredentials::OAuth(tokens) = &credentials {
                record.last_refresh = tokens.last_refresh.or(Some(now));
            }
            s.vault.insert(id.clone(), (version, credentials));
            s.cluster.version = version;
            Ok((
                version,
                Dirty {
                    accounts: true,
                    vault: true,
                    cluster: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    // ----- keys -----------------------------------------------------------

    pub fn key_ring(&self) -> KeyRing {
        self.lock().keys.clone()
    }

    /// Creates (or rotates) the client key `name` and returns it. Shown to the caller once.
    pub fn mint_client_key(&self, name: &str) -> Result<SecretString, StoreError> {
        if name.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "client key name must not be empty".into(),
            ));
        }
        let key = prefixed_token(CLIENT_KEY_PREFIX);
        let out = key.clone();
        self.mutate(|s| {
            s.keys.client_keys.insert(name.to_string(), key);
            Ok((
                (),
                Dirty {
                    keys: true,
                    ..Dirty::NONE
                },
            ))
        })?;
        Ok(out)
    }

    /// Removes client key `name`. Returns whether it existed.
    pub fn revoke_client_key(&self, name: &str) -> Result<bool, StoreError> {
        self.mutate(|s| {
            let existed = s.keys.client_keys.remove(name).is_some();
            Ok((
                existed,
                Dirty {
                    keys: existed,
                    ..Dirty::NONE
                },
            ))
        })
    }

    /// Returns the name of the client key matching `candidate`.
    ///
    /// Compares against every key in constant time per key, without stopping early.
    pub fn verify_client_key(&self, candidate: &str) -> Option<String> {
        let state = self.lock();
        let mut found = None;
        for (name, key) in &state.keys.client_keys {
            if key.ct_eq(candidate) && found.is_none() {
                found = Some(name.clone());
            }
        }
        found
    }

    pub fn verify_management_key(&self, candidate: &str) -> bool {
        self.lock().keys.management_key.ct_eq(candidate)
    }

    pub fn set_cluster_psk(&self, psk: Option<SecretString>) -> Result<(), StoreError> {
        self.mutate(|s| {
            s.keys.cluster_psk = psk;
            Ok((
                (),
                Dirty {
                    keys: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    // ----- cluster versioning ---------------------------------------------

    pub fn cluster_version(&self) -> CredentialVersion {
        self.lock().cluster.version
    }

    pub fn cluster_state(&self) -> ClusterState {
        self.lock().cluster.clone()
    }

    /// Starts a new Primary generation (`generation + 1`, `seq = 1`) and persists it.
    pub fn bump_generation(&self) -> Result<CredentialVersion, StoreError> {
        self.mutate(|s| {
            s.cluster.version = s.cluster.version.next_generation();
            Ok((
                s.cluster.version,
                Dirty {
                    cluster: true,
                    ..Dirty::NONE
                },
            ))
        })
    }

    // ----- replication ----------------------------------------------------

    /// Bundles all account records plus credentials encrypted under `crypto` (the cluster key).
    pub fn export_replication_snapshot(
        &self,
        crypto: &VaultCrypto,
        hub_id: &str,
    ) -> Result<ReplicatedSnapshot, StoreError> {
        let state = self.lock();
        let version = state.cluster.version;
        let plain = encode_vault(&state.vault)?;
        let credentials = crypto.encrypt(&plain, snapshot_aad(version, hub_id).as_bytes())?;
        Ok(ReplicatedSnapshot {
            hub_id: hub_id.to_string(),
            version,
            exported_at: Utc::now(),
            accounts: state.accounts.values().cloned().collect(),
            credentials,
        })
    }

    /// Verifies and merges a peer's snapshot with per-account monotonic fencing.
    ///
    /// Credentials are only replaced when the incoming entry's `(generation, seq)` is
    /// strictly greater than ours, so an older hub can never roll back a rotated refresh
    /// token. The local high-water mark becomes `max(local, incoming)`.
    pub fn apply_replication_snapshot(
        &self,
        crypto: &VaultCrypto,
        snapshot: &ReplicatedSnapshot,
    ) -> Result<ReconcileOutcome, StoreError> {
        let aad = snapshot_aad(snapshot.version, &snapshot.hub_id);
        let incoming = decode_vault_plain(
            &Zeroizing::new(crypto.decrypt(&snapshot.credentials, aad.as_bytes())?),
            "replication snapshot",
        )?;
        if let Some((id, _)) = incoming.iter().find(|(_, (v, _))| *v > snapshot.version) {
            return Err(StoreError::InvalidInput(format!(
                "snapshot entry {id} is newer than the snapshot itself"
            )));
        }

        self.mutate(|s| {
            let mut out = ReconcileOutcome {
                incoming_version: snapshot.version,
                local_version_before: s.cluster.version,
                ..ReconcileOutcome::default()
            };
            let mut dirty = Dirty::NONE;

            for (id, (version, creds)) in incoming {
                match s.vault.get(&id).map(|(v, _)| *v) {
                    Some(local) if version <= local => {
                        if version < local {
                            out.rejected_stale.push(id);
                        }
                    }
                    _ => {
                        s.vault.insert(id.clone(), (version, creds));
                        out.adopted.push(id);
                        dirty.vault = true;
                    }
                }
            }

            for record in &snapshot.accounts {
                let id = record.config.id.clone();
                match s.accounts.get_mut(&id) {
                    None => {
                        s.accounts.insert(id.clone(), record.clone());
                        out.records_updated.push(id);
                        dirty.accounts = true;
                    }
                    Some(local) if record.version > local.version => {
                        *local = record.clone();
                        out.records_updated.push(id);
                        dirty.accounts = true;
                    }
                    Some(local) => {
                        // Equal or older config: still take a fresher passive quota reading.
                        if record.version == local.version
                            && record.quota.observed_at > local.quota.observed_at
                        {
                            local.quota = record.quota.clone();
                            dirty.accounts = true;
                        }
                        if record.version < local.version && !out.rejected_stale.contains(&id) {
                            out.rejected_stale.push(id);
                        }
                    }
                }
            }

            if snapshot.version > s.cluster.version {
                s.cluster.version = snapshot.version;
                dirty.cluster = true;
            }
            out.local_version_after = s.cluster.version;
            Ok((out, dirty))
        })
    }

    // ----- internals ------------------------------------------------------

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Applies `f` to a copy of the state, persists the touched files, then commits.
    fn mutate<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<(T, Dirty), StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = self.lock();
        let mut next = guard.clone();
        let (out, dirty) = f(&mut next)?;
        self.persist(&next, dirty)?;
        *guard = next;
        Ok(out)
    }

    /// Writes secret files first and `cluster.json` (the high-water mark) last.
    fn persist(&self, state: &State, dirty: Dirty) -> Result<(), StoreError> {
        if dirty.vault {
            let plain = encode_vault(&state.vault)?;
            let env = self.local.encrypt(&plain, VAULT_AAD)?;
            atomic_write(&self.dir.join(VAULT_FILE), env.to_json().as_bytes())?;
        }
        if dirty.keys {
            let stored = StoredKeyRing::from_key_ring(&state.keys);
            let plain = to_zeroizing_json(&stored)?;
            let env = self.local.encrypt(&plain, KEYS_AAD)?;
            atomic_write(&self.dir.join(KEYS_FILE), env.to_json().as_bytes())?;
        }
        if dirty.accounts {
            let records: Vec<&AccountRecord> = state.accounts.values().collect();
            let json =
                serde_json::to_vec_pretty(&records).map_err(|e| malformed(ACCOUNTS_FILE, e))?;
            atomic_write(&self.dir.join(ACCOUNTS_FILE), &json)?;
        }
        if dirty.cluster {
            let json = serde_json::to_vec_pretty(&state.cluster)
                .map_err(|e| malformed(CLUSTER_FILE, e))?;
            atomic_write(&self.dir.join(CLUSTER_FILE), &json)?;
        }
        Ok(())
    }
}

// ----- serialization mirrors (never leave this module) ---------------------

/// Serializable mirror of `AccountCredentials`. Zeroized on drop; internal only.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum StoredCredentials {
    #[serde(rename = "oauth")]
    OAuth {
        access_token: String,
        refresh_token: Option<String>,
        expires_at: Option<DateTime<Utc>>,
        scopes: Vec<String>,
        token_type: String,
        last_refresh: Option<DateTime<Utc>>,
    },
    ApiKey {
        key: String,
    },
}

impl Drop for StoredCredentials {
    fn drop(&mut self) {
        match self {
            Self::OAuth {
                access_token,
                refresh_token,
                ..
            } => {
                access_token.zeroize();
                refresh_token.zeroize();
            }
            Self::ApiKey { key } => key.zeroize(),
        }
    }
}

impl StoredCredentials {
    fn from_domain(creds: &AccountCredentials) -> Self {
        match creds {
            AccountCredentials::OAuth(t) => Self::OAuth {
                access_token: t.access_token.expose_secret().to_string(),
                refresh_token: t
                    .refresh_token
                    .as_ref()
                    .map(|r| r.expose_secret().to_string()),
                expires_at: t.expires_at,
                scopes: t.scopes.clone(),
                token_type: t.token_type.clone(),
                last_refresh: t.last_refresh,
            },
            AccountCredentials::ApiKey(k) => Self::ApiKey {
                key: k.expose_secret().to_string(),
            },
        }
    }

    fn to_domain(&self) -> AccountCredentials {
        match self {
            Self::OAuth {
                access_token,
                refresh_token,
                expires_at,
                scopes,
                token_type,
                last_refresh,
            } => AccountCredentials::OAuth(OAuthTokens {
                access_token: SecretString::new(access_token.as_str()),
                refresh_token: refresh_token.as_deref().map(SecretString::new),
                expires_at: *expires_at,
                scopes: scopes.clone(),
                token_type: token_type.clone(),
                last_refresh: *last_refresh,
            }),
            Self::ApiKey { key } => AccountCredentials::ApiKey(SecretString::new(key.as_str())),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredEntry {
    version: CredentialVersion,
    credentials: StoredCredentials,
}

/// Serializable mirror of `KeyRing`. Zeroized on drop; internal only.
#[derive(Serialize, Deserialize)]
struct StoredKeyRing {
    management_key: String,
    client_keys: BTreeMap<String, String>,
    cluster_psk: Option<String>,
}

impl Drop for StoredKeyRing {
    fn drop(&mut self) {
        self.management_key.zeroize();
        for value in self.client_keys.values_mut() {
            value.zeroize();
        }
        self.cluster_psk.zeroize();
    }
}

impl StoredKeyRing {
    fn from_key_ring(keys: &KeyRing) -> Self {
        Self {
            management_key: keys.management_key.expose_secret().to_string(),
            client_keys: keys
                .client_keys
                .iter()
                .map(|(k, v)| (k.clone(), v.expose_secret().to_string()))
                .collect(),
            cluster_psk: keys
                .cluster_psk
                .as_ref()
                .map(|p| p.expose_secret().to_string()),
        }
    }

    fn to_key_ring(&self) -> KeyRing {
        KeyRing {
            management_key: SecretString::new(self.management_key.as_str()),
            client_keys: self
                .client_keys
                .iter()
                .map(|(k, v)| (k.clone(), SecretString::new(v.as_str())))
                .collect(),
            cluster_psk: self.cluster_psk.as_deref().map(SecretString::new),
        }
    }
}

type Vault = BTreeMap<AccountId, (CredentialVersion, AccountCredentials)>;

fn encode_vault(vault: &Vault) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let stored: BTreeMap<&str, StoredEntry> = vault
        .iter()
        .map(|(id, (version, creds))| {
            (
                id.as_str(),
                StoredEntry {
                    version: *version,
                    credentials: StoredCredentials::from_domain(creds),
                },
            )
        })
        .collect();
    to_zeroizing_json(&stored)
}

fn decode_vault(
    local: &VaultCrypto,
    raw: &[u8],
    aad: &[u8],
    file: &'static str,
) -> Result<Vault, StoreError> {
    let env = parse_envelope(raw, file)?;
    let plain = Zeroizing::new(local.decrypt(&env, aad)?);
    decode_vault_plain(&plain, file)
}

fn decode_vault_plain(plain: &[u8], what: &'static str) -> Result<Vault, StoreError> {
    let stored: BTreeMap<String, StoredEntry> =
        serde_json::from_slice(plain).map_err(|_| StoreError::SecretPayload(what))?;
    Ok(stored
        .iter()
        .map(|(id, e)| {
            (
                AccountId::new(id.as_str()),
                (e.version, e.credentials.to_domain()),
            )
        })
        .collect())
}

/// Serializes into a pre-sized buffer that is wiped on drop.
fn to_zeroizing_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(16 * 1024));
    serde_json::to_writer(&mut *buf, value)
        .map_err(|_| StoreError::InvalidInput("failed to encode secret payload".into()))?;
    Ok(buf)
}

fn parse_envelope(raw: &[u8], file: &'static str) -> Result<EncryptedEnvelope, StoreError> {
    serde_json::from_slice(raw).map_err(|e| malformed(file, e))
}

fn malformed(file: &'static str, e: serde_json::Error) -> StoreError {
    StoreError::Malformed {
        file,
        message: e.to_string(),
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    match fs::read(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn prefixed_token(prefix: &str) -> SecretString {
    let token = random_token(32);
    SecretString::new(format!("{prefix}{}", token.expose_secret()))
}

fn load_or_create_master_key(dir: &Path) -> Result<SecretString, StoreError> {
    let path = dir.join(MASTER_KEY_FILE);
    match read_optional(&path)? {
        Some(raw) => {
            if is_too_open(&path)? {
                tracing::warn!(
                    file = MASTER_KEY_FILE,
                    "tightening master key permissions to 0600"
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(
                        &path,
                        fs::Permissions::from_mode(crate::fsutil::FILE_MODE),
                    )?;
                }
            }
            let raw = Zeroizing::new(raw);
            let text = std::str::from_utf8(&raw)
                .map_err(|_| StoreError::SecretPayload(MASTER_KEY_FILE))?
                .trim();
            if text.is_empty() {
                return Err(StoreError::SecretPayload(MASTER_KEY_FILE));
            }
            Ok(SecretString::new(text))
        }
        None => {
            let key = VaultCrypto::generate_psk();
            atomic_write(&path, key.expose_secret().as_bytes())?;
            Ok(key)
        }
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
