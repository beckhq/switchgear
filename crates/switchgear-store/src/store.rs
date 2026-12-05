//! `FileStore`: atomic local persistence plus the encrypted credential vault.

use crate::StoreError;
use crate::crypto::{EncryptedEnvelope, VaultCrypto, random_token};
use crate::fsutil::{
    Committed, atomic_replace, atomic_write, ensure_private_dir, is_too_open, try_lock_file,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountHealth, AccountId, AccountRecord, ClientKeyScope,
    CredentialVersion, OAuthTokens, QuotaSnapshot, SecretString, normalize_tags,
};
use zeroize::{Zeroize, Zeroizing};

/// Encrypted bundle of account records, credentials, cluster mark and observation counter.
pub const STATE_FILE: &str = "state.enc";
/// Held under an exclusive OS lock for as long as a `FileStore` has the directory open.
pub const LOCK_FILE: &str = ".store.lock";
pub const KEYS_FILE: &str = "keys.enc";
/// Local at-rest key for `state.enc` and `keys.enc` (never replicated).
pub const MASTER_KEY_FILE: &str = "master.key";

const STATE_AAD: &[u8] = b"switchgear-local:state.enc";
const KEYS_AAD: &[u8] = b"switchgear-local:keys.enc";
const STATE_FORMAT: u32 = 1;
const MANAGEMENT_KEY_PREFIX: &str = "sgm_";
const CLIENT_KEY_PREFIX: &str = "sgk_";

/// Secret key material held by a hub. `Debug` output is redacted by `SecretString`.
///
/// `client_keys` lists only the active entries of the replicated client-key registry
/// (see [`FileStore::client_key_registry`]); revoked names are left out.
#[derive(Debug, Clone)]
pub struct KeyRing {
    pub management_key: SecretString,
    pub client_keys: BTreeMap<String, SecretString>,
    pub cluster_psk: Option<SecretString>,
}

/// One entry of the replicated client-key registry.
///
/// `key` is `Some` for an active key and `None` for a revocation tombstone. Every mint and
/// revoke stamps the entry with a fresh cluster `version`, and replication only ever
/// replaces an entry with a strictly newer one, so a rotated or revoked key can never be
/// brought back by an older hub or a replayed snapshot.
///
/// `scope` limits which accounts the key may route to; it travels with the entry, so a
/// scope change (a re-mint) replicates exactly like the key itself. Tombstones carry the
/// default scope.
#[derive(Debug, Clone)]
pub struct VersionedClientKey {
    pub version: CredentialVersion,
    pub key: Option<SecretString>,
    pub scope: ClientKeyScope,
}

impl VersionedClientKey {
    pub fn is_active(&self) -> bool {
        self.key.is_some()
    }
}

/// Local-only secrets (never replicated): the management key and the cluster PSK.
#[derive(Clone)]
struct LocalKeys {
    management_key: SecretString,
    cluster_psk: Option<SecretString>,
}

type ClientKeys = BTreeMap<String, VersionedClientKey>;

/// This node's id and its credential version high-water mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterState {
    pub node_id: String,
    pub version: CredentialVersion,
}

/// Replication payload: a plaintext routing header plus one AEAD envelope holding
/// everything else (account records, credentials and a copy of the header).
///
/// The envelope is bound (AAD) to `version` and `hub_id`, and the receiver rejects the
/// snapshot unless every header field matches the authenticated copy inside it, so no
/// field (including account settings such as `allow_overage`) can be altered in transit.
/// Unknown fields are refused rather than ignored, so nothing can be smuggled alongside.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedSnapshot {
    pub hub_id: String,
    pub version: CredentialVersion,
    /// Sender's [`FileStore::observation_rev`] when the snapshot was taken.
    pub observation_rev: u64,
    pub exported_at: DateTime<Utc>,
    pub envelope: EncryptedEnvelope,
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
    /// Accounts whose quota or cooldown took a fresher observation from the snapshot.
    #[serde(default)]
    pub observations_merged: Vec<AccountId>,
    /// Client-key names whose entry (key or revocation) was replaced by a strictly newer one.
    #[serde(default)]
    pub client_keys_updated: Vec<String>,
    /// Accounts removed by a strictly newer deletion tombstone in the snapshot.
    #[serde(default)]
    pub accounts_deleted: Vec<AccountId>,
    /// After merging, this node still holds something the sender lacks: a higher
    /// cluster version, an account or credential it doesn't have or has at a lower
    /// version, or a fresher quota or cooldown observation.
    #[serde(default)]
    pub sender_is_behind: bool,
}

impl ReconcileOutcome {
    /// True if the snapshot as a whole was older than what this node already held.
    pub fn snapshot_was_stale(&self) -> bool {
        self.incoming_version < self.local_version_before
    }

    pub fn changed_anything(&self) -> bool {
        !self.adopted.is_empty()
            || !self.records_updated.is_empty()
            || !self.observations_merged.is_empty()
            || !self.client_keys_updated.is_empty()
            || !self.accounts_deleted.is_empty()
    }
}

/// AAD binding a replicated snapshot to its version and origin hub.
pub fn snapshot_aad(version: CredentialVersion, hub_id: &str) -> String {
    format!(
        "gen={};seq={};hub={}",
        version.generation, version.seq, hub_id
    )
}

#[derive(Clone)]
struct State {
    accounts: BTreeMap<AccountId, AccountRecord>,
    /// Versioned tombstones for removed accounts so deletions replicate and stale peers
    /// cannot resurrect deleted accounts or credentials during reconciliation.
    deleted_accounts: BTreeMap<AccountId, CredentialVersion>,
    vault: Vault,
    keys: LocalKeys,
    /// Replicated client-key registry, versioned per name, tombstones included.
    client_keys: ClientKeys,
    cluster: ClusterState,
    /// Bumped by every committed quota/health observation (local or merged from a peer).
    observation_rev: u64,
    /// When each account's current cooldown was recorded on this node (in memory only).
    /// A request that started before it cannot clear it on success.
    cooldown_set_at: BTreeMap<AccountId, DateTime<Utc>>,
}

#[derive(Default, Clone, Copy)]
struct Dirty {
    /// `state.enc`: accounts, credentials, client keys, cluster mark, observation counter.
    state: bool,
    /// `keys.enc`: management key and cluster PSK.
    keys: bool,
}

impl Dirty {
    const NONE: Self = Self {
        state: false,
        keys: false,
    };
    const STATE: Self = Self {
        state: true,
        keys: false,
    };
}

/// Local hub state rooted at a private (`0700`) directory.
///
/// Every mutation is persisted before it becomes visible: the new state is written with
/// one atomic rename and only then swapped in, so a failed write leaves memory and disk
/// agreeing. The directory is exclusively locked for the lifetime of the store, so two
/// processes (or two handles) can never interleave writes.
pub struct FileStore {
    dir: PathBuf,
    local: VaultCrypto,
    state: Mutex<State>,
    /// Holds the exclusive lock on `.store.lock`; released when the store is dropped.
    _lock: File,
}

impl fmt::Debug for FileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("FileStore")
            .field("dir", &self.dir)
            .field("node_id", &state.cluster.node_id)
            .field("version", &state.cluster.version)
            .field("observation_rev", &state.observation_rev)
            .field("accounts", &state.accounts.len())
            .finish_non_exhaustive()
    }
}

impl FileStore {
    /// Opens the state directory, creating it (and a fresh management key) on first use.
    ///
    /// `node_id` comes from configuration and overwrites the stored one if it changed.
    /// Fails with [`StoreError::Locked`] while another `FileStore` has the directory open.
    pub fn open_or_init(dir: impl AsRef<Path>, node_id: &str) -> Result<Self, StoreError> {
        if node_id.trim().is_empty() {
            return Err(StoreError::InvalidInput("node_id must not be empty".into()));
        }
        let dir = dir.as_ref().to_path_buf();
        ensure_private_dir(&dir)?;
        // Before touching master.key or reading any state.
        let lock =
            try_lock_file(&dir.join(LOCK_FILE))?.ok_or_else(|| StoreError::Locked(dir.clone()))?;
        let local = VaultCrypto::from_psk(&load_or_create_master_key(&dir)?)?;

        let (keys, keys_dirty) = match read_optional(&dir.join(KEYS_FILE))? {
            Some(raw) => {
                let env = parse_envelope(&raw, KEYS_FILE)?;
                let plain = Zeroizing::new(local.decrypt(&env, KEYS_AAD)?);
                let stored: StoredKeyRing = serde_json::from_slice(&plain)
                    .map_err(|_| StoreError::SecretPayload(KEYS_FILE))?;
                (stored.to_local_keys(), false)
            }
            None => (
                LocalKeys {
                    management_key: prefixed_token(MANAGEMENT_KEY_PREFIX),
                    cluster_psk: None,
                },
                true,
            ),
        };

        let (loaded, mut state_dirty) = match read_optional(&dir.join(STATE_FILE))? {
            Some(raw) => (decode_state(&local, &raw)?, false),
            None => (LoadedState::default(), true),
        };
        let LoadedState {
            accounts,
            deleted_accounts,
            vault,
            client_keys,
            cluster,
            observation_rev,
        } = loaded;
        let mut cluster = cluster.unwrap_or_else(|| ClusterState {
            node_id: node_id.to_string(),
            version: CredentialVersion::default(),
        });

        let floor = vault
            .values()
            .map(|(v, _)| *v)
            .chain(accounts.values().map(|r| r.version))
            .chain(deleted_accounts.values().copied())
            .chain(client_keys.values().map(|k| k.version))
            .max()
            .unwrap_or_default();
        if floor > cluster.version {
            cluster.version = floor;
            state_dirty = true;
        }
        if cluster.node_id != node_id {
            cluster.node_id = node_id.to_string();
            state_dirty = true;
        }

        let store = Self {
            dir,
            local,
            state: Mutex::new(State {
                accounts,
                deleted_accounts,
                vault,
                keys,
                client_keys,
                cluster,
                observation_rev,
                cooldown_set_at: BTreeMap::new(),
            }),
            _lock: lock,
        };
        let dirty = Dirty {
            keys: keys_dirty,
            state: state_dirty,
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

    /// Reads the local management key from `keys.enc` without taking the exclusive store lock,
    /// so CLI commands can authenticate to a running local hub daemon.
    pub fn read_management_key(dir: impl AsRef<Path>) -> Result<SecretString, StoreError> {
        let dir = dir.as_ref();
        let master_raw = fs::read_to_string(dir.join(MASTER_KEY_FILE)).map_err(StoreError::Io)?;
        let master = SecretString::new(master_raw.trim());
        let local = VaultCrypto::from_psk(&master)?;
        let raw = fs::read(dir.join(KEYS_FILE)).map_err(StoreError::Io)?;
        let env = parse_envelope(&raw, KEYS_FILE)?;
        let plain = Zeroizing::new(local.decrypt(&env, KEYS_AAD)?);
        let stored: StoredKeyRing =
            serde_json::from_slice(&plain).map_err(|_| StoreError::SecretPayload(KEYS_FILE))?;
        Ok(stored.to_local_keys().management_key)
    }

    // ----- accounts -------------------------------------------------------

    pub fn list_accounts(&self) -> Vec<AccountRecord> {
        self.lock().accounts.values().cloned().collect()
    }

    pub fn get_account(&self, id: &AccountId) -> Option<AccountRecord> {
        self.lock().accounts.get(id).cloned()
    }

    /// Creates or updates an account's configuration. Bumps the cluster `seq`.
    pub fn upsert_account(&self, mut config: AccountConfig) -> Result<AccountRecord, StoreError> {
        if config.id.as_str().trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "account id must not be empty".into(),
            ));
        }
        config.tags = normalize_tags(&config.tags);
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
            s.deleted_accounts.remove(&record.config.id);
            s.accounts.insert(record.config.id.clone(), record.clone());
            Ok((record, Dirty::STATE))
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
            Ok((out, Dirty::STATE))
        })
    }

    /// Replaces an account's tags (normalized: trimmed, lowercase, sorted, deduplicated).
    /// An empty list clears them. Bumps the cluster `seq`, so the change replicates.
    pub fn set_account_tags(
        &self,
        id: &AccountId,
        tags: Vec<String>,
    ) -> Result<AccountRecord, StoreError> {
        let tags = normalize_tags(tags);
        let now = Utc::now();
        self.mutate(|s| {
            let version = s.cluster.version.next_seq();
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.config.tags = tags;
            record.version = version;
            record.updated_at = now;
            let out = record.clone();
            s.cluster.version = version;
            Ok((out, Dirty::STATE))
        })
    }

    /// Removes an account and its credentials from the store, recording a versioned deletion
    /// tombstone so the removal replicates and stale peers cannot resurrect it. Bumps `seq`.
    pub fn remove_account(&self, id: &AccountId) -> Result<bool, StoreError> {
        self.mutate(|s| {
            let existed = s.accounts.remove(id).is_some();
            let had_creds = s.vault.remove(id).is_some();
            s.cooldown_set_at.remove(id);
            if !existed && !had_creds {
                return Ok((false, Dirty::NONE));
            }
            let version = s.cluster.version.next_seq();
            s.cluster.version = version;
            s.deleted_accounts.insert(id.clone(), version);
            Ok((true, Dirty::STATE))
        })
    }

    /// Clears cached quota and cooldown on an account (used on fresh re-authentication so
    /// a different underlying login's reset timestamps are not rejected as stale).
    pub fn reset_account_quota(&self, id: &AccountId) -> Result<(), StoreError> {
        let now = Utc::now();
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            record.quota = QuotaSnapshot::default();
            record.health.cooldown_until = None;
            record.health.cooldown_reason = None;
            s.cooldown_set_at.remove(id);
            record.updated_at = now;
            s.observation_rev = s.observation_rev.saturating_add(1);
            Ok(((), Dirty::STATE))
        })
    }

    /// Merges an observed quota snapshot into the account's current one.
    ///
    /// Uses [`QuotaSnapshot::merge_observation`]: a partial observation keeps the windows
    /// it doesn't mention, and an observation older than the stored one cannot regress
    /// it. Local observation: does not bump the version, but bumps
    /// [`observation_rev`](Self::observation_rev) when anything changed so it replicates.
    pub fn update_quota(&self, id: &AccountId, quota: QuotaSnapshot) -> Result<(), StoreError> {
        let now = Utc::now();
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            if !record.quota.merge_observation(quota) {
                return Ok(((), Dirty::NONE));
            }
            record.updated_at = now;
            s.observation_rev = s.observation_rev.saturating_add(1);
            Ok(((), Dirty::STATE))
        })
    }

    /// Records runtime health/cooldown. Local observation: does not bump the version, but
    /// bumps [`observation_rev`](Self::observation_rev) when anything changed.
    pub fn record_health(&self, id: &AccountId, health: AccountHealth) -> Result<(), StoreError> {
        let now = Utc::now();
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            if record.health == health {
                return Ok(((), Dirty::NONE));
            }
            if health.cooldown_until.is_some()
                && health.cooldown_until != record.health.cooldown_until
            {
                s.cooldown_set_at.insert(id.clone(), now);
            }
            record.health = health;
            record.updated_at = now;
            s.observation_rev = s.observation_rev.saturating_add(1);
            Ok(((), Dirty::STATE))
        })
    }

    /// Records a successful upstream request that was sent at `started_at`, in one atomic
    /// read-modify-write: counts the success and resets the failure streak.
    ///
    /// A cooldown is cleared only if it was recorded before `started_at`. A cooldown set
    /// while this request was in flight (e.g. a concurrent request's 429) is newer
    /// information than this success and is kept.
    pub fn record_request_success(
        &self,
        id: &AccountId,
        started_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            let health = &mut record.health;
            health.consecutive_failures = 0;
            health.total_success = health.total_success.saturating_add(1);
            let newer_cooldown = s
                .cooldown_set_at
                .get(id)
                .is_some_and(|set| *set >= started_at);
            if health.cooldown_until.is_some() && !newer_cooldown {
                health.cooldown_until = None;
                health.cooldown_reason = None;
                s.cooldown_set_at.remove(id);
            }
            record.updated_at = now;
            s.observation_rev = s.observation_rev.saturating_add(1);
            Ok(((), Dirty::STATE))
        })
    }

    /// Records a failed upstream request in one atomic read-modify-write: counts it,
    /// extends the failure streak, keeps `error` as the last error and, with
    /// `cooldown_until`, puts the account in cooldown (never shortening a later one).
    pub fn record_request_failure(
        &self,
        id: &AccountId,
        cooldown_until: Option<DateTime<Utc>>,
        reason: Option<String>,
        error: String,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.mutate(|s| {
            let record = s
                .accounts
                .get_mut(id)
                .ok_or_else(|| StoreError::AccountNotFound(id.clone()))?;
            let health = &mut record.health;
            health.consecutive_failures = health.consecutive_failures.saturating_add(1);
            health.total_failed = health.total_failed.saturating_add(1);
            if let Some(until) = cooldown_until {
                if health.cooldown_until.is_none_or(|current| until > current) {
                    health.cooldown_until = Some(until);
                    health.cooldown_reason = Some(reason.unwrap_or_else(|| error.clone()));
                }
                s.cooldown_set_at.insert(id.clone(), now);
            }
            health.last_error = Some(error);
            record.updated_at = now;
            s.observation_rev = s.observation_rev.saturating_add(1);
            Ok(((), Dirty::STATE))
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
    ///
    /// The credentials, the account record and the cluster mark commit together.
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
            Ok((version, Dirty::STATE))
        })
    }

    // ----- keys -----------------------------------------------------------

    /// Local secrets plus the currently active client keys.
    pub fn key_ring(&self) -> KeyRing {
        let state = self.lock();
        KeyRing {
            management_key: state.keys.management_key.clone(),
            client_keys: state
                .client_keys
                .iter()
                .filter_map(|(name, entry)| entry.key.clone().map(|k| (name.clone(), k)))
                .collect(),
            cluster_psk: state.keys.cluster_psk.clone(),
        }
    }

    /// The full replicated client-key registry, revocation tombstones included.
    pub fn client_key_registry(&self) -> BTreeMap<String, VersionedClientKey> {
        self.lock().client_keys.clone()
    }

    /// Names of the active client keys, sorted. Never values.
    pub fn client_key_names(&self) -> Vec<String> {
        self.lock()
            .client_keys
            .iter()
            .filter(|(_, entry)| entry.is_active())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Active client keys with their scopes, sorted by name. Never values.
    pub fn client_key_summaries(&self) -> Vec<(String, ClientKeyScope)> {
        self.lock()
            .client_keys
            .iter()
            .filter(|(_, entry)| entry.is_active())
            .map(|(name, entry)| (name.clone(), entry.scope.clone()))
            .collect()
    }

    /// The scope of the active client key `name`, or `None` if there is no such key.
    pub fn client_key_scope(&self, name: &str) -> Option<ClientKeyScope> {
        self.lock()
            .client_keys
            .get(name)
            .filter(|entry| entry.is_active())
            .map(|entry| entry.scope.clone())
    }

    /// Creates (or rotates) the unrestricted client key `name` and returns it.
    /// See [`FileStore::mint_client_key_with_scope`].
    pub fn mint_client_key(&self, name: &str) -> Result<SecretString, StoreError> {
        self.mint_client_key_with_scope(name, ClientKeyScope::default())
    }

    /// Creates (or rotates) the client key `name`, limited to `scope`, and returns it.
    /// Shown to the caller once.
    ///
    /// The scope is normalized first. A blank entry is rejected rather than dropped, so a
    /// typo can never silently turn a scoped key into an unrestricted one.
    ///
    /// Stamps the entry with the next cluster `seq` and commits it in `state.enc`, so it
    /// replicates and outranks every older entry for `name` (a rotated-away key included).
    pub fn mint_client_key_with_scope(
        &self,
        name: &str,
        scope: ClientKeyScope,
    ) -> Result<SecretString, StoreError> {
        if name.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "client key name must not be empty".into(),
            ));
        }
        if scope
            .allowed_accounts
            .iter()
            .any(|id| id.as_str().trim().is_empty())
            || scope.allowed_tags.iter().any(|t| t.trim().is_empty())
        {
            return Err(StoreError::InvalidInput(
                "client key scope entries must not be empty".into(),
            ));
        }
        let scope = scope.normalized();
        let key = prefixed_token(CLIENT_KEY_PREFIX);
        let out = key.clone();
        self.mutate(|s| {
            let version = s.cluster.version.next_seq();
            s.cluster.version = version;
            s.client_keys.insert(
                name.to_string(),
                VersionedClientKey {
                    version,
                    key: Some(key),
                    scope,
                },
            );
            Ok(((), Dirty::STATE))
        })?;
        Ok(out)
    }

    /// Updates the scope (account/tag filters, background flag, pause state, and hourly
    /// circuit-breaker caps) of an active client key without rotating its secret.
    ///
    /// Stamps the entry with the next cluster `seq` and persists atomically in `state.enc`
    /// so the updated policy replicates to Standby hubs automatically.
    pub fn update_client_key_scope(
        &self,
        name: &str,
        scope: ClientKeyScope,
    ) -> Result<ClientKeyScope, StoreError> {
        if scope
            .allowed_accounts
            .iter()
            .any(|id| id.as_str().trim().is_empty())
            || scope.allowed_tags.iter().any(|t| t.trim().is_empty())
        {
            return Err(StoreError::InvalidInput(
                "client key scope entries must not be empty".into(),
            ));
        }
        let scope = scope.normalized();
        self.mutate(|s| {
            let Some(entry) = s
                .client_keys
                .get_mut(name)
                .filter(|entry| entry.is_active())
            else {
                return Err(StoreError::NotFound(format!("client key {name:?}")));
            };
            let version = s.cluster.version.next_seq();
            s.cluster.version = version;
            entry.version = version;
            entry.scope = scope.clone();
            Ok((scope, Dirty::STATE))
        })
    }

    /// Revokes client key `name` by replacing it with a versioned tombstone, so the
    /// revocation replicates and no older copy of the key can be restored.
    ///
    /// Returns whether an active key was revoked. `Ok(true)` only once the tombstone is
    /// committed on disk; a storage failure is returned as `Err` and changes nothing.
    pub fn revoke_client_key(&self, name: &str) -> Result<bool, StoreError> {
        self.mutate(|s| {
            if !s
                .client_keys
                .get(name)
                .is_some_and(VersionedClientKey::is_active)
            {
                return Ok((false, Dirty::NONE));
            }
            let version = s.cluster.version.next_seq();
            s.cluster.version = version;
            s.client_keys.insert(
                name.to_string(),
                VersionedClientKey {
                    version,
                    key: None,
                    scope: ClientKeyScope::default(),
                },
            );
            Ok((true, Dirty::STATE))
        })
    }

    /// Returns the name of the active client key matching `candidate`.
    pub fn verify_client_key(&self, candidate: &str) -> Option<String> {
        self.verify_client_key_scoped(candidate)
            .map(|(name, _)| name)
    }

    /// Returns the name and scope of the active client key matching `candidate`.
    ///
    /// Compares against every active key in constant time per key, without stopping early.
    pub fn verify_client_key_scoped(&self, candidate: &str) -> Option<(String, ClientKeyScope)> {
        let state = self.lock();
        let mut found = None;
        for (name, entry) in &state.client_keys {
            if let Some(key) = &entry.key
                && key.ct_eq(candidate)
                && found.is_none()
            {
                found = Some((name.clone(), entry.scope.clone()));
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

    /// Monotonic counter of committed quota/health observations.
    ///
    /// Quota and health changes don't consume a credential `seq`, so replication tracks
    /// `(cluster_version, observation_rev)` to notice them.
    pub fn observation_rev(&self) -> u64 {
        self.lock().observation_rev
    }

    /// `(cluster_version, observation_rev)`, read together.
    pub fn replication_mark(&self) -> (CredentialVersion, u64) {
        let state = self.lock();
        (state.cluster.version, state.observation_rev)
    }

    /// Starts a new Primary generation (`generation + 1`, `seq = 1`) and persists it.
    pub fn bump_generation(&self) -> Result<CredentialVersion, StoreError> {
        self.mutate(|s| {
            s.cluster.version = s.cluster.version.next_generation();
            Ok((s.cluster.version, Dirty::STATE))
        })
    }

    // ----- replication ----------------------------------------------------

    /// Bundles all account records and credentials into one envelope under `crypto`
    /// (the cluster key), bound to this node's version and `hub_id`.
    pub fn export_replication_snapshot(
        &self,
        crypto: &VaultCrypto,
        hub_id: &str,
    ) -> Result<ReplicatedSnapshot, StoreError> {
        let state = self.lock();
        let version = state.cluster.version;
        let payload = SnapshotPayload {
            hub_id: hub_id.to_string(),
            version,
            observation_rev: state.observation_rev,
            accounts: state.accounts.values().cloned().collect(),
            deleted_accounts: encode_deleted_accounts(&state.deleted_accounts),
            credentials: encode_credentials(&state.vault),
            client_keys: encode_client_keys(&state.client_keys),
        };
        let plain = to_zeroizing_json(&payload)?;
        let envelope = crypto.encrypt(&plain, snapshot_aad(version, hub_id).as_bytes())?;
        Ok(ReplicatedSnapshot {
            hub_id: hub_id.to_string(),
            version,
            observation_rev: state.observation_rev,
            exported_at: Utc::now(),
            envelope,
        })
    }

    /// Verifies and merges a peer's snapshot with per-account monotonic fencing.
    ///
    /// Credentials and account settings are only replaced when the incoming entry's
    /// `(generation, seq)` is strictly greater than ours, so an older hub can never roll
    /// back a rotated refresh token. Quota and cooldown observations merge by freshness
    /// at any version. The local high-water mark becomes `max(local, incoming)`.
    pub fn apply_replication_snapshot(
        &self,
        crypto: &VaultCrypto,
        snapshot: &ReplicatedSnapshot,
    ) -> Result<ReconcileOutcome, StoreError> {
        let payload = open_snapshot(crypto, snapshot)?;
        let incoming_vault = decode_credentials(&payload.credentials);
        let incoming_keys = decode_client_keys(&payload.client_keys);
        let incoming_deleted = decode_deleted_accounts(&payload.deleted_accounts);
        let incoming_records: BTreeMap<AccountId, AccountRecord> = payload
            .accounts
            .iter()
            .map(|r| (r.config.id.clone(), r.clone()))
            .collect();

        self.mutate(|s| {
            let mut out = ReconcileOutcome {
                incoming_version: snapshot.version,
                local_version_before: s.cluster.version,
                ..ReconcileOutcome::default()
            };

            // Account deletion tombstones: strictly newer tombstone removes local record and
            // credentials and blocks stale re-insertion below.
            let mut tombstones_updated = false;
            for (id, &del_ver) in &incoming_deleted {
                let local_max = s
                    .accounts
                    .get(id)
                    .map(|r| r.version)
                    .into_iter()
                    .chain(s.vault.get(id).map(|(v, _)| *v))
                    .chain(s.deleted_accounts.get(id).copied())
                    .max();
                if local_max.is_none_or(|local| del_ver > local) {
                    let removed_live =
                        s.accounts.remove(id).is_some() | s.vault.remove(id).is_some();
                    s.cooldown_set_at.remove(id);
                    s.deleted_accounts.insert(id.clone(), del_ver);
                    tombstones_updated = true;
                    if removed_live {
                        out.accounts_deleted.push(id.clone());
                    }
                } else if local_max.is_some_and(|local| del_ver < local)
                    && !out.rejected_stale.contains(id)
                {
                    out.rejected_stale.push(id.clone());
                }
            }

            for (id, (version, creds)) in &incoming_vault {
                if s.deleted_accounts
                    .get(id)
                    .is_some_and(|del_ver| *version <= *del_ver)
                {
                    if !out.rejected_stale.contains(id) {
                        out.rejected_stale.push(id.clone());
                    }
                    continue;
                }
                match s.vault.get(id).map(|(v, _)| *v) {
                    Some(local) if *version <= local => {
                        if *version < local && !out.rejected_stale.contains(id) {
                            out.rejected_stale.push(id.clone());
                        }
                    }
                    _ => {
                        s.deleted_accounts.remove(id);
                        s.vault.insert(id.clone(), (*version, creds.clone()));
                        out.adopted.push(id.clone());
                    }
                }
            }

            for (id, record) in &incoming_records {
                if s.deleted_accounts
                    .get(id)
                    .is_some_and(|del_ver| record.version <= *del_ver)
                {
                    if !out.rejected_stale.contains(id) {
                        out.rejected_stale.push(id.clone());
                    }
                    continue;
                }
                match s.accounts.get_mut(id) {
                    None => {
                        s.deleted_accounts.remove(id);
                        s.accounts.insert(id.clone(), record.clone());
                        out.records_updated.push(id.clone());
                    }
                    Some(local) if record.version > local.version => {
                        // Newer settings win; observations still merge by freshness.
                        let previous = std::mem::replace(local, record.clone());
                        local.quota = previous.quota;
                        local.health = previous.health;
                        merge_observations(local, record);
                        out.records_updated.push(id.clone());
                    }
                    Some(local) => {
                        let cooldown_before = local.health.cooldown_until;
                        if merge_observations(local, record) {
                            out.observations_merged.push(id.clone());
                        }
                        if local.health.cooldown_until != cooldown_before {
                            s.cooldown_set_at.insert(id.clone(), Utc::now());
                        }
                        if record.version < local.version && !out.rejected_stale.contains(id) {
                            out.rejected_stale.push(id.clone());
                        }
                    }
                }
            }

            // Client keys: strictly newer entry wins, tombstones included, so neither an
            // older hub nor a replayed snapshot can revive a rotated or revoked key.
            for (name, incoming) in &incoming_keys {
                let newer = s
                    .client_keys
                    .get(name)
                    .is_none_or(|local| incoming.version > local.version);
                if newer {
                    s.client_keys.insert(name.clone(), incoming.clone());
                    out.client_keys_updated.push(name.clone());
                }
            }

            if snapshot.version > s.cluster.version {
                s.cluster.version = snapshot.version;
            }
            out.local_version_after = s.cluster.version;
            out.sender_is_behind = sender_is_behind(
                s,
                &payload,
                &incoming_records,
                &incoming_deleted,
                &incoming_vault,
                &incoming_keys,
            );

            let changed = out.changed_anything();
            if changed {
                // Peers that replicate from us must see what we just merged in.
                s.observation_rev = s.observation_rev.saturating_add(1);
            }
            let dirty = if changed
                || tombstones_updated
                || out.local_version_after != out.local_version_before
            {
                Dirty::STATE
            } else {
                Dirty::NONE
            };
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
        if dirty.state || dirty.keys {
            self.persist(&next, dirty)?;
            *guard = next;
        }
        Ok(out)
    }

    /// Writes each dirty file with a single atomic rename.
    ///
    /// Accounts, credentials, the cluster mark and the observation counter all live in
    /// `state.enc`, so any one mutation of them is all-or-nothing on disk.
    fn persist(&self, state: &State, dirty: Dirty) -> Result<(), StoreError> {
        if dirty.state {
            let stored = StoredState {
                format: STATE_FORMAT,
                cluster: state.cluster.clone(),
                observation_rev: state.observation_rev,
                accounts: state.accounts.values().cloned().collect(),
                deleted_accounts: encode_deleted_accounts(&state.deleted_accounts),
                credentials: encode_credentials(&state.vault),
                client_keys: encode_client_keys(&state.client_keys),
            };
            let plain = to_zeroizing_json(&stored)?;
            let env = self.local.encrypt(&plain, STATE_AAD)?;
            self.commit_file(STATE_FILE, env.to_json().as_bytes())?;
        }
        if dirty.keys {
            let stored = StoredKeyRing::from_local_keys(&state.keys);
            let plain = to_zeroizing_json(&stored)?;
            let env = self.local.encrypt(&plain, KEYS_AAD)?;
            self.commit_file(KEYS_FILE, env.to_json().as_bytes())?;
        }
        Ok(())
    }

    /// `Err` only if the file was not replaced. Once the rename has happened the new
    /// contents are what any reader (including the next open) sees, so a failed directory
    /// `fsync` is logged and treated as committed: the caller must update memory to match.
    fn commit_file(&self, name: &'static str, contents: &[u8]) -> Result<(), StoreError> {
        match atomic_replace(&self.dir.join(name), contents)? {
            Committed::Durable => {}
            Committed::DirSyncFailed(e) => tracing::warn!(
                file = name,
                error = %e,
                "state file replaced but directory fsync failed; the change may not survive power loss"
            ),
        }
        Ok(())
    }
}

/// Merges `incoming`'s quota and cooldown into `local` by freshness. Returns whether
/// anything changed. Settings and counters are left alone.
fn merge_observations(local: &mut AccountRecord, incoming: &AccountRecord) -> bool {
    let mut changed = local.quota.merge_observation(incoming.quota.clone());
    if incoming.health.cooldown_until > local.health.cooldown_until {
        local.health.cooldown_until = incoming.health.cooldown_until;
        local.health.cooldown_reason = incoming.health.cooldown_reason.clone();
        changed = true;
    }
    changed
}

/// True if `s` (already merged) holds anything the snapshot's sender lacks.
fn sender_is_behind(
    s: &State,
    payload: &SnapshotPayload,
    incoming_records: &BTreeMap<AccountId, AccountRecord>,
    incoming_deleted: &BTreeMap<AccountId, CredentialVersion>,
    incoming_vault: &Vault,
    incoming_keys: &ClientKeys,
) -> bool {
    if s.cluster.version > payload.version {
        return true;
    }
    let keys_ahead = s.client_keys.iter().any(|(name, local)| {
        incoming_keys
            .get(name)
            .is_none_or(|theirs| local.version > theirs.version)
    });
    if keys_ahead {
        return true;
    }
    let deleted_ahead = s.deleted_accounts.iter().any(|(id, local_del)| {
        incoming_deleted
            .get(id)
            .is_none_or(|their_del| local_del > their_del)
    });
    if deleted_ahead {
        return true;
    }
    let records_ahead = s.accounts.iter().any(|(id, local)| {
        let Some(theirs) = incoming_records.get(id) else {
            return true;
        };
        local.version > theirs.version
            || local.quota.observed_at > theirs.quota.observed_at
            || local.health.cooldown_until > theirs.health.cooldown_until
    });
    let credentials_ahead = s.vault.iter().any(|(id, (local, _))| {
        incoming_vault
            .get(id)
            .is_none_or(|(theirs, _)| local > theirs)
    });
    records_ahead || credentials_ahead
}

/// Decrypts `snapshot`'s envelope and checks it against the plaintext header.
fn open_snapshot(
    crypto: &VaultCrypto,
    snapshot: &ReplicatedSnapshot,
) -> Result<SnapshotPayload, StoreError> {
    let aad = snapshot_aad(snapshot.version, &snapshot.hub_id);
    let plain = Zeroizing::new(crypto.decrypt(&snapshot.envelope, aad.as_bytes())?);
    let payload: SnapshotPayload = serde_json::from_slice(&plain)
        .map_err(|_| StoreError::SecretPayload("replication snapshot"))?;
    if payload.hub_id != snapshot.hub_id
        || payload.version != snapshot.version
        || payload.observation_rev != snapshot.observation_rev
    {
        return Err(StoreError::InvalidInput(
            "snapshot header does not match its authenticated contents".into(),
        ));
    }
    if let Some(r) = payload
        .accounts
        .iter()
        .find(|r| r.version > payload.version)
    {
        return Err(StoreError::InvalidInput(format!(
            "snapshot record {} is newer than the snapshot itself",
            r.config.id
        )));
    }
    if let Some((id, _)) = payload
        .credentials
        .iter()
        .find(|(_, e)| e.version > payload.version)
    {
        return Err(StoreError::InvalidInput(format!(
            "snapshot entry {id} is newer than the snapshot itself"
        )));
    }
    if let Some((id, _)) = payload
        .deleted_accounts
        .iter()
        .find(|(_, v)| **v > payload.version)
    {
        return Err(StoreError::InvalidInput(format!(
            "snapshot deletion tombstone {id} is newer than the snapshot itself"
        )));
    }
    if payload
        .deleted_accounts
        .keys()
        .any(|id| id.trim().is_empty())
    {
        return Err(StoreError::InvalidInput(
            "snapshot lists a deleted account without an id".into(),
        ));
    }
    if let Some((name, _)) = payload
        .client_keys
        .iter()
        .find(|(_, k)| k.version > payload.version)
    {
        return Err(StoreError::InvalidInput(format!(
            "snapshot client key {name} is newer than the snapshot itself"
        )));
    }
    if payload
        .client_keys
        .keys()
        .any(|name| name.trim().is_empty())
    {
        return Err(StoreError::InvalidInput(
            "snapshot lists a client key without a name".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    if let Some(r) = payload
        .accounts
        .iter()
        .find(|r| !seen.insert(r.config.id.as_str()))
    {
        return Err(StoreError::InvalidInput(format!(
            "snapshot lists account {} twice",
            r.config.id
        )));
    }
    Ok(payload)
}

/// What `open_or_init` read from disk before applying configuration.
#[derive(Default)]
struct LoadedState {
    accounts: BTreeMap<AccountId, AccountRecord>,
    deleted_accounts: BTreeMap<AccountId, CredentialVersion>,
    vault: Vault,
    client_keys: ClientKeys,
    cluster: Option<ClusterState>,
    observation_rev: u64,
}

fn decode_state(local: &VaultCrypto, raw: &[u8]) -> Result<LoadedState, StoreError> {
    let env = parse_envelope(raw, STATE_FILE)?;
    let plain = Zeroizing::new(local.decrypt(&env, STATE_AAD)?);
    let stored: StoredState =
        serde_json::from_slice(&plain).map_err(|_| StoreError::SecretPayload(STATE_FILE))?;
    if stored.format != STATE_FORMAT {
        return Err(StoreError::Malformed {
            file: STATE_FILE,
            message: format!("unsupported state format {}", stored.format),
        });
    }
    Ok(LoadedState {
        vault: decode_credentials(&stored.credentials),
        client_keys: decode_client_keys(&stored.client_keys),
        accounts: stored
            .accounts
            .iter()
            .map(|r| (r.config.id.clone(), r.clone()))
            .collect(),
        deleted_accounts: decode_deleted_accounts(&stored.deleted_accounts),
        cluster: Some(stored.cluster.clone()),
        observation_rev: stored.observation_rev,
    })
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chatgpt_account_id: Option<String>,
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
                chatgpt_account_id,
                ..
            } => {
                access_token.zeroize();
                refresh_token.zeroize();
                chatgpt_account_id.zeroize();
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
                chatgpt_account_id: t.chatgpt_account_id.clone(),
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
                chatgpt_account_id,
            } => AccountCredentials::OAuth(OAuthTokens {
                access_token: SecretString::new(access_token.as_str()),
                refresh_token: refresh_token.as_deref().map(SecretString::new),
                expires_at: *expires_at,
                scopes: scopes.clone(),
                token_type: token_type.clone(),
                last_refresh: *last_refresh,
                chatgpt_account_id: chatgpt_account_id.clone(),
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

/// Contents of `keys.enc`. Zeroized on drop; internal only.
#[derive(Serialize, Deserialize)]
struct StoredKeyRing {
    management_key: String,
    cluster_psk: Option<String>,
}

impl Drop for StoredKeyRing {
    fn drop(&mut self) {
        self.management_key.zeroize();
        self.cluster_psk.zeroize();
    }
}

impl StoredKeyRing {
    fn from_local_keys(keys: &LocalKeys) -> Self {
        Self {
            management_key: keys.management_key.expose_secret().to_string(),
            cluster_psk: keys
                .cluster_psk
                .as_ref()
                .map(|p| p.expose_secret().to_string()),
        }
    }

    fn to_local_keys(&self) -> LocalKeys {
        LocalKeys {
            management_key: SecretString::new(self.management_key.as_str()),
            cluster_psk: self.cluster_psk.as_deref().map(SecretString::new),
        }
    }
}

/// Serializable mirror of [`VersionedClientKey`]. Zeroized on drop; internal only.
#[derive(Serialize, Deserialize)]
struct StoredClientKey {
    version: CredentialVersion,
    /// `None` is a revocation tombstone.
    key: Option<String>,
    /// Absent in files and snapshots written before client keys had scopes.
    #[serde(default)]
    scope: ClientKeyScope,
}

impl Drop for StoredClientKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn encode_client_keys(keys: &ClientKeys) -> BTreeMap<String, StoredClientKey> {
    keys.iter()
        .map(|(name, entry)| {
            (
                name.clone(),
                StoredClientKey {
                    version: entry.version,
                    key: entry.key.as_ref().map(|k| k.expose_secret().to_string()),
                    scope: entry.scope.clone(),
                },
            )
        })
        .collect()
}

fn decode_client_keys(stored: &BTreeMap<String, StoredClientKey>) -> ClientKeys {
    stored
        .iter()
        .map(|(name, entry)| {
            (
                name.clone(),
                VersionedClientKey {
                    version: entry.version,
                    key: entry.key.as_deref().map(SecretString::new),
                    scope: entry.scope.clone(),
                },
            )
        })
        .collect()
}

type Vault = BTreeMap<AccountId, (CredentialVersion, AccountCredentials)>;

/// Contents of `state.enc`. Zeroized on drop through `StoredEntry`/`StoredClientKey`;
/// internal only.
#[derive(Serialize, Deserialize)]
struct StoredState {
    format: u32,
    cluster: ClusterState,
    observation_rev: u64,
    accounts: Vec<AccountRecord>,
    /// Versioned account-deletion tombstones (absent in files written before v0.2.3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    deleted_accounts: BTreeMap<String, CredentialVersion>,
    credentials: BTreeMap<String, StoredEntry>,
    /// Absent in files written before client keys joined `state.enc`.
    #[serde(default)]
    client_keys: BTreeMap<String, StoredClientKey>,
}

/// Plaintext inside a [`ReplicatedSnapshot`]'s envelope. The header fields are repeated
/// here so the receiver can check the unauthenticated copies against them.
#[derive(Serialize, Deserialize)]
struct SnapshotPayload {
    hub_id: String,
    version: CredentialVersion,
    observation_rev: u64,
    accounts: Vec<AccountRecord>,
    /// Versioned account-deletion tombstones (absent in snapshots from hubs before v0.2.3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    deleted_accounts: BTreeMap<String, CredentialVersion>,
    credentials: BTreeMap<String, StoredEntry>,
    /// The versioned client-key registry, tombstones included.
    #[serde(default)]
    client_keys: BTreeMap<String, StoredClientKey>,
}

fn encode_deleted_accounts(
    deleted: &BTreeMap<AccountId, CredentialVersion>,
) -> BTreeMap<String, CredentialVersion> {
    deleted
        .iter()
        .map(|(id, v)| (id.as_str().to_string(), *v))
        .collect()
}

fn decode_deleted_accounts(
    stored: &BTreeMap<String, CredentialVersion>,
) -> BTreeMap<AccountId, CredentialVersion> {
    stored
        .iter()
        .map(|(id, v)| (AccountId::new(id.as_str()), *v))
        .collect()
}

fn encode_credentials(vault: &Vault) -> BTreeMap<String, StoredEntry> {
    vault
        .iter()
        .map(|(id, (version, creds))| {
            (
                id.as_str().to_string(),
                StoredEntry {
                    version: *version,
                    credentials: StoredCredentials::from_domain(creds),
                },
            )
        })
        .collect()
}

fn decode_credentials(stored: &BTreeMap<String, StoredEntry>) -> Vault {
    stored
        .iter()
        .map(|(id, e)| {
            (
                AccountId::new(id.as_str()),
                (e.version, e.credentials.to_domain()),
            )
        })
        .collect()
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

#[cfg(test)]
#[path = "store_key_tests.rs"]
mod key_tests;

#[cfg(test)]
#[path = "store_scope_tests.rs"]
mod scope_tests;
