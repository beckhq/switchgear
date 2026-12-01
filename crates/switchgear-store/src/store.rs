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
    AccountConfig, AccountCredentials, AccountHealth, AccountId, AccountRecord, CredentialVersion,
    OAuthTokens, QuotaSnapshot, SecretString,
};
use zeroize::{Zeroize, Zeroizing};

/// Encrypted bundle of account records, credentials, cluster mark and observation counter.
pub const STATE_FILE: &str = "state.enc";
/// Held under an exclusive OS lock for as long as a `FileStore` has the directory open.
pub const LOCK_FILE: &str = ".store.lock";
pub const KEYS_FILE: &str = "keys.enc";
/// Local at-rest key for `state.enc` and `keys.enc` (never replicated).
pub const MASTER_KEY_FILE: &str = "master.key";
/// Legacy layout, migrated into [`STATE_FILE`] on open and then removed.
pub const ACCOUNTS_FILE: &str = "accounts.json";
/// Legacy layout, migrated into [`STATE_FILE`] on open and then removed.
pub const VAULT_FILE: &str = "vault.enc";
/// Legacy layout, migrated into [`STATE_FILE`] on open and then removed.
pub const CLUSTER_FILE: &str = "cluster.json";

const STATE_AAD: &[u8] = b"switchgear-local:state.enc";
const VAULT_AAD: &[u8] = b"switchgear-local:vault.enc";
const KEYS_AAD: &[u8] = b"switchgear-local:keys.enc";
const STATE_FORMAT: u32 = 1;
const MANAGEMENT_KEY_PREFIX: &str = "sgm_";
const CLIENT_KEY_PREFIX: &str = "sgk_";

/// Secret key material held by a hub. `Debug` output is redacted by `SecretString`.
#[derive(Debug, Clone)]
pub struct KeyRing {
    pub management_key: SecretString,
    pub client_keys: BTreeMap<String, SecretString>,
    pub cluster_psk: Option<SecretString>,
}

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
    vault: Vault,
    keys: KeyRing,
    cluster: ClusterState,
    /// Bumped by every committed quota/health observation (local or merged from a peer).
    observation_rev: u64,
}

#[derive(Default, Clone, Copy)]
struct Dirty {
    /// `state.enc`: accounts, credentials, cluster mark, observation counter.
    state: bool,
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

        let (loaded, mut state_dirty, legacy_present) = match read_optional(&dir.join(STATE_FILE))?
        {
            Some(raw) => (
                decode_state(&local, &raw)?,
                false,
                legacy_files_present(&dir),
            ),
            None => {
                let legacy = load_legacy(&dir, &local)?;
                let present = legacy.is_some();
                (legacy.unwrap_or_default(), true, present)
            }
        };
        let LoadedState {
            accounts,
            vault,
            cluster,
            observation_rev,
        } = loaded;
        let mut cluster = cluster.unwrap_or_else(|| ClusterState {
            node_id: node_id.to_string(),
            version: CredentialVersion::default(),
        });

        // The high-water mark must never trail any version it has handed out (only
        // reachable from a legacy layout, which committed these in separate writes).
        let floor = vault
            .values()
            .map(|(v, _)| *v)
            .chain(accounts.values().map(|r| r.version))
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
                vault,
                keys,
                cluster,
                observation_rev,
            }),
            _lock: lock,
        };
        let dirty = Dirty {
            keys: keys_new,
            state: state_dirty,
        };
        store.persist(&store.lock(), dirty)?;
        if legacy_present {
            // state.enc now holds everything; the old files would only mislead.
            remove_legacy_files(&store.dir);
        }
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
            record.health = health;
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
            credentials: encode_credentials(&state.vault),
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

            for (id, (version, creds)) in &incoming_vault {
                match s.vault.get(id).map(|(v, _)| *v) {
                    Some(local) if *version <= local => {
                        if *version < local {
                            out.rejected_stale.push(id.clone());
                        }
                    }
                    _ => {
                        s.vault.insert(id.clone(), (*version, creds.clone()));
                        out.adopted.push(id.clone());
                    }
                }
            }

            for (id, record) in &incoming_records {
                match s.accounts.get_mut(id) {
                    None => {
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
                        if merge_observations(local, record) {
                            out.observations_merged.push(id.clone());
                        }
                        if record.version < local.version && !out.rejected_stale.contains(id) {
                            out.rejected_stale.push(id.clone());
                        }
                    }
                }
            }

            if snapshot.version > s.cluster.version {
                s.cluster.version = snapshot.version;
            }
            out.local_version_after = s.cluster.version;
            out.sender_is_behind =
                sender_is_behind(s, &payload, &incoming_records, &incoming_vault);

            let changed = out.changed_anything();
            if changed {
                // Peers that replicate from us must see what we just merged in.
                s.observation_rev = s.observation_rev.saturating_add(1);
            }
            let dirty = if changed || out.local_version_after != out.local_version_before {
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
        if dirty.keys {
            let stored = StoredKeyRing::from_key_ring(&state.keys);
            let plain = to_zeroizing_json(&stored)?;
            let env = self.local.encrypt(&plain, KEYS_AAD)?;
            self.commit_file(KEYS_FILE, env.to_json().as_bytes())?;
        }
        if dirty.state {
            let stored = StoredState {
                format: STATE_FORMAT,
                cluster: state.cluster.clone(),
                observation_rev: state.observation_rev,
                accounts: state.accounts.values().cloned().collect(),
                credentials: encode_credentials(&state.vault),
            };
            let plain = to_zeroizing_json(&stored)?;
            let env = self.local.encrypt(&plain, STATE_AAD)?;
            self.commit_file(STATE_FILE, env.to_json().as_bytes())?;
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
    incoming_vault: &Vault,
) -> bool {
    if s.cluster.version > payload.version {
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
    vault: Vault,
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
        accounts: stored
            .accounts
            .iter()
            .map(|r| (r.config.id.clone(), r.clone()))
            .collect(),
        cluster: Some(stored.cluster.clone()),
        observation_rev: stored.observation_rev,
    })
}

/// Reads the pre-`state.enc` layout, if any of its files exist.
fn load_legacy(dir: &Path, local: &VaultCrypto) -> Result<Option<LoadedState>, StoreError> {
    let accounts_raw = read_optional(&dir.join(ACCOUNTS_FILE))?;
    let vault_raw = read_optional(&dir.join(VAULT_FILE))?;
    let cluster_raw = read_optional(&dir.join(CLUSTER_FILE))?;
    if accounts_raw.is_none() && vault_raw.is_none() && cluster_raw.is_none() {
        return Ok(None);
    }
    let accounts = match accounts_raw {
        Some(raw) => serde_json::from_slice::<Vec<AccountRecord>>(&raw)
            .map_err(|e| malformed(ACCOUNTS_FILE, e))?
            .into_iter()
            .map(|r| (r.config.id.clone(), r))
            .collect(),
        None => BTreeMap::new(),
    };
    let vault = match vault_raw {
        Some(raw) => decode_vault(local, &raw, VAULT_AAD, VAULT_FILE)?,
        None => BTreeMap::new(),
    };
    let cluster = cluster_raw
        .map(|raw| {
            serde_json::from_slice::<ClusterState>(&raw).map_err(|e| malformed(CLUSTER_FILE, e))
        })
        .transpose()?;
    tracing::info!("migrating legacy state files into {STATE_FILE}");
    Ok(Some(LoadedState {
        accounts,
        vault,
        cluster,
        observation_rev: 0,
    }))
}

fn legacy_files_present(dir: &Path) -> bool {
    [ACCOUNTS_FILE, VAULT_FILE, CLUSTER_FILE]
        .iter()
        .any(|f| dir.join(f).exists())
}

/// Best effort: a leftover legacy file is ignored once `state.enc` exists.
fn remove_legacy_files(dir: &Path) {
    for f in [ACCOUNTS_FILE, VAULT_FILE, CLUSTER_FILE] {
        match fs::remove_file(dir.join(f)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(file = f, error = %e, "could not remove legacy state file"),
        }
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

/// Contents of `state.enc`. Zeroized on drop through `StoredEntry`; internal only.
#[derive(Serialize, Deserialize)]
struct StoredState {
    format: u32,
    cluster: ClusterState,
    observation_rev: u64,
    accounts: Vec<AccountRecord>,
    credentials: BTreeMap<String, StoredEntry>,
}

/// Plaintext inside a [`ReplicatedSnapshot`]'s envelope. The header fields are repeated
/// here so the receiver can check the unauthenticated copies against them.
#[derive(Serialize, Deserialize)]
struct SnapshotPayload {
    hub_id: String,
    version: CredentialVersion,
    observation_rev: u64,
    accounts: Vec<AccountRecord>,
    credentials: BTreeMap<String, StoredEntry>,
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

/// Legacy `vault.enc` plaintext (tests write it to exercise the migration).
#[cfg(test)]
fn encode_vault(vault: &Vault) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    to_zeroizing_json(&encode_credentials(vault))
}

fn decode_vault(
    local: &VaultCrypto,
    raw: &[u8],
    aad: &[u8],
    file: &'static str,
) -> Result<Vault, StoreError> {
    let env = parse_envelope(raw, file)?;
    let plain = Zeroizing::new(local.decrypt(&env, aad)?);
    let stored: BTreeMap<String, StoredEntry> =
        serde_json::from_slice(&plain).map_err(|_| StoreError::SecretPayload(file))?;
    Ok(decode_credentials(&stored))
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
