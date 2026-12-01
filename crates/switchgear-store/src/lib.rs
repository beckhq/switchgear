//! Atomic 0600/0700 storage and ChaCha20-Poly1305 encrypted credential vault.
//!
//! On-disk layout of a state directory (mode `0700`, every file `0600`, every write atomic):
//!
//! | file           | contents                                                         |
//! |----------------|------------------------------------------------------------------|
//! | `.store.lock`  | empty; exclusively OS-locked while a [`FileStore`] has it open   |
//! | `master.key`   | local at-rest key for the two `.enc` files (never replicated)    |
//! | `state.enc`    | encrypted bundle: account records, credentials with their        |
//! |                | versions, the versioned client-key registry (with revocation     |
//! |                | tombstones), [`ClusterState`] and the observation counter        |
//! | `keys.enc`     | encrypted local keys: management key and cluster PSK             |
//!
//! Every account, credential, client-key and cluster-version change commits with one
//! rename of `state.enc`, so a crash can never leave them out of step. Older layouts
//! (`accounts.json`, `vault.enc`, `cluster.json`, client keys in `keys.enc`) are migrated
//! into `state.enc` on open.

mod crypto;
mod error;
mod fsutil;
mod store;

pub use crypto::{ENVELOPE_VERSION, EncryptedEnvelope, VAULT_SALT, VaultCrypto};
pub use error::StoreError;
pub use fsutil::{DIR_MODE, FILE_MODE, atomic_write, ensure_private_dir};
pub use store::{
    ACCOUNTS_FILE, CLUSTER_FILE, ClusterState, FileStore, KEYS_FILE, KeyRing, LOCK_FILE,
    MASTER_KEY_FILE, ReconcileOutcome, ReplicatedSnapshot, STATE_FILE, VAULT_FILE,
    VersionedClientKey, snapshot_aad,
};
pub use switchgear_core::{AccountCredentials, AccountRecord, CredentialVersion, SecretString};
