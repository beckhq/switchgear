//! Atomic 0600/0700 storage and ChaCha20-Poly1305 encrypted credential vault.
//!
//! On-disk layout of a state directory (mode `0700`, every file `0600`, every write atomic):
//!
//! | file           | contents                                                         |
//! |----------------|------------------------------------------------------------------|
//! | `master.key`   | local at-rest key for the two `.enc` files (never replicated)    |
//! | `accounts.json`| non-secret `Vec<AccountRecord>`                                  |
//! | `vault.enc`    | encrypted `AccountId -> (CredentialVersion, credentials)`        |
//! | `keys.enc`     | encrypted [`KeyRing`] (management key, client keys, cluster PSK) |
//! | `cluster.json` | [`ClusterState`]: `node_id` and the `CredentialVersion` mark     |

mod crypto;
mod error;
mod fsutil;
mod store;

pub use crypto::{ENVELOPE_VERSION, EncryptedEnvelope, VAULT_SALT, VaultCrypto};
pub use error::StoreError;
pub use fsutil::{DIR_MODE, FILE_MODE, atomic_write, ensure_private_dir};
pub use store::{
    ACCOUNTS_FILE, CLUSTER_FILE, ClusterState, FileStore, KEYS_FILE, KeyRing, MASTER_KEY_FILE,
    ReconcileOutcome, ReplicatedSnapshot, VAULT_FILE, snapshot_aad,
};
pub use switchgear_core::{AccountCredentials, AccountRecord, CredentialVersion, SecretString};
