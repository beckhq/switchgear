use switchgear_core::AccountId;
use thiserror::Error;

/// Errors returned by the store and vault.
///
/// Messages never include secret material: decryption and secret-file parse failures
/// are reported generically so ciphertext/plaintext fragments cannot leak into logs.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("state I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A non-secret state file (`accounts.json`, `cluster.json`) failed to (de)serialize.
    #[error("state file {file} is malformed: {message}")]
    Malformed { file: &'static str, message: String },
    /// Encryption or decryption failed (wrong key, tampered ciphertext, or AAD mismatch).
    #[error("vault authentication failed (wrong key, tampered data, or mismatched binding)")]
    Crypto,
    /// The decrypted payload of a secret file could not be decoded. Details are withheld.
    #[error("encrypted payload for {0} could not be decoded")]
    SecretPayload(&'static str),
    #[error("unsupported envelope version {0}")]
    UnsupportedVersion(u8),
    #[error("account {0} not found")]
    AccountNotFound(AccountId),
    #[error("{0} not found")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Another `FileStore` (in this or another process) already has the directory open.
    #[error("state directory {} is in use by another switchgear process", .0.display())]
    Locked(std::path::PathBuf),
}
