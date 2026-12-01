//! HKDF-SHA256 key derivation and ChaCha20-Poly1305 envelope encryption.

use crate::StoreError;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use switchgear_core::SecretString;
use zeroize::Zeroizing;

/// Domain-separation salt for every key derived from a PSK.
pub const VAULT_SALT: &[u8] = b"switchgear-vault-v1";
/// Envelope format version tag.
pub const ENVELOPE_VERSION: u8 = 1;

const INFO_ENCRYPTION_KEY: &[u8] = b"switchgear/v1/vault-encryption-key";
const INFO_CLUSTER_AUTH: &[u8] = b"switchgear/v1/cluster-auth-token";
const NONCE_LEN: usize = 12;

/// Authenticated-encryption context derived from a pre-shared key.
///
/// The same PSK always yields the same encryption key and cluster auth token, so
/// hubs sharing a cluster PSK can exchange envelopes and authenticate each other.
pub struct VaultCrypto {
    key: Zeroizing<[u8; 32]>,
    auth_token: SecretString,
}

impl VaultCrypto {
    /// Derives the encryption key and cluster auth token from `psk`.
    pub fn from_psk(psk: &SecretString) -> Result<Self, StoreError> {
        if psk.expose_secret().len() < 16 {
            return Err(StoreError::InvalidInput(
                "pre-shared key must be at least 16 characters".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(VAULT_SALT), psk.expose_secret().as_bytes());

        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(INFO_ENCRYPTION_KEY, key.as_mut())
            .map_err(|_| StoreError::Crypto)?;

        let mut auth = Zeroizing::new([0u8; 32]);
        hk.expand(INFO_CLUSTER_AUTH, auth.as_mut())
            .map_err(|_| StoreError::Crypto)?;
        let auth_token = SecretString::new(URL_SAFE_NO_PAD.encode(auth.as_ref()));

        Ok(Self { key, auth_token })
    }

    /// Generates a fresh random PSK: 32 bytes from the OS-seeded CSPRNG, base64url without padding.
    pub fn generate_psk() -> SecretString {
        random_token(32)
    }

    /// Bearer token peers present in `X-Switchgear-Cluster-Auth`.
    ///
    /// Derived with a different HKDF `info` label than the encryption key, so revealing
    /// it (e.g. to a reverse proxy) reveals nothing about the vault key.
    pub fn derive_auth_token(&self) -> SecretString {
        self.auth_token.clone()
    }

    /// Encrypts `plaintext` bound to `aad` with a random 96-bit nonce.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedEnvelope, StoreError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let bound = bound_aad(ENVELOPE_VERSION, aad);
        let ciphertext = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &bound,
                },
            )
            .map_err(|_| StoreError::Crypto)?;
        Ok(EncryptedEnvelope {
            v: ENVELOPE_VERSION,
            nonce: STANDARD.encode(nonce),
            ct: STANDARD.encode(ciphertext),
        })
    }

    /// Decrypts and authenticates `env` against `aad`.
    pub fn decrypt(&self, env: &EncryptedEnvelope, aad: &[u8]) -> Result<Vec<u8>, StoreError> {
        if env.v != ENVELOPE_VERSION {
            return Err(StoreError::UnsupportedVersion(env.v));
        }
        let nonce = STANDARD
            .decode(&env.nonce)
            .map_err(|_| StoreError::Crypto)?;
        if nonce.len() != NONCE_LEN {
            return Err(StoreError::Crypto);
        }
        let ciphertext = STANDARD.decode(&env.ct).map_err(|_| StoreError::Crypto)?;
        let bound = bound_aad(env.v, aad);
        self.cipher()
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &bound,
                },
            )
            .map_err(|_| StoreError::Crypto)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(self.key.as_ref()))
    }
}

impl fmt::Debug for VaultCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultCrypto([REDACTED])")
    }
}

/// The version tag is authenticated too, so it cannot be swapped without detection.
fn bound_aad(version: u8, aad: &[u8]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(aad.len() + 16);
    bound.extend_from_slice(b"switchgear-env-v");
    bound.push(version);
    bound.push(b'|');
    bound.extend_from_slice(aad);
    bound
}

/// Random base64url (no padding) token of `bytes` random bytes.
pub(crate) fn random_token(bytes: usize) -> SecretString {
    let mut buf = Zeroizing::new(vec![0u8; bytes]);
    rand::thread_rng().fill_bytes(buf.as_mut_slice());
    SecretString::new(URL_SAFE_NO_PAD.encode(buf.as_slice()))
}

/// Compact JSON-serializable AEAD envelope: `{"v":1,"nonce":"<b64>","ct":"<b64>"}`.
///
/// `ct` includes the 16-byte Poly1305 tag. Contains no plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub nonce: String,
    pub ct: String,
}

impl EncryptedEnvelope {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("envelope serialization is infallible")
    }

    pub fn from_json(raw: &str) -> Result<Self, StoreError> {
        serde_json::from_str(raw).map_err(|e| StoreError::Malformed {
            file: "envelope",
            message: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto(psk: &str) -> VaultCrypto {
        VaultCrypto::from_psk(&SecretString::new(psk)).unwrap()
    }

    #[test]
    fn round_trip() {
        let c = crypto("test-psk-0123456789abcdef");
        let env = c.encrypt(b"hello vault", b"ctx").unwrap();
        assert_eq!(c.decrypt(&env, b"ctx").unwrap(), b"hello vault");
        let parsed = EncryptedEnvelope::from_json(&env.to_json()).unwrap();
        assert_eq!(parsed, env);
        assert!(env.to_json().starts_with("{\"v\":1,"));
    }

    #[test]
    fn nonces_are_random() {
        let c = crypto("test-psk-0123456789abcdef");
        let a = c.encrypt(b"same", b"").unwrap();
        let b = c.encrypt(b"same", b"").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let c = crypto("test-psk-0123456789abcdef");
        let mut env = c.encrypt(b"payload", b"aad").unwrap();
        let mut raw = STANDARD.decode(&env.ct).unwrap();
        raw[0] ^= 0x01;
        env.ct = STANDARD.encode(raw);
        assert!(matches!(c.decrypt(&env, b"aad"), Err(StoreError::Crypto)));
    }

    #[test]
    fn tampered_tag_and_nonce_are_rejected() {
        let c = crypto("test-psk-0123456789abcdef");
        let env = c.encrypt(b"payload", b"aad").unwrap();

        let mut tag = env.clone();
        let mut raw = STANDARD.decode(&tag.ct).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x80;
        tag.ct = STANDARD.encode(raw);
        assert!(matches!(c.decrypt(&tag, b"aad"), Err(StoreError::Crypto)));

        let mut nonce = env.clone();
        let mut raw = STANDARD.decode(&nonce.nonce).unwrap();
        raw[3] ^= 0x10;
        nonce.nonce = STANDARD.encode(raw);
        assert!(matches!(c.decrypt(&nonce, b"aad"), Err(StoreError::Crypto)));
    }

    #[test]
    fn aad_mismatch_is_rejected() {
        let c = crypto("test-psk-0123456789abcdef");
        let env = c.encrypt(b"payload", b"gen=1;seq=2;hub=a").unwrap();
        assert!(matches!(
            c.decrypt(&env, b"gen=1;seq=3;hub=a"),
            Err(StoreError::Crypto)
        ));
    }

    #[test]
    fn wrong_key_is_rejected() {
        let a = crypto("test-psk-0123456789abcdef");
        let b = crypto("other-psk-0123456789abcdef");
        let env = a.encrypt(b"payload", b"").unwrap();
        assert!(matches!(b.decrypt(&env, b""), Err(StoreError::Crypto)));
    }

    #[test]
    fn version_tag_is_checked() {
        let c = crypto("test-psk-0123456789abcdef");
        let mut env = c.encrypt(b"payload", b"").unwrap();
        env.v = 2;
        assert!(matches!(
            c.decrypt(&env, b""),
            Err(StoreError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn short_psk_is_rejected() {
        assert!(VaultCrypto::from_psk(&SecretString::new("short")).is_err());
    }

    #[test]
    fn generated_psk_shape() {
        let a = VaultCrypto::generate_psk();
        let b = VaultCrypto::generate_psk();
        assert_eq!(a.expose_secret().len(), 43);
        assert!(
            a.expose_secret()
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_ne!(a.expose_secret(), b.expose_secret());
    }

    #[test]
    fn auth_token_is_deterministic_and_separate_from_key() {
        let a1 = crypto("test-psk-0123456789abcdef");
        let a2 = crypto("test-psk-0123456789abcdef");
        let b = crypto("other-psk-0123456789abcdef");
        let t1 = a1.derive_auth_token();
        assert!(t1.ct_eq(a2.derive_auth_token().expose_secret()));
        assert!(!t1.ct_eq(b.derive_auth_token().expose_secret()));
        assert_ne!(t1.expose_secret().as_bytes(), a1.key.as_ref());
        assert_ne!(
            URL_SAFE_NO_PAD.decode(t1.expose_secret()).unwrap(),
            a1.key.to_vec()
        );
    }

    #[test]
    fn debug_is_redacted() {
        let c = crypto("test-psk-0123456789abcdef");
        let dbg = format!("{c:?}");
        assert_eq!(dbg, "VaultCrypto([REDACTED])");
        assert!(!dbg.contains(c.derive_auth_token().expose_secret()));
    }
}
