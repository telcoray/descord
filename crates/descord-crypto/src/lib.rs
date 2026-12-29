//! Cryptographic primitives for Descord:
//! - Local decoupled identities (`Ed25519` signing + `X25519` key agreement)
//! - Password-protected encrypted vault (`Argon2id` + `ChaCha20-Poly1305`)
//! - End-to-end encrypted message envelopes with fixed-block padding
//! - Phase 2: X3DH + Double Ratchet (1:1 Forward Secrecy & Post-Compromise Security)
//! - Phase 2: Sealed Sender envelopes (hides sender identity from relays)
//! - Phase 2: Epoch-based Encrypted Group Channels (MLS-aligned membership rotation)

pub mod e2ee;
pub mod group;
pub mod identity;
pub mod ratchet;
pub mod sealed;
pub mod session;
pub mod vault;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed (wrong key or tampered ciphertext)")]
    DecryptionFailed,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid padding")]
    InvalidPadding,
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("ratchet state error: {0}")]
    RatchetError(String),
    #[error("group state error: {0}")]
    GroupError(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
