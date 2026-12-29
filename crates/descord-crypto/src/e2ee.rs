use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::{
    identity::{LocalIdentity, PeerIdentity},
    CryptoError, Result,
};

/// Pad plaintext to a multiple of `BLOCK_SIZE` bytes to mitigate message-length analysis.
pub const PAD_BLOCK_SIZE: usize = 256;

pub fn pad_plaintext(input: &[u8]) -> Vec<u8> {
    // Format: [4-byte big-endian length][payload][random padding]
    let header_len = 4 + input.len();
    let padded_len = header_len.div_ceil(PAD_BLOCK_SIZE) * PAD_BLOCK_SIZE;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&(input.len() as u32).to_be_bytes());
    out.extend_from_slice(input);

    let rem = padded_len - out.len();
    if rem > 0 {
        let mut noise = vec![0u8; rem];
        OsRng.fill_bytes(&mut noise);
        out.extend_from_slice(&noise);
    }
    out
}

pub fn unpad_plaintext(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 || !padded.len().is_multiple_of(PAD_BLOCK_SIZE) {
        return Err(CryptoError::InvalidPadding);
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + len > padded.len() {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(padded[4..4 + len].to_vec())
}

/// Authenticated E2EE message envelope (Phase 1: ephemeral-static X25519 + ChaCha20-Poly1305 + Ed25519).
/// Phase 2 upgrades session key derivation to full X3DH + Double Ratchet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub sender_peer_id: String,
    pub recipient_peer_id: String,
    /// Ephemeral X25519 public key (base64) providing per-message forward secrecy on sender compromise.
    pub ephemeral_pub_key: String,
    /// Random 12-byte AEAD nonce (base64).
    pub nonce: String,
    /// Padded & encrypted message bytes (base64).
    pub ciphertext: String,
    /// Ed25519 signature by sender over envelope metadata + ciphertext.
    pub signature: String,
}

impl EncryptedEnvelope {
    fn aad(&self) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"descord-e2ee-v1-aad");
        hasher.update(&[self.version]);
        hasher.update(self.sender_peer_id.as_bytes());
        hasher.update(self.recipient_peer_id.as_bytes());
        hasher.update(self.ephemeral_pub_key.as_bytes());
        hasher.update(self.nonce.as_bytes());
        hasher.finalize().as_bytes().to_vec()
    }

    fn signing_digest(&self) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"descord-e2ee-v1-sig");
        hasher.update(&self.aad());
        hasher.update(self.ciphertext.as_bytes());
        hasher.finalize().as_bytes().to_vec()
    }
}

fn derive_message_key(shared_secret: &[u8; 32], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(shared_secret);
    hasher.update(b"descord-e2ee-v1-key");
    hasher.update(aad);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Encrypt and sign a plaintext message from `sender` to `recipient`.
pub fn encrypt_message(
    sender: &LocalIdentity,
    recipient: &PeerIdentity,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope> {
    let recipient_dh = recipient.dh_public_key_bytes()?;
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);
    let shared = Zeroizing::new(ephemeral_secret.diffie_hellman(&recipient_dh).to_bytes());

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let sender_pub = sender.public_identity();
    let mut envelope = EncryptedEnvelope {
        version: 1,
        sender_peer_id: sender_pub.peer_id,
        recipient_peer_id: recipient.peer_id.clone(),
        ephemeral_pub_key: B64.encode(ephemeral_pub.as_bytes()),
        nonce: B64.encode(nonce_bytes),
        ciphertext: String::new(),
        signature: String::new(),
    };

    let aad = envelope.aad();
    let key = derive_message_key(&shared, &aad);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());

    let padded = Zeroizing::new(pad_plaintext(plaintext));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: padded.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    envelope.ciphertext = B64.encode(ciphertext);
    envelope.signature = sender.sign(&envelope.signing_digest());
    Ok(envelope)
}

/// Verify sender signature and decrypt an `EncryptedEnvelope` for `recipient`.
pub fn decrypt_message(
    recipient: &LocalIdentity,
    expected_sender: &PeerIdentity,
    envelope: &EncryptedEnvelope,
) -> Result<Vec<u8>> {
    if envelope.sender_peer_id != expected_sender.peer_id {
        return Err(CryptoError::InvalidSignature);
    }
    if envelope.recipient_peer_id != recipient.public_identity().peer_id {
        return Err(CryptoError::DecryptionFailed);
    }

    // 1. Verify Ed25519 signature before decrypting
    expected_sender.verify_signature(&envelope.signing_digest(), &envelope.signature)?;

    // 2. Reconstruct ephemeral X25519 shared secret
    let eph_bytes = B64
        .decode(&envelope.ephemeral_pub_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let eph_arr: [u8; 32] = eph_bytes
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let eph_pub = X25519PublicKey::from(eph_arr);

    let shared = Zeroizing::new(recipient.dh_secret().diffie_hellman(&eph_pub).to_bytes());
    let aad = envelope.aad();
    let key = derive_message_key(&shared, &aad);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());

    let nonce_vec = B64
        .decode(&envelope.nonce)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let ciphertext = B64
        .decode(&envelope.ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let padded = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    unpad_plaintext(&padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_encrypt_decrypt_roundtrip_and_padding() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));

        let secret_msg = b"meet me on the private channel";
        let env = encrypt_message(&alice, &bob.public_identity(), secret_msg).expect("encrypt");

        // Ciphertext length should be padded (256 + 16-byte Poly1305 tag = 272 bytes)
        let raw_ct = B64.decode(&env.ciphertext).unwrap();
        assert_eq!(raw_ct.len(), PAD_BLOCK_SIZE + 16);

        let decrypted = decrypt_message(&bob, &alice.public_identity(), &env).expect("decrypt");
        assert_eq!(decrypted, secret_msg);

        // Tampering fails verification
        let mut tampered = env.clone();
        tampered.ciphertext.push('A');
        assert!(decrypt_message(&bob, &alice.public_identity(), &tampered).is_err());
    }
}
