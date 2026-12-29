//! Sealed Sender envelopes (Signal-style metadata protection).
//!
//! The outer envelope exposes ONLY `recipient_peer_id` and an ephemeral X25519
//! public key. The sender's identity, Ed25519 signature, and inner payload are
//! encrypted inside the padded ciphertext so blind relays cannot correlate
//! sender and recipient.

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
    ratchet::RatchetMessage,
    CryptoError, Result,
};

/// Fixed 512-byte outer padding block to resist traffic-size analysis.
pub const SEALED_BLOCK_SIZE: usize = 512;

fn pad_sealed(input: &[u8]) -> Vec<u8> {
    let header_len = 4 + input.len();
    let padded_len = header_len.div_ceil(SEALED_BLOCK_SIZE) * SEALED_BLOCK_SIZE;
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

fn unpad_sealed(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 || !padded.len().is_multiple_of(SEALED_BLOCK_SIZE) {
        return Err(CryptoError::InvalidPadding);
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + len > padded.len() {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(padded[4..4 + len].to_vec())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SealedPayload {
    Ratchet(RatchetMessage),
    PlainBytes(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InnerSealedContent {
    sender: PeerIdentity,
    payload: SealedPayload,
    /// Ed25519 signature by `sender` over canonical payload bytes.
    signature: String,
}

/// Wire-level Sealed Sender envelope: zero sender metadata visible outside!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u8,
    pub recipient_peer_id: String,
    pub ephemeral_pub_key: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone)]
pub struct UnsealedMessage {
    pub sender: PeerIdentity,
    pub payload: SealedPayload,
}

fn derive_sealed_key(shared: &[u8; 32], recipient_peer_id: &str, eph_b64: &str) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_keyed(shared);
    h.update(b"descord-sealed-v1-key");
    h.update(recipient_peer_id.as_bytes());
    h.update(eph_b64.as_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
}

/// Seal a payload from `sender` to `recipient`, hiding `sender` from relays.
pub fn seal_message(
    sender: &LocalIdentity,
    recipient: &PeerIdentity,
    payload: SealedPayload,
) -> Result<SealedEnvelope> {
    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = sender.sign(&payload_bytes);
    let inner = InnerSealedContent {
        sender: sender.public_identity(),
        payload,
        signature,
    };
    let inner_bytes = Zeroizing::new(serde_json::to_vec(&inner)?);
    let padded = Zeroizing::new(pad_sealed(&inner_bytes));

    let recipient_dh = recipient.dh_public_key_bytes()?;
    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let eph_b64 = B64.encode(eph_pub.as_bytes());
    let shared = Zeroizing::new(eph_secret.diffie_hellman(&recipient_dh).to_bytes());

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_sealed_key(&shared, &recipient.peer_id, &eph_b64);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: padded.as_ref(),
                aad: recipient.peer_id.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(SealedEnvelope {
        version: 1,
        recipient_peer_id: recipient.peer_id.clone(),
        ephemeral_pub_key: eph_b64,
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ct),
    })
}

/// Unseal an incoming `SealedEnvelope` and verify the sender's inner Ed25519 signature.
pub fn unseal_message(
    recipient: &LocalIdentity,
    envelope: &SealedEnvelope,
) -> Result<UnsealedMessage> {
    if envelope.recipient_peer_id != recipient.public_identity().peer_id {
        return Err(CryptoError::DecryptionFailed);
    }

    let eph_bytes = B64
        .decode(&envelope.ephemeral_pub_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let eph_arr: [u8; 32] = eph_bytes
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let eph_pub = X25519PublicKey::from(eph_arr);

    let shared = Zeroizing::new(recipient.dh_secret().diffie_hellman(&eph_pub).to_bytes());
    let key = derive_sealed_key(
        &shared,
        &envelope.recipient_peer_id,
        &envelope.ephemeral_pub_key,
    );

    let nonce_vec = B64
        .decode(&envelope.nonce)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let ct = B64
        .decode(&envelope.ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ct,
                    aad: envelope.recipient_peer_id.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let inner_bytes = unpad_sealed(&padded)?;
    let inner: InnerSealedContent = serde_json::from_slice(&inner_bytes)?;
    inner.sender.validate_peer_id()?;
    let payload_bytes = serde_json::to_vec(&inner.payload)?;
    inner
        .sender
        .verify_signature(&payload_bytes, &inner.signature)?;

    Ok(UnsealedMessage {
        sender: inner.sender,
        payload: inner.payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_sender_hides_sender_from_wire() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));

        let sealed = seal_message(
            &alice,
            &bob.public_identity(),
            SealedPayload::PlainBytes("top secret".into()),
        )
        .expect("seal");

        let wire_json = serde_json::to_string(&sealed).unwrap();
        assert!(!wire_json.contains(&alice.public_identity().peer_id));
        assert!(!wire_json.contains("alice"));

        let unsealed = unseal_message(&bob, &sealed).expect("unseal");
        assert_eq!(unsealed.sender.peer_id, alice.public_identity().peer_id);
        match unsealed.payload {
            SealedPayload::PlainBytes(s) => assert_eq!(s, "top secret"),
            _ => panic!("unexpected payload"),
        }
    }

    #[test]
    fn sealed_sender_rejects_spoofed_peer_id() {
        let attacker = LocalIdentity::generate(Some("mallory".into()));
        let victim_friend = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));

        // Mallory crafts a SealedEnvelope using her own keys to sign, but sets sender.peer_id to Alice's.
        let payload = SealedPayload::PlainBytes("impersonated!".into());
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let signature = attacker.sign(&payload_bytes);
        let mut fake_sender = attacker.public_identity();
        fake_sender.peer_id = victim_friend.public_identity().peer_id;

        let inner = InnerSealedContent {
            sender: fake_sender,
            payload,
            signature,
        };
        let inner_bytes = serde_json::to_vec(&inner).unwrap();
        let padded = pad_sealed(&inner_bytes);

        let bob_pub = bob.public_identity();
        let bob_dh = bob_pub.dh_public_key_bytes().unwrap();
        let eph_secret = EphemeralSecret::random_from_rng(OsRng);
        let eph_pub = X25519PublicKey::from(&eph_secret);
        let eph_b64 = B64.encode(eph_pub.as_bytes());
        let shared = eph_secret.diffie_hellman(&bob_dh).to_bytes();
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let key = derive_sealed_key(&shared, &bob_pub.peer_id, &eph_b64);
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &padded,
                    aad: bob_pub.peer_id.as_bytes(),
                },
            )
            .unwrap();

        let forged = SealedEnvelope {
            version: 1,
            recipient_peer_id: bob_pub.peer_id,
            ephemeral_pub_key: eph_b64,
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ct),
        };

        assert!(unseal_message(&bob, &forged).is_err());
    }
}
