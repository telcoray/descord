//! X3DH-style handshake and Signal-style Double Ratchet for 1:1 E2EE messaging.
//!
//! Provides:
//! - **Forward Secrecy**: compromising current state cannot decrypt past messages.
//! - **Post-Compromise Security**: a DH ratchet step heals session security after compromise.
//! - **Out-of-order delivery**: bounded skipped-message-key cache (`MAX_SKIP`).

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    e2ee::{pad_plaintext, unpad_plaintext},
    identity::{LocalIdentity, PeerIdentity},
    CryptoError, Result,
};

/// Large enough for a long run of messages queued while the peer was offline.
const MAX_SKIP: u32 = 1000;

/// Published prekey bundle enabling asynchronous X3DH session initiation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyBundle {
    pub identity: PeerIdentity,
    /// Signed X25519 prekey public key (base64).
    pub signed_prekey_pub: String,
    /// Ed25519 signature over `signed_prekey_pub` by `identity`.
    pub signed_prekey_sig: String,
}

/// Private side of a signed prekey (stored locally in encrypted vault).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SignedPrekeyPair {
    pub secret: [u8; 32],
    #[zeroize(skip)]
    pub public: [u8; 32],
    #[zeroize(skip)]
    pub signature: String,
}

impl SignedPrekeyPair {
    pub fn generate(identity: &LocalIdentity) -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret);
        let pub_bytes = *public.as_bytes();
        let signature = identity.sign(&pub_bytes);
        Self {
            secret: secret.to_bytes(),
            public: pub_bytes,
            signature,
        }
    }

    pub fn to_bundle(&self, identity: &LocalIdentity) -> PrekeyBundle {
        PrekeyBundle {
            identity: identity.public_identity(),
            signed_prekey_pub: B64.encode(self.public),
            signed_prekey_sig: self.signature.clone(),
        }
    }
}

impl PrekeyBundle {
    pub fn verify(&self) -> Result<X25519PublicKey> {
        self.identity.validate_peer_id()?;
        let spk_bytes = B64
            .decode(&self.signed_prekey_pub)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = spk_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("signed prekey must be 32 bytes".into()))?;
        self.identity
            .verify_signature(&arr, &self.signed_prekey_sig)?;
        Ok(X25519PublicKey::from(arr))
    }
}

/// Initial X3DH handshake header sent alongside the first ratcheted message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X3dhInitHeader {
    pub initiator_identity: PeerIdentity,
    /// Initiator's ephemeral X25519 public key (base64).
    pub ephemeral_pub: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetHeader {
    /// Sender's current DH ratchet public key (base64).
    pub dh_pub: String,
    /// Number of messages in previous sending chain.
    pub prev_chain_len: u32,
    /// Message number in current sending chain.
    pub msg_num: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    /// Random 12-byte AEAD nonce (base64).
    pub nonce: String,
    /// Padded ChaCha20-Poly1305 ciphertext (base64).
    pub ciphertext: String,
    /// X3DH init header, attached to every message until the peer has answered.
    pub x3dh_init: Option<X3dhInitHeader>,
}

/// Serializable Double Ratchet session state (stored inside `EncryptedStore`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetSession {
    pub peer_id: String,
    dh_self_secret: [u8; 32],
    dh_self_pub: [u8; 32],
    dh_remote_pub: Option<[u8; 32]>,
    root_key: [u8; 32],
    send_chain_key: Option<[u8; 32]>,
    recv_chain_key: Option<[u8; 32]>,
    send_msg_num: u32,
    recv_msg_num: u32,
    prev_send_chain_len: u32,
    /// Skipped message keys keyed by `"{dh_pub_b64}:{msg_num}"`.
    skipped_keys: HashMap<String, [u8; 32]>,
    /// Handshake to resend until a message from the peer proves it has the session.
    pending_x3dh: Option<X3dhInitHeader>,
    /// Initiator's ephemeral public key, shared by both sides. `None` in older vaults.
    #[serde(default)]
    pub(crate) session_id: Option<String>,
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h1 = blake3::Hasher::new_keyed(root_key);
    h1.update(b"descord-dr-v1-rk");
    h1.update(dh_out);
    let new_rk = *h1.finalize().as_bytes();

    let mut h2 = blake3::Hasher::new_keyed(root_key);
    h2.update(b"descord-dr-v1-ck");
    h2.update(dh_out);
    let new_ck = *h2.finalize().as_bytes();

    (new_rk, new_ck)
}

fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h_ck = blake3::Hasher::new_keyed(chain_key);
    h_ck.update(b"descord-dr-v1-next-ck");
    let next_ck = *h_ck.finalize().as_bytes();

    let mut h_mk = blake3::Hasher::new_keyed(chain_key);
    h_mk.update(b"descord-dr-v1-msg-key");
    let msg_key = *h_mk.finalize().as_bytes();

    (next_ck, msg_key)
}

fn x3dh_derive_root(dh1: &[u8; 32], dh2: &[u8; 32], dh3: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"descord-x3dh-v1-root");
    h.update(dh1);
    h.update(dh2);
    h.update(dh3);
    *h.finalize().as_bytes()
}

fn header_aad(header: &RatchetHeader) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"descord-dr-v1-aad");
    h.update(header.dh_pub.as_bytes());
    h.update(&header.prev_chain_len.to_be_bytes());
    h.update(&header.msg_num.to_be_bytes());
    h.finalize().as_bytes().to_vec()
}

fn aead_encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<(String, String)> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key.into());
    let padded = Zeroizing::new(pad_plaintext(plaintext));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: padded.as_ref(),
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok((B64.encode(nonce_bytes), B64.encode(ct)))
}

fn aead_decrypt(key: &[u8; 32], nonce_b64: &str, ct_b64: &str, aad: &[u8]) -> Result<Vec<u8>> {
    let nonce_vec = B64
        .decode(nonce_b64)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let ct = B64
        .decode(ct_b64)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let cipher = ChaCha20Poly1305::new(key.into());
    let padded = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_arr), Payload { msg: &ct, aad })
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    unpad_plaintext(&padded)
}

impl RatchetSession {
    /// Alice initiates an X3DH + Double Ratchet session using Bob's `PrekeyBundle`.
    pub fn initiate(alice: &LocalIdentity, bob_bundle: &PrekeyBundle) -> Result<Self> {
        let bob_spk = bob_bundle.verify()?;
        let bob_ik = bob_bundle.identity.dh_public_key_bytes()?;

        let eph = StaticSecret::random_from_rng(OsRng);
        let eph_pub = X25519PublicKey::from(&eph);

        let dh1 = alice.dh_secret().diffie_hellman(&bob_spk).to_bytes();
        let dh2 = eph.diffie_hellman(&bob_ik).to_bytes();
        let dh3 = eph.diffie_hellman(&bob_spk).to_bytes();
        let initial_rk = x3dh_derive_root(&dh1, &dh2, &dh3);

        // Initial sending DH ratchet step
        let ratchet_secret = StaticSecret::random_from_rng(OsRng);
        let ratchet_pub = X25519PublicKey::from(&ratchet_secret);
        let dh_out = ratchet_secret.diffie_hellman(&bob_spk).to_bytes();
        let (root_key, send_ck) = kdf_rk(&initial_rk, &dh_out);
        let ephemeral_pub = B64.encode(eph_pub.as_bytes());

        Ok(Self {
            peer_id: bob_bundle.identity.peer_id.clone(),
            dh_self_secret: ratchet_secret.to_bytes(),
            dh_self_pub: *ratchet_pub.as_bytes(),
            dh_remote_pub: Some(*bob_spk.as_bytes()),
            root_key,
            send_chain_key: Some(send_ck),
            recv_chain_key: None,
            send_msg_num: 0,
            recv_msg_num: 0,
            prev_send_chain_len: 0,
            skipped_keys: HashMap::new(),
            pending_x3dh: Some(X3dhInitHeader {
                initiator_identity: alice.public_identity(),
                ephemeral_pub: ephemeral_pub.clone(),
            }),
            session_id: Some(ephemeral_pub),
        })
    }

    /// Bob responds to Alice's `X3dhInitHeader` using his `SignedPrekeyPair`.
    pub fn respond(
        bob: &LocalIdentity,
        bob_spk: &SignedPrekeyPair,
        init: &X3dhInitHeader,
    ) -> Result<Self> {
        init.initiator_identity.validate_peer_id()?;
        let alice_ik = init.initiator_identity.dh_public_key_bytes()?;
        let eph_bytes = B64
            .decode(&init.ephemeral_pub)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let eph_arr: [u8; 32] = eph_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("ephemeral pubkey must be 32 bytes".into()))?;
        let alice_eph = X25519PublicKey::from(eph_arr);

        let spk_secret = StaticSecret::from(bob_spk.secret);
        let dh1 = spk_secret.diffie_hellman(&alice_ik).to_bytes();
        let dh2 = bob.dh_secret().diffie_hellman(&alice_eph).to_bytes();
        let dh3 = spk_secret.diffie_hellman(&alice_eph).to_bytes();
        let initial_rk = x3dh_derive_root(&dh1, &dh2, &dh3);

        Ok(Self {
            peer_id: init.initiator_identity.peer_id.clone(),
            dh_self_secret: bob_spk.secret,
            dh_self_pub: bob_spk.public,
            dh_remote_pub: None,
            root_key: initial_rk,
            send_chain_key: None,
            recv_chain_key: None,
            send_msg_num: 0,
            recv_msg_num: 0,
            prev_send_chain_len: 0,
            skipped_keys: HashMap::new(),
            pending_x3dh: None,
            session_id: Some(init.ephemeral_pub.clone()),
        })
    }

    /// True for a session we opened whose handshake is no longer being sent although
    /// the peer never answered. Older versions sent it only once, so it may be lost.
    pub(crate) fn is_orphaned(&self) -> bool {
        self.recv_chain_key.is_none() && self.pending_x3dh.is_none()
    }

    #[cfg(test)]
    pub(crate) fn forget_handshake(&mut self) {
        self.pending_x3dh = None;
    }

    /// Encrypt a plaintext message, advancing the sending symmetric ratchet.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        let send_ck = self
            .send_chain_key
            .ok_or_else(|| CryptoError::RatchetError("sending chain not initialized".into()))?;
        let (next_ck, msg_key) = kdf_ck(&send_ck);
        self.send_chain_key = Some(next_ck);

        let header = RatchetHeader {
            dh_pub: B64.encode(self.dh_self_pub),
            prev_chain_len: self.prev_send_chain_len,
            msg_num: self.send_msg_num,
        };
        self.send_msg_num += 1;

        let aad = header_aad(&header);
        let (nonce, ciphertext) = aead_encrypt(&msg_key, plaintext, &aad)?;

        Ok(RatchetMessage {
            header,
            nonce,
            ciphertext,
            x3dh_init: self.pending_x3dh.clone(),
        })
    }

    /// Decrypt an incoming ratcheted message, performing DH ratchet & skipped-key handling as needed.
    /// The session is left unchanged if decryption fails.
    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let mut next = self.clone();
        let plaintext = next.decrypt_in_place(msg)?;
        next.pending_x3dh = None;
        *self = next;
        Ok(plaintext)
    }

    fn decrypt_in_place(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let aad = header_aad(&msg.header);
        let skip_key = format!("{}:{}", msg.header.dh_pub, msg.header.msg_num);
        if let Some(mk) = self.skipped_keys.remove(&skip_key) {
            return aead_decrypt(&mk, &msg.nonce, &msg.ciphertext, &aad);
        }

        let remote_dh_vec = B64
            .decode(&msg.header.dh_pub)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let remote_dh_arr: [u8; 32] = remote_dh_vec
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?;

        if self.dh_remote_pub != Some(remote_dh_arr) {
            self.skip_message_keys(msg.header.prev_chain_len)?;
            self.dh_ratchet_step(remote_dh_arr);
        }

        self.skip_message_keys(msg.header.msg_num)?;

        let recv_ck = self
            .recv_chain_key
            .ok_or_else(|| CryptoError::RatchetError("receiving chain not initialized".into()))?;
        let (next_ck, msg_key) = kdf_ck(&recv_ck);
        self.recv_chain_key = Some(next_ck);
        self.recv_msg_num += 1;

        aead_decrypt(&msg_key, &msg.nonce, &msg.ciphertext, &aad)
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<()> {
        if self.recv_msg_num + MAX_SKIP < until {
            return Err(CryptoError::RatchetError("too many skipped messages".into()));
        }
        if let (Some(mut ck), Some(remote_pub)) = (self.recv_chain_key, self.dh_remote_pub) {
            let remote_b64 = B64.encode(remote_pub);
            while self.recv_msg_num < until {
                let (next_ck, mk) = kdf_ck(&ck);
                ck = next_ck;
                self.skipped_keys
                    .insert(format!("{remote_b64}:{}", self.recv_msg_num), mk);
                self.recv_msg_num += 1;
            }
            self.recv_chain_key = Some(ck);
        }
        Ok(())
    }

    fn dh_ratchet_step(&mut self, new_remote_pub: [u8; 32]) {
        self.prev_send_chain_len = self.send_msg_num;
        self.send_msg_num = 0;
        self.recv_msg_num = 0;
        self.dh_remote_pub = Some(new_remote_pub);

        let remote_pk = X25519PublicKey::from(new_remote_pub);
        let self_sk = StaticSecret::from(self.dh_self_secret);
        let dh_recv = self_sk.diffie_hellman(&remote_pk).to_bytes();
        let (rk1, recv_ck) = kdf_rk(&self.root_key, &dh_recv);
        self.root_key = rk1;
        self.recv_chain_key = Some(recv_ck);

        // Rotate own DH ratchet keypair for Post-Compromise Security
        let new_self_sk = StaticSecret::random_from_rng(OsRng);
        let new_self_pk = X25519PublicKey::from(&new_self_sk);
        let dh_send = new_self_sk.diffie_hellman(&remote_pk).to_bytes();
        let (rk2, send_ck) = kdf_rk(&self.root_key, &dh_send);

        self.dh_self_secret = new_self_sk.to_bytes();
        self.dh_self_pub = *new_self_pk.as_bytes();
        self.root_key = rk2;
        self.send_chain_key = Some(send_ck);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_ratchet_bidirectional_and_out_of_order() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));
        let bob_spk = SignedPrekeyPair::generate(&bob);
        let bob_bundle = bob_spk.to_bundle(&bob);

        let mut alice_sess = RatchetSession::initiate(&alice, &bob_bundle).expect("initiate");

        // Alice sends 3 messages; deliver #3 before #2 to test out-of-order skipped keys
        let m1 = alice_sess.encrypt(b"hello bob 1").expect("m1");
        let m2 = alice_sess.encrypt(b"hello bob 2").expect("m2");
        let m3 = alice_sess.encrypt(b"hello bob 3").expect("m3");

        let init_hdr = m1.x3dh_init.as_ref().expect("x3dh header on first msg");
        let mut bob_sess = RatchetSession::respond(&bob, &bob_spk, init_hdr).expect("respond");

        assert_eq!(bob_sess.decrypt(&m1).unwrap(), b"hello bob 1");
        assert_eq!(bob_sess.decrypt(&m3).unwrap(), b"hello bob 3");
        assert_eq!(bob_sess.decrypt(&m2).unwrap(), b"hello bob 2");

        // Bob replies (triggers DH ratchet rotation on Alice)
        let b1 = bob_sess.encrypt(b"hey alice, rotating DH!").expect("b1");
        assert_eq!(alice_sess.decrypt(&b1).unwrap(), b"hey alice, rotating DH!");

        // Alice replies again (second DH ratchet rotation)
        let a4 = alice_sess.encrypt(b"post-compromise security works").expect("a4");
        assert_eq!(
            bob_sess.decrypt(&a4).unwrap(),
            b"post-compromise security works"
        );
    }
}
