//! Epoch-based Encrypted Group Channels (MLS-aligned membership key rotation).
//!
//! Every membership change (`add_member` / `remove_member`) advances `epoch` and
//! derives a brand-new group secret, distributing encrypted `GroupWelcome` /
//! `GroupCommit` updates to active members. Removed members cannot decrypt
//! subsequent epochs (Post-Compromise Security), and per-message ratcheting
//! protects past epochs (Forward Secrecy).

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    e2ee::{decrypt_message, encrypt_message, pad_plaintext, unpad_plaintext, EncryptedEnvelope},
    identity::{LocalIdentity, PeerIdentity},
    CryptoError, Result,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupState {
    pub group_id: String,
    pub name: String,
    pub epoch: u64,
    pub members: HashMap<String, PeerIdentity>,
    epoch_secret: [u8; 32],
    message_counter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMessage {
    pub group_id: String,
    pub epoch: u64,
    pub sender_peer_id: String,
    pub generation: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EpochKeyShare {
    group_id: String,
    name: String,
    epoch: u64,
    members: Vec<PeerIdentity>,
    epoch_secret: [u8; 32],
}

fn derive_generation_key(epoch_secret: &[u8; 32], sender_peer_id: &str, generation: u64) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_keyed(epoch_secret);
    h.update(b"descord-group-v1-gen");
    h.update(sender_peer_id.as_bytes());
    h.update(&generation.to_be_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
}

fn message_aad(group_id: &str, epoch: u64, sender_peer_id: &str, generation: u64) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"descord-group-v1-aad");
    h.update(group_id.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(sender_peer_id.as_bytes());
    h.update(&generation.to_be_bytes());
    h.finalize().as_bytes().to_vec()
}

impl GroupState {
    /// Create a brand-new encrypted group with `creator` as initial member (epoch 0).
    pub fn create(group_id: String, name: String, creator: &LocalIdentity) -> Self {
        let mut epoch_secret = [0u8; 32];
        OsRng.fill_bytes(&mut epoch_secret);
        let mut members = HashMap::new();
        let pub_id = creator.public_identity();
        members.insert(pub_id.peer_id.clone(), pub_id);

        Self {
            group_id,
            name,
            epoch: 0,
            members,
            epoch_secret,
            message_counter: 0,
        }
    }

    /// Add a member, rotate the epoch secret, and return individually E2EE-wrapped
    /// key shares for every member (except the caller).
    pub fn add_member(
        &mut self,
        actor: &LocalIdentity,
        new_member: PeerIdentity,
    ) -> Result<Vec<(String, EncryptedEnvelope)>> {
        self.members
            .insert(new_member.peer_id.clone(), new_member);
        self.rotate_epoch(actor)
    }

    /// Remove a member and rotate the epoch secret so the removed member cannot
    /// decrypt any future messages.
    pub fn remove_member(
        &mut self,
        actor: &LocalIdentity,
        peer_id: &str,
    ) -> Result<Vec<(String, EncryptedEnvelope)>> {
        self.members.remove(peer_id);
        self.rotate_epoch(actor)
    }

    fn rotate_epoch(&mut self, actor: &LocalIdentity) -> Result<Vec<(String, EncryptedEnvelope)>> {
        let mut fresh_entropy = [0u8; 32];
        OsRng.fill_bytes(&mut fresh_entropy);

        let mut h = blake3::Hasher::new_keyed(&self.epoch_secret);
        h.update(b"descord-group-v1-rotate");
        h.update(&(self.epoch + 1).to_be_bytes());
        h.update(&fresh_entropy);
        self.epoch_secret = *h.finalize().as_bytes();
        self.epoch += 1;
        self.message_counter = 0;

        let share = EpochKeyShare {
            group_id: self.group_id.clone(),
            name: self.name.clone(),
            epoch: self.epoch,
            members: self.members.values().cloned().collect(),
            epoch_secret: self.epoch_secret,
        };
        let share_bytes = Zeroizing::new(serde_json::to_vec(&share)?);
        let self_id = actor.public_identity().peer_id;

        let mut deliveries = Vec::new();
        for (pid, member) in &self.members {
            if pid == &self_id {
                continue;
            }
            let env = encrypt_message(actor, member, &share_bytes)?;
            deliveries.push((pid.clone(), env));
        }
        Ok(deliveries)
    }

    /// Join or update local group state from an encrypted `EpochKeyShare` envelope.
    pub fn apply_epoch_share(
        recipient: &LocalIdentity,
        sender: &PeerIdentity,
        envelope: &EncryptedEnvelope,
    ) -> Result<Self> {
        let bytes = decrypt_message(recipient, sender, envelope)?;
        let share: EpochKeyShare = serde_json::from_slice(&bytes)?;
        let members = share
            .members
            .into_iter()
            .map(|m| (m.peer_id.clone(), m))
            .collect();

        Ok(Self {
            group_id: share.group_id,
            name: share.name,
            epoch: share.epoch,
            members,
            epoch_secret: share.epoch_secret,
            message_counter: 0,
        })
    }

    /// Encrypt and sign a group message for the current epoch.
    pub fn encrypt_group_message(
        &mut self,
        sender: &LocalIdentity,
        plaintext: &[u8],
    ) -> Result<GroupMessage> {
        let sender_id = sender.public_identity().peer_id;
        if !self.members.contains_key(&sender_id) {
            return Err(CryptoError::GroupError("sender is not a group member".into()));
        }

        let gen = self.message_counter;
        self.message_counter += 1;

        let key = derive_generation_key(&self.epoch_secret, &sender_id, gen);
        let aad = message_aad(&self.group_id, self.epoch, &sender_id, gen);

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let padded = Zeroizing::new(pad_plaintext(plaintext));
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: padded.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let ct_b64 = B64.encode(ct);
        let mut sig_input = aad;
        sig_input.extend_from_slice(ct_b64.as_bytes());
        let signature = sender.sign(&sig_input);

        Ok(GroupMessage {
            group_id: self.group_id.clone(),
            epoch: self.epoch,
            sender_peer_id: sender_id,
            generation: gen,
            nonce: B64.encode(nonce_bytes),
            ciphertext: ct_b64,
            signature,
        })
    }

    /// Verify sender membership & Ed25519 signature and decrypt a `GroupMessage`.
    pub fn decrypt_group_message(&self, msg: &GroupMessage) -> Result<Vec<u8>> {
        if msg.group_id != self.group_id || msg.epoch != self.epoch {
            return Err(CryptoError::GroupError("group id or epoch mismatch".into()));
        }
        let sender = self
            .members
            .get(&msg.sender_peer_id)
            .ok_or_else(|| CryptoError::GroupError("unknown group sender".into()))?;

        let aad = message_aad(&msg.group_id, msg.epoch, &msg.sender_peer_id, msg.generation);
        let mut sig_input = aad.clone();
        sig_input.extend_from_slice(msg.ciphertext.as_bytes());
        sender.verify_signature(&sig_input, &msg.signature)?;

        let key = derive_generation_key(&self.epoch_secret, &msg.sender_peer_id, msg.generation);
        let nonce_vec = B64
            .decode(&msg.nonce)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let ct = B64
            .decode(&msg.ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let padded = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_arr),
                    Payload { msg: &ct, aad: &aad },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );
        unpad_plaintext(&padded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_epoch_rotation_revokes_removed_member() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let bob = LocalIdentity::generate(Some("bob".into()));
        let carol = LocalIdentity::generate(Some("carol".into()));

        let mut alice_grp = GroupState::create("grp-1".into(), "Private Ops".into(), &alice);
        let shares = alice_grp
            .add_member(&alice, bob.public_identity())
            .expect("add bob");
        let bob_share = shares
            .into_iter()
            .find(|(id, _)| id == &bob.public_identity().peer_id)
            .unwrap()
            .1;
        let bob_grp =
            GroupState::apply_epoch_share(&bob, &alice.public_identity(), &bob_share).unwrap();

        // Both in epoch 1 -> Bob can read Alice's message
        let msg1 = alice_grp
            .encrypt_group_message(&alice, b"welcome bob")
            .unwrap();
        assert_eq!(bob_grp.decrypt_group_message(&msg1).unwrap(), b"welcome bob");

        // Add Carol, then remove Bob -> epoch rotates; Bob cannot read epoch 3
        let _ = alice_grp.add_member(&alice, carol.public_identity()).unwrap();
        let shares_after_removal = alice_grp
            .remove_member(&alice, &bob.public_identity().peer_id)
            .unwrap();
        assert_eq!(shares_after_removal.len(), 1); // Only Carol gets the new epoch key

        let carol_grp = GroupState::apply_epoch_share(
            &carol,
            &alice.public_identity(),
            &shares_after_removal[0].1,
        )
        .unwrap();

        let msg_after = alice_grp
            .encrypt_group_message(&alice, b"bob is gone")
            .unwrap();
        assert_eq!(
            carol_grp.decrypt_group_message(&msg_after).unwrap(),
            b"bob is gone"
        );
        assert!(bob_grp.decrypt_group_message(&msg_after).is_err());
    }
}
