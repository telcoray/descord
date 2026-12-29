//! Encrypted local-first storage for Descord.
//!
//! All private keys, contact lists (social graph), Double Ratchet sessions,
//! encrypted group states, privacy settings, and message history live
//! exclusively on the user's device, encrypted at rest with Argon2id + ChaCha20-Poly1305.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use descord_crypto::{
    group::GroupState,
    identity::{IdentitySecretBundle, LocalIdentity, PeerIdentity},
    ratchet::{PrekeyBundle, RatchetMessage, RatchetSession, SignedPrekeyPair},
    session::PeerSessions,
    vault::{open_vault_with_key, seal_vault_with_key, EncryptedVaultBlob, VaultKey},
    CryptoError,
};
use descord_web3::{
    shielded::ShieldedPoolLedger, stealth::StealthKeyBundle, Web3PrivacyConfig,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("vault already exists at {0}")]
    AlreadyExists(String),
    #[error("vault not found at {0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredContact {
    pub identity: PeerIdentity,
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prekey_bundle: Option<PrekeyBundle>,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MessageDeliveryStatus {
    Queued,
    #[default]
    Sent,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: Uuid,
    pub peer_id: String,
    pub sender_peer_id: String,
    pub content: String,
    pub timestamp: DateTime<Utc>,
    pub outgoing: bool,
    #[serde(default)]
    pub delivery_status: MessageDeliveryStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredGroupMessage {
    pub id: Uuid,
    pub group_id: String,
    pub epoch: u64,
    pub sender_peer_id: String,
    pub content: String,
    pub timestamp: DateTime<Utc>,
    pub outgoing: bool,
}

/// Encrypted outbound packet queued when a recipient peer is temporarily offline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOutboundMessage {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<Uuid>,
    pub peer_id: String,
    pub endpoint: String,
    pub sealed_envelope_json: String,
    pub created_at: DateTime<Utc>,
    pub attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredPrivacySettings {
    pub tor_enabled: bool,
    pub tor_socks5_addr: String,
    pub jitter_min_ms: u64,
    pub jitter_max_ms: u64,
    pub cover_traffic_interval_secs: Option<u64>,
    pub send_typing_indicators: bool,
    pub send_read_receipts: bool,
    pub broadcast_online_presence: bool,
}

impl Default for StoredPrivacySettings {
    fn default() -> Self {
        Self {
            tor_enabled: true,
            tor_socks5_addr: "127.0.0.1:9050".into(),
            jitter_min_ms: 50,
            jitter_max_ms: 350,
            cover_traffic_interval_secs: Some(30),
            send_typing_indicators: false,
            send_read_receipts: false,
            broadcast_online_presence: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct VaultState {
    identity: IdentitySecretBundle,
    #[serde(default)]
    signed_prekey: Option<SignedPrekeyPair>,
    contacts: HashMap<String, StoredContact>,
    messages: HashMap<String, Vec<StoredMessage>>,
    /// Single-session format of older vaults; read once and migrated to `peer_sessions`.
    #[serde(default, rename = "ratchet_sessions", skip_serializing)]
    legacy_sessions: HashMap<String, RatchetSession>,
    #[serde(default)]
    peer_sessions: HashMap<String, PeerSessions>,
    #[serde(default)]
    groups: HashMap<String, GroupState>,
    #[serde(default)]
    group_messages: HashMap<String, Vec<StoredGroupMessage>>,
    #[serde(default)]
    privacy_settings: StoredPrivacySettings,
    #[serde(default)]
    stealth_keys: Option<StealthKeyBundle>,
    #[serde(default)]
    web3_config: Web3PrivacyConfig,
    #[serde(default)]
    shielded_ledger: ShieldedPoolLedger,
    #[serde(default)]
    pending_outbound: Vec<PendingOutboundMessage>,
}

/// Handle to an unlocked, encrypted local vault file.
pub struct EncryptedStore {
    path: PathBuf,
    vault_key: VaultKey,
    identity: LocalIdentity,
    signed_prekey: SignedPrekeyPair,
    contacts: HashMap<String, StoredContact>,
    messages: HashMap<String, Vec<StoredMessage>>,
    peer_sessions: HashMap<String, PeerSessions>,
    groups: HashMap<String, GroupState>,
    group_messages: HashMap<String, Vec<StoredGroupMessage>>,
    privacy_settings: StoredPrivacySettings,
    stealth_keys: StealthKeyBundle,
    web3_config: Web3PrivacyConfig,
    shielded_ledger: ShieldedPoolLedger,
    pending_outbound: Vec<PendingOutboundMessage>,
}

impl EncryptedStore {
    /// Create a new encrypted vault with a fresh random identity.
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: impl Into<String>,
        display_name: Option<String>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(StorageError::AlreadyExists(path.display().to_string()));
        }

        let passphrase = passphrase.into();
        let vault_key = VaultKey::derive_new(&passphrase)?;
        let identity = LocalIdentity::generate(display_name);
        let signed_prekey = SignedPrekeyPair::generate(&identity);
        let store = Self {
            path,
            vault_key,
            identity,
            signed_prekey,
            contacts: HashMap::new(),
            messages: HashMap::new(),
            peer_sessions: HashMap::new(),
            groups: HashMap::new(),
            group_messages: HashMap::new(),
            privacy_settings: StoredPrivacySettings::default(),
            stealth_keys: StealthKeyBundle::generate(),
            web3_config: Web3PrivacyConfig::default(),
            shielded_ledger: ShieldedPoolLedger::default(),
            pending_outbound: Vec::new(),
        };
        store.flush()?;
        Ok(store)
    }

    /// Unlock an existing encrypted vault from disk.
    pub fn open(path: impl AsRef<Path>, passphrase: impl Into<String>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StorageError::NotFound(path.display().to_string()));
        }

        let passphrase = passphrase.into();
        let raw = fs::read_to_string(&path)?;
        let blob: EncryptedVaultBlob = serde_json::from_str(&raw)?;
        let vault_key = VaultKey::derive_from_blob(&passphrase, &blob)?;
        let state: VaultState = open_vault_with_key(&vault_key, &blob)?;
        let identity = LocalIdentity::from_bundle(state.identity);
        let new_prekey = state.signed_prekey.is_none();
        let signed_prekey = state
            .signed_prekey
            .unwrap_or_else(|| SignedPrekeyPair::generate(&identity));
        let mut peer_sessions = state.peer_sessions;
        for (peer_id, session) in state.legacy_sessions {
            peer_sessions
                .entry(peer_id)
                .or_insert_with(|| session.into());
        }

        let store = Self {
            path,
            vault_key,
            identity,
            signed_prekey,
            contacts: state.contacts,
            messages: state.messages,
            peer_sessions,
            groups: state.groups,
            group_messages: state.group_messages,
            privacy_settings: state.privacy_settings,
            stealth_keys: state
                .stealth_keys
                .unwrap_or_else(StealthKeyBundle::generate),
            web3_config: state.web3_config,
            shielded_ledger: state.shielded_ledger,
            pending_outbound: state.pending_outbound,
        };
        if new_prekey {
            // Persist before it can be shared in a ticket: losing it would make
            // messages from contacts who use that ticket undecryptable.
            store.flush()?;
        }
        Ok(store)
    }

    /// Encrypt and atomically write the vault state to disk.
    pub fn flush(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let state = VaultState {
            identity: self.identity.to_bundle(),
            signed_prekey: Some(self.signed_prekey.clone()),
            contacts: self.contacts.clone(),
            messages: self.messages.clone(),
            legacy_sessions: HashMap::new(),
            peer_sessions: self.peer_sessions.clone(),
            groups: self.groups.clone(),
            group_messages: self.group_messages.clone(),
            privacy_settings: self.privacy_settings.clone(),
            stealth_keys: Some(self.stealth_keys.clone()),
            web3_config: self.web3_config.clone(),
            shielded_ledger: self.shielded_ledger.clone(),
            pending_outbound: self.pending_outbound.clone(),
        };

        let blob = seal_vault_with_key(&self.vault_key, &state)?;
        let serialized = serde_json::to_string_pretty(&blob)?;

        let tmp_path = self.path.with_extension("vault.tmp");
        fs::write(&tmp_path, serialized)?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    pub fn identity(&self) -> &LocalIdentity {
        &self.identity
    }

    pub fn signed_prekey(&self) -> &SignedPrekeyPair {
        &self.signed_prekey
    }

    pub fn signed_prekey_bundle(&self) -> PrekeyBundle {
        self.signed_prekey.to_bundle(&self.identity)
    }

    pub fn public_identity(&self) -> PeerIdentity {
        self.identity.public_identity()
    }

    pub fn set_display_name(&mut self, name: Option<String>) -> Result<PeerIdentity> {
        self.identity.set_display_name(name);
        self.flush()?;
        Ok(self.identity.public_identity())
    }

    pub fn upsert_contact(
        &mut self,
        identity: PeerIdentity,
        endpoint: Option<String>,
        prekey_bundle: Option<PrekeyBundle>,
    ) -> Result<StoredContact> {
        identity.validate_peer_id()?;
        if let Some(existing) = self.contacts.get(&identity.peer_id) {
            if existing.identity.signing_public_key != identity.signing_public_key
                || existing.identity.dh_public_key != identity.dh_public_key
            {
                return Err(StorageError::Crypto(CryptoError::InvalidSignature));
            }
        }
        let contact = StoredContact {
            identity: identity.clone(),
            endpoint,
            prekey_bundle,
            added_at: Utc::now(),
        };
        self.contacts.insert(identity.peer_id, contact.clone());
        self.flush()?;
        Ok(contact)
    }

    pub fn get_contact(&self, peer_id: &str) -> Option<&StoredContact> {
        self.contacts.get(peer_id)
    }

    pub fn list_contacts(&self) -> Vec<StoredContact> {
        let mut list: Vec<_> = self.contacts.values().cloned().collect();
        list.sort_by_key(|a| a.added_at);
        list
    }

    pub fn append_message(
        &mut self,
        peer_id: &str,
        sender_peer_id: String,
        content: String,
        outgoing: bool,
    ) -> Result<StoredMessage> {
        self.append_message_with_status(
            peer_id,
            sender_peer_id,
            content,
            outgoing,
            MessageDeliveryStatus::Sent,
        )
    }

    pub fn append_message_with_status(
        &mut self,
        peer_id: &str,
        sender_peer_id: String,
        content: String,
        outgoing: bool,
        delivery_status: MessageDeliveryStatus,
    ) -> Result<StoredMessage> {
        let msg = StoredMessage {
            id: Uuid::new_v4(),
            peer_id: peer_id.to_string(),
            sender_peer_id,
            content,
            timestamp: Utc::now(),
            outgoing,
            delivery_status,
        };
        self.messages
            .entry(peer_id.to_string())
            .or_default()
            .push(msg.clone());
        self.flush()?;
        Ok(msg)
    }

    pub fn update_message_status(
        &mut self,
        peer_id: &str,
        message_id: Uuid,
        status: MessageDeliveryStatus,
    ) -> Result<Option<StoredMessage>> {
        let mut updated = None;
        if let Some(list) = self.messages.get_mut(peer_id) {
            if let Some(msg) = list.iter_mut().find(|m| m.id == message_id) {
                if msg.delivery_status != status {
                    msg.delivery_status = status;
                    updated = Some(msg.clone());
                }
            }
        }
        if updated.is_some() {
            self.flush()?;
        }
        Ok(updated)
    }

    pub fn get_messages(&self, peer_id: &str) -> Vec<StoredMessage> {
        self.messages.get(peer_id).cloned().unwrap_or_default()
    }

    // ── Phase 2: Double Ratchet sessions, Encrypted Groups & Privacy Settings ──

    /// Encrypt for a contact and persist the advanced session.
    ///
    /// Returns `None` when there is no session and the contact has no prekey bundle.
    pub fn ratchet_encrypt(
        &mut self,
        peer_id: &str,
        plaintext: &[u8],
    ) -> Result<Option<RatchetMessage>> {
        let bundle = self
            .contacts
            .get(peer_id)
            .and_then(|c| c.prekey_bundle.as_ref());
        let mut sessions = self.peer_sessions.get(peer_id).cloned().unwrap_or_default();
        let Some(msg) = sessions.encrypt(&self.identity, bundle, plaintext)? else {
            return Ok(None);
        };
        self.peer_sessions.insert(peer_id.to_string(), sessions);
        self.flush()?;
        Ok(Some(msg))
    }

    /// Decrypt a message from an authenticated `sender` and persist the advanced session.
    pub fn ratchet_decrypt(
        &mut self,
        sender: &PeerIdentity,
        msg: &RatchetMessage,
    ) -> Result<Vec<u8>> {
        let mut sessions = self
            .peer_sessions
            .get(&sender.peer_id)
            .cloned()
            .unwrap_or_default();
        let plaintext = sessions.decrypt(&self.identity, &self.signed_prekey, sender, msg)?;
        self.peer_sessions.insert(sender.peer_id.clone(), sessions);
        self.flush()?;
        Ok(plaintext)
    }

    pub fn upsert_group(&mut self, group: GroupState) -> Result<()> {
        self.groups.insert(group.group_id.clone(), group);
        self.flush()
    }

    pub fn get_group(&self, group_id: &str) -> Option<&GroupState> {
        self.groups.get(group_id)
    }

    pub fn get_group_mut(&mut self, group_id: &str) -> Option<&mut GroupState> {
        self.groups.get_mut(group_id)
    }

    pub fn list_groups(&self) -> Vec<GroupState> {
        self.groups.values().cloned().collect()
    }

    pub fn append_group_message(
        &mut self,
        group_id: &str,
        epoch: u64,
        sender_peer_id: String,
        content: String,
        outgoing: bool,
    ) -> Result<StoredGroupMessage> {
        let msg = StoredGroupMessage {
            id: Uuid::new_v4(),
            group_id: group_id.to_string(),
            epoch,
            sender_peer_id,
            content,
            timestamp: Utc::now(),
            outgoing,
        };
        self.group_messages
            .entry(group_id.to_string())
            .or_default()
            .push(msg.clone());
        self.flush()?;
        Ok(msg)
    }

    pub fn get_group_messages(&self, group_id: &str) -> Vec<StoredGroupMessage> {
        self.group_messages
            .get(group_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn privacy_settings(&self) -> &StoredPrivacySettings {
        &self.privacy_settings
    }

    pub fn update_privacy_settings(
        &mut self,
        settings: StoredPrivacySettings,
    ) -> Result<StoredPrivacySettings> {
        self.privacy_settings = settings.clone();
        self.flush()?;
        Ok(settings)
    }

    // ── Phase 3: ERC-5564 Stealth Wallet & Web3 Privacy Config ──

    pub fn stealth_keys(&self) -> &StealthKeyBundle {
        &self.stealth_keys
    }

    pub fn web3_config(&self) -> &Web3PrivacyConfig {
        &self.web3_config
    }

    pub fn update_web3_config(
        &mut self,
        config: Web3PrivacyConfig,
    ) -> Result<Web3PrivacyConfig> {
        self.web3_config = config.clone();
        self.flush()?;
        Ok(config)
    }

    // ── Phase 4: Shielded Pool & Private DeFi Ledger ──

    pub fn shielded_ledger(&self) -> &ShieldedPoolLedger {
        &self.shielded_ledger
    }

    pub fn shielded_ledger_mut(&mut self) -> &mut ShieldedPoolLedger {
        &mut self.shielded_ledger
    }

    // ── Offline Outbound Delivery Queue ──

    pub fn enqueue_outbound(
        &mut self,
        message_id: Option<Uuid>,
        peer_id: String,
        endpoint: String,
        sealed_envelope_json: String,
    ) -> Result<PendingOutboundMessage> {
        let item = PendingOutboundMessage {
            id: Uuid::new_v4(),
            message_id,
            peer_id,
            endpoint,
            sealed_envelope_json,
            created_at: Utc::now(),
            attempts: 1,
        };
        self.pending_outbound.push(item.clone());
        self.flush()?;
        Ok(item)
    }

    pub fn list_pending_outbound(&self) -> Vec<PendingOutboundMessage> {
        self.pending_outbound.clone()
    }

    pub fn remove_pending_outbound(&mut self, id: Uuid) -> Result<()> {
        let before = self.pending_outbound.len();
        self.pending_outbound.retain(|m| m.id != id);
        if self.pending_outbound.len() != before {
            self.flush()?;
        }
        Ok(())
    }

    /// Record a failed delivery and return the updated attempt count.
    /// The message stays queued until it is delivered.
    pub fn bump_pending_outbound_attempt(&mut self, id: Uuid) -> Result<u32> {
        let mut attempts = 0;
        if let Some(item) = self.pending_outbound.iter_mut().find(|m| m.id == id) {
            item.attempts = item.attempts.saturating_add(1);
            attempts = item.attempts;
            self.flush()?;
        }
        Ok(attempts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use descord_crypto::identity::LocalIdentity;

    #[test]
    fn encrypted_store_create_reopen_and_messages() {
        let dir = std::env::temp_dir().join(format!("descord_test_{}", Uuid::new_v4()));
        let vault_path = dir.join("identity.vault");

        let bob = LocalIdentity::generate(Some("bob".into()));
        let bob_pub = bob.public_identity();

        {
            let mut store =
                EncryptedStore::create(&vault_path, "super-secret", Some("alice".into()))
                    .expect("create vault");
            store
                .upsert_contact(bob_pub.clone(), Some("127.0.0.1:9001".into()), None)
                .expect("add contact");

            // Regression test: attempting to overwrite Bob's contact with spoofed keys must fail.
            let mallory = LocalIdentity::generate(Some("mallory".into()));
            let mut spoofed_bob = mallory.public_identity();
            spoofed_bob.peer_id = bob_pub.peer_id.clone();
            assert!(store
                .upsert_contact(spoofed_bob, Some("127.0.0.1:9999".into()), None)
                .is_err());

            let self_id = store.public_identity().peer_id;
            store
                .append_message(&bob_pub.peer_id, self_id, "hello privately".into(), true)
                .expect("append msg");
            let grp = GroupState::create("g1".into(), "Secret Room".into(), store.identity());
            store.upsert_group(grp).expect("save group");
        }

        // Reopen with correct passphrase
        let reopened = EncryptedStore::open(&vault_path, "super-secret").expect("reopen");
        assert_eq!(reopened.list_contacts().len(), 1);
        assert_eq!(reopened.list_groups().len(), 1);
        assert!(reopened.privacy_settings().tor_enabled);
        assert!(!reopened.privacy_settings().send_typing_indicators);
        let msgs = reopened.get_messages(&bob_pub.peer_id);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, "hello privately");

        // Wrong passphrase must fail
        assert!(EncryptedStore::open(&vault_path, "wrong").is_err());

        let _ = fs::remove_dir_all(dir);
    }

    fn new_store(dir: &Path, name: &str) -> EncryptedStore {
        EncryptedStore::create(dir.join(name), "pw", Some(name.into())).expect("create")
    }

    fn add_contact(store: &mut EncryptedStore, other: &EncryptedStore) {
        store
            .upsert_contact(
                other.public_identity(),
                Some("127.0.0.1:9001".into()),
                Some(other.signed_prekey_bundle()),
            )
            .expect("add contact");
    }

    fn assert_delivers(from: &mut EncryptedStore, to: &mut EncryptedStore, text: &str) {
        let msg = from
            .ratchet_encrypt(&to.public_identity().peer_id, text.as_bytes())
            .unwrap()
            .unwrap();
        let plaintext = to.ratchet_decrypt(&from.public_identity(), &msg).unwrap();
        assert_eq!(plaintext, text.as_bytes());
    }

    #[test]
    fn crossed_sessions_and_queue_survive_reopen() {
        let dir = std::env::temp_dir().join(format!("descord_test_{}", Uuid::new_v4()));
        let mut alice = new_store(&dir, "alice");
        let mut bob = new_store(&dir, "bob");
        add_contact(&mut alice, &bob);
        add_contact(&mut bob, &alice);
        let (alice_id, bob_id) = (alice.public_identity(), bob.public_identity());

        let a1 = alice.ratchet_encrypt(&bob_id.peer_id, b"a1").unwrap().unwrap();
        let b1 = bob.ratchet_encrypt(&alice_id.peer_id, b"b1").unwrap().unwrap();
        let saved_msg = alice
            .append_message_with_status(
                &bob_id.peer_id,
                alice_id.peer_id.clone(),
                "a1".into(),
                true,
                MessageDeliveryStatus::Queued,
            )
            .unwrap();
        let queued = alice
            .enqueue_outbound(
                Some(saved_msg.id),
                bob_id.peer_id.clone(),
                "127.0.0.1:9001".into(),
                "{}".into(),
            )
            .unwrap();
        for _ in 0..100 {
            alice.bump_pending_outbound_attempt(queued.id).unwrap();
        }
        drop(alice);

        let mut alice = EncryptedStore::open(dir.join("alice"), "pw").unwrap();
        assert_eq!(alice.list_pending_outbound()[0].attempts, 101);
        assert_eq!(
            alice.get_messages(&bob_id.peer_id)[0].delivery_status,
            MessageDeliveryStatus::Queued
        );
        alice
            .update_message_status(&bob_id.peer_id, saved_msg.id, MessageDeliveryStatus::Sent)
            .unwrap();
        assert_eq!(
            alice.get_messages(&bob_id.peer_id)[0].delivery_status,
            MessageDeliveryStatus::Sent
        );
        assert_eq!(alice.ratchet_decrypt(&bob_id, &b1).unwrap(), b"b1");
        assert_eq!(bob.ratchet_decrypt(&alice_id, &a1).unwrap(), b"a1");
        assert_delivers(&mut alice, &mut bob, "a2");
        assert_delivers(&mut bob, &mut alice, "b2");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn older_vaults_keep_their_ratchet_session() {
        let dir = std::env::temp_dir().join(format!("descord_test_{}", Uuid::new_v4()));
        let mut alice = new_store(&dir, "alice");
        let mut bob = new_store(&dir, "bob");
        add_contact(&mut alice, &bob);
        add_contact(&mut bob, &alice);
        assert_delivers(&mut alice, &mut bob, "a1");
        assert_delivers(&mut bob, &mut alice, "b1");

        // Rewrite Alice's vault in the previous single-session format.
        let bob_id = bob.public_identity().peer_id;
        let path = dir.join("alice");
        let blob: EncryptedVaultBlob =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let mut state: serde_json::Value = open_vault_with_key(&alice.vault_key, &blob).unwrap();
        let root = state.as_object_mut().unwrap();
        let mut sessions = root.remove("peer_sessions").unwrap();
        let mut session = sessions[&bob_id]["sessions"][0].take();
        session.as_object_mut().unwrap().remove("session_id").unwrap();
        root.insert(
            "ratchet_sessions".into(),
            serde_json::json!({ bob_id: session }),
        );
        let blob = seal_vault_with_key(&alice.vault_key, &state).unwrap();
        fs::write(&path, serde_json::to_string(&blob).unwrap()).unwrap();

        let mut alice = EncryptedStore::open(&path, "pw").unwrap();
        assert_delivers(&mut bob, &mut alice, "b2");
        assert_delivers(&mut alice, &mut bob, "a2");

        let _ = fs::remove_dir_all(dir);
    }
}
