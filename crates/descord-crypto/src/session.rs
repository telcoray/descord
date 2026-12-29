//! Per-peer Double Ratchet session management.
//!
//! A peer can legitimately own more than one session with us: both sides may send
//! their first message before receiving the other's, each starting its own X3DH
//! handshake. All such sessions are kept, and we always send on the one that most
//! recently decrypted a message, because the peer is then known to hold it too.

use serde::{Deserialize, Serialize};

use crate::{
    identity::{LocalIdentity, PeerIdentity},
    ratchet::{PrekeyBundle, RatchetMessage, RatchetSession, SignedPrekeyPair},
    CryptoError, Result,
};

/// Sessions kept per peer, including the active one.
const MAX_SESSIONS: usize = 8;

/// All ratchet sessions shared with a single peer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerSessions {
    /// Most recently used first; `sessions[0]` is used for sending.
    sessions: Vec<RatchetSession>,
    /// Ids of pruned sessions, so a replayed handshake cannot reopen them.
    retired_ids: Vec<String>,
}

impl From<RatchetSession> for PeerSessions {
    fn from(session: RatchetSession) -> Self {
        Self {
            sessions: vec![session],
            retired_ids: Vec::new(),
        }
    }
}

impl PeerSessions {
    fn activate(&mut self, session: RatchetSession) {
        self.sessions.insert(0, session);
        while self.sessions.len() > MAX_SESSIONS {
            if let Some(id) = self.sessions.pop().and_then(|s| s.session_id) {
                self.retired_ids.push(id);
            }
        }
    }

    fn knows(&self, session_id: &str) -> bool {
        self.retired_ids.iter().any(|id| id == session_id)
            || self
                .sessions
                .iter()
                .any(|s| s.session_id.as_deref() == Some(session_id))
    }

    /// Encrypt for the peer, starting a session from `bundle` when none is usable.
    ///
    /// Returns `None` when there is no session and no prekey bundle to start one.
    pub fn encrypt(
        &mut self,
        local: &LocalIdentity,
        bundle: Option<&PrekeyBundle>,
        plaintext: &[u8],
    ) -> Result<Option<RatchetMessage>> {
        let usable = self.sessions.first().is_some_and(|s| !s.is_orphaned());
        if !usable {
            if let Some(bundle) = bundle {
                self.activate(RatchetSession::initiate(local, bundle)?);
            }
        }
        self.sessions
            .first_mut()
            .map(|s| s.encrypt(plaintext))
            .transpose()
    }

    /// Decrypt a message from `sender`, whose identity the caller has authenticated.
    ///
    /// State is only modified when decryption succeeds.
    pub fn decrypt(
        &mut self,
        local: &LocalIdentity,
        signed_prekey: &SignedPrekeyPair,
        sender: &PeerIdentity,
        msg: &RatchetMessage,
    ) -> Result<Vec<u8>> {
        let init = msg.x3dh_init.as_ref();
        if let Some(init) = init {
            // Otherwise anyone could open a session in another peer's name.
            init.initiator_identity.validate_peer_id()?;
            if init.initiator_identity.peer_id != sender.peer_id {
                return Err(CryptoError::InvalidSignature);
            }
        }

        for idx in 0..self.sessions.len() {
            if let Some(init) = init {
                if self.sessions[idx].session_id.as_ref() != Some(&init.ephemeral_pub) {
                    continue;
                }
            }
            if let Ok(plaintext) = self.sessions[idx].decrypt(msg) {
                let session = self.sessions.remove(idx);
                self.activate(session);
                return Ok(plaintext);
            }
        }

        let init = init.ok_or(CryptoError::DecryptionFailed)?;
        if self.knows(&init.ephemeral_pub) {
            // Duplicate or replayed message of a session we already have.
            return Err(CryptoError::DecryptionFailed);
        }
        let mut session = RatchetSession::respond(local, signed_prekey, init)?;
        let plaintext = session.decrypt(msg)?;
        self.activate(session);
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Peer {
        id: LocalIdentity,
        spk: SignedPrekeyPair,
        sessions: PeerSessions,
    }

    impl Peer {
        fn new(name: &str) -> Self {
            let id = LocalIdentity::generate(Some(name.into()));
            let spk = SignedPrekeyPair::generate(&id);
            Self {
                id,
                spk,
                sessions: PeerSessions::default(),
            }
        }

        fn send(&mut self, to: &Peer, text: &str) -> RatchetMessage {
            self.sessions
                .encrypt(&self.id, Some(&to.spk.to_bundle(&to.id)), text.as_bytes())
                .unwrap()
                .unwrap()
        }

        fn recv(&mut self, from: &Peer, msg: &RatchetMessage) -> Result<String> {
            self.sessions
                .decrypt(&self.id, &self.spk, &from.id.public_identity(), msg)
                .map(|pt| String::from_utf8(pt).unwrap())
        }
    }

    fn assert_chat_works(a: &mut Peer, b: &mut Peer) {
        for i in 0..4 {
            let text = format!("round {i}");
            let m = a.send(b, &text);
            assert_eq!(b.recv(a, &m).unwrap(), text);
            let m = b.send(a, &text);
            assert_eq!(a.recv(b, &m).unwrap(), text);
        }
    }

    #[test]
    fn crossed_first_messages_are_all_delivered() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        let (a1, a2) = (a.send(&b, "a1"), a.send(&b, "a2"));
        let (b1, b2) = (b.send(&a, "b1"), b.send(&a, "b2"));

        assert_eq!(b.recv(&a, &a1).unwrap(), "a1");
        assert_eq!(a.recv(&b, &b1).unwrap(), "b1");
        // Both sides have switched session; keep crossing messages.
        let (a3, b3) = (a.send(&b, "a3"), b.send(&a, "b3"));
        assert_eq!(b.recv(&a, &a3).unwrap(), "a3");
        assert_eq!(a.recv(&b, &b3).unwrap(), "b3");
        // Messages still in flight on the original sessions.
        assert_eq!(b.recv(&a, &a2).unwrap(), "a2");
        assert_eq!(a.recv(&b, &b2).unwrap(), "b2");

        assert_chat_works(&mut a, &mut b);
    }

    #[test]
    fn lost_first_message_does_not_break_the_session() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        let late = a.send(&b, "1");
        let second = a.send(&b, "2");
        assert_eq!(b.recv(&a, &second).unwrap(), "2");
        assert_eq!(b.recv(&a, &late).unwrap(), "1");
        assert_chat_works(&mut a, &mut b);
        // Once the peer has answered, the handshake is no longer attached.
        assert!(a.send(&b, "x").x3dh_init.is_none());
    }

    #[test]
    fn many_undelivered_messages_do_not_break_the_session() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        for _ in 0..500 {
            a.send(&b, "lost");
        }
        let m = a.send(&b, "hello");
        assert_eq!(b.recv(&a, &m).unwrap(), "hello");
        assert_chat_works(&mut a, &mut b);
    }

    #[test]
    fn stranger_cannot_open_a_session_as_someone_else() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        assert_chat_works(&mut a, &mut b);

        let mut mallory = Peer::new("mallory");
        // Alice's peer_id with Mallory's keys, then Alice's full public identity.
        let mut forged = mallory.send(&b, "evil");
        forged
            .x3dh_init
            .as_mut()
            .unwrap()
            .initiator_identity
            .peer_id = a.id.public_identity().peer_id;
        let mut from_mallory = PeerSessions::default();
        let sender = mallory.id.public_identity();
        assert!(from_mallory
            .decrypt(&b.id, &b.spk, &sender, &forged)
            .is_err());
        forged.x3dh_init.as_mut().unwrap().initiator_identity = a.id.public_identity();
        assert!(from_mallory
            .decrypt(&b.id, &b.spk, &sender, &forged)
            .is_err());
        assert!(from_mallory.sessions.is_empty());

        assert_chat_works(&mut a, &mut b);
    }

    #[test]
    fn replayed_messages_are_rejected_even_after_pruning() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        let first = a.send(&b, "1");
        b.recv(&a, &first).unwrap();
        assert!(b.recv(&a, &first).is_err());

        for _ in 0..MAX_SESSIONS {
            a.sessions = PeerSessions::default();
            let m = a.send(&b, "new session");
            b.recv(&a, &m).unwrap();
        }
        assert_eq!(b.sessions.sessions.len(), MAX_SESSIONS);
        assert!(b.recv(&a, &first).is_err());
        assert_chat_works(&mut a, &mut b);
    }

    #[test]
    fn failed_decryption_leaves_the_session_usable() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        assert_chat_works(&mut a, &mut b);
        let good = a.send(&b, "good");
        let mut bad = good.clone();
        bad.nonce = a.send(&b, "other").nonce;
        assert!(b.recv(&a, &bad).is_err());
        assert_eq!(b.recv(&a, &good).unwrap(), "good");
    }

    #[test]
    fn chats_already_stuck_before_this_fix_recover() {
        let (mut a, mut b) = (Peer::new("alice"), Peer::new("bob"));
        // The old code sent the handshake once; here both copies were lost.
        a.send(&b, "lost");
        b.send(&a, "lost");
        a.sessions.sessions[0].forget_handshake();
        b.sessions.sessions[0].forget_handshake();
        assert_chat_works(&mut a, &mut b);
    }
}
