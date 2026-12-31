package crypto

const (
	maxSessionsPerPeer = 4
	maxSeenHandshakes  = 64
)

// PeerSessions manages multiple Double Ratchet sessions per peer so crossed
// first messages, lost handshakes, or forged/replayed handshakes never deadlock a chat.
type PeerSessions struct {
	Sessions       []*RatchetSession `json:"sessions"`
	SeenHandshakes []string          `json:"seen_handshakes,omitempty"`
}

func (ps *PeerSessions) Encrypt(self *LocalIdentity, bundle *PrekeyBundle, plaintext []byte) (*RatchetMessage, error) {
	if len(ps.Sessions) == 0 {
		if bundle == nil {
			return nil, nil
		}
		sess, err := InitiateRatchet(self, bundle)
		if err != nil {
			return nil, err
		}
		ps.Sessions = append([]*RatchetSession{sess}, ps.Sessions...)
	}
	return ps.Sessions[0].Encrypt(plaintext)
}

func (ps *PeerSessions) Decrypt(
	self *LocalIdentity,
	spk *SignedPrekeyPair,
	sender *PeerIdentity,
	msg *RatchetMessage,
) ([]byte, error) {
	// 1. Try existing sessions on clones so failed decryption never mutates state.
	for i, existing := range ps.Sessions {
		candidate := existing.Clone()
		pt, err := candidate.Decrypt(msg)
		if err == nil {
			ps.Sessions[i] = candidate
			// Promote the session that last decrypted a message to index 0 (active send session).
			if i > 0 {
				copy(ps.Sessions[1:i+1], ps.Sessions[0:i])
				ps.Sessions[0] = candidate
			}
			return pt, nil
		}
	}

	// 2. If message carries an X3DH handshake, validate initiator & replay protection.
	if msg.X3dhInit == nil {
		return nil, ErrDecryptionFailed
	}
	if !msg.X3dhInit.InitiatorIdentity.EqualKeys(*sender) {
		return nil, ErrInvalidSignature
	}
	for _, seen := range ps.SeenHandshakes {
		if seen == msg.X3dhInit.EphemeralPub {
			return nil, ErrDecryptionFailed
		}
	}

	sess, err := RespondRatchet(self, spk, msg.X3dhInit)
	if err != nil {
		return nil, err
	}
	pt, err := sess.Decrypt(msg)
	if err != nil {
		return nil, err
	}

	ps.SeenHandshakes = append(ps.SeenHandshakes, msg.X3dhInit.EphemeralPub)
	if len(ps.SeenHandshakes) > maxSeenHandshakes {
		ps.SeenHandshakes = ps.SeenHandshakes[len(ps.SeenHandshakes)-maxSeenHandshakes:]
	}

	ps.Sessions = append([]*RatchetSession{sess}, ps.Sessions...)
	if len(ps.Sessions) > maxSessionsPerPeer {
		ps.Sessions = ps.Sessions[:maxSessionsPerPeer]
	}
	return pt, nil
}
