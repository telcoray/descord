package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const SealedBlockSize = 512

type SealedPayload struct {
	Ratchet    *RatchetMessage `json:"ratchet,omitempty"`
	PlainBytes *string         `json:"plain_bytes,omitempty"`
}

type innerSealedContent struct {
	Sender    PeerIdentity  `json:"sender"`
	Payload   SealedPayload `json:"payload"`
	Signature string        `json:"signature"`
	// Ticket lets a recipient who does not know the sender yet reply. It is signed on
	// its own, and versions before v0.1.3 ignore it.
	Ticket *ContactTicket `json:"ticket,omitempty"`
}

// SealedEnvelope hides the sender's identity completely from relays and wire observers.
type SealedEnvelope struct {
	Version         uint8  `json:"version"`
	RecipientPeerID string `json:"recipient_peer_id"`
	EphemeralPubKey string `json:"ephemeral_pub_key"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
}

type UnsealedMessage struct {
	Sender  PeerIdentity
	Payload SealedPayload
	Ticket  *ContactTicket // verified, and belongs to Sender; may be nil
}

func deriveSealedKey(shared []byte, recipientPeerID, ephB64 string) []byte {
	h := blake3.New(32, shared)
	_, _ = h.Write([]byte("descord-sealed-v1-key"))
	_, _ = h.Write([]byte(recipientPeerID))
	_, _ = h.Write([]byte(ephB64))
	return h.Sum(nil)
}

func SealMessage(sender *LocalIdentity, recipient *PeerIdentity, payload SealedPayload) (*SealedEnvelope, error) {
	return SealMessageWithTicket(sender, recipient, payload, nil)
}

// SealMessageWithTicket also includes the sender's contact ticket, when not nil.
func SealMessageWithTicket(sender *LocalIdentity, recipient *PeerIdentity, payload SealedPayload, ticket *ContactTicket) (*SealedEnvelope, error) {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	inner := innerSealedContent{
		Sender:    sender.PublicIdentity(),
		Payload:   payload,
		Signature: sender.Sign(payloadBytes),
		Ticket:    ticket,
	}
	innerBytes, err := json.Marshal(inner)
	if err != nil {
		return nil, err
	}
	padded := PadPlaintext(innerBytes, SealedBlockSize)

	recipDH, _, err := recipient.DHPublicKeyBytes()
	if err != nil {
		return nil, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephPriv.ECDH(recipDH)
	if err != nil {
		return nil, err
	}
	ephB64 := base64.StdEncoding.EncodeToString(ephPriv.PublicKey().Bytes())
	key := deriveSealedKey(shared, recipient.PeerID, ephB64)

	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrEncryptionFailed
	}
	ct := aead.Seal(nil, nonce[:], padded, []byte(recipient.PeerID))

	return &SealedEnvelope{
		Version:         1,
		RecipientPeerID: recipient.PeerID,
		EphemeralPubKey: ephB64,
		Nonce:           base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext:      base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func UnsealMessage(recipient *LocalIdentity, env *SealedEnvelope) (*UnsealedMessage, error) {
	if env.RecipientPeerID != recipient.PublicIdentity().PeerID {
		return nil, ErrDecryptionFailed
	}
	ephRaw, err := base64.StdEncoding.DecodeString(env.EphemeralPubKey)
	if err != nil || len(ephRaw) != 32 {
		return nil, ErrDecryptionFailed
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	recipPriv, err := recipient.DHPrivateKey()
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	shared, err := recipPriv.ECDH(ephPub)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	key := deriveSealedKey(shared, env.RecipientPeerID, env.EphemeralPubKey)
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSize {
		return nil, ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	padded, err := aead.Open(nil, nonce, ct, []byte(env.RecipientPeerID))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	innerBytes, err := UnpadPlaintext(padded, SealedBlockSize)
	if err != nil {
		return nil, err
	}

	var inner innerSealedContent
	if err := json.Unmarshal(innerBytes, &inner); err != nil {
		return nil, err
	}
	// Anti-impersonation check: peer_id MUST match BLAKE3(signing_key || dh_key).
	if err := inner.Sender.ValidatePeerID(); err != nil {
		return nil, err
	}
	payloadBytes, err := json.Marshal(inner.Payload)
	if err != nil {
		return nil, err
	}
	if err := inner.Sender.VerifySignature(payloadBytes, inner.Signature); err != nil {
		return nil, err
	}

	ticket := inner.Ticket
	if ticket != nil && (!ticket.Identity.EqualKeys(inner.Sender) || ticket.Verify() != nil) {
		ticket = nil
	}
	return &UnsealedMessage{
		Sender:  inner.Sender,
		Payload: inner.Payload,
		Ticket:  ticket,
	}, nil
}
