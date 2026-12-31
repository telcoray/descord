package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const PaddingBlockSize = 256

func PadPlaintext(input []byte, blockSize int) []byte {
	headerLen := 4 + len(input)
	paddedLen := ((headerLen + blockSize - 1) / blockSize) * blockSize
	out := make([]byte, paddedLen)
	binary.BigEndian.PutUint32(out[:4], uint32(len(input)))
	copy(out[4:4+len(input)], input)
	if rem := paddedLen - headerLen; rem > 0 {
		_, _ = rand.Read(out[headerLen:])
	}
	return out
}

func UnpadPlaintext(padded []byte, blockSize int) ([]byte, error) {
	if len(padded) < 4 || len(padded)%blockSize != 0 {
		return nil, ErrInvalidPadding
	}
	n := int(binary.BigEndian.Uint32(padded[:4]))
	if 4+n > len(padded) {
		return nil, ErrInvalidPadding
	}
	out := make([]byte, n)
	copy(out, padded[4:4+n])
	return out, nil
}

// EncryptedEnvelope is the Phase 1 authenticated E2EE envelope (used for group epoch key shares).
type EncryptedEnvelope struct {
	Version         uint8  `json:"version"`
	SenderPeerID    string `json:"sender_peer_id"`
	RecipientPeerID string `json:"recipient_peer_id"`
	EphemeralPubKey string `json:"ephemeral_pub_key"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
	Signature       string `json:"signature"`
}

func deriveEnvelopeKey(shared []byte, senderID, recipientID, ephB64 string) []byte {
	h := blake3.New(32, shared)
	_, _ = h.Write([]byte("descord-e2ee-v1-key"))
	_, _ = h.Write([]byte(senderID))
	_, _ = h.Write([]byte(recipientID))
	_, _ = h.Write([]byte(ephB64))
	return h.Sum(nil)
}

func envelopeSignInput(senderID, recipientID, ephB64, nonceB64, ctB64 string) []byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-e2ee-v1-sig"))
	_, _ = h.Write([]byte(senderID))
	_, _ = h.Write([]byte(recipientID))
	_, _ = h.Write([]byte(ephB64))
	_, _ = h.Write([]byte(nonceB64))
	_, _ = h.Write([]byte(ctB64))
	return h.Sum(nil)
}

func EncryptMessage(sender *LocalIdentity, recipient *PeerIdentity, plaintext []byte) (*EncryptedEnvelope, error) {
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

	senderPub := sender.PublicIdentity()
	ephB64 := base64.StdEncoding.EncodeToString(ephPriv.PublicKey().Bytes())
	key := deriveEnvelopeKey(shared, senderPub.PeerID, recipient.PeerID, ephB64)

	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrEncryptionFailed
	}
	padded := PadPlaintext(plaintext, PaddingBlockSize)
	aad := []byte(senderPub.PeerID + ":" + recipient.PeerID)
	ct := aead.Seal(nil, nonce[:], padded, aad)

	nonceB64 := base64.StdEncoding.EncodeToString(nonce[:])
	ctB64 := base64.StdEncoding.EncodeToString(ct)
	sig := sender.Sign(envelopeSignInput(senderPub.PeerID, recipient.PeerID, ephB64, nonceB64, ctB64))

	return &EncryptedEnvelope{
		Version:         1,
		SenderPeerID:    senderPub.PeerID,
		RecipientPeerID: recipient.PeerID,
		EphemeralPubKey: ephB64,
		Nonce:           nonceB64,
		Ciphertext:      ctB64,
		Signature:       sig,
	}, nil
}

func DecryptMessage(recipient *LocalIdentity, sender *PeerIdentity, env *EncryptedEnvelope) ([]byte, error) {
	if err := sender.ValidatePeerID(); err != nil {
		return nil, err
	}
	if env.SenderPeerID != sender.PeerID || env.RecipientPeerID != recipient.PublicIdentity().PeerID {
		return nil, ErrDecryptionFailed
	}
	sigInput := envelopeSignInput(env.SenderPeerID, env.RecipientPeerID, env.EphemeralPubKey, env.Nonce, env.Ciphertext)
	if err := sender.VerifySignature(sigInput, env.Signature); err != nil {
		return nil, err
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

	key := deriveEnvelopeKey(shared, env.SenderPeerID, env.RecipientPeerID, env.EphemeralPubKey)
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
	aad := []byte(env.SenderPeerID + ":" + env.RecipientPeerID)
	padded, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return UnpadPlaintext(padded, PaddingBlockSize)
}
