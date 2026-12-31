package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"lukechampine.com/blake3"
)

var (
	ErrInvalidKey       = errors.New("invalid cryptographic key")
	ErrInvalidSignature = errors.New("invalid signature or peer_id mismatch")
	ErrEncryptionFailed = errors.New("encryption failed")
	ErrDecryptionFailed = errors.New("decryption failed")
	ErrInvalidPadding   = errors.New("invalid padding")
	ErrGroupError       = errors.New("group error")
	ErrRatchetError     = errors.New("ratchet error")
)

// PeerIdentity is the public representation of a Descord peer, completely decoupled from EVM wallets.
type PeerIdentity struct {
	PeerID           string  `json:"peer_id"`
	SigningPublicKey string  `json:"signing_public_key"`
	DHPublicKey      string  `json:"dh_public_key"`
	DisplayName      *string `json:"display_name"`
}

func (p *PeerIdentity) VerifyingKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(p.SigningPublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 public key", ErrInvalidKey)
	}
	return ed25519.PublicKey(raw), nil
}

func (p *PeerIdentity) DHPublicKeyBytes() (*ecdh.PublicKey, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(p.DHPublicKey)
	if err != nil || len(raw) != 32 {
		return nil, nil, fmt.Errorf("%w: invalid x25519 public key", ErrInvalidKey)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return pub, raw, nil
}

func (p *PeerIdentity) VerifySignature(message []byte, sigB64 string) error {
	vk, err := p.VerifyingKey()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(vk, message, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// ExpectedPeerID recomputes BLAKE3("descord-peer-id-v1" || vk || dh_pub)[:16] as hex.
func (p *PeerIdentity) ExpectedPeerID() (string, error) {
	vk, err := p.VerifyingKey()
	if err != nil {
		return "", err
	}
	_, dhRaw, err := p.DHPublicKeyBytes()
	if err != nil {
		return "", err
	}
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-peer-id-v1"))
	_, _ = h.Write(vk)
	_, _ = h.Write(dhRaw)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16]), nil
}

// ValidatePeerID cryptographically verifies that PeerID matches the public keys.
func (p *PeerIdentity) ValidatePeerID() error {
	expected, err := p.ExpectedPeerID()
	if err != nil {
		return err
	}
	if p.PeerID != expected {
		return ErrInvalidSignature
	}
	return nil
}

func (p PeerIdentity) EqualKeys(other PeerIdentity) bool {
	return p.PeerID == other.PeerID &&
		p.SigningPublicKey == other.SigningPublicKey &&
		p.DHPublicKey == other.DHPublicKey
}

// ContactTicket is an out-of-band signed contact invite.
type ContactTicket struct {
	Identity     PeerIdentity  `json:"identity"`
	Endpoint     *string       `json:"endpoint"`
	PrekeyBundle *PrekeyBundle `json:"prekey_bundle,omitempty"`
	Signature    string        `json:"signature"`
}

func canonicalTicketPayload(id *PeerIdentity, endpoint *string, bundle *PrekeyBundle) []byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-contact-ticket-v1"))
	_, _ = h.Write([]byte(id.PeerID))
	_, _ = h.Write([]byte(id.SigningPublicKey))
	_, _ = h.Write([]byte(id.DHPublicKey))
	if id.DisplayName != nil {
		_, _ = h.Write([]byte(*id.DisplayName))
	}
	if endpoint != nil {
		_, _ = h.Write([]byte(*endpoint))
	}
	if bundle != nil {
		_, _ = h.Write([]byte(bundle.SignedPrekeyPub))
		_, _ = h.Write([]byte(bundle.SignedPrekeySig))
	}
	return h.Sum(nil)
}

func (t *ContactTicket) Verify() error {
	if err := t.Identity.ValidatePeerID(); err != nil {
		return err
	}
	if t.PrekeyBundle != nil {
		if !t.PrekeyBundle.Identity.EqualKeys(t.Identity) {
			return ErrInvalidSignature
		}
		if _, err := t.PrekeyBundle.Verify(); err != nil {
			return err
		}
	}
	payload := canonicalTicketPayload(&t.Identity, t.Endpoint, t.PrekeyBundle)
	return t.Identity.VerifySignature(payload, t.Signature)
}

// IdentitySecretBundle is persisted exclusively inside the encrypted local vault.
type IdentitySecretBundle struct {
	SigningSecret []byte  `json:"signing_secret"`
	DHSecret      []byte  `json:"dh_secret"`
	DisplayName   *string `json:"display_name"`
}

// LocalIdentity holds the user's private Ed25519 + X25519 identity keys.
type LocalIdentity struct {
	signingSeed [32]byte
	dhSecret    [32]byte
	displayName *string
}

func GenerateLocalIdentity(displayName *string) (*LocalIdentity, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var dhBytes [32]byte
	copy(dhBytes[:], dhPriv.Bytes())
	return &LocalIdentity{
		signingSeed: seed,
		dhSecret:    dhBytes,
		displayName: displayName,
	}, nil
}

func LocalIdentityFromBundle(b IdentitySecretBundle) (*LocalIdentity, error) {
	if len(b.SigningSecret) != 32 || len(b.DHSecret) != 32 {
		return nil, ErrInvalidKey
	}
	var id LocalIdentity
	copy(id.signingSeed[:], b.SigningSecret)
	copy(id.dhSecret[:], b.DHSecret)
	id.displayName = b.DisplayName
	return &id, nil
}

func (id *LocalIdentity) ToBundle() IdentitySecretBundle {
	s := make([]byte, 32)
	d := make([]byte, 32)
	copy(s, id.signingSeed[:])
	copy(d, id.dhSecret[:])
	return IdentitySecretBundle{
		SigningSecret: s,
		DHSecret:      d,
		DisplayName:   id.displayName,
	}
}

func (id *LocalIdentity) SigningKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(id.signingSeed[:])
}

func (id *LocalIdentity) DHPrivateKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(id.dhSecret[:])
}

func (id *LocalIdentity) PublicIdentity() PeerIdentity {
	priv := id.SigningKey()
	vk := priv.Public().(ed25519.PublicKey)
	dhPriv, _ := id.DHPrivateKey()
	dhPub := dhPriv.PublicKey().Bytes()

	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-peer-id-v1"))
	_, _ = h.Write(vk)
	_, _ = h.Write(dhPub)
	peerID := hex.EncodeToString(h.Sum(nil)[:16])

	return PeerIdentity{
		PeerID:           peerID,
		SigningPublicKey: base64.StdEncoding.EncodeToString(vk),
		DHPublicKey:      base64.StdEncoding.EncodeToString(dhPub),
		DisplayName:      id.displayName,
	}
}

func (id *LocalIdentity) Sign(message []byte) string {
	sig := ed25519.Sign(id.SigningKey(), message)
	return base64.StdEncoding.EncodeToString(sig)
}

// DeriveTransportKey derives a domain-separated 32-byte Ed25519 seed for go-libp2p.
func (id *LocalIdentity) DeriveTransportKey() [32]byte {
	var out [32]byte
	blake3.DeriveKey(out[:], "descord-libp2p-transport-key-v1", id.signingSeed[:])
	return out
}

func (id *LocalIdentity) CreateContactTicket(endpoint *string, prekey *PrekeyBundle) ContactTicket {
	pub := id.PublicIdentity()
	payload := canonicalTicketPayload(&pub, endpoint, prekey)
	return ContactTicket{
		Identity:     pub,
		Endpoint:     endpoint,
		PrekeyBundle: prekey,
		Signature:    id.Sign(payload),
	}
}
