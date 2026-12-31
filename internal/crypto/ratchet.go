package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const MaxSkip = 1000

type PrekeyBundle struct {
	Identity        PeerIdentity `json:"identity"`
	SignedPrekeyPub string       `json:"signed_prekey_pub"`
	SignedPrekeySig string       `json:"signed_prekey_sig"`
}

func (b *PrekeyBundle) Verify() (*ecdh.PublicKey, error) {
	if err := b.Identity.ValidatePeerID(); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(b.SignedPrekeyPub)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("%w: signed prekey must be 32 bytes", ErrInvalidKey)
	}
	if err := b.Identity.VerifySignature(raw, b.SignedPrekeySig); err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(raw)
}

type SignedPrekeyPair struct {
	Secret    []byte `json:"secret"`
	Public    []byte `json:"public"`
	Signature string `json:"signature"`
}

func GenerateSignedPrekeyPair(id *LocalIdentity) (*SignedPrekeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	return &SignedPrekeyPair{
		Secret:    priv.Bytes(),
		Public:    pub,
		Signature: id.Sign(pub),
	}, nil
}

func (s *SignedPrekeyPair) ToBundle(id *LocalIdentity) PrekeyBundle {
	return PrekeyBundle{
		Identity:        id.PublicIdentity(),
		SignedPrekeyPub: base64.StdEncoding.EncodeToString(s.Public),
		SignedPrekeySig: s.Signature,
	}
}

type X3dhInitHeader struct {
	InitiatorIdentity PeerIdentity `json:"initiator_identity"`
	EphemeralPub      string       `json:"ephemeral_pub"`
}

type RatchetHeader struct {
	DHPub        string `json:"dh_pub"`
	PrevChainLen uint32 `json:"prev_chain_len"`
	MsgNum       uint32 `json:"msg_num"`
}

type RatchetMessage struct {
	X3dhInit   *X3dhInitHeader `json:"x3dh_init,omitempty"`
	Header     RatchetHeader   `json:"header"`
	Nonce      string          `json:"nonce"`
	Ciphertext string          `json:"ciphertext"`
}

type RatchetSession struct {
	PeerID      string            `json:"peer_id"`
	RootKey     []byte            `json:"root_key"`
	DHSelfPriv  []byte            `json:"dh_self_priv"`
	DHSelfPub   []byte            `json:"dh_self_pub"`
	DHRemotePub []byte            `json:"dh_remote_pub,omitempty"`
	SendChain   []byte            `json:"send_chain,omitempty"`
	RecvChain   []byte            `json:"recv_chain,omitempty"`
	SendCount   uint32            `json:"send_count"`
	RecvCount   uint32            `json:"recv_count"`
	PrevSendLen uint32            `json:"prev_send_len"`
	PendingInit *X3dhInitHeader   `json:"pending_init,omitempty"`
	SkippedKeys map[string][]byte `json:"skipped_keys,omitempty"`
}

func (s *RatchetSession) Clone() *RatchetSession {
	cp := *s
	cp.RootKey = append([]byte(nil), s.RootKey...)
	cp.DHSelfPriv = append([]byte(nil), s.DHSelfPriv...)
	cp.DHSelfPub = append([]byte(nil), s.DHSelfPub...)
	if s.DHRemotePub != nil {
		cp.DHRemotePub = append([]byte(nil), s.DHRemotePub...)
	}
	if s.SendChain != nil {
		cp.SendChain = append([]byte(nil), s.SendChain...)
	}
	if s.RecvChain != nil {
		cp.RecvChain = append([]byte(nil), s.RecvChain...)
	}
	if s.PendingInit != nil {
		pi := *s.PendingInit
		cp.PendingInit = &pi
	}
	cp.SkippedKeys = make(map[string][]byte, len(s.SkippedKeys))
	for k, v := range s.SkippedKeys {
		cp.SkippedKeys[k] = append([]byte(nil), v...)
	}
	return &cp
}

func kdfRoot(rootKey, dhOut []byte) (newRoot, chainKey []byte) {
	h1 := blake3.New(32, rootKey)
	_, _ = h1.Write([]byte("descord-dr-v1-rk"))
	_, _ = h1.Write(dhOut)
	newRoot = h1.Sum(nil)

	h2 := blake3.New(32, rootKey)
	_, _ = h2.Write([]byte("descord-dr-v1-ck"))
	_, _ = h2.Write(dhOut)
	chainKey = h2.Sum(nil)
	return
}

func kdfChain(chainKey []byte) (nextChain, msgKey []byte) {
	h1 := blake3.New(32, chainKey)
	_, _ = h1.Write([]byte("descord-dr-v1-next"))
	nextChain = h1.Sum(nil)

	h2 := blake3.New(32, chainKey)
	_, _ = h2.Write([]byte("descord-dr-v1-msg"))
	msgKey = h2.Sum(nil)
	return
}

func headerAAD(h *RatchetHeader) []byte {
	out := make([]byte, 0, len(h.DHPub)+8)
	out = append(out, []byte(h.DHPub)...)
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], h.PrevChainLen)
	binary.BigEndian.PutUint32(buf[4:8], h.MsgNum)
	return append(out, buf[:]...)
}

func x25519DH(privBytes, pubBytes []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

func InitiateRatchet(initiator *LocalIdentity, bundle *PrekeyBundle) (*RatchetSession, error) {
	spkPub, err := bundle.Verify()
	if err != nil {
		return nil, err
	}
	recipIDPub, _, err := bundle.Identity.DHPublicKeyBytes()
	if err != nil {
		return nil, err
	}
	initDHPriv, err := initiator.DHPrivateKey()
	if err != nil {
		return nil, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	dh1, err := initDHPriv.ECDH(spkPub)
	if err != nil {
		return nil, err
	}
	dh2, err := ephPriv.ECDH(recipIDPub)
	if err != nil {
		return nil, err
	}
	dh3, err := ephPriv.ECDH(spkPub)
	if err != nil {
		return nil, err
	}

	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-x3dh-v1"))
	_, _ = h.Write(dh1)
	_, _ = h.Write(dh2)
	_, _ = h.Write(dh3)
	initialRK := h.Sum(nil)

	ratchetPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhOut, err := ratchetPriv.ECDH(spkPub)
	if err != nil {
		return nil, err
	}
	rk, sendCK := kdfRoot(initialRK, dhOut)

	return &RatchetSession{
		PeerID:      bundle.Identity.PeerID,
		RootKey:     rk,
		DHSelfPriv:  ratchetPriv.Bytes(),
		DHSelfPub:   ratchetPriv.PublicKey().Bytes(),
		DHRemotePub: spkPub.Bytes(),
		SendChain:   sendCK,
		PendingInit: &X3dhInitHeader{
			InitiatorIdentity: initiator.PublicIdentity(),
			EphemeralPub:      base64.StdEncoding.EncodeToString(ephPriv.PublicKey().Bytes()),
		},
		SkippedKeys: make(map[string][]byte),
	}, nil
}

func RespondRatchet(responder *LocalIdentity, spk *SignedPrekeyPair, initHdr *X3dhInitHeader) (*RatchetSession, error) {
	if err := initHdr.InitiatorIdentity.ValidatePeerID(); err != nil {
		return nil, err
	}
	initIDPub, _, err := initHdr.InitiatorIdentity.DHPublicKeyBytes()
	if err != nil {
		return nil, err
	}
	ephRaw, err := base64.StdEncoding.DecodeString(initHdr.EphemeralPub)
	if err != nil || len(ephRaw) != 32 {
		return nil, ErrInvalidKey
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, err
	}
	respDHPriv, err := responder.DHPrivateKey()
	if err != nil {
		return nil, err
	}
	spkPriv, err := ecdh.X25519().NewPrivateKey(spk.Secret)
	if err != nil {
		return nil, err
	}

	dh1, err := spkPriv.ECDH(initIDPub)
	if err != nil {
		return nil, err
	}
	dh2, err := respDHPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	dh3, err := spkPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}

	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-x3dh-v1"))
	_, _ = h.Write(dh1)
	_, _ = h.Write(dh2)
	_, _ = h.Write(dh3)
	initialRK := h.Sum(nil)

	return &RatchetSession{
		PeerID:      initHdr.InitiatorIdentity.PeerID,
		RootKey:     initialRK,
		DHSelfPriv:  append([]byte(nil), spk.Secret...),
		DHSelfPub:   append([]byte(nil), spk.Public...),
		SkippedKeys: make(map[string][]byte),
	}, nil
}

func (s *RatchetSession) Encrypt(plaintext []byte) (*RatchetMessage, error) {
	if len(s.SendChain) == 0 {
		if len(s.DHRemotePub) == 0 {
			return nil, fmt.Errorf("%w: no remote DH key", ErrRatchetError)
		}
		dhOut, err := x25519DH(s.DHSelfPriv, s.DHRemotePub)
		if err != nil {
			return nil, err
		}
		s.RootKey, s.SendChain = kdfRoot(s.RootKey, dhOut)
	}

	nextCK, msgKey := kdfChain(s.SendChain)
	s.SendChain = nextCK
	msgNum := s.SendCount
	s.SendCount++

	hdr := RatchetHeader{
		DHPub:        base64.StdEncoding.EncodeToString(s.DHSelfPub),
		PrevChainLen: s.PrevSendLen,
		MsgNum:       msgNum,
	}

	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(msgKey)
	if err != nil {
		return nil, ErrEncryptionFailed
	}
	padded := PadPlaintext(plaintext, PaddingBlockSize)
	ct := aead.Seal(nil, nonce[:], padded, headerAAD(&hdr))

	var x3dhCopy *X3dhInitHeader
	if s.PendingInit != nil {
		pi := *s.PendingInit
		x3dhCopy = &pi
	}

	return &RatchetMessage{
		X3dhInit:   x3dhCopy,
		Header:     hdr,
		Nonce:      base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func (s *RatchetSession) Decrypt(msg *RatchetMessage) ([]byte, error) {
	if s.SkippedKeys == nil {
		s.SkippedKeys = make(map[string][]byte)
	}
	skipKey := fmt.Sprintf("%s:%d", msg.Header.DHPub, msg.Header.MsgNum)
	if mk, ok := s.SkippedKeys[skipKey]; ok {
		pt, err := decryptRatchetBody(mk, msg)
		if err != nil {
			return nil, err
		}
		delete(s.SkippedKeys, skipKey)
		s.PendingInit = nil
		return pt, nil
	}

	remotePub, err := base64.StdEncoding.DecodeString(msg.Header.DHPub)
	if err != nil || len(remotePub) != 32 {
		return nil, ErrDecryptionFailed
	}

	if string(s.DHRemotePub) != string(remotePub) {
		if err := s.skipMessageKeys(msg.Header.PrevChainLen); err != nil {
			return nil, err
		}
		if err := s.dhRatchetStep(remotePub); err != nil {
			return nil, err
		}
	}

	if err := s.skipMessageKeys(msg.Header.MsgNum); err != nil {
		return nil, err
	}
	if len(s.RecvChain) == 0 {
		return nil, ErrDecryptionFailed
	}

	nextCK, mk := kdfChain(s.RecvChain)
	pt, err := decryptRatchetBody(mk, msg)
	if err != nil {
		return nil, err
	}
	s.RecvChain = nextCK
	s.RecvCount++
	s.PendingInit = nil
	return pt, nil
}

func (s *RatchetSession) skipMessageKeys(until uint32) error {
	if len(s.RecvChain) == 0 || until <= s.RecvCount {
		return nil
	}
	if until-s.RecvCount > MaxSkip {
		return fmt.Errorf("%w: skipped message limit exceeded", ErrRatchetError)
	}
	dhB64 := base64.StdEncoding.EncodeToString(s.DHRemotePub)
	for s.RecvCount < until {
		nextCK, mk := kdfChain(s.RecvChain)
		s.RecvChain = nextCK
		s.SkippedKeys[fmt.Sprintf("%s:%d", dhB64, s.RecvCount)] = mk
		s.RecvCount++
	}
	return nil
}

func (s *RatchetSession) dhRatchetStep(newRemotePub []byte) error {
	s.PrevSendLen = s.SendCount
	s.SendCount = 0
	s.RecvCount = 0
	s.DHRemotePub = append([]byte(nil), newRemotePub...)

	dhRecv, err := x25519DH(s.DHSelfPriv, s.DHRemotePub)
	if err != nil {
		return err
	}
	s.RootKey, s.RecvChain = kdfRoot(s.RootKey, dhRecv)

	newSelf, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	s.DHSelfPriv = newSelf.Bytes()
	s.DHSelfPub = newSelf.PublicKey().Bytes()

	dhSend, err := x25519DH(s.DHSelfPriv, s.DHRemotePub)
	if err != nil {
		return err
	}
	s.RootKey, s.SendChain = kdfRoot(s.RootKey, dhSend)
	return nil
}

func decryptRatchetBody(msgKey []byte, msg *RatchetMessage) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(msg.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSize {
		return nil, ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(msg.Ciphertext)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	aead, err := chacha20poly1305.New(msgKey)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	padded, err := aead.Open(nil, nonce, ct, headerAAD(&msg.Header))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return UnpadPlaintext(padded, PaddingBlockSize)
}
