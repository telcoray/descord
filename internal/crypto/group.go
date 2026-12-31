package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

type GroupState struct {
	GroupID        string                  `json:"group_id"`
	Name           string                  `json:"name"`
	Epoch          uint64                  `json:"epoch"`
	Members        map[string]PeerIdentity `json:"members"`
	EpochSecret    []byte                  `json:"epoch_secret"`
	MessageCounter uint64                  `json:"message_counter"`
}

// Clone returns a deep copy that shares no mutable state with g.
func (g *GroupState) Clone() *GroupState {
	cp := *g
	cp.EpochSecret = append([]byte(nil), g.EpochSecret...)
	cp.Members = make(map[string]PeerIdentity, len(g.Members))
	for id, m := range g.Members {
		cp.Members[id] = m
	}
	return &cp
}

type GroupMessage struct {
	GroupID      string `json:"group_id"`
	Epoch        uint64 `json:"epoch"`
	SenderPeerID string `json:"sender_peer_id"`
	Generation   uint64 `json:"generation"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
	Signature    string `json:"signature"`
}

type epochKeyShare struct {
	GroupID     string         `json:"group_id"`
	Name        string         `json:"name"`
	Epoch       uint64         `json:"epoch"`
	Members     []PeerIdentity `json:"members"`
	EpochSecret []byte         `json:"epoch_secret"`
}

type GroupDelivery struct {
	PeerID   string
	Envelope *EncryptedEnvelope
}

func deriveGenerationKey(epochSecret []byte, senderPeerID string, gen uint64) []byte {
	h := blake3.New(32, epochSecret)
	_, _ = h.Write([]byte("descord-group-v1-gen"))
	_, _ = h.Write([]byte(senderPeerID))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], gen)
	_, _ = h.Write(buf[:])
	return h.Sum(nil)
}

func groupMessageAAD(groupID string, epoch uint64, senderPeerID string, gen uint64) []byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-group-v1-aad"))
	_, _ = h.Write([]byte(groupID))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], epoch)
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(senderPeerID))
	binary.BigEndian.PutUint64(buf[:], gen)
	_, _ = h.Write(buf[:])
	return h.Sum(nil)
}

func CreateGroup(groupID, name string, creator *LocalIdentity) (*GroupState, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	pub := creator.PublicIdentity()
	return &GroupState{
		GroupID:     groupID,
		Name:        name,
		Epoch:       0,
		Members:     map[string]PeerIdentity{pub.PeerID: pub},
		EpochSecret: secret,
	}, nil
}

func (g *GroupState) AddMember(actor *LocalIdentity, newMember PeerIdentity) ([]GroupDelivery, error) {
	if err := newMember.ValidatePeerID(); err != nil {
		return nil, err
	}
	g.Members[newMember.PeerID] = newMember
	return g.rotateEpoch(actor)
}

func (g *GroupState) RemoveMember(actor *LocalIdentity, peerID string) ([]GroupDelivery, error) {
	delete(g.Members, peerID)
	return g.rotateEpoch(actor)
}

func (g *GroupState) rotateEpoch(actor *LocalIdentity) ([]GroupDelivery, error) {
	entropy := make([]byte, 32)
	if _, err := rand.Read(entropy); err != nil {
		return nil, err
	}
	h := blake3.New(32, g.EpochSecret)
	_, _ = h.Write([]byte("descord-group-v1-rotate"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], g.Epoch+1)
	_, _ = h.Write(buf[:])
	_, _ = h.Write(entropy)

	g.EpochSecret = h.Sum(nil)
	g.Epoch++
	g.MessageCounter = 0

	memberList := make([]PeerIdentity, 0, len(g.Members))
	for _, m := range g.Members {
		memberList = append(memberList, m)
	}
	shareBytes, err := json.Marshal(epochKeyShare{
		GroupID:     g.GroupID,
		Name:        g.Name,
		Epoch:       g.Epoch,
		Members:     memberList,
		EpochSecret: g.EpochSecret,
	})
	if err != nil {
		return nil, err
	}

	selfID := actor.PublicIdentity().PeerID
	deliveries := make([]GroupDelivery, 0, len(g.Members))
	for pid, member := range g.Members {
		if pid == selfID {
			continue
		}
		m := member
		env, err := EncryptMessage(actor, &m, shareBytes)
		if err != nil {
			return nil, err
		}
		deliveries = append(deliveries, GroupDelivery{PeerID: pid, Envelope: env})
	}
	return deliveries, nil
}

func ApplyEpochShare(recipient *LocalIdentity, sender *PeerIdentity, env *EncryptedEnvelope) (*GroupState, error) {
	raw, err := DecryptMessage(recipient, sender, env)
	if err != nil {
		return nil, err
	}
	var share epochKeyShare
	if err := json.Unmarshal(raw, &share); err != nil {
		return nil, err
	}
	members := make(map[string]PeerIdentity, len(share.Members))
	for _, m := range share.Members {
		if err := m.ValidatePeerID(); err != nil {
			return nil, err
		}
		members[m.PeerID] = m
	}
	return &GroupState{
		GroupID:     share.GroupID,
		Name:        share.Name,
		Epoch:       share.Epoch,
		Members:     members,
		EpochSecret: share.EpochSecret,
	}, nil
}

func (g *GroupState) EncryptGroupMessage(sender *LocalIdentity, plaintext []byte) (*GroupMessage, error) {
	senderID := sender.PublicIdentity().PeerID
	if _, ok := g.Members[senderID]; !ok {
		return nil, fmt.Errorf("%w: sender is not a group member", ErrGroupError)
	}
	gen := g.MessageCounter
	g.MessageCounter++

	key := deriveGenerationKey(g.EpochSecret, senderID, gen)
	aad := groupMessageAAD(g.GroupID, g.Epoch, senderID, gen)

	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrEncryptionFailed
	}
	padded := PadPlaintext(plaintext, PaddingBlockSize)
	ct := aead.Seal(nil, nonce[:], padded, aad)
	ctB64 := base64.StdEncoding.EncodeToString(ct)

	sigInput := append(append([]byte(nil), aad...), []byte(ctB64)...)
	return &GroupMessage{
		GroupID:      g.GroupID,
		Epoch:        g.Epoch,
		SenderPeerID: senderID,
		Generation:   gen,
		Nonce:        base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext:   ctB64,
		Signature:    sender.Sign(sigInput),
	}, nil
}

func (g *GroupState) DecryptGroupMessage(msg *GroupMessage) ([]byte, error) {
	if msg.GroupID != g.GroupID || msg.Epoch != g.Epoch {
		return nil, fmt.Errorf("%w: group id or epoch mismatch", ErrGroupError)
	}
	sender, ok := g.Members[msg.SenderPeerID]
	if !ok {
		return nil, fmt.Errorf("%w: unknown group sender", ErrGroupError)
	}

	aad := groupMessageAAD(msg.GroupID, msg.Epoch, msg.SenderPeerID, msg.Generation)
	sigInput := append(append([]byte(nil), aad...), []byte(msg.Ciphertext)...)
	if err := sender.VerifySignature(sigInput, msg.Signature); err != nil {
		return nil, err
	}

	key := deriveGenerationKey(g.EpochSecret, msg.SenderPeerID, msg.Generation)
	nonce, err := base64.StdEncoding.DecodeString(msg.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSize {
		return nil, ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(msg.Ciphertext)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	padded, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return UnpadPlaintext(padded, PaddingBlockSize)
}
