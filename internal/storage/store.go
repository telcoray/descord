package storage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/google/uuid"
	dcrypto "github.com/telcoray/descord/internal/crypto"
	"github.com/telcoray/descord/internal/web3"
)

var (
	ErrVaultExists   = errors.New("vault already exists")
	ErrVaultNotFound = errors.New("vault not found")
)

type MessageDeliveryStatus string

const (
	DeliverySending MessageDeliveryStatus = "sending" // queued, first attempt not finished
	DeliveryQueued  MessageDeliveryStatus = "queued"
	DeliverySent    MessageDeliveryStatus = "sent"
	DeliveryFailed  MessageDeliveryStatus = "failed"
)

// Limits on what people who are not contacts can store in the vault.
const (
	maxRequests           = 50
	maxMessagesPerRequest = 50
)

// ErrRequestLimit is temporary: accepting or deleting requests makes room again.
var ErrRequestLimit = errors.New("too many message requests")

type StoredContact struct {
	Identity     dcrypto.PeerIdentity  `json:"identity"`
	Endpoint     *string               `json:"endpoint"`
	PrekeyBundle *dcrypto.PrekeyBundle `json:"prekey_bundle,omitempty"`
	AddedAt      time.Time             `json:"added_at"`
}

type StoredMessage struct {
	ID             string                `json:"id"`
	PeerID         string                `json:"peer_id"`
	SenderPeerID   string                `json:"sender_peer_id"`
	Content        string                `json:"content"`
	Timestamp      time.Time             `json:"timestamp"`
	Outgoing       bool                  `json:"outgoing"`
	DeliveryStatus MessageDeliveryStatus `json:"delivery_status"`
}

type StoredGroupMessage struct {
	ID           string    `json:"id"`
	GroupID      string    `json:"group_id"`
	Epoch        uint64    `json:"epoch"`
	SenderPeerID string    `json:"sender_peer_id"`
	Content      string    `json:"content"`
	Timestamp    time.Time `json:"timestamp"`
	Outgoing     bool      `json:"outgoing"`
}

type PendingOutboundMessage struct {
	ID                 string    `json:"id"`
	MessageID          string    `json:"message_id,omitempty"`
	PeerID             string    `json:"peer_id"`
	Endpoint           string    `json:"endpoint"`
	SealedEnvelopeJSON string    `json:"sealed_envelope_json"`
	CreatedAt          time.Time `json:"created_at"`
	Attempts           uint32    `json:"attempts"`
}

type StoredPrivacySettings struct {
	TorEnabled               bool    `json:"tor_enabled"`
	TorSOCKS5Addr            string  `json:"tor_socks5_addr"`
	JitterMinMs              uint64  `json:"jitter_min_ms"`
	JitterMaxMs              uint64  `json:"jitter_max_ms"`
	CoverTrafficIntervalSecs *uint64 `json:"cover_traffic_interval_secs"`
	SendTypingIndicators     bool    `json:"send_typing_indicators"`
	SendReadReceipts         bool    `json:"send_read_receipts"`
	BroadcastOnlinePresence  bool    `json:"broadcast_online_presence"`
}

func DefaultPrivacySettings() StoredPrivacySettings {
	interval := uint64(30)
	return StoredPrivacySettings{
		TorEnabled:               false,
		TorSOCKS5Addr:            "127.0.0.1:9050",
		JitterMinMs:              50,
		JitterMaxMs:              250,
		CoverTrafficIntervalSecs: &interval,
		SendTypingIndicators:     false,
		SendReadReceipts:         false,
		BroadcastOnlinePresence:  false,
	}
}

type vaultState struct {
	Identity        dcrypto.IdentitySecretBundle      `json:"identity"`
	SignedPrekey    *dcrypto.SignedPrekeyPair         `json:"signed_prekey,omitempty"`
	Contacts        map[string]StoredContact          `json:"contacts"`
	Messages        map[string][]StoredMessage        `json:"messages"`
	PeerSessions    map[string]*dcrypto.PeerSessions  `json:"peer_sessions"`
	Groups          map[string]*dcrypto.GroupState    `json:"groups"`
	GroupMessages   map[string][]StoredGroupMessage   `json:"group_messages"`
	PrivacySettings StoredPrivacySettings             `json:"privacy_settings"`
	StealthKeys     *web3.StealthKeyBundle            `json:"stealth_keys,omitempty"`
	Web3Config      web3.Web3PrivacyConfig            `json:"web3_config"`
	ShieldedLedger  web3.ShieldedPoolLedger           `json:"shielded_ledger"`
	PendingOutbound []PendingOutboundMessage          `json:"pending_outbound"`
	SeenEnvelopes   []string                          `json:"seen_envelopes,omitempty"`
	// People who wrote to us but are not contacts yet.
	Requests map[string]StoredContact `json:"requests,omitempty"`
}

type EncryptedStore struct {
	path     string
	vaultKey *dcrypto.VaultKey
	identity *dcrypto.LocalIdentity
	state    vaultState
}

func CreateStore(path, passphrase string, displayName *string) (*EncryptedStore, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, ErrVaultExists
	}
	vk, err := dcrypto.DeriveNewVaultKey(passphrase)
	if err != nil {
		return nil, err
	}
	id, err := dcrypto.GenerateLocalIdentity(displayName)
	if err != nil {
		return nil, err
	}
	spk, err := dcrypto.GenerateSignedPrekeyPair(id)
	if err != nil {
		return nil, err
	}
	stealth, err := web3.GenerateStealthKeyBundle()
	if err != nil {
		return nil, err
	}

	s := &EncryptedStore{
		path:     path,
		vaultKey: vk,
		identity: id,
		state: vaultState{
			Identity:        id.ToBundle(),
			SignedPrekey:    spk,
			Contacts:        make(map[string]StoredContact),
			Messages:        make(map[string][]StoredMessage),
			PeerSessions:    make(map[string]*dcrypto.PeerSessions),
			Groups:          make(map[string]*dcrypto.GroupState),
			GroupMessages:   make(map[string][]StoredGroupMessage),
			PrivacySettings: DefaultPrivacySettings(),
			StealthKeys:     stealth,
			Web3Config:      web3.DefaultWeb3PrivacyConfig(),
		},
	}
	if err := s.Flush(); err != nil {
		return nil, err
	}
	return s, nil
}

func OpenStore(path, passphrase string) (*EncryptedStore, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrVaultNotFound
		}
		return nil, err
	}
	var blob dcrypto.EncryptedVaultBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return nil, err
	}
	vk, err := dcrypto.DeriveVaultKeyFromBlob(passphrase, &blob)
	if err != nil {
		return nil, err
	}
	var state vaultState
	if err := dcrypto.OpenVaultWithKey(vk, &blob, &state); err != nil {
		vk.Zeroize()
		return nil, err
	}
	id, err := dcrypto.LocalIdentityFromBundle(state.Identity)
	if err != nil {
		vk.Zeroize()
		return nil, err
	}

	needsFlush := false
	if state.SignedPrekey == nil {
		spk, err := dcrypto.GenerateSignedPrekeyPair(id)
		if err != nil {
			return nil, err
		}
		state.SignedPrekey = spk
		needsFlush = true
	}
	if state.StealthKeys == nil {
		sk, err := web3.GenerateStealthKeyBundle()
		if err != nil {
			return nil, err
		}
		state.StealthKeys = sk
		needsFlush = true
	}
	if state.Contacts == nil {
		state.Contacts = make(map[string]StoredContact)
	}
	if state.Messages == nil {
		state.Messages = make(map[string][]StoredMessage)
	}
	if state.PeerSessions == nil {
		state.PeerSessions = make(map[string]*dcrypto.PeerSessions)
	}
	if state.Groups == nil {
		state.Groups = make(map[string]*dcrypto.GroupState)
	}
	if state.GroupMessages == nil {
		state.GroupMessages = make(map[string][]StoredGroupMessage)
	}

	s := &EncryptedStore{
		path:     path,
		vaultKey: vk,
		identity: id,
		state:    state,
	}
	if needsFlush {
		if err := s.Flush(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *EncryptedStore) Flush() error {
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	s.state.Identity = s.identity.ToBundle()
	blob, err := dcrypto.SealVaultWithKey(s.vaultKey, &s.state)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(blob, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *EncryptedStore) Identity() *dcrypto.LocalIdentity       { return s.identity }
func (s *EncryptedStore) PublicIdentity() dcrypto.PeerIdentity   { return s.identity.PublicIdentity() }
func (s *EncryptedStore) SignedPrekey() *dcrypto.SignedPrekeyPair { return s.state.SignedPrekey }
func (s *EncryptedStore) SignedPrekeyBundle() dcrypto.PrekeyBundle {
	return s.state.SignedPrekey.ToBundle(s.identity)
}

func (s *EncryptedStore) UpsertContact(id dcrypto.PeerIdentity, endpoint *string, prekey *dcrypto.PrekeyBundle) (StoredContact, error) {
	if err := id.ValidatePeerID(); err != nil {
		return StoredContact{}, err
	}
	if existing, ok := s.state.Contacts[id.PeerID]; ok {
		if !existing.Identity.EqualKeys(id) {
			return StoredContact{}, dcrypto.ErrInvalidSignature
		}
	}
	c := StoredContact{
		Identity:     id,
		Endpoint:     endpoint,
		PrekeyBundle: prekey,
		AddedAt:      time.Now().UTC(),
	}
	s.state.Contacts[id.PeerID] = c
	delete(s.state.Requests, id.PeerID)
	return c, s.Flush()
}

func (s *EncryptedStore) GetContact(peerID string) (StoredContact, bool) {
	c, ok := s.state.Contacts[peerID]
	return c, ok
}

func (s *EncryptedStore) ListContacts() []StoredContact { return sortedContacts(s.state.Contacts) }

func sortedContacts(contacts map[string]StoredContact) []StoredContact {
	out := make([]StoredContact, 0, len(contacts))
	for _, c := range contacts {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AddedAt.Before(out[j].AddedAt) })
	return out
}

func (s *EncryptedStore) AppendMessage(peerID, senderPeerID, content string, outgoing bool, status MessageDeliveryStatus) (StoredMessage, error) {
	msg := StoredMessage{
		ID:             uuid.NewString(),
		PeerID:         peerID,
		SenderPeerID:   senderPeerID,
		Content:        content,
		Timestamp:      time.Now().UTC(),
		Outgoing:       outgoing,
		DeliveryStatus: status,
	}
	s.state.Messages[peerID] = append(s.state.Messages[peerID], msg)
	return msg, s.Flush()
}

// AppendOutgoing stores a message and queues it for delivery in a single write, so a
// crash cannot leave a message that is shown but never sent.
func (s *EncryptedStore) AppendOutgoing(peerID, content, endpoint, sealedJSON string) (StoredMessage, error) {
	now := time.Now().UTC()
	msg := StoredMessage{
		ID:             uuid.NewString(),
		PeerID:         peerID,
		SenderPeerID:   s.PublicIdentity().PeerID,
		Content:        content,
		Timestamp:      now,
		Outgoing:       true,
		DeliveryStatus: DeliverySending,
	}
	s.state.Messages[peerID] = append(s.state.Messages[peerID], msg)
	s.state.PendingOutbound = append(s.state.PendingOutbound, PendingOutboundMessage{
		ID:                 uuid.NewString(),
		MessageID:          msg.ID,
		PeerID:             peerID,
		Endpoint:           endpoint,
		SealedEnvelopeJSON: sealedJSON,
		CreatedAt:          now,
	})
	return msg, s.Flush()
}

// NextPendingOutbound returns the oldest queued message for a contact.
func (s *EncryptedStore) NextPendingOutbound(peerID string) (PendingOutboundMessage, bool) {
	for _, item := range s.state.PendingOutbound {
		if item.PeerID == peerID {
			return item, true
		}
	}
	return PendingOutboundMessage{}, false
}

func (s *EncryptedStore) HasMessageFrom(peerID string) bool {
	for _, m := range s.state.Messages[peerID] {
		if !m.Outgoing {
			return true
		}
	}
	return false
}

// CheckRequestLimits tells whether a message from a non-contact can be stored.
func (s *EncryptedStore) CheckRequestLimits(peerID string) error {
	_, exists := s.state.Requests[peerID]
	if (!exists && len(s.state.Requests) >= maxRequests) ||
		len(s.state.Messages[peerID]) >= maxMessagesPerRequest {
		return ErrRequestLimit
	}
	return nil
}

// SaveRequest records someone who is not a contact. The ticket may be nil: the request
// can then be read, but not answered until their invite code is added.
func (s *EncryptedStore) SaveRequest(id dcrypto.PeerIdentity, ticket *dcrypto.ContactTicket) error {
	req, exists := s.state.Requests[id.PeerID]
	if !exists {
		req = StoredContact{AddedAt: time.Now().UTC()}
	}
	req.Identity = id
	if ticket != nil {
		req.Endpoint = ticket.Endpoint
		req.PrekeyBundle = ticket.PrekeyBundle
	}
	if s.state.Requests == nil {
		s.state.Requests = make(map[string]StoredContact)
	}
	s.state.Requests[id.PeerID] = req
	return s.Flush()
}

func (s *EncryptedStore) GetRequest(peerID string) (StoredContact, bool) {
	r, ok := s.state.Requests[peerID]
	return r, ok
}

func (s *EncryptedStore) ListRequests() []StoredContact { return sortedContacts(s.state.Requests) }

func (s *EncryptedStore) DeleteRequest(peerID string) error {
	if _, ok := s.state.Requests[peerID]; !ok {
		return nil
	}
	delete(s.state.Requests, peerID)
	delete(s.state.Messages, peerID)
	return s.Flush()
}

func (s *EncryptedStore) UpdateMessageStatus(peerID, messageID string, status MessageDeliveryStatus) (*StoredMessage, error) {
	list := s.state.Messages[peerID]
	for i := range list {
		if list[i].ID == messageID {
			if list[i].DeliveryStatus == status {
				return nil, nil
			}
			list[i].DeliveryStatus = status
			s.state.Messages[peerID] = list
			cp := list[i]
			return &cp, s.Flush()
		}
	}
	return nil, nil
}

func (s *EncryptedStore) GetMessages(peerID string) []StoredMessage {
	list := s.state.Messages[peerID]
	out := make([]StoredMessage, len(list))
	copy(out, list)
	return out
}

func (s *EncryptedStore) RatchetEncrypt(peerID string, plaintext []byte) (*dcrypto.RatchetMessage, error) {
	contact, ok := s.state.Contacts[peerID]
	if !ok {
		return nil, errors.New("unknown contact peer_id")
	}
	ps := s.state.PeerSessions[peerID]
	if ps == nil {
		ps = &dcrypto.PeerSessions{}
		s.state.PeerSessions[peerID] = ps
	}
	rm, err := ps.Encrypt(s.identity, contact.PrekeyBundle, plaintext)
	if err != nil {
		return nil, err
	}
	if rm != nil {
		if err := s.Flush(); err != nil {
			return nil, err
		}
	}
	return rm, nil
}

func (s *EncryptedStore) RatchetDecrypt(sender *dcrypto.PeerIdentity, msg *dcrypto.RatchetMessage) ([]byte, error) {
	ps := s.state.PeerSessions[sender.PeerID]
	if ps == nil {
		ps = &dcrypto.PeerSessions{}
		s.state.PeerSessions[sender.PeerID] = ps
	}
	pt, err := ps.Decrypt(s.identity, s.state.SignedPrekey, sender, msg)
	if err != nil {
		return nil, err
	}
	return pt, s.Flush()
}

// Groups are copied on the way in and out: callers keep using them (e.g. Wails
// serializes return values) after releasing the lock that guards the store.

func (s *EncryptedStore) UpsertGroup(g *dcrypto.GroupState) error {
	s.state.Groups[g.GroupID] = g.Clone()
	return s.Flush()
}

func (s *EncryptedStore) GetGroup(groupID string) (*dcrypto.GroupState, bool) {
	g, ok := s.state.Groups[groupID]
	if !ok {
		return nil, false
	}
	return g.Clone(), true
}

func (s *EncryptedStore) ListGroups() []*dcrypto.GroupState {
	out := make([]*dcrypto.GroupState, 0, len(s.state.Groups))
	for _, g := range s.state.Groups {
		out = append(out, g.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

func (s *EncryptedStore) AppendGroupMessage(groupID string, epoch uint64, senderPeerID, content string, outgoing bool) (StoredGroupMessage, error) {
	msg := StoredGroupMessage{
		ID:           uuid.NewString(),
		GroupID:      groupID,
		Epoch:        epoch,
		SenderPeerID: senderPeerID,
		Content:      content,
		Timestamp:    time.Now().UTC(),
		Outgoing:     outgoing,
	}
	s.state.GroupMessages[groupID] = append(s.state.GroupMessages[groupID], msg)
	return msg, s.Flush()
}

func (s *EncryptedStore) GetGroupMessages(groupID string) []StoredGroupMessage {
	list := s.state.GroupMessages[groupID]
	out := make([]StoredGroupMessage, len(list))
	copy(out, list)
	return out
}

func (s *EncryptedStore) PrivacySettings() StoredPrivacySettings { return s.state.PrivacySettings }
func (s *EncryptedStore) UpdatePrivacySettings(cfg StoredPrivacySettings) (StoredPrivacySettings, error) {
	s.state.PrivacySettings = cfg
	return cfg, s.Flush()
}

func (s *EncryptedStore) StealthKeys() *web3.StealthKeyBundle    { return s.state.StealthKeys }
func (s *EncryptedStore) Web3Config() web3.Web3PrivacyConfig     { return s.state.Web3Config }
func (s *EncryptedStore) UpdateWeb3Config(cfg web3.Web3PrivacyConfig) (web3.Web3PrivacyConfig, error) {
	s.state.Web3Config = cfg
	return cfg, s.Flush()
}

func (s *EncryptedStore) ShieldedLedger() *web3.ShieldedPoolLedger { return &s.state.ShieldedLedger }

func (s *EncryptedStore) EnqueueOutbound(messageID, peerID, endpoint, sealedJSON string) (PendingOutboundMessage, error) {
	item := PendingOutboundMessage{
		ID:                 uuid.NewString(),
		MessageID:          messageID,
		PeerID:             peerID,
		Endpoint:           endpoint,
		SealedEnvelopeJSON: sealedJSON,
		CreatedAt:          time.Now().UTC(),
		Attempts:           1,
	}
	s.state.PendingOutbound = append(s.state.PendingOutbound, item)
	return item, s.Flush()
}

func (s *EncryptedStore) ListPendingOutbound() []PendingOutboundMessage {
	out := make([]PendingOutboundMessage, len(s.state.PendingOutbound))
	copy(out, s.state.PendingOutbound)
	return out
}

func (s *EncryptedStore) RemovePendingOutbound(id string) error {
	next := s.state.PendingOutbound[:0]
	changed := false
	for _, item := range s.state.PendingOutbound {
		if item.ID == id {
			changed = true
			continue
		}
		next = append(next, item)
	}
	s.state.PendingOutbound = next
	if changed {
		return s.Flush()
	}
	return nil
}

func (s *EncryptedStore) BumpPendingOutboundAttempt(id string) (uint32, error) {
	for i := range s.state.PendingOutbound {
		if s.state.PendingOutbound[i].ID == id {
			s.state.PendingOutbound[i].Attempts++
			return s.state.PendingOutbound[i].Attempts, s.Flush()
		}
	}
	return 0, nil
}

const maxSeenEnvelopes = 256

func (s *EncryptedStore) HasSeenEnvelope(hash string) bool {
	for _, h := range s.state.SeenEnvelopes {
		if h == hash {
			return true
		}
	}
	return false
}

func (s *EncryptedStore) MarkEnvelopeSeen(hash string) error {
	if s.HasSeenEnvelope(hash) {
		return nil
	}
	s.state.SeenEnvelopes = append(s.state.SeenEnvelopes, hash)
	if len(s.state.SeenEnvelopes) > maxSeenEnvelopes {
		s.state.SeenEnvelopes = s.state.SeenEnvelopes[len(s.state.SeenEnvelopes)-maxSeenEnvelopes:]
	}
	return s.Flush()
}
