package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	dcrypto "github.com/telcoray/descord/internal/crypto"
	p2pnet "github.com/telcoray/descord/internal/net"
	"github.com/telcoray/descord/internal/storage"
	"github.com/telcoray/descord/internal/web3"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"lukechampine.com/blake3"
)

type BroadcastTxResult struct {
	Signed            *web3.SignedEIP1559Tx `json:"signed"`
	BroadcastTxHash   *string               `json:"broadcast_tx_hash"`
	ViaPrivateMempool bool                  `json:"via_private_mempool"`
}

type App struct {
	ctx       context.Context
	vaultPath string

	mu     sync.Mutex
	store  *storage.EncryptedStore
	node   *p2pnet.Libp2pNode
	bgStop context.CancelFunc
}

func NewApp() *App {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		cfgDir = "."
	}
	return &App{
		vaultPath: filepath.Join(cfgDir, "Descord", "descord-go.vault"),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

func (a *App) shutdown(_ context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bgStop != nil {
		a.bgStop()
	}
	if a.node != nil {
		_ = a.node.Close()
	}
}

func toTransportConfig(s storage.StoredPrivacySettings) p2pnet.PrivacyTransportConfig {
	return p2pnet.PrivacyTransportConfig{
		TorEnabled:               s.TorEnabled,
		TorSOCKS5Addr:            s.TorSOCKS5Addr,
		PacketPadBytes:           512,
		JitterMinMs:              s.JitterMinMs,
		JitterMaxMs:              s.JitterMaxMs,
		CoverTrafficIntervalSecs: s.CoverTrafficIntervalSecs,
		SendTypingIndicators:     s.SendTypingIndicators,
		SendReadReceipts:         s.SendReadReceipts,
		BroadcastOnlinePresence:  s.BroadcastOnlinePresence,
	}
}

func (a *App) emit(event string, payload any) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, event, payload)
	}
}

func (a *App) startP2PAndWorkersLocked(transportSeed [32]byte) error {
	if a.node != nil {
		return nil
	}
	node, err := p2pnet.BindLibp2pNode(transportSeed, false)
	if err != nil {
		// Fallback to local-only libp2p if restricted network prevents 0.0.0.0 bind.
		node, err = p2pnet.BindLibp2pNode(transportSeed, true)
		if err != nil {
			return err
		}
	}
	a.node = node

	// Register synchronous handler so AckOK is ONLY returned after decrypt & vault persist.
	node.SetHandler(a.handleIncomingPacket)

	bgCtx, cancel := context.WithCancel(context.Background())
	a.bgStop = cancel

	// Background retry queue + periodic cover-traffic chaff worker
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		var tick uint64
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				tick++
				a.flushPendingOutbound("")
				a.maybeSendCoverChaff(tick)
			}
		}
	}()

	return nil
}

func envelopeFingerprint(env *dcrypto.SealedEnvelope) string {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("descord-env-id-v1"))
	_, _ = h.Write([]byte(env.RecipientPeerID))
	_, _ = h.Write([]byte(env.EphemeralPubKey))
	_, _ = h.Write([]byte(env.Nonce))
	_, _ = h.Write([]byte(env.Ciphertext))
	return hex.EncodeToString(h.Sum(nil))
}

func (a *App) handleIncomingPacket(pkt *p2pnet.WirePacket) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return errors.New("vault is locked")
	}

	if pkt.Sealed != nil {
		envHash := envelopeFingerprint(pkt.Sealed)
		// If a previous AckOK was lost on the wire and the sender retries the exact
		// same SealedEnvelope, acknowledge it cleanly without duplicating chat history.
		if a.store.HasSeenEnvelope(envHash) {
			return nil
		}

		// Failures that depend only on the envelope are final (ErrRejected);
		// storage errors are not, so the sender retries those.
		unsealed, err := dcrypto.UnsealMessage(a.store.Identity(), pkt.Sealed)
		if err != nil {
			return fmt.Errorf("%w: %v", p2pnet.ErrRejected, err)
		}
		senderID := unsealed.Sender.PeerID
		// Key-pinning check: if contact exists, public keys must match verbatim.
		if existing, ok := a.store.GetContact(senderID); ok {
			if !existing.Identity.EqualKeys(unsealed.Sender) {
				return fmt.Errorf("%w: %v", p2pnet.ErrRejected, dcrypto.ErrInvalidSignature)
			}
		}

		var content string
		switch {
		case unsealed.Payload.Ratchet != nil:
			pt, err := a.store.RatchetDecrypt(&unsealed.Sender, unsealed.Payload.Ratchet)
			if err != nil {
				if pt == nil { // not decryptable, as opposed to decrypted but not saved
					return fmt.Errorf("%w: %v", p2pnet.ErrRejected, err)
				}
				return err
			}
			content = string(pt)
		case unsealed.Payload.PlainBytes != nil:
			content = *unsealed.Payload.PlainBytes
		default:
			return fmt.Errorf("%w: empty sealed payload", p2pnet.ErrRejected)
		}

		saved, err := a.store.AppendMessage(senderID, senderID, content, false, storage.DeliverySent)
		if err != nil {
			return err
		}
		_ = a.store.MarkEnvelopeSeen(envHash)
		a.emit("descord://incoming-message", saved)
		return nil
	}

	if pkt.GroupEpochShare != nil {
		contact, ok := a.store.GetContact(pkt.GroupEpochShare.SenderPeerID)
		if !ok {
			return errors.New("unknown group epoch share sender")
		}
		newGrp, err := dcrypto.ApplyEpochShare(a.store.Identity(), &contact.Identity, pkt.GroupEpochShare)
		if err != nil {
			return err
		}
		if existing, ok := a.store.GetGroup(newGrp.GroupID); ok {
			// Anti-group-takeover check: only existing active members may rotate epochs.
			if _, isMember := existing.Members[pkt.GroupEpochShare.SenderPeerID]; !isMember {
				return errors.New("sender is not an active member of group")
			}
			if existing.Epoch >= newGrp.Epoch {
				return nil
			}
		}
		if err := a.store.UpsertGroup(newGrp); err != nil {
			return err
		}
		a.emit("descord://group-updated", newGrp)
		return nil
	}

	if pkt.GroupMessage != nil {
		grp, ok := a.store.GetGroup(pkt.GroupMessage.GroupID)
		if !ok {
			return errors.New("unknown group")
		}
		pt, err := grp.DecryptGroupMessage(pkt.GroupMessage)
		if err != nil {
			return err
		}
		saved, err := a.store.AppendGroupMessage(
			pkt.GroupMessage.GroupID,
			pkt.GroupMessage.Epoch,
			pkt.GroupMessage.SenderPeerID,
			string(pt),
			false,
		)
		if err != nil {
			return err
		}
		a.emit("descord://incoming-group-message", saved)
		return nil
	}
	return nil
}

func (a *App) flushPendingOutbound(onlyPeerID string) int {
	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return 0
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	node := a.node
	allPending := a.store.ListPendingOutbound()
	pending := make([]storage.PendingOutboundMessage, 0, len(allPending))
	for _, item := range allPending {
		if onlyPeerID != "" && item.PeerID != onlyPeerID {
			continue
		}
		if c, ok := a.store.GetContact(item.PeerID); ok && c.Endpoint != nil {
			item.Endpoint = *c.Endpoint
		}
		pending = append(pending, item)
	}
	a.mu.Unlock()

	unreachable := make(map[string]bool)
	delivered := 0

	for _, item := range pending {
		if unreachable[item.PeerID] {
			continue
		}
		var env dcrypto.SealedEnvelope
		if err := json.Unmarshal([]byte(item.SealedEnvelopeJSON), &env); err != nil {
			a.mu.Lock()
			if a.store != nil {
				_ = a.store.RemovePendingOutbound(item.ID)
				if item.MessageID != "" {
					if updated, err := a.store.UpdateMessageStatus(item.PeerID, item.MessageID, storage.DeliveryFailed); err == nil && updated != nil {
						a.emit("descord://message-status-updated", *updated)
					}
				}
			}
			a.mu.Unlock()
			continue
		}

		err := node.SendPacket(context.Background(), item.Endpoint, &p2pnet.WirePacket{Sealed: &env}, cfg)
		a.mu.Lock()
		if a.store != nil {
			if err == nil {
				delivered++
				_ = a.store.RemovePendingOutbound(item.ID)
				if item.MessageID != "" {
					if updated, err := a.store.UpdateMessageStatus(item.PeerID, item.MessageID, storage.DeliverySent); err == nil && updated != nil {
						a.emit("descord://message-status-updated", *updated)
					}
				}
			} else if p2pnet.IsPermanentSendError(err) {
				// Resending cannot help and would hold back every later message.
				_ = a.store.RemovePendingOutbound(item.ID)
				if item.MessageID != "" {
					if updated, err := a.store.UpdateMessageStatus(item.PeerID, item.MessageID, storage.DeliveryFailed); err == nil && updated != nil {
						a.emit("descord://message-status-updated", *updated)
					}
				}
			} else {
				// Keep status as Queued while retrying automatically so users are never
				// misled into manually re-sending duplicate messages.
				_, _ = a.store.BumpPendingOutboundAttempt(item.ID)
			}
		}
		a.mu.Unlock()

		if err != nil && !p2pnet.IsPermanentSendError(err) {
			unreachable[item.PeerID] = true
		}
	}
	return delivered
}

func (a *App) maybeSendCoverChaff(tick uint64) {
	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return
	}
	ps := a.store.PrivacySettings()
	if ps.CoverTrafficIntervalSecs == nil || *ps.CoverTrafficIntervalSecs == 0 {
		a.mu.Unlock()
		return
	}
	every := *ps.CoverTrafficIntervalSecs / 15
	if every < 1 {
		every = 1
	}
	if tick%every != 0 {
		a.mu.Unlock()
		return
	}
	contacts := a.store.ListContacts()
	if len(contacts) == 0 {
		a.mu.Unlock()
		return
	}
	target := contacts[int(tick)%len(contacts)].Endpoint
	cfg := toTransportConfig(ps)
	node := a.node
	a.mu.Unlock()

	if target != nil && *target != "" {
		_ = node.SendPacket(context.Background(), *target, &p2pnet.WirePacket{
			CoverChaff: p2pnet.GenerateCoverChaff(cfg.PacketPadBytes),
		}, cfg)
	}
}

// ── Bound Wails v2 RPC Methods ──

func (a *App) VaultExists() bool {
	_, err := os.Stat(a.vaultPath)
	return err == nil
}

func (a *App) CreateVault(passphrase string, displayName *string) (dcrypto.PeerIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	store, err := storage.CreateStore(a.vaultPath, passphrase, displayName)
	if err != nil {
		return dcrypto.PeerIdentity{}, err
	}
	a.store = store
	if err := a.startP2PAndWorkersLocked(store.Identity().DeriveTransportKey()); err != nil {
		return dcrypto.PeerIdentity{}, err
	}
	return store.PublicIdentity(), nil
}

func (a *App) UnlockVault(passphrase string) (dcrypto.PeerIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	store, err := storage.OpenStore(a.vaultPath, passphrase)
	if err != nil {
		return dcrypto.PeerIdentity{}, err
	}
	a.store = store
	if err := a.startP2PAndWorkersLocked(store.Identity().DeriveTransportKey()); err != nil {
		return dcrypto.PeerIdentity{}, err
	}
	return store.PublicIdentity(), nil
}

func (a *App) GetIdentity() (dcrypto.PeerIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return dcrypto.PeerIdentity{}, errors.New("vault is locked")
	}
	return a.store.PublicIdentity(), nil
}

func (a *App) ExportContactTicket() (dcrypto.ContactTicket, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return dcrypto.ContactTicket{}, errors.New("vault is locked")
	}
	var epPtr *string
	if a.node != nil {
		if ep, err := a.node.EndpointString(); err == nil {
			epPtr = &ep
		}
	}
	bundle := a.store.SignedPrekeyBundle()
	return a.store.Identity().CreateContactTicket(epPtr, &bundle), nil
}

func (a *App) ImportContactTicket(ticket dcrypto.ContactTicket) (storage.StoredContact, error) {
	if err := ticket.Verify(); err != nil {
		return storage.StoredContact{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return storage.StoredContact{}, errors.New("vault is locked")
	}
	return a.store.UpsertContact(ticket.Identity, ticket.Endpoint, ticket.PrekeyBundle)
}

func (a *App) ListContacts() ([]storage.StoredContact, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	return a.store.ListContacts(), nil
}

func (a *App) GetMessages(peerID string) ([]storage.StoredMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	return a.store.GetMessages(peerID), nil
}

func (a *App) SendP2pMessage(peerID, content string) (storage.StoredMessage, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return storage.StoredMessage{}, errors.New("message cannot be empty")
	}

	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return storage.StoredMessage{}, errors.New("vault is locked")
	}
	contact, ok := a.store.GetContact(peerID)
	if !ok {
		a.mu.Unlock()
		return storage.StoredMessage{}, errors.New("unknown contact peer_id")
	}
	if contact.Endpoint == nil || *contact.Endpoint == "" {
		a.mu.Unlock()
		return storage.StoredMessage{}, errors.New("contact has no P2P endpoint")
	}

	var payload dcrypto.SealedPayload
	rm, err := a.store.RatchetEncrypt(peerID, []byte(trimmed))
	if err != nil {
		a.mu.Unlock()
		return storage.StoredMessage{}, err
	}
	if rm != nil {
		payload.Ratchet = rm
	} else {
		t := trimmed
		payload.PlainBytes = &t
	}

	sealed, err := dcrypto.SealMessage(a.store.Identity(), &contact.Identity, payload)
	if err != nil {
		a.mu.Unlock()
		return storage.StoredMessage{}, err
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	endpoint := *contact.Endpoint
	selfID := a.store.PublicIdentity().PeerID
	node := a.node
	a.mu.Unlock()

	sendErr := node.SendPacket(context.Background(), endpoint, &p2pnet.WirePacket{Sealed: sealed}, cfg)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return storage.StoredMessage{}, errors.New("vault is locked")
	}
	status := storage.DeliverySent
	queue := sendErr != nil && !p2pnet.IsPermanentSendError(sendErr)
	if queue {
		status = storage.DeliveryQueued
	} else if sendErr != nil {
		status = storage.DeliveryFailed
	}
	saved, err := a.store.AppendMessage(peerID, selfID, trimmed, true, status)
	if err != nil {
		return storage.StoredMessage{}, err
	}
	if queue {
		rawEnv, _ := json.Marshal(sealed)
		_, _ = a.store.EnqueueOutbound(saved.ID, peerID, endpoint, string(rawEnv))
	}
	return saved, nil
}

func (a *App) RetryQueuedMessages(peerID *string) (int, error) {
	pid := ""
	if peerID != nil {
		pid = *peerID
	}
	return a.flushPendingOutbound(pid), nil
}

func (a *App) GetPrivacySettings() (storage.StoredPrivacySettings, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return storage.StoredPrivacySettings{}, errors.New("vault is locked")
	}
	return a.store.PrivacySettings(), nil
}

func (a *App) UpdatePrivacySettings(settings storage.StoredPrivacySettings) (storage.StoredPrivacySettings, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return storage.StoredPrivacySettings{}, errors.New("vault is locked")
	}
	return a.store.UpdatePrivacySettings(settings)
}

func (a *App) CreateGroup(groupID, name string) (*dcrypto.GroupState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	grp, err := dcrypto.CreateGroup(groupID, name, a.store.Identity())
	if err != nil {
		return nil, err
	}
	return grp, a.store.UpsertGroup(grp)
}

func (a *App) ListGroups() ([]*dcrypto.GroupState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	return a.store.ListGroups(), nil
}

func (a *App) AddGroupMember(groupID, peerID string) (*dcrypto.GroupState, error) {
	type target struct {
		ep  string
		env *dcrypto.EncryptedEnvelope
	}
	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	contact, ok := a.store.GetContact(peerID)
	if !ok {
		a.mu.Unlock()
		return nil, errors.New("contact not found")
	}
	grp, ok := a.store.GetGroup(groupID)
	if !ok {
		a.mu.Unlock()
		return nil, errors.New("group not found")
	}
	deliveries, err := grp.AddMember(a.store.Identity(), contact.Identity)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if err := a.store.UpsertGroup(grp); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	var targets []target
	for _, d := range deliveries {
		if c, ok := a.store.GetContact(d.PeerID); ok && c.Endpoint != nil {
			targets = append(targets, target{ep: *c.Endpoint, env: d.Envelope})
		}
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	node := a.node
	a.mu.Unlock()

	for _, t := range targets {
		_ = node.SendPacket(context.Background(), t.ep, &p2pnet.WirePacket{GroupEpochShare: t.env}, cfg)
	}
	return grp, nil
}

func (a *App) RemoveGroupMember(groupID, peerID string) (*dcrypto.GroupState, error) {
	type target struct {
		ep  string
		env *dcrypto.EncryptedEnvelope
	}
	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	if peerID == a.store.PublicIdentity().PeerID {
		a.mu.Unlock()
		return nil, errors.New("cannot remove yourself from the group")
	}
	grp, ok := a.store.GetGroup(groupID)
	if !ok {
		a.mu.Unlock()
		return nil, errors.New("group not found")
	}
	deliveries, err := grp.RemoveMember(a.store.Identity(), peerID)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if err := a.store.UpsertGroup(grp); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	var targets []target
	for _, d := range deliveries {
		if c, ok := a.store.GetContact(d.PeerID); ok && c.Endpoint != nil {
			targets = append(targets, target{ep: *c.Endpoint, env: d.Envelope})
		}
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	node := a.node
	a.mu.Unlock()

	for _, t := range targets {
		_ = node.SendPacket(context.Background(), t.ep, &p2pnet.WirePacket{GroupEpochShare: t.env}, cfg)
	}
	return grp, nil
}

func (a *App) GetGroupMessages(groupID string) ([]storage.StoredGroupMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	return a.store.GetGroupMessages(groupID), nil
}

func (a *App) SendGroupMessage(groupID, content string) (storage.StoredGroupMessage, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return storage.StoredGroupMessage{}, errors.New("message cannot be empty")
	}

	a.mu.Lock()
	if a.store == nil || a.node == nil {
		a.mu.Unlock()
		return storage.StoredGroupMessage{}, errors.New("vault is locked")
	}
	grp, ok := a.store.GetGroup(groupID)
	if !ok {
		a.mu.Unlock()
		return storage.StoredGroupMessage{}, errors.New("group not found")
	}
	gmsg, err := grp.EncryptGroupMessage(a.store.Identity(), []byte(trimmed))
	if err != nil {
		a.mu.Unlock()
		return storage.StoredGroupMessage{}, err
	}
	if err := a.store.UpsertGroup(grp); err != nil {
		a.mu.Unlock()
		return storage.StoredGroupMessage{}, err
	}
	selfID := a.store.PublicIdentity().PeerID
	var endpoints []string
	for memberID := range grp.Members {
		if memberID == selfID {
			continue
		}
		if c, ok := a.store.GetContact(memberID); ok && c.Endpoint != nil {
			endpoints = append(endpoints, *c.Endpoint)
		}
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	node := a.node
	a.mu.Unlock()

	for _, ep := range endpoints {
		_ = node.SendPacket(context.Background(), ep, &p2pnet.WirePacket{GroupMessage: gmsg}, cfg)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return storage.StoredGroupMessage{}, errors.New("vault is locked")
	}
	return a.store.AppendGroupMessage(groupID, gmsg.Epoch, selfID, trimmed, true)
}

// ── Web3 & Shielded Pool Commands ──

func (a *App) GetWalletAddress() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("vault is locked")
	}
	return web3.SecretKeyToEthAddress(a.store.StealthKeys().PrimaryEOASecret())
}

func (a *App) GetOnchainBalance() (string, error) {
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return "", errors.New("vault is locked")
	}
	addr, err := web3.SecretKeyToEthAddress(a.store.StealthKeys().PrimaryEOASecret())
	cfg := a.store.Web3Config()
	a.mu.Unlock()
	if err != nil {
		return "", err
	}
	return web3.GetEthBalance(context.Background(), cfg, addr)
}

func (a *App) GetStealthMetaAddress() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("vault is locked")
	}
	meta, err := a.store.StealthKeys().MetaAddress()
	if err != nil {
		return "", err
	}
	return meta.ToURI(), nil
}

func (a *App) PrepareStealthPayment(recipientMetaURI string, metadata *string) (*web3.StealthAnnouncement, error) {
	meta, err := web3.ParseStealthMetaURI(recipientMetaURI)
	if err != nil {
		return nil, err
	}
	return web3.GenerateStealthAddress(meta, metadata)
}

func (a *App) ScanStealthAnnouncements(announcements []web3.StealthAnnouncement) ([]web3.StealthAnnouncement, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	owned := make([]web3.StealthAnnouncement, 0)
	for _, ann := range announcements {
		annCopy := ann
		_, ok, err := a.store.StealthKeys().ScanAndDeriveKey(&annCopy)
		if err != nil {
			return nil, err
		}
		if ok {
			owned = append(owned, ann)
		}
	}
	return owned, nil
}

func (a *App) SendStealthPaymentNotice(peerID, recipientMetaURI string, metadata *string) (*web3.StealthAnnouncement, error) {
	ann, err := a.PrepareStealthPayment(recipientMetaURI, metadata)
	if err != nil {
		return nil, err
	}
	metaText := "-"
	if ann.Metadata != nil && *ann.Metadata != "" {
		metaText = *ann.Metadata
	}
	notice := fmt.Sprintf(
		"[ERC-5564 Stealth Payment Notice] address=%s ephemeral=%s view_tag=%d meta=%s",
		ann.StealthAddress,
		ann.EphemeralPubKey,
		ann.ViewTag,
		metaText,
	)
	if _, err := a.SendP2pMessage(peerID, notice); err != nil {
		return nil, err
	}
	return ann, nil
}

func (a *App) ScanOnchainStealthLogs(announcerAddress, fromBlock, toBlock string) ([]web3.StealthAnnouncement, error) {
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	cfg := a.store.Web3Config()
	a.mu.Unlock()

	fetched, err := web3.FetchERC5564Announcements(context.Background(), cfg, announcerAddress, fromBlock, toBlock)
	if err != nil {
		return nil, err
	}
	return a.ScanStealthAnnouncements(fetched)
}

func parseBigInt(s, label string) (*big.Int, error) {
	v, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	if !ok || v.Sign() < 0 {
		return nil, fmt.Errorf("invalid %s", label)
	}
	return v, nil
}

func (a *App) signAndMaybeBroadcast(
	secretKey []byte,
	cfg web3.Web3PrivacyConfig,
	to, valueWei string,
	nonce uint64,
	priorityGwei, maxFeeGwei string,
	gasLimit uint64,
	dataHex string,
	broadcast bool,
) (*BroadcastTxResult, error) {
	val, err := parseBigInt(valueWei, "value_wei")
	if err != nil {
		return nil, err
	}
	prio, err := parseBigInt(priorityGwei, "max_priority_fee_gwei")
	if err != nil {
		return nil, err
	}
	maxFee, err := parseBigInt(maxFeeGwei, "max_fee_gwei")
	if err != nil {
		return nil, err
	}
	gwei := big.NewInt(1_000_000_000)

	tx := web3.EIP1559Tx{
		ChainID:              cfg.ChainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: new(big.Int).Mul(prio, gwei),
		MaxFeePerGas:         new(big.Int).Mul(maxFee, gwei),
		GasLimit:             gasLimit,
		To:                   to,
		ValueWei:             val,
		DataHex:              dataHex,
	}
	signed, err := tx.Sign(secretKey)
	if err != nil {
		return nil, err
	}

	var hashPtr *string
	if broadcast {
		var h string
		if cfg.PrivateMempoolOnly {
			h, err = web3.SendPrivateRawTransaction(context.Background(), cfg, signed.RawTxHex)
		} else {
			res, rpcErr := web3.JSONRPCCall(context.Background(), cfg, "eth_sendRawTransaction", []any{signed.RawTxHex})
			if rpcErr != nil {
				err = rpcErr
			} else {
				err = json.Unmarshal(res, &h)
			}
		}
		if err != nil {
			return nil, err
		}
		hashPtr = &h
	}
	return &BroadcastTxResult{
		Signed:            signed,
		BroadcastTxHash:   hashPtr,
		ViaPrivateMempool: cfg.PrivateMempoolOnly,
	}, nil
}

func (a *App) SignAndBroadcastEip1559Tx(
	to, valueWei string,
	nonce uint64,
	maxPriorityFeeGwei, maxFeeGwei string,
	gasLimit uint64,
	dataHex *string,
	broadcast bool,
) (*BroadcastTxResult, error) {
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	secret := a.store.StealthKeys().PrimaryEOASecret()
	cfg := a.store.Web3Config()
	a.mu.Unlock()

	data := ""
	if dataHex != nil {
		data = *dataHex
	}
	return a.signAndMaybeBroadcast(secret, cfg, to, valueWei, nonce, maxPriorityFeeGwei, maxFeeGwei, gasLimit, data, broadcast)
}

func (a *App) SignStealthSweepTx(
	announcement web3.StealthAnnouncement,
	to, valueWei string,
	nonce uint64,
	maxPriorityFeeGwei, maxFeeGwei string,
	gasLimit uint64,
	broadcast bool,
) (*BroadcastTxResult, error) {
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	keyHex, owned, err := a.store.StealthKeys().ScanAndDeriveKey(&announcement)
	cfg := a.store.Web3Config()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !owned {
		return nil, errors.New("stealth announcement does not belong to this vault")
	}
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, err
	}
	return a.signAndMaybeBroadcast(keyBytes, cfg, to, valueWei, nonce, maxPriorityFeeGwei, maxFeeGwei, gasLimit, "", broadcast)
}

func (a *App) GetWeb3PrivacyConfig() (web3.Web3PrivacyConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return web3.Web3PrivacyConfig{}, errors.New("vault is locked")
	}
	return a.store.Web3Config(), nil
}

func (a *App) UpdateWeb3PrivacyConfig(cfg web3.Web3PrivacyConfig) (web3.Web3PrivacyConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return web3.Web3PrivacyConfig{}, errors.New("vault is locked")
	}
	return a.store.UpdateWeb3Config(cfg)
}

func (a *App) GetShieldedBalance(chainID uint64, tokenAddress string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("vault is locked")
	}
	return strconv.FormatUint(a.store.ShieldedLedger().ShieldedBalance(chainID, tokenAddress), 10), nil
}

func (a *App) RecordShieldedDeposit(chainID uint64, tokenAddress, amountWei string) (*web3.ShieldedNote, error) {
	amt, err := strconv.ParseUint(strings.TrimSpace(amountWei), 10, 64)
	if err != nil {
		return nil, errors.New("invalid amount_wei")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	note, err := a.store.ShieldedLedger().RecordDeposit(chainID, tokenAddress, amt, a.store.StealthKeys().SpendingSecret)
	if err != nil {
		return nil, err
	}
	return note, a.store.Flush()
}

func (a *App) PrepareShieldedSwap(
	chainID uint64,
	tokenIn, tokenOut, amountInWei, minAmountOutWei, relayerFeeWei, dexRouter string,
) (*web3.ShieldedDefiSwapIntent, error) {
	amtIn, err := strconv.ParseUint(strings.TrimSpace(amountInWei), 10, 64)
	if err != nil {
		return nil, errors.New("invalid amount_in_wei")
	}
	minOut, err := strconv.ParseUint(strings.TrimSpace(minAmountOutWei), 10, 64)
	if err != nil {
		return nil, errors.New("invalid min_amount_out_wei")
	}
	fee, err := strconv.ParseUint(strings.TrimSpace(relayerFeeWei), 10, 64)
	if err != nil {
		return nil, errors.New("invalid relayer_fee_wei")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	intent, err := a.store.ShieldedLedger().PrepareShieldedSwap(
		chainID, tokenIn, tokenOut, amtIn, minOut, fee, dexRouter, a.store.StealthKeys().SpendingSecret,
	)
	if err != nil {
		return nil, err
	}
	return intent, a.store.Flush()
}

func (a *App) ListShieldedNotes() ([]web3.ShieldedNote, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return nil, errors.New("vault is locked")
	}
	notes := a.store.ShieldedLedger().Notes
	if notes == nil {
		return []web3.ShieldedNote{}, nil
	}
	return notes, nil
}

func (a *App) GetShieldedMerkleRoot() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("vault is locked")
	}
	return web3.ShieldedMerkleRoot(a.store.ShieldedLedger().Notes)
}

func (a *App) EncodeShieldedDeposit(poolAddress, commitment, tokenAddress, amountWei string) (*web3.ShieldedDepositCalldata, error) {
	amt, err := parseBigInt(amountWei, "amount_wei")
	if err != nil {
		return nil, err
	}
	cd, err := web3.EncodeShieldedDepositCalldata(commitment, tokenAddress, amt)
	if err != nil {
		return nil, err
	}
	return &web3.ShieldedDepositCalldata{
		PoolAddress:  poolAddress,
		Commitment:   commitment,
		TokenAddress: tokenAddress,
		AmountWei:    amountWei,
		CalldataHex:  cd,
	}, nil
}

func (a *App) VerifyAccountStateHelios(address *string) (*web3.VerifiedAccountState, error) {
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return nil, errors.New("vault is locked")
	}
	cfg := a.store.Web3Config()
	target := ""
	if address != nil && strings.TrimSpace(*address) != "" {
		target = strings.TrimSpace(*address)
	} else {
		var err error
		target, err = web3.SecretKeyToEthAddress(a.store.StealthKeys().PrimaryEOASecret())
		if err != nil {
			a.mu.Unlock()
			return nil, err
		}
	}
	a.mu.Unlock()
	return web3.FetchAndVerifyAccountState(context.Background(), cfg, target)
}
