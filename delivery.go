package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	dcrypto "github.com/telcoray/descord/internal/crypto"
	p2pnet "github.com/telcoray/descord/internal/net"
	"github.com/telcoray/descord/internal/storage"
)

// maxQueuedGroupPackets bounds the group packets waiting for one member.
const maxQueuedGroupPackets = 256

// delivery is the state of the worker that sends queued messages to one contact.
type delivery struct {
	// again asks a running worker to retry at once if its current attempt fails.
	again bool
}

// SendP2pMessage stores the message and returns at once; delivery continues in the
// background and is reported through "descord://message-status-updated".
func (a *App) SendP2pMessage(peerID, content string) (storage.StoredMessage, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return storage.StoredMessage{}, errors.New("message cannot be empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil || a.node == nil {
		return storage.StoredMessage{}, errors.New("vault is locked")
	}
	contact, ok := a.store.GetContact(peerID)
	if !ok {
		return storage.StoredMessage{}, errors.New("unknown contact peer_id")
	}
	if contact.Endpoint == nil || *contact.Endpoint == "" {
		return storage.StoredMessage{}, errors.New("this contact's address is unknown: ask for their invite code and add it")
	}

	var payload dcrypto.SealedPayload
	rm, err := a.store.RatchetEncrypt(peerID, []byte(trimmed))
	if err != nil {
		return storage.StoredMessage{}, err
	}
	if rm != nil {
		payload.Ratchet = rm
	} else {
		payload.PlainBytes = &trimmed
	}

	// Until the contact has written to us, they may not have our invite code.
	var ticket *dcrypto.ContactTicket
	if !a.store.HasMessageFrom(peerID) {
		t := a.contactTicketLocked()
		ticket = &t
	}
	sealed, err := dcrypto.SealMessageWithTicket(a.store.Identity(), &contact.Identity, payload, ticket)
	if err != nil {
		return storage.StoredMessage{}, err
	}
	rawEnv, err := json.Marshal(sealed)
	if err != nil {
		return storage.StoredMessage{}, err
	}
	saved, err := a.store.AppendOutgoing(peerID, trimmed, *contact.Endpoint, string(rawEnv))
	if err != nil {
		return storage.StoredMessage{}, err
	}
	go a.deliverPending(peerID, false)
	return saved, nil
}

// RetryQueuedMessages sends the queue of one contact, or of all of them, right now.
func (a *App) RetryQueuedMessages(peerID *string) (int, error) {
	if peerID != nil {
		return a.deliverPending(*peerID, true), nil
	}
	a.deliverAllPending()
	return 0, nil
}

// deliverAllPending starts a delivery worker for every contact with queued messages.
func (a *App) deliverAllPending() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return
	}
	seen := make(map[string]bool)
	for _, item := range a.store.ListPendingOutbound() {
		if !seen[item.PeerID] {
			seen[item.PeerID] = true
			go a.deliverPending(item.PeerID, false)
		}
	}
}

// deliverPending sends the queued messages of one contact in order, and stops at the
// first one that cannot be delivered now. Only one worker runs per contact. urgent
// means there is a new reason to expect success, such as the contact coming online.
func (a *App) deliverPending(peerID string, urgent bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil || a.node == nil {
		return 0
	}
	if running := a.deliveries[peerID]; running != nil {
		running.again = running.again || urgent
		return 0
	}
	if a.deliveries == nil {
		a.deliveries = make(map[string]*delivery)
	}
	worker := &delivery{}
	a.deliveries[peerID] = worker
	defer delete(a.deliveries, peerID)

	delivered := 0
	for a.store != nil {
		worker.again = false
		item, ok := a.store.NextPendingOutbound(peerID)
		if !ok {
			break
		}
		if c, ok := a.store.GetContact(peerID); ok && c.Endpoint != nil {
			item.Endpoint = *c.Endpoint
		}

		err := a.sendEnvelopeUnlocked(item)
		switch {
		case a.store == nil:
		case err == nil:
			delivered++
			a.finishPendingLocked(item, storage.DeliverySent)
		case p2pnet.IsPermanentSendError(err):
			// Resending cannot help and would hold back every later message.
			a.finishPendingLocked(item, storage.DeliveryFailed)
		default:
			_, _ = a.store.BumpPendingOutboundAttempt(item.ID)
			if worker.again {
				continue
			}
			// Still retried automatically, so never shown as failed: users would
			// write the message again and the contact would get it twice.
			a.markPendingAsQueuedLocked(peerID)
			return delivered
		}
	}
	return delivered
}

// sendEnvelopeUnlocked releases a.mu while sending, and holds it again on return.
func (a *App) sendEnvelopeUnlocked(item storage.PendingOutboundMessage) error {
	var env dcrypto.SealedEnvelope
	if err := json.Unmarshal([]byte(item.SealedEnvelopeJSON), &env); err != nil {
		return p2pnet.ErrRejected
	}
	cfg := toTransportConfig(a.store.PrivacySettings())
	node := a.node
	a.mu.Unlock()
	defer a.mu.Lock()
	return node.SendPacket(context.Background(), item.Endpoint, &p2pnet.WirePacket{Sealed: &env}, cfg)
}

func (a *App) finishPendingLocked(item storage.PendingOutboundMessage, status storage.MessageDeliveryStatus) {
	_ = a.store.RemovePendingOutbound(item.ID)
	a.setMessageStatusLocked(item.PeerID, item.MessageID, status)
}

func (a *App) markPendingAsQueuedLocked(peerID string) {
	for _, item := range a.store.ListPendingOutbound() {
		if item.PeerID == peerID {
			a.setMessageStatusLocked(peerID, item.MessageID, storage.DeliveryQueued)
		}
	}
}

func (a *App) setMessageStatusLocked(peerID, messageID string, status storage.MessageDeliveryStatus) {
	if messageID == "" {
		return
	}
	if updated, err := a.store.UpdateMessageStatus(peerID, messageID, status); err == nil && updated != nil {
		a.emit("descord://message-status-updated", *updated)
	}
}

// onPeerConnected delivers queued messages as soon as their recipient is reachable.
func (a *App) onPeerConnected(transportID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return
	}
	checked := make(map[string]bool)
	for _, item := range a.store.ListPendingOutbound() {
		if checked[item.PeerID] {
			continue
		}
		checked[item.PeerID] = true
		if c, ok := a.store.GetContact(item.PeerID); ok && c.Endpoint != nil &&
			p2pnet.EndpointPeerID(*c.Endpoint) == transportID {
			go a.deliverPending(item.PeerID, true)
		}
	}
}

// connectToContacts tells contacts that this device is back, so that they can deliver
// the messages they have queued. It reveals nothing that cover traffic does not, and is
// skipped when both cover traffic and online presence are turned off.
func (a *App) connectToContacts(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil || a.node == nil {
		return
	}
	ps := a.store.PrivacySettings()
	coverTraffic := ps.CoverTrafficIntervalSecs != nil && *ps.CoverTrafficIntervalSecs > 0
	if !coverTraffic && !ps.BroadcastOnlinePresence {
		return
	}
	node := a.node
	for _, c := range a.store.ListContacts() {
		if c.Endpoint != nil && p2pnet.IsLibp2pEndpoint(*c.Endpoint) {
			go func(endpoint string) { _ = node.Connect(ctx, endpoint) }(*c.Endpoint)
		}
	}
}

// queueGroupPacketLocked sends group packets to one member in the background, in order.
// A packet that cannot be delivered is dropped: groups have no offline queue yet.
func (a *App) queueGroupPacketLocked(peerID string, pkt *p2pnet.WirePacket) {
	if a.groupQueues == nil {
		a.groupQueues = make(map[string][]*p2pnet.WirePacket)
	}
	queue, running := a.groupQueues[peerID]
	if len(queue) >= maxQueuedGroupPackets {
		return
	}
	a.groupQueues[peerID] = append(queue, pkt)
	if !running {
		go a.sendGroupPackets(peerID)
	}
}

func (a *App) sendGroupPackets(peerID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { delete(a.groupQueues, peerID) }()
	for len(a.groupQueues[peerID]) > 0 && a.store != nil && a.node != nil {
		pkt := a.groupQueues[peerID][0]
		a.groupQueues[peerID] = a.groupQueues[peerID][1:]
		c, ok := a.store.GetContact(peerID)
		if !ok || c.Endpoint == nil {
			continue
		}
		cfg := toTransportConfig(a.store.PrivacySettings())
		node := a.node
		a.mu.Unlock()
		_ = node.SendPacket(context.Background(), *c.Endpoint, pkt, cfg)
		a.mu.Lock()
	}
}
