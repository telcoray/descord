package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	dcrypto "github.com/telcoray/descord/internal/crypto"
	p2pnet "github.com/telcoray/descord/internal/net"
	"github.com/telcoray/descord/internal/storage"
)

func contents(t *testing.T, app *App, peerID string) string {
	t.Helper()
	msgs, err := app.GetMessages(peerID)
	if err != nil {
		t.Fatal(err)
	}
	texts := make([]string, len(msgs))
	for i, m := range msgs {
		texts[i] = m.Content
	}
	return strings.Join(texts, ",")
}

func TestSendReturnsBeforeDeliveryAndKeepsOrder(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)
	release := make(chan struct{})
	bob.node.SetHandler(func(pkt *p2pnet.WirePacket) error {
		<-release
		return bob.handleIncomingPacket(pkt)
	})

	var want []string
	for i := range 20 {
		text := fmt.Sprintf("m%d", i)
		want = append(want, text)
		saved, err := alice.SendP2pMessage(bobID, text)
		if err != nil {
			t.Fatal(err)
		}
		if saved.DeliveryStatus != storage.DeliverySending {
			t.Fatalf("expected status sending, got %q", saved.DeliveryStatus)
		}
	}
	close(release)
	waitIdle(t, alice)
	if got := contents(t, bob, alice.store.PublicIdentity().PeerID); got != strings.Join(want, ",") {
		t.Fatalf("messages lost, repeated or out of order: %s", got)
	}
}

func TestQueueIsDeliveredWhenContactConnects(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)
	addContact(t, bob, alice)
	bobSeed := bob.store.Identity().DeriveTransportKey()
	_ = bob.node.Close()

	send(t, alice, bobID, "while offline")
	assertStatuses(t, alice, bobID, storage.DeliveryQueued)

	// Bob comes back, and connects to his contacts as he does after unlocking.
	alice.node.SetPeerConnectedHandler(alice.onPeerConnected)
	node, err := p2pnet.BindLibp2pNode(bobSeed, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	bob.mu.Lock()
	bob.node = node
	bob.mu.Unlock()
	node.SetHandler(bob.handleIncomingPacket)
	bob.connectToContacts(t.Context())

	waitFor(t, "the queued message to arrive", func() bool {
		return contents(t, bob, alice.store.PublicIdentity().PeerID) == "while offline"
	})
	assertStatuses(t, alice, bobID, storage.DeliverySent)
}

func TestNoContactIsContactedAtStartupWhenPresenceIsHidden(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	addContact(t, alice, bob)
	settings := alice.store.PrivacySettings()
	settings.CoverTrafficIntervalSecs, settings.BroadcastOnlinePresence = nil, false
	if _, err := alice.UpdatePrivacySettings(settings); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	connected := 0
	bob.node.SetPeerConnectedHandler(func(string) { mu.Lock(); connected++; mu.Unlock() })
	alice.connectToContacts(t.Context())
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if connected != 0 {
		t.Fatal("startup revealed this device although presence and cover traffic are off")
	}
}

func TestMessageFromStrangerBecomesRequestThatCanBeAnswered(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob) // only Alice has Bob's code
	aliceID := alice.store.PublicIdentity().PeerID

	send(t, alice, bobID, "hello stranger")
	assertStatuses(t, alice, bobID, storage.DeliverySent)
	requests, err := bob.ListMessageRequests()
	if err != nil || len(requests) != 1 || requests[0].Identity.PeerID != aliceID {
		t.Fatalf("expected one request from alice, got %+v (%v)", requests, err)
	}
	if contacts, _ := bob.ListContacts(); len(contacts) != 0 {
		t.Fatal("a stranger became a contact without being accepted")
	}
	if _, err := bob.SendP2pMessage(aliceID, "x"); err == nil {
		t.Fatal("answering must require accepting the request")
	}

	if _, err := bob.AcceptMessageRequest(aliceID); err != nil {
		t.Fatal(err)
	}
	if requests, _ := bob.ListMessageRequests(); len(requests) != 0 {
		t.Fatal("accepted request is still listed")
	}
	send(t, bob, aliceID, "hi alice")
	waitIdle(t, bob)
	if got := contents(t, alice, bobID); got != "hello stranger,hi alice" {
		t.Fatalf("alice sees %q", got)
	}
}

func TestDeletedRequestIsForgottenAndRequestsAreLimited(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)
	aliceID := alice.store.PublicIdentity().PeerID
	for i := range 50 {
		send(t, alice, bobID, fmt.Sprint(i))
	}
	waitIdle(t, alice)
	send(t, alice, bobID, "one too many")
	waitIdle(t, alice)
	if msgs, _ := bob.GetMessages(aliceID); len(msgs) != 50 {
		t.Fatalf("expected 50 stored messages, got %d", len(msgs))
	}

	if err := bob.DeleteMessageRequest(aliceID); err != nil {
		t.Fatal(err)
	}
	if got := contents(t, bob, aliceID); got != "" {
		t.Fatalf("messages of the deleted request are still stored: %q", got)
	}
	// The message over the limit was only postponed.
	if n := alice.deliverPending(bobID, true); n != 1 {
		t.Fatalf("expected the postponed message to be delivered, got %d", n)
	}
}

func TestStrangerCannotAttachSomeoneElsesTicket(t *testing.T) {
	mallory, alice, bob := newTestApp(t, "mallory"), newTestApp(t, "alice"), newTestApp(t, "bob")
	ticket, err := alice.ExportContactTicket()
	if err != nil {
		t.Fatal(err)
	}
	text := "I am alice"
	bobPub := bob.store.PublicIdentity()
	env, err := dcrypto.SealMessageWithTicket(mallory.store.Identity(), &bobPub, dcrypto.SealedPayload{PlainBytes: &text}, &ticket)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.handleIncomingPacket(&p2pnet.WirePacket{Sealed: env}); err != nil {
		t.Fatal(err)
	}
	requests, _ := bob.ListMessageRequests()
	if len(requests) != 1 || requests[0].Identity.PeerID != mallory.store.PublicIdentity().PeerID || requests[0].Endpoint != nil {
		t.Fatalf("foreign ticket was used: %+v", requests)
	}
}

func TestInterruptedSendIsResumedAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v")
	store, err := storage.CreateStore(path, "pw", strPtr("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendOutgoing("peer", "text", "endpoint", "{}"); err != nil {
		t.Fatal(err)
	}
	reopened, err := storage.OpenStore(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if item, ok := reopened.NextPendingOutbound("peer"); !ok || item.MessageID == "" {
		t.Fatal("message is shown but no longer queued")
	}
}

func TestInviteCodeImport(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	code, err := bob.ExportInviteCode()
	if err != nil {
		t.Fatal(err)
	}
	added, err := alice.ImportInviteCode(code)
	if err != nil {
		t.Fatal(err)
	}
	send(t, alice, added.Identity.PeerID, "via short code")
	assertStatuses(t, alice, added.Identity.PeerID, storage.DeliverySent)
	if _, err := bob.ImportInviteCode(code); err == nil {
		t.Fatal("adding your own code must fail")
	}
	if _, err := alice.ImportInviteCode("descord2:AAAA"); !errors.Is(err, p2pnet.ErrInvalidInvite) {
		t.Fatalf("unexpected error: %v", err)
	}
}
