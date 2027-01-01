package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dcrypto "github.com/telcoray/descord/internal/crypto"
	p2pnet "github.com/telcoray/descord/internal/net"
	"github.com/telcoray/descord/internal/storage"
)

func strPtr(s string) *string { return &s }

func TestLostAckDuplicateEnvelopeReturnsAckOKWithoutDuplicateMessage(t *testing.T) {
	dir := t.TempDir()
	aliceStore, err := storage.CreateStore(filepath.Join(dir, "alice.vault"), "pw", strPtr("alice"))
	if err != nil {
		t.Fatal(err)
	}
	bobStore, err := storage.CreateStore(filepath.Join(dir, "bob.vault"), "pw", strPtr("bob"))
	if err != nil {
		t.Fatal(err)
	}

	bobBundle := bobStore.SignedPrekeyBundle()
	aliceBundle := aliceStore.SignedPrekeyBundle()
	if _, err := aliceStore.UpsertContact(bobStore.PublicIdentity(), strPtr("libp2p://bob"), &bobBundle); err != nil {
		t.Fatal(err)
	}
	if _, err := bobStore.UpsertContact(aliceStore.PublicIdentity(), strPtr("libp2p://alice"), &aliceBundle); err != nil {
		t.Fatal(err)
	}

	bobApp := &App{store: bobStore}
	bobPub := bobStore.PublicIdentity()

	// Alice encrypts message #1 and wraps it in a SealedEnvelope.
	rm1, err := aliceStore.RatchetEncrypt(bobPub.PeerID, []byte("hello once"))
	if err != nil {
		t.Fatal(err)
	}
	env1, err := dcrypto.SealMessage(aliceStore.Identity(), &bobPub, dcrypto.SealedPayload{Ratchet: rm1})
	if err != nil {
		t.Fatal(err)
	}

	// 1st delivery: Bob decrypts and persists message #1.
	if err := bobApp.handleIncomingPacket(&p2pnet.WirePacket{Sealed: env1}); err != nil {
		t.Fatalf("first delivery failed: %v", err)
	}

	// 2nd delivery (simulating a lost AckOK where Alice retries the exact same envelope):
	// Bob must return nil (AckOK) so Alice's queue advances, without duplicating the message.
	if err := bobApp.handleIncomingPacket(&p2pnet.WirePacket{Sealed: env1}); err != nil {
		t.Fatalf("duplicate retry after lost ACK must return nil (AckOK), got: %v", err)
	}

	msgs := bobStore.GetMessages(aliceStore.PublicIdentity().PeerID)
	if len(msgs) != 1 || msgs[0].Content != "hello once" {
		t.Fatalf("expected exactly 1 stored message, got %d: %+v", len(msgs), msgs)
	}

	// Message #2 must also decrypt cleanly right after the duplicate retry.
	rm2, err := aliceStore.RatchetEncrypt(bobPub.PeerID, []byte("second msg"))
	if err != nil {
		t.Fatal(err)
	}
	env2, err := dcrypto.SealMessage(aliceStore.Identity(), &bobPub, dcrypto.SealedPayload{Ratchet: rm2})
	if err != nil {
		t.Fatal(err)
	}
	if err := bobApp.handleIncomingPacket(&p2pnet.WirePacket{Sealed: env2}); err != nil {
		t.Fatalf("second message failed after duplicate retry: %v", err)
	}
	msgs = bobStore.GetMessages(aliceStore.PublicIdentity().PeerID)
	if len(msgs) != 2 || msgs[1].Content != "second msg" {
		t.Fatalf("expected 2 stored messages, got %d", len(msgs))
	}
}

func newTestApp(t *testing.T, name string) *App {
	t.Helper()
	store, err := storage.CreateStore(filepath.Join(t.TempDir(), name+".vault"), "pw", &name)
	if err != nil {
		t.Fatal(err)
	}
	settings := store.PrivacySettings()
	settings.JitterMinMs, settings.JitterMaxMs = 0, 0
	if _, err := store.UpdatePrivacySettings(settings); err != nil {
		t.Fatal(err)
	}
	node, err := p2pnet.BindLibp2pNode(store.Identity().DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	app := &App{store: store, node: node}
	node.SetHandler(app.handleIncomingPacket)
	return app
}

func addContact(t *testing.T, app, contact *App) string {
	t.Helper()
	ticket, err := contact.ExportContactTicket()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.ImportContactTicket(ticket); err != nil {
		t.Fatal(err)
	}
	return ticket.Identity.PeerID
}

// waitFor fails the test unless cond becomes true within a few seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitIdle waits until every message was attempted and no delivery worker is running.
func waitIdle(t *testing.T, app *App) {
	t.Helper()
	waitFor(t, "delivery workers to finish", func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		for _, item := range app.store.ListPendingOutbound() {
			for _, m := range app.store.GetMessages(item.PeerID) {
				if m.DeliveryStatus == storage.DeliverySending {
					return false // its worker may not have started yet
				}
			}
		}
		return len(app.deliveries) == 0 && len(app.groupQueues) == 0
	})
}

func send(t *testing.T, app *App, peerID, text string) {
	t.Helper()
	if _, err := app.SendP2pMessage(peerID, text); err != nil {
		t.Fatal(err)
	}
}

func assertStatuses(t *testing.T, app *App, peerID string, want ...storage.MessageDeliveryStatus) {
	t.Helper()
	waitIdle(t, app)
	msgs, _ := app.GetMessages(peerID)
	if len(msgs) != len(want) {
		t.Fatalf("expected %d messages, got %d", len(want), len(msgs))
	}
	for i, m := range msgs {
		if m.DeliveryStatus != want[i] {
			t.Fatalf("message %q: expected status %q, got %q", m.Content, want[i], m.DeliveryStatus)
		}
	}
}

func TestRejectedMessageDoesNotBlockQueue(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)

	// Temporary failures keep both messages queued, in order.
	bob.node.SetHandler(func(*p2pnet.WirePacket) error { return errors.New("disk full") })
	for _, text := range []string{"undecryptable", "good"} {
		send(t, alice, bobID, text)
	}
	waitIdle(t, alice)
	if n := alice.deliverPending(bobID, false); n != 0 {
		t.Fatalf("expected nothing delivered, got %d", n)
	}
	assertStatuses(t, alice, bobID, storage.DeliveryQueued, storage.DeliveryQueued)

	// Bob's real handler can never open the first envelope once it is corrupted.
	var corrupted atomic.Bool
	bob.node.SetHandler(func(pkt *p2pnet.WirePacket) error {
		if corrupted.CompareAndSwap(false, true) {
			pkt.Sealed.Ciphertext = "AAAA"
		}
		return bob.handleIncomingPacket(pkt)
	})
	if n := alice.deliverPending(bobID, false); n != 1 {
		t.Fatalf("expected the second message to be delivered, got %d", n)
	}
	assertStatuses(t, alice, bobID, storage.DeliveryFailed, storage.DeliverySent)
	if left := alice.store.ListPendingOutbound(); len(left) != 0 {
		t.Fatalf("expected an empty queue, got %d items", len(left))
	}
}

func TestDirectSendRejectedIsFailedNotQueued(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)
	bob.node.SetHandler(func(*p2pnet.WirePacket) error {
		return fmt.Errorf("%w: test", p2pnet.ErrRejected)
	})
	send(t, alice, bobID, "hi")
	assertStatuses(t, alice, bobID, storage.DeliveryFailed)
	if left := alice.store.ListPendingOutbound(); len(left) != 0 {
		t.Fatalf("expected an empty queue, got %d items", len(left))
	}
}

// Wails serializes returned groups after the App lock is released, so they must
// not share state with groups that are still being changed.
func TestGroupsCanBeSerializedWhileMembersChange(t *testing.T) {
	alice, bob := newTestApp(t, "alice"), newTestApp(t, "bob")
	bobID := addContact(t, alice, bob)
	if _, err := alice.CreateGroup("g", "group"); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				groups, err := alice.ListGroups()
				if err == nil {
					_, err = json.Marshal(groups)
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for range 100 {
		if _, err := alice.AddGroupMember("g", bobID); err != nil {
			t.Error(err)
		}
		if _, err := alice.RemoveGroupMember("g", bobID); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	waitIdle(t, alice)

	// Changing a returned group must not change the stored one.
	groups, _ := alice.ListGroups()
	groups[0].Members["intruder"] = bob.store.PublicIdentity()
	if stored, _ := alice.store.GetGroup("g"); len(stored.Members) != 1 {
		t.Fatalf("stored group was changed through a returned copy: %d members", len(stored.Members))
	}
}
