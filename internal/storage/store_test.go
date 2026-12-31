package storage

import (
	"path/filepath"
	"testing"

	dcrypto "github.com/telcoray/descord/internal/crypto"
)

func strPtr(s string) *string { return &s }

func TestEncryptedStorePersistencePinningAndQueue(t *testing.T) {
	dir := t.TempDir()
	alicePath := filepath.Join(dir, "alice.vault")
	bobPath := filepath.Join(dir, "bob.vault")

	alice, err := CreateStore(alicePath, "pw-alice", strPtr("alice"))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := CreateStore(bobPath, "pw-bob", strPtr("bob"))
	if err != nil {
		t.Fatal(err)
	}

	bobBundle := bob.SignedPrekeyBundle()
	if _, err := alice.UpsertContact(bob.PublicIdentity(), strPtr("libp2p://bob"), &bobBundle); err != nil {
		t.Fatal(err)
	}

	// Anti-spoofing: overwriting Bob with Mallory's keys must fail.
	mallory, _ := dcrypto.GenerateLocalIdentity(strPtr("mallory"))
	spoofed := mallory.PublicIdentity()
	spoofed.PeerID = bob.PublicIdentity().PeerID
	if _, err := alice.UpsertContact(spoofed, strPtr("libp2p://mallory"), nil); err == nil {
		t.Fatal("expected contact key-pinning overwrite to be rejected")
	}

	// Queue + Delivery status transition
	msg, err := alice.AppendMessage(bob.PublicIdentity().PeerID, alice.PublicIdentity().PeerID, "offline hi", true, DeliveryQueued)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := alice.EnqueueOutbound(msg.ID, bob.PublicIdentity().PeerID, "libp2p://bob", "{}")
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := alice.BumpPendingOutboundAttempt(queued.ID)
	if err != nil || attempts != 2 {
		t.Fatalf("unexpected attempts: %d %v", attempts, err)
	}

	// Reopen vault and verify persistence
	reopened, err := OpenStore(alicePath, "pw-alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.ListContacts()) != 1 || len(reopened.ListPendingOutbound()) != 1 {
		t.Fatalf("unexpected reopened state")
	}
	if reopened.GetMessages(bob.PublicIdentity().PeerID)[0].DeliveryStatus != DeliveryQueued {
		t.Fatal("expected Queued status after reopen")
	}
	if _, err := reopened.UpdateMessageStatus(bob.PublicIdentity().PeerID, msg.ID, DeliverySent); err != nil {
		t.Fatal(err)
	}
	if reopened.GetMessages(bob.PublicIdentity().PeerID)[0].DeliveryStatus != DeliverySent {
		t.Fatal("expected Sent status after update")
	}
}
