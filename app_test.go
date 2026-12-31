package main

import (
	"path/filepath"
	"testing"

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
