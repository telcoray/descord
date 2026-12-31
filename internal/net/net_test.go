package p2pnet

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	dcrypto "github.com/telcoray/descord/internal/crypto"
)

func strPtr(s string) *string { return &s }

func TestLibp2pQUICSealedSenderGroupAndChaffFiltering(t *testing.T) {
	alice, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	bob, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))
	bobSpk, _ := dcrypto.GenerateSignedPrekeyPair(bob)
	bobBundle := bobSpk.ToBundle(bob)

	aliceNode, err := BindLibp2pNode(alice.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliceNode.Close() }()

	bobNode, err := BindLibp2pNode(bob.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bobNode.Close() }()

	bobEp, err := bobNode.EndpointString()
	if err != nil {
		t.Fatal(err)
	}
	if !IsLibp2pEndpoint(bobEp) {
		t.Fatalf("expected libp2p:// endpoint, got %s", bobEp)
	}

	ctx := context.Background()
	cfg := LocalDirectConfig()

	// 1. Send cover-traffic chaff (must be silently discarded by Bob).
	if err := aliceNode.SendPacket(ctx, bobEp, &WirePacket{CoverChaff: GenerateCoverChaff(512)}, cfg); err != nil {
		t.Fatalf("send chaff failed: %v", err)
	}

	// 2. Send Sealed Sender + Double Ratchet message over libp2p QUIC.
	var aliceSess, bobSess dcrypto.PeerSessions
	rm, err := aliceSess.Encrypt(alice, &bobBundle, []byte("hello over go-libp2p quic"))
	if err != nil {
		t.Fatal(err)
	}
	bobPub := bob.PublicIdentity()
	sealed, err := dcrypto.SealMessage(alice, &bobPub, dcrypto.SealedPayload{Ratchet: rm})
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceNode.SendPacket(ctx, bobEp, &WirePacket{Sealed: sealed}, cfg); err != nil {
		t.Fatalf("send sealed failed: %v", err)
	}

	select {
	case pkt := <-bobNode.Incoming():
		if pkt.Sealed == nil {
			t.Fatalf("expected Sealed packet, got %+v", pkt)
		}
		unsealed, err := dcrypto.UnsealMessage(bob, pkt.Sealed)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := bobSess.Decrypt(bob, bobSpk, &unsealed.Sender, unsealed.Payload.Ratchet)
		if err != nil {
			t.Fatal(err)
		}
		if string(pt) != "hello over go-libp2p quic" {
			t.Fatalf("unexpected plaintext: %q", pt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for libp2p message")
	}
}

func TestSOCKS5OnionHandshakeWithoutLocalDNS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()

		var greet [3]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			done <- err
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})

		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			done <- err
			return
		}
		domain := make([]byte, hdr[4])
		_, _ = io.ReadFull(c, domain)
		var port [2]byte
		_, _ = io.ReadFull(c, port[:])

		if string(domain) != "descordtest.onion" {
			done <- io.ErrUnexpectedEOF
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		done <- nil
	}()

	conn, err := DialSOCKS5(ln.Addr().String(), "descordtest.onion", 9001)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
