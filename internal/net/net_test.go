package p2pnet

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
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

func TestLibp2pBackpressure200MessagesAllAcked(t *testing.T) {
	alice, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	bob, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))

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

	var received atomic.Int32 // the handler runs on libp2p goroutines
	bobNode.SetHandler(func(pkt *WirePacket) error {
		if pkt.Sealed != nil {
			received.Add(1)
		}
		return nil
	})

	bobEp, _ := bobNode.EndpointString()
	bobPub := bob.PublicIdentity()
	cfg := LocalDirectConfig()
	ctx := context.Background()

	const total = 200
	for i := 0; i < total; i++ {
		env, err := dcrypto.SealMessage(alice, &bobPub, dcrypto.SealedPayload{PlainBytes: strPtr("burst")})
		if err != nil {
			t.Fatal(err)
		}
		if err := aliceNode.SendPacket(ctx, bobEp, &WirePacket{Sealed: env}, cfg); err != nil {
			t.Fatalf("message %d failed unexpectedly: %v", i, err)
		}
	}

	if n := received.Load(); n != total {
		t.Fatalf("expected all %d ACKed messages to arrive, got %d", total, n)
	}
}

func TestLibp2pPeerRestartKeepsContactReachable(t *testing.T) {
	alice, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	bob, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))

	aliceNode, err := BindLibp2pNode(alice.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliceNode.Close() }()

	// Bob starts once, exports his invite endpoint, then completely shuts down.
	bob1, err := BindLibp2pNode(bob.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	oldBobEp, err := bob1.EndpointString()
	if err != nil {
		t.Fatal(err)
	}
	_ = bob1.Close()

	// Bob restarts with the same vault identity seed -> keeps deterministic port & PeerID!
	bob2, err := BindLibp2pNode(bob.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bob2.Close() }()

	got := make(chan string, 1)
	bob2.SetHandler(func(pkt *WirePacket) error {
		unsealed, err := dcrypto.UnsealMessage(bob, pkt.Sealed)
		if err != nil {
			return err
		}
		got <- *unsealed.Payload.PlainBytes
		return nil
	})

	bobPub := bob.PublicIdentity()
	env, _ := dcrypto.SealMessage(alice, &bobPub, dcrypto.SealedPayload{PlainBytes: strPtr("after restart")})
	if err := aliceNode.SendPacket(context.Background(), oldBobEp, &WirePacket{Sealed: env}, LocalDirectConfig()); err != nil {
		t.Fatalf("sending to Bob's pre-restart endpoint failed: %v", err)
	}

	select {
	case msg := <-got:
		if msg != "after restart" {
			t.Fatalf("unexpected msg: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-restart message")
	}
}

func TestLibp2pRejectedPacketReturnsError(t *testing.T) {
	alice, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	bob, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))

	aliceNode, _ := BindLibp2pNode(alice.DeriveTransportKey(), true)
	defer func() { _ = aliceNode.Close() }()
	bobNode, _ := BindLibp2pNode(bob.DeriveTransportKey(), true)
	defer func() { _ = bobNode.Close() }()

	bobNode.SetHandler(func(_ *WirePacket) error {
		return io.ErrClosedPipe
	})

	bobEp, _ := bobNode.EndpointString()
	bobPub := bob.PublicIdentity()
	env, _ := dcrypto.SealMessage(alice, &bobPub, dcrypto.SealedPayload{PlainBytes: strPtr("will be rejected")})
	if err := aliceNode.SendPacket(context.Background(), bobEp, &WirePacket{Sealed: env}, LocalDirectConfig()); err == nil {
		t.Fatal("expected SendPacket to fail when receiver returns AckReject")
	}
}

func TestLibp2pCircuitRelayV2DeliveryWithAllowLimitedConn(t *testing.T) {
	// 1. Start a dedicated circuit-relay-v2 node.
	relayHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.ForceReachabilityPublic(),
		libp2p.EnableRelayService(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayHost.Close() }()

	relayInfo := peer.AddrInfo{ID: relayHost.ID(), Addrs: relayHost.Addrs()}

	alice, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	bob, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))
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

	ctx := context.Background()
	// Connect both Alice and Bob to the relay, and reserve a circuit slot for Bob.
	if err := bobNode.host.Connect(ctx, relayInfo); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Reserve(ctx, bobNode.host, relayInfo); err != nil {
		t.Fatalf("relay reservation failed: %v", err)
	}
	if err := aliceNode.host.Connect(ctx, relayInfo); err != nil {
		t.Fatal(err)
	}

	got := make(chan string, 1)
	bobNode.SetHandler(func(pkt *WirePacket) error {
		unsealed, err := dcrypto.UnsealMessage(bob, pkt.Sealed)
		if err != nil {
			return err
		}
		got <- *unsealed.Payload.PlainBytes
		return nil
	})

	// Build a relay-ONLY multiaddr (no direct Bob IP/port!) to prove WithAllowLimitedConn works.
	relayCircuitAddr, err := ma.NewMultiaddr(fmt.Sprintf(
		"%s/p2p/%s/p2p-circuit/p2p/%s",
		relayHost.Addrs()[0].String(),
		relayHost.ID().String(),
		bobNode.host.ID().String(),
	))
	if err != nil {
		t.Fatal(err)
	}

	bobPub := bob.PublicIdentity()
	env, _ := dcrypto.SealMessage(alice, &bobPub, dcrypto.SealedPayload{PlainBytes: strPtr("via circuit relay")})
	if err := aliceNode.SendPacket(ctx, relayCircuitAddr.String(), &WirePacket{Sealed: env}, LocalDirectConfig()); err != nil {
		t.Fatalf("relayed SendPacket failed: %v", err)
	}

	select {
	case msg := <-got:
		if msg != "via circuit relay" {
			t.Fatalf("unexpected relayed msg: %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for relayed message")
	}
}

func TestInviteContainsRelayAddressRightAfterStartup(t *testing.T) {
	// AutoRelay only advertises relays with a public address, so the local relay claims one.
	publicRelayAddr := ma.StringCast("/ip4/1.2.3.4/tcp/4001")
	relayHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.ForceReachabilityPublic(),
		libp2p.EnableRelayService(),
		libp2p.AddrsFactory(func(addrs []ma.Multiaddr) []ma.Multiaddr {
			return append(addrs, publicRelayAddr)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relayHost.Close() }()

	// Set up like BindLibp2pNode, but offline.
	opts := append([]libp2p.Option{
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.EnableRelay(),
	}, relayOptions([]peer.AddrInfo{{ID: relayHost.ID(), Addrs: relayHost.Network().ListenAddresses()}})...)
	bobHost, err := libp2p.New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	bob := &Libp2pNode{host: bobHost}
	defer func() { _ = bobHost.Close() }()

	if !bob.waitForRelay(relayWaitTimeout) {
		t.Fatalf("no relay address after %v: %v", relayWaitTimeout, bobHost.Addrs())
	}
	endpoint, err := bob.EndpointString()
	if err != nil {
		t.Fatal(err)
	}
	info, err := DecodeAddrInfo(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRelayAddr(info.Addrs) {
		t.Fatalf("invite has no relay address: %v", info.Addrs)
	}
	if _, ok := bobHost.(interface{ AllAddrs() []ma.Multiaddr }); !ok {
		t.Fatal("libp2p host no longer has AllAddrs: invites would lose direct addresses")
	}
}

// relayedHost reports addresses like a libp2p host that uses a relay.
type relayedHost struct {
	host.Host
	advertised, all []ma.Multiaddr
}

func (h relayedHost) Addrs() []ma.Multiaddr    { return h.advertised }
func (h relayedHost) AllAddrs() []ma.Multiaddr { return h.all }

func TestInviteKeepsDirectPublicAddressWithRelay(t *testing.T) {
	id, _ := dcrypto.GenerateLocalIdentity(strPtr("bob"))
	node, err := BindLibp2pNode(id.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = node.Close() }()

	lan := ma.StringCast("/ip4/192.168.1.5/tcp/40000")
	public := ma.StringCast("/ip4/5.6.7.8/tcp/40000")
	relayed := ma.StringCast("/ip4/1.2.3.4/tcp/4001/p2p/" + node.PeerID() + "/p2p-circuit")
	withRelay := &Libp2pNode{host: relayedHost{
		Host:       node.host,
		advertised: []ma.Multiaddr{lan, relayed},
		all:        []ma.Multiaddr{lan, public},
	}}
	endpoint, err := withRelay.EndpointString()
	if err != nil {
		t.Fatal(err)
	}
	info, err := DecodeAddrInfo(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Addrs) != 3 {
		t.Fatalf("expected LAN, public and relay address once each, got %v", info.Addrs)
	}
	for _, want := range []ma.Multiaddr{lan, public, relayed} {
		if !ma.Contains(info.Addrs, want) {
			t.Fatalf("invite is missing %v: %v", want, info.Addrs)
		}
	}
}

func TestWaitForRelayGivesUpWithoutRelay(t *testing.T) {
	id, _ := dcrypto.GenerateLocalIdentity(strPtr("alice"))
	node, err := BindLibp2pNode(id.DeriveTransportKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = node.Close() }()
	if node.waitForRelay(100 * time.Millisecond) {
		t.Fatal("reported a relay address that does not exist")
	}
}
