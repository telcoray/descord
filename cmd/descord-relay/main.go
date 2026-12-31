package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	libp2p "github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
)

func loadOrCreateKey(path string) (libp2pcrypto.PrivKey, error) {
	if raw, err := os.ReadFile(path); err == nil && len(raw) == ed25519.SeedSize {
		return libp2pcrypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(raw))
	}
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	if err := os.WriteFile(path, seed[:], 0o600); err != nil {
		return nil, err
	}
	return libp2pcrypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(seed[:]))
}

func main() {
	port := flag.Int("port", 4001, "UDP/TCP listen port for the circuit-relay-v2 server")
	keyFile := flag.String("key", "relay.key", "Path to persistent Ed25519 relay identity seed")
	flag.Parse()

	priv, err := loadOrCreateKey(*keyFile)
	if err != nil {
		log.Fatalf("failed to load/create relay key: %v", err)
	}

	resources := relay.DefaultResources()
	resources.MaxReservations = 256
	resources.MaxCircuits = 64

	h, err := libp2p.New(
		libp2p.Identity(priv),
		libp2p.ListenAddrStrings(
			fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", *port),
			fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", *port),
		),
		libp2p.ForceReachabilityPublic(),
		libp2p.EnableRelayService(relay.WithResources(resources)),
	)
	if err != nil {
		log.Fatalf("failed to start relay host: %v", err)
	}
	defer func() { _ = h.Close() }()

	fmt.Println("Descord Circuit-Relay-v2 running (blind encrypted packet forwarder).")
	fmt.Printf("Peer ID: %s\n", h.ID())
	fmt.Println("Use one of these multiaddrs in DESCORD_RELAY_ADDRS (replace IP with your public IP if behind NAT):")
	for _, a := range h.Addrs() {
		fmt.Printf("  %s/p2p/%s\n", a.String(), h.ID().String())
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	fmt.Println("\nShutting down relay...")
}
