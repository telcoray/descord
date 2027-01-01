package p2pnet

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"lukechampine.com/blake3"
)

const (
	DescordProtocol      = protocol.ID("/descord/p2p/1.0.0")
	Libp2pEndpointPrefix = "libp2p://"

	// How long startup waits for a configured relay, so that the first invite includes it.
	relayWaitTimeout = 5 * time.Second
)

type encodedAddrInfo struct {
	ID    string   `json:"id"`
	Addrs []string `json:"addrs"`
}

func IsLibp2pEndpoint(endpoint string) bool {
	return strings.HasPrefix(endpoint, Libp2pEndpointPrefix) || strings.HasPrefix(endpoint, "/")
}

func EncodeAddrInfo(info peer.AddrInfo) (string, error) {
	addrs := make([]string, 0, len(info.Addrs))
	for _, a := range info.Addrs {
		addrs = append(addrs, a.String())
	}
	raw, err := json.Marshal(encodedAddrInfo{
		ID:    info.ID.String(),
		Addrs: addrs,
	})
	if err != nil {
		return "", err
	}
	return Libp2pEndpointPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func DecodeAddrInfo(endpoint string) (*peer.AddrInfo, error) {
	if strings.HasPrefix(endpoint, Libp2pEndpointPrefix) {
		rawStr := strings.TrimPrefix(endpoint, Libp2pEndpointPrefix)
		if raw, err := base64.RawURLEncoding.DecodeString(rawStr); err == nil {
			var enc encodedAddrInfo
			if err := json.Unmarshal(raw, &enc); err == nil && enc.ID != "" {
				pid, err := peer.Decode(enc.ID)
				if err != nil {
					return nil, err
				}
				addrs := make([]ma.Multiaddr, 0, len(enc.Addrs))
				for _, s := range enc.Addrs {
					if m, err := ma.NewMultiaddr(s); err == nil {
						addrs = append(addrs, m)
					}
				}
				return &peer.AddrInfo{ID: pid, Addrs: addrs}, nil
			}
		}
		// Fallback: bare libp2p://<peer-id> resolved via Kademlia DHT FindPeer.
		pid, err := peer.Decode(rawStr)
		if err != nil {
			return nil, fmt.Errorf("invalid libp2p endpoint %q: %w", endpoint, err)
		}
		return &peer.AddrInfo{ID: pid}, nil
	}

	maddr, err := ma.NewMultiaddr(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid multiaddr %q: %w", endpoint, err)
	}
	return peer.AddrInfoFromP2pAddr(maddr)
}

// deterministicPort derives a stable listen port from a domain-separated BLAKE3 hash
// of the transport seed so zero bits of the Ed25519 private key are exposed.
func deterministicPort(seed [32]byte) uint16 {
	var derived [32]byte
	blake3.DeriveKey(derived[:], "descord-libp2p-port-v1", seed[:])
	return 40000 + (binary.BigEndian.Uint16(derived[:2]) % 19999)
}

func configuredStaticRelays() []peer.AddrInfo {
	raw := strings.TrimSpace(os.Getenv("DESCORD_RELAY_ADDRS"))
	if raw == "" {
		return nil
	}
	var relays []peer.AddrInfo
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if m, err := ma.NewMultiaddr(part); err == nil {
			if info, err := peer.AddrInfoFromP2pAddr(m); err == nil {
				relays = append(relays, *info)
			}
		}
	}
	return relays
}

// relayOptions reserves a slot on the given relays right away. Without forcing private
// reachability, libp2p contacts relays only after AutoNAT has detected a NAT, which can
// take minutes. Direct addresses are kept in invites by EndpointString.
func relayOptions(relays []peer.AddrInfo) []libp2p.Option {
	if len(relays) == 0 {
		return nil
	}
	return []libp2p.Option{
		libp2p.EnableAutoRelayWithStaticRelays(relays),
		libp2p.ForceReachabilityPrivate(),
	}
}

func hasRelayAddr(addrs []ma.Multiaddr) bool {
	for _, a := range addrs {
		if _, err := a.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			return true
		}
	}
	return false
}

// waitForRelay blocks until the node has a relay address, for at most timeout.
func (n *Libp2pNode) waitForRelay(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for !hasRelayAddr(n.host.Addrs()) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// PacketHandler processes an incoming packet synchronously before the node
// returns AckOK to the sender. An error wrapping ErrRejected sends AckReject (final);
// any other error sends AckRetry, so the sender keeps the packet queued.
type PacketHandler func(*WirePacket) error

// Libp2pNode is an Internet-capable QUIC/TCP P2P node backed by go-libp2p
// with deterministic Ed25519 identity + port, Kademlia DHT discovery,
// AutoRelay, HolePunching, and explicit application-level delivery ACKs.
type Libp2pNode struct {
	ctx      context.Context
	cancel   context.CancelFunc
	host     host.Host
	kadDHT   *dht.IpfsDHT
	incoming chan *WirePacket

	handlerMu sync.RWMutex
	handler   PacketHandler
	connected func(transportID string)
}

func BindLibp2pNode(seed [32]byte, localOnly bool) (*Libp2pNode, error) {
	edPriv := ed25519.NewKeyFromSeed(seed[:])
	priv, err := libp2pcrypto.UnmarshalEd25519PrivateKey(edPriv)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	port := deterministicPort(seed)
	var relays []peer.AddrInfo
	if !localOnly {
		relays = configuredStaticRelays()
	}

	newHost := func(usePort uint16) (host.Host, error) {
		var opts []libp2p.Option
		opts = append(opts, libp2p.Identity(priv))
		if localOnly {
			opts = append(opts,
				libp2p.ListenAddrStrings(
					fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", usePort),
					fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", usePort),
				),
				libp2p.EnableRelay(),
			)
		} else {
			opts = append(opts,
				libp2p.ListenAddrStrings(
					fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", usePort),
					fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", usePort),
				),
				libp2p.NATPortMap(),
				libp2p.EnableHolePunching(),
				libp2p.EnableRelay(),
			)
			opts = append(opts, relayOptions(relays)...)
		}
		return libp2p.New(opts...)
	}

	h, err := newHost(port)
	if err != nil {
		// Deterministic port may already be bound on this machine; fall back to ephemeral port.
		h, err = newHost(0)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("libp2p host bind failed: %w", err)
		}
	}

	node := &Libp2pNode{
		ctx:      ctx,
		cancel:   cancel,
		host:     h,
		incoming: make(chan *WirePacket, 256),
	}

	if !localOnly {
		if kdht, err := dht.New(h, dht.Mode(dht.ModeAuto)); err == nil {
			node.kadDHT = kdht
			go node.bootstrapDHT()
		}
	}

	h.SetStreamHandler(DescordProtocol, node.handleStream)
	h.Network().Notify(&network.NotifyBundle{ConnectedF: node.notifyConnected})
	if len(relays) > 0 {
		// An unreachable relay must not prevent startup: AutoRelay keeps trying.
		node.waitForRelay(relayWaitTimeout)
	}
	return node, nil
}

func (n *Libp2pNode) bootstrapDHT() {
	var wg sync.WaitGroup
	for _, maddr := range dht.DefaultBootstrapPeers {
		info, err := peer.AddrInfoFromP2pAddr(maddr)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(pi peer.AddrInfo) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
			defer cancel()
			_ = n.host.Connect(cctx, pi)
		}(*info)
	}
	wg.Wait()
	if n.kadDHT != nil {
		_ = n.kadDHT.Bootstrap(n.ctx)
	}
}

// SetHandler registers a synchronous handler invoked before sending AckOK.
func (n *Libp2pNode) SetHandler(fn PacketHandler) {
	n.handlerMu.Lock()
	n.handler = fn
	n.handlerMu.Unlock()
}

// SetPeerConnectedHandler registers a function called, on its own goroutine, whenever a
// connection to any libp2p peer opens.
func (n *Libp2pNode) SetPeerConnectedHandler(fn func(transportID string)) {
	n.handlerMu.Lock()
	n.connected = fn
	n.handlerMu.Unlock()
}

func (n *Libp2pNode) notifyConnected(_ network.Network, c network.Conn) {
	n.handlerMu.RLock()
	fn := n.connected
	n.handlerMu.RUnlock()
	if fn != nil {
		go fn(c.RemotePeer().String())
	}
}

// EndpointPeerID returns the libp2p peer ID of an endpoint, or "" for other endpoints.
func EndpointPeerID(endpoint string) string {
	if !IsLibp2pEndpoint(endpoint) {
		return ""
	}
	info, err := DecodeAddrInfo(endpoint)
	if err != nil {
		return ""
	}
	return info.ID.String()
}

// Connect opens a connection to a libp2p endpoint without sending anything.
func (n *Libp2pNode) Connect(ctx context.Context, endpoint string) error {
	info, err := DecodeAddrInfo(endpoint)
	if err != nil {
		return err
	}
	return n.connectWithDiscovery(ctx, info)
}

func (n *Libp2pNode) handleStream(s network.Stream) {
	defer func() { _ = s.Close() }()
	_ = s.SetReadDeadline(time.Now().Add(15 * time.Second))

	pkt, err := ReadFramedPacket(s)
	if err != nil {
		_, _ = s.Write([]byte{AckRetry})
		return
	}
	if pkt.CoverChaff != "" {
		_, _ = s.Write([]byte{AckOK})
		return
	}

	n.handlerMu.RLock()
	h := n.handler
	n.handlerMu.RUnlock()

	if h != nil {
		if err := h(pkt); err != nil {
			ack := AckRetry
			if errors.Is(err, ErrRejected) {
				ack = AckReject
			}
			_, _ = s.Write([]byte{ack})
			return
		}
		_, _ = s.Write([]byte{AckOK})
		return
	}

	// Blocking delivery with timeout (never silently drop packets!).
	select {
	case n.incoming <- pkt:
		_, _ = s.Write([]byte{AckOK})
	case <-n.ctx.Done():
		_, _ = s.Write([]byte{AckRetry})
	case <-time.After(10 * time.Second):
		_, _ = s.Write([]byte{AckRetry})
	}
}

func (n *Libp2pNode) PeerID() string {
	return n.host.ID().String()
}

func (n *Libp2pNode) EndpointString() (string, error) {
	addrs := n.host.Addrs()
	// With a relay, libp2p leaves out public direct addresses. Contacts should still
	// try them first, since they work with a public IP or a mapped port.
	if h, ok := n.host.(interface{ AllAddrs() []ma.Multiaddr }); ok {
		addrs = ma.Unique(append(slices.Clone(addrs), h.AllAddrs()...))
	}
	// Loopback addresses only work on this computer and make invites longer.
	if remote := slices.DeleteFunc(slices.Clone(addrs), manet.IsIPLoopback); len(remote) > 0 {
		addrs = remote
	}
	return EncodeAddrInfo(peer.AddrInfo{ID: n.host.ID(), Addrs: addrs})
}

func (n *Libp2pNode) Incoming() <-chan *WirePacket {
	return n.incoming
}

func (n *Libp2pNode) connectWithDiscovery(ctx context.Context, info *peer.AddrInfo) error {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// libp2p waits longer after every failed dial, up to 5 minutes, and refuses to dial
	// meanwhile. Callers already space out their attempts.
	if sw, ok := n.host.Network().(interface{ Backoff() *swarm.DialBackoff }); ok {
		sw.Backoff().Clear(info.ID)
	}

	if len(info.Addrs) > 0 {
		if err := n.host.Connect(dialCtx, *info); err == nil {
			return nil
		}
	}

	// Direct dial failed or no multiaddrs provided -> rediscover via Kademlia DHT by PeerID.
	if n.kadDHT != nil {
		findCtx, findCancel := context.WithTimeout(ctx, 12*time.Second)
		defer findCancel()
		discovered, err := n.kadDHT.FindPeer(findCtx, info.ID)
		if err == nil && len(discovered.Addrs) > 0 {
			return n.host.Connect(findCtx, discovered)
		}
	}

	if len(info.Addrs) == 0 {
		return errors.New("no addresses available and DHT lookup failed")
	}
	return fmt.Errorf("failed to connect to peer %s", info.ID.String())
}

func (n *Libp2pNode) SendPacket(ctx context.Context, endpoint string, pkt *WirePacket, cfg PrivacyTransportConfig) error {
	if !IsLibp2pEndpoint(endpoint) {
		return SendTCPPacket(endpoint, pkt, cfg)
	}

	ApplyTimingJitter(cfg.JitterMinMs, cfg.JitterMaxMs)

	info, err := DecodeAddrInfo(endpoint)
	if err != nil {
		return err
	}

	if err := n.connectWithDiscovery(ctx, info); err != nil {
		return err
	}

	// Allow opening streams over circuit-relay-v2 (limited) connections as well as direct links.
	streamCtx, cancel := context.WithTimeout(
		network.WithAllowLimitedConn(ctx, string(DescordProtocol)),
		15*time.Second,
	)
	defer cancel()

	stream, err := n.host.NewStream(streamCtx, info.ID, DescordProtocol)
	if err != nil {
		return fmt.Errorf("libp2p open stream failed: %w", err)
	}
	defer func() { _ = stream.Close() }()

	if err := WriteFramedPacket(stream, pkt); err != nil {
		_ = stream.Reset()
		return err
	}

	// Wait for explicit application-level delivery ACK from the receiver.
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	var ack [1]byte
	if _, err := io.ReadFull(stream, ack[:]); err != nil {
		return fmt.Errorf("missing delivery ACK: %w", err)
	}
	switch ack[0] {
	case AckOK:
		return nil
	case AckReject:
		return ErrRejected
	default:
		return fmt.Errorf("peer could not process the packet (ack=0x%02x)", ack[0])
	}
}

func (n *Libp2pNode) Close() error {
	n.cancel()
	if n.kadDHT != nil {
		_ = n.kadDHT.Close()
	}
	return n.host.Close()
}
