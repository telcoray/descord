package p2pnet

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	DescordProtocol      = protocol.ID("/descord/p2p/1.0.0")
	Libp2pEndpointPrefix = "libp2p://"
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
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(endpoint, Libp2pEndpointPrefix))
		if err != nil {
			return nil, fmt.Errorf("invalid libp2p endpoint base64: %w", err)
		}
		var enc encodedAddrInfo
		if err := json.Unmarshal(raw, &enc); err != nil {
			return nil, fmt.Errorf("invalid libp2p endpoint json: %w", err)
		}
		pid, err := peer.Decode(enc.ID)
		if err != nil {
			return nil, err
		}
		addrs := make([]ma.Multiaddr, 0, len(enc.Addrs))
		for _, s := range enc.Addrs {
			m, err := ma.NewMultiaddr(s)
			if err == nil {
				addrs = append(addrs, m)
			}
		}
		return &peer.AddrInfo{ID: pid, Addrs: addrs}, nil
	}

	maddr, err := ma.NewMultiaddr(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid multiaddr %q: %w", endpoint, err)
	}
	return peer.AddrInfoFromP2pAddr(maddr)
}

// Libp2pNode is an Internet-capable QUIC/TCP P2P node backed by go-libp2p
// with deterministic Ed25519 identity, NAT traversal, hole punching, and relay support.
type Libp2pNode struct {
	host     host.Host
	incoming chan *WirePacket
}

func BindLibp2pNode(seed [32]byte, localOnly bool) (*Libp2pNode, error) {
	edPriv := ed25519.NewKeyFromSeed(seed[:])
	priv, err := libp2pcrypto.UnmarshalEd25519PrivateKey(edPriv)
	if err != nil {
		return nil, err
	}

	var opts []libp2p.Option
	opts = append(opts, libp2p.Identity(priv))
	if localOnly {
		opts = append(opts,
			libp2p.ListenAddrStrings(
				"/ip4/127.0.0.1/udp/0/quic-v1",
				"/ip4/127.0.0.1/tcp/0",
			),
		)
	} else {
		opts = append(opts,
			libp2p.ListenAddrStrings(
				"/ip4/0.0.0.0/udp/0/quic-v1",
				"/ip4/0.0.0.0/tcp/0",
			),
			libp2p.NATPortMap(),
			libp2p.EnableHolePunching(),
			libp2p.EnableRelay(),
		)
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("libp2p host bind failed: %w", err)
	}

	node := &Libp2pNode{
		host:     h,
		incoming: make(chan *WirePacket, 128),
	}

	h.SetStreamHandler(DescordProtocol, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		pkt, err := ReadFramedPacket(s)
		if err != nil {
			return
		}
		if pkt.CoverChaff != "" {
			return
		}
		select {
		case node.incoming <- pkt:
		default:
		}
	})

	return node, nil
}

func (n *Libp2pNode) PeerID() string {
	return n.host.ID().String()
}

func (n *Libp2pNode) EndpointString() (string, error) {
	info := peer.AddrInfo{
		ID:    n.host.ID(),
		Addrs: n.host.Addrs(),
	}
	return EncodeAddrInfo(info)
}

func (n *Libp2pNode) Incoming() <-chan *WirePacket {
	return n.incoming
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

	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	if err := n.host.Connect(dialCtx, *info); err != nil {
		return fmt.Errorf("libp2p connect failed: %w", err)
	}
	stream, err := n.host.NewStream(dialCtx, info.ID, DescordProtocol)
	if err != nil {
		return fmt.Errorf("libp2p open stream failed: %w", err)
	}
	if err := WriteFramedPacket(stream, pkt); err != nil {
		_ = stream.Reset()
		return err
	}
	if err := stream.CloseWrite(); err != nil {
		_ = stream.Reset()
		return err
	}
	_ = stream.Close()
	return nil
}

func (n *Libp2pNode) Close() error {
	close(n.incoming)
	return n.host.Close()
}
