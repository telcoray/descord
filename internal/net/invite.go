package p2pnet

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	dcrypto "github.com/telcoray/descord/internal/crypto"
)

const (
	invitePrefix       = "descord2:"
	legacyInvitePrefix = "descord1:"
	maxInviteAddrs     = 64
)

// ErrInvalidInvite covers codes that are incomplete, altered or not invites at all.
var ErrInvalidInvite = errors.New("invalid invite code: copy it again in full")

// Endpoint kinds in a compact invite.
const (
	endpointNone   = 0
	endpointLibp2p = 1 // peer ID and addresses in binary form
	endpointText   = 2 // any other endpoint, as is
)

const hasDisplayName = 1

// EncodeInvite packs a contact ticket into a short code. It holds the same signed data
// as the ticket, without the parts that the recipient can derive.
func EncodeInvite(t *dcrypto.ContactTicket) (string, error) {
	if t.PrekeyBundle == nil {
		return "", errors.New("contact ticket has no prekey bundle")
	}
	var out []byte
	for _, f := range []struct {
		value string
		size  int
	}{
		{t.Identity.SigningPublicKey, ed25519.PublicKeySize},
		{t.Identity.DHPublicKey, 32},
		{t.PrekeyBundle.SignedPrekeyPub, 32},
		{t.PrekeyBundle.SignedPrekeySig, ed25519.SignatureSize},
		{t.Signature, ed25519.SignatureSize},
	} {
		raw, err := base64.StdEncoding.DecodeString(f.value)
		if err != nil || len(raw) != f.size {
			return "", dcrypto.ErrInvalidKey
		}
		out = append(out, raw...)
	}

	if t.Identity.DisplayName != nil {
		out = append(out, hasDisplayName)
		out = appendBytes(out, []byte(*t.Identity.DisplayName))
	} else {
		out = append(out, 0)
	}

	switch {
	case t.Endpoint == nil:
		out = append(out, endpointNone)
	case compactEndpoint(*t.Endpoint) != nil:
		out = append(out, endpointLibp2p)
		out = append(out, compactEndpoint(*t.Endpoint)...)
	default:
		out = append(out, endpointText)
		out = appendBytes(out, []byte(*t.Endpoint))
	}
	return invitePrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// DecodeInvite reads "descord2:" and "descord1:" codes, and contact tickets as JSON.
// The ticket's signature is verified.
func DecodeInvite(code string) (*dcrypto.ContactTicket, error) {
	code = strings.TrimSpace(code)
	var ticket *dcrypto.ContactTicket
	switch {
	case strings.HasPrefix(code, invitePrefix):
		raw, err := decodeInviteText(strings.TrimPrefix(code, invitePrefix))
		if err != nil {
			return nil, err
		}
		if ticket, err = decodeCompactInvite(raw); err != nil {
			return nil, err
		}
	case strings.HasPrefix(code, legacyInvitePrefix):
		raw, err := decodeInviteText(strings.TrimPrefix(code, legacyInvitePrefix))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &ticket); err != nil || ticket == nil {
			return nil, ErrInvalidInvite
		}
	default:
		if err := json.Unmarshal([]byte(code), &ticket); err != nil || ticket == nil {
			return nil, ErrInvalidInvite
		}
	}
	if err := ticket.Verify(); err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrInvalidInvite, err)
	}
	return ticket, nil
}

func decodeInviteText(s string) ([]byte, error) {
	// Chat apps and e-mail may wrap long codes.
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, ErrInvalidInvite
	}
	return raw, nil
}

func decodeCompactInvite(raw []byte) (*dcrypto.ContactTicket, error) {
	r := inviteReader{data: raw}
	b64 := base64.StdEncoding.EncodeToString
	id := dcrypto.PeerIdentity{
		SigningPublicKey: b64(r.take(ed25519.PublicKeySize)),
		DHPublicKey:      b64(r.take(32)),
	}
	bundle := &dcrypto.PrekeyBundle{
		SignedPrekeyPub: b64(r.take(32)),
		SignedPrekeySig: b64(r.take(ed25519.SignatureSize)),
	}
	ticket := &dcrypto.ContactTicket{Signature: b64(r.take(ed25519.SignatureSize)), PrekeyBundle: bundle}
	if r.byte() == hasDisplayName {
		name := string(r.bytes())
		id.DisplayName = &name
	}
	switch r.byte() {
	case endpointNone:
	case endpointLibp2p:
		endpoint, err := r.endpoint()
		if err != nil {
			return nil, ErrInvalidInvite
		}
		ticket.Endpoint = &endpoint
	case endpointText:
		endpoint := string(r.bytes())
		ticket.Endpoint = &endpoint
	default:
		r.failed = true
	}
	if r.failed || len(r.data) != 0 {
		return nil, ErrInvalidInvite
	}
	peerID, err := id.ExpectedPeerID()
	if err != nil {
		return nil, ErrInvalidInvite
	}
	id.PeerID = peerID
	ticket.Identity = id
	bundle.Identity = id
	return ticket, nil
}

// compactEndpoint returns nil unless the endpoint can be rebuilt exactly, which the
// ticket's signature requires.
func compactEndpoint(endpoint string) []byte {
	if !strings.HasPrefix(endpoint, Libp2pEndpointPrefix) {
		return nil
	}
	info, err := DecodeAddrInfo(endpoint)
	if err != nil || len(info.Addrs) > maxInviteAddrs {
		return nil
	}
	if again, err := EncodeAddrInfo(*info); err != nil || again != endpoint {
		return nil
	}
	out := appendBytes(nil, []byte(info.ID))
	out = binary.AppendUvarint(out, uint64(len(info.Addrs)))
	for _, a := range info.Addrs {
		out = appendBytes(out, a.Bytes())
	}
	return out
}

func appendBytes(out, b []byte) []byte {
	return append(binary.AppendUvarint(out, uint64(len(b))), b...)
}

// inviteReader returns zero values once the data runs out, and remembers it in failed.
type inviteReader struct {
	data   []byte
	failed bool
}

func (r *inviteReader) take(n int) []byte {
	if r.failed || n > len(r.data) {
		r.failed = true
		return nil
	}
	out := r.data[:n]
	r.data = r.data[n:]
	return out
}

func (r *inviteReader) byte() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *inviteReader) length() int {
	v, n := binary.Uvarint(r.data)
	if n <= 0 || v > uint64(len(r.data)) {
		r.failed = true
		return 0
	}
	r.data = r.data[n:]
	return int(v)
}

func (r *inviteReader) bytes() []byte { return r.take(r.length()) }

func (r *inviteReader) endpoint() (string, error) {
	id, err := peer.IDFromBytes(r.bytes())
	if err != nil {
		return "", err
	}
	count := r.length()
	if count > maxInviteAddrs {
		return "", ErrInvalidInvite
	}
	info := peer.AddrInfo{ID: id, Addrs: make([]ma.Multiaddr, 0, count)}
	for range count {
		a, err := ma.NewMultiaddrBytes(r.bytes())
		if err != nil {
			return "", err
		}
		info.Addrs = append(info.Addrs, a)
	}
	return EncodeAddrInfo(info)
}
