package p2pnet

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	dcrypto "github.com/telcoray/descord/internal/crypto"
)

func testTicket(t *testing.T, name *string, endpoint *string) dcrypto.ContactTicket {
	t.Helper()
	id, err := dcrypto.GenerateLocalIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := dcrypto.GenerateSignedPrekeyPair(id)
	if err != nil {
		t.Fatal(err)
	}
	bundle := spk.ToBundle(id)
	return id.CreateContactTicket(endpoint, &bundle)
}

func typicalEndpoint(t *testing.T) string {
	t.Helper()
	pid, err := peer.Decode("12D3KooWNVro1hXnLR8coYLLRC49Nr6pGvyS4nceS5FW7mzrh6z7")
	if err != nil {
		t.Fatal(err)
	}
	info := peer.AddrInfo{ID: pid}
	for _, s := range []string{
		"/ip4/192.168.1.5/tcp/40000", "/ip4/192.168.1.5/udp/40000/quic-v1",
		"/ip4/5.6.7.8/tcp/40000", "/ip4/5.6.7.8/udp/40000/quic-v1",
		"/ip4/1.2.3.4/udp/4001/quic-v1/p2p/12D3KooWNVro1hXnLR8coYLLRC49Nr6pGvyS4nceS5FW7mzrh6z7/p2p-circuit",
	} {
		info.Addrs = append(info.Addrs, ma.StringCast(s))
	}
	endpoint, err := EncodeAddrInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	return endpoint
}

func legacyCode(t *testing.T, ticket dcrypto.ContactTicket) string {
	t.Helper()
	raw, err := json.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	return legacyInvitePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func TestInviteRoundTrip(t *testing.T) {
	for name, ticket := range map[string]dcrypto.ContactTicket{
		"typical":     testTicket(t, strPtr("Zoë 🦊"), strPtr(typicalEndpoint(t))),
		"no name":     testTicket(t, nil, strPtr(typicalEndpoint(t))),
		"no endpoint": testTicket(t, strPtr("a"), nil),
		"tcp":         testTicket(t, strPtr(""), strPtr("example.onion:9001")),
	} {
		code, err := EncodeInvite(&ticket)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wrapped := " " + code[:40] + "\r\n" + code[40:] + "\n"
		for _, c := range []string{code, wrapped, legacyCode(t, ticket)} {
			got, err := DecodeInvite(c)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !reflect.DeepEqual(*got, ticket) {
				t.Fatalf("%s: round trip changed the ticket\n%+v\n%+v", name, *got, ticket)
			}
		}
	}
}

func TestInviteIsMuchShorterThanBefore(t *testing.T) {
	ticket := testTicket(t, strPtr("alice"), strPtr(typicalEndpoint(t)))
	code, err := EncodeInvite(&ticket)
	if err != nil {
		t.Fatal(err)
	}
	old := legacyCode(t, ticket)
	t.Logf("%d characters instead of %d", len(code), len(old))
	if len(code)*3 > len(old) {
		t.Fatalf("expected at most a third of %d characters, got %d", len(old), len(code))
	}
}

func TestDamagedInviteIsRejected(t *testing.T) {
	ticket := testTicket(t, strPtr("alice"), strPtr(typicalEndpoint(t)))
	code, err := EncodeInvite(&ticket)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, invitePrefix))
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		for _, bad := range [][]byte{raw[:i], append(append(append([]byte{}, raw[:i]...), raw[i]^1), raw[i+1:]...)} {
			if _, err := DecodeInvite(invitePrefix + base64.RawURLEncoding.EncodeToString(bad)); err == nil {
				t.Fatalf("damaged code accepted (byte %d, %d bytes)", i, len(bad))
			}
		}
	}
	for _, s := range []string{"", "hello", "null", "{}", "descord1:", "descord2:", "descord2:!!", code + "AAAA"} {
		if _, err := DecodeInvite(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
