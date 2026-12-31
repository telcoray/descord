package crypto

import (
	"bytes"
	"testing"
)

func strPtr(s string) *string { return &s }

func TestIdentityTicketAndAntiImpersonation(t *testing.T) {
	alice, err := GenerateLocalIdentity(strPtr("alice"))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := GenerateLocalIdentity(strPtr("bob"))
	if err != nil {
		t.Fatal(err)
	}
	spk, err := GenerateSignedPrekeyPair(alice)
	if err != nil {
		t.Fatal(err)
	}
	bundle := spk.ToBundle(alice)
	ticket := alice.CreateContactTicket(strPtr("/ip4/127.0.0.1/udp/4001/quic-v1"), &bundle)
	if err := ticket.Verify(); err != nil {
		t.Fatalf("valid ticket rejected: %v", err)
	}

	// Spoofing Bob's peer_id with Alice's keys must fail.
	spoofed := ticket
	spoofed.Identity.PeerID = bob.PublicIdentity().PeerID
	spoofed.Signature = alice.Sign(canonicalTicketPayload(&spoofed.Identity, spoofed.Endpoint, spoofed.PrekeyBundle))
	if err := spoofed.Verify(); err == nil {
		t.Fatal("spoofed peer_id ticket should have been rejected")
	}
}

func TestVaultSealAndOpenWithCachedKey(t *testing.T) {
	alice, _ := GenerateLocalIdentity(strPtr("satoshi"))
	vk, err := DeriveNewVaultKey("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	defer vk.Zeroize()

	blob, err := SealVaultWithKey(vk, alice.ToBundle())
	if err != nil {
		t.Fatal(err)
	}
	var out IdentitySecretBundle
	if err := OpenVault("correct horse battery staple", blob, &out); err != nil {
		t.Fatal(err)
	}
	if out.DisplayName == nil || *out.DisplayName != "satoshi" {
		t.Fatalf("unexpected display name: %v", out.DisplayName)
	}
	if err := OpenVault("wrong", blob, &out); err == nil {
		t.Fatal("wrong passphrase should fail")
	}
}

func TestDoubleRatchetCrossedSessionsAndReplayProtection(t *testing.T) {
	alice, _ := GenerateLocalIdentity(strPtr("alice"))
	bob, _ := GenerateLocalIdentity(strPtr("bob"))
	mallory, _ := GenerateLocalIdentity(strPtr("mallory"))

	aliceSpk, _ := GenerateSignedPrekeyPair(alice)
	bobSpk, _ := GenerateSignedPrekeyPair(bob)
	aliceBundle := aliceSpk.ToBundle(alice)
	bobBundle := bobSpk.ToBundle(bob)

	var aliceSess, bobSess PeerSessions

	// Both Alice and Bob send a first message simultaneously (crossed handshake).
	a1, err := aliceSess.Encrypt(alice, &bobBundle, []byte("from alice 1"))
	if err != nil {
		t.Fatal(err)
	}
	b1, err := bobSess.Encrypt(bob, &aliceBundle, []byte("from bob 1"))
	if err != nil {
		t.Fatal(err)
	}

	alicePub := alice.PublicIdentity()
	bobPub := bob.PublicIdentity()
	malloryPub := mallory.PublicIdentity()

	gotB1, err := aliceSess.Decrypt(alice, aliceSpk, &bobPub, b1)
	if err != nil || !bytes.Equal(gotB1, []byte("from bob 1")) {
		t.Fatalf("alice decrypt b1 failed: %v %q", err, gotB1)
	}
	gotA1, err := bobSess.Decrypt(bob, bobSpk, &alicePub, a1)
	if err != nil || !bytes.Equal(gotA1, []byte("from alice 1")) {
		t.Fatalf("bob decrypt a1 failed: %v %q", err, gotA1)
	}

	// Forged initiator mismatch must be rejected.
	if _, err := bobSess.Decrypt(bob, bobSpk, &malloryPub, a1); err == nil {
		t.Fatal("expected forged sender mismatch to fail")
	}
	// Replayed handshake must be rejected.
	if _, err := bobSess.Decrypt(bob, bobSpk, &alicePub, a1); err == nil {
		t.Fatal("expected replayed handshake to fail")
	}

	// Subsequent messages must continue seamlessly.
	a2, err := aliceSess.Encrypt(alice, &bobBundle, []byte("from alice 2"))
	if err != nil {
		t.Fatal(err)
	}
	gotA2, err := bobSess.Decrypt(bob, bobSpk, &alicePub, a2)
	if err != nil || !bytes.Equal(gotA2, []byte("from alice 2")) {
		t.Fatalf("bob decrypt a2 failed: %v %q", err, gotA2)
	}
}

func TestSealedSenderAndGroupEpochRevocation(t *testing.T) {
	alice, _ := GenerateLocalIdentity(strPtr("alice"))
	bob, _ := GenerateLocalIdentity(strPtr("bob"))
	carol, _ := GenerateLocalIdentity(strPtr("carol"))

	bobPub := bob.PublicIdentity()
	sealed, err := SealMessage(alice, &bobPub, SealedPayload{PlainBytes: strPtr("secret")})
	if err != nil {
		t.Fatal(err)
	}
	unsealed, err := UnsealMessage(bob, sealed)
	if err != nil || *unsealed.Payload.PlainBytes != "secret" {
		t.Fatalf("unseal failed: %v", err)
	}

	// Group epoch rotation & revocation
	grp, _ := CreateGroup("g1", "Core", alice)
	shares, err := grp.AddMember(alice, bobPub)
	if err != nil || len(shares) != 1 {
		t.Fatalf("add bob failed: %v", err)
	}
	alicePub := alice.PublicIdentity()
	bobGrp, err := ApplyEpochShare(bob, &alicePub, shares[0].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	m1, _ := grp.EncryptGroupMessage(alice, []byte("welcome bob"))
	pt1, err := bobGrp.DecryptGroupMessage(m1)
	if err != nil || string(pt1) != "welcome bob" {
		t.Fatalf("bob decrypt failed: %v", err)
	}

	_, _ = grp.AddMember(alice, carol.PublicIdentity())
	afterShares, err := grp.RemoveMember(alice, bobPub.PeerID)
	if err != nil || len(afterShares) != 1 {
		t.Fatalf("remove bob failed: %v", err)
	}
	carolGrp, err := ApplyEpochShare(carol, &alicePub, afterShares[0].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	m2, _ := grp.EncryptGroupMessage(alice, []byte("bob removed"))
	if pt2, err := carolGrp.DecryptGroupMessage(m2); err != nil || string(pt2) != "bob removed" {
		t.Fatalf("carol decrypt failed: %v", err)
	}
	if _, err := bobGrp.DecryptGroupMessage(m2); err == nil {
		t.Fatal("removed member bob must not decrypt new epoch")
	}
}
