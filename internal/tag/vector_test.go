package tag

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// The format 1 worked example in docs/spec.md (section 8.1). Ed25519 is deterministic, so any
// conforming implementation must produce exactly this token from this seed.
const (
	vectorPublicKey = "agent-tag-public-key-v1 A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
	vectorToken     = "agt1.eyJ2IjoxLCJpZCI6ImFndF81NjQ3NWFhNzU0NjNfMDEyMzQ1Njc4OWFiIiwia2lkIjoiNTY0NzVhYTc1NDYzIiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl19.5pvvybwTNVlgb4g3HyjWTGaEQ_hKQZASPQM6p6tZ9G7eSVYxpk7j-KzpS3zE3aV1DYyO_axQcP6LatF_4UeSCw"
)

// vectorKey is the spec's example key: seed bytes 0x00 through 0x1f.
func vectorKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if got := EncodePublicKey(pub); got != vectorPublicKey+"\n" {
		t.Fatalf("public key: %q", got)
	}
	return priv, pub
}

// The format 2 worked example in docs/spec.md (section 4.5).
const (
	vectorFingerprint = "56475aa75463474c0285df5dbf2bcab7"
	vectorTokenV2     = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZytqd3QiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyJ9.eyJ2IjoyLCJpZCI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3Iiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInVzZXJzIjpbInVpZDoxMDAwIl0sImV4ZSI6WyJzaWduZXI6QW50aHJvcGljLCBQQkMiLCJzaGEyNTY6YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYiJdLCJsYXVuY2giOlsicnVuIl0sImxpbmtzIjp7InNwaWZmZV9pZCI6InNwaWZmZTovL2V4YW1wbGUuY29tL2FnZW50cy9yZWxlYXNlLWJvdCJ9fQ.NqaXAijzaRQcgtlLag9wgV1bSp5l9LrLxFLrFQ-CP4698VtH64EFiz734BiOm6O68qx5vCM1UKAkTAUuiaGjBg"
)

func TestSpecVectorV2(t *testing.T) {
	priv, pub := vectorKey(t)
	fp := Fingerprint(pub)
	if fp != vectorFingerprint || ShortKeyID(fp) != KeyID(pub) {
		t.Fatalf("fingerprint %s, short key id %s", fp, KeyID(pub))
	}
	token, err := Sign(priv, Payload{
		V: Version, ID: "agt2_" + fp + "_0123456789abcdef", KID: fp, Owner: "Example Team", Agent: "release-bot",
		Kind: "claude-code", Purpose: "cut releases", IssuedAt: 1800000000, ExpiresAt: 1807776000,
		Hosts:  []string{"build-1.example.com"},
		Users:  []string{"uid:1000"},
		Exe:    []string{"signer:Anthropic, PBC", "sha256:" + strings.Repeat("ab", 32)},
		Launch: []string{"run"},
		Links:  map[string]string{"spiffe_id": "spiffe://example.com/agents/release-bot"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if token != vectorTokenV2 {
		t.Fatalf("token differs from the spec vector:\n%s", token)
	}
	trust := TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	got, err := Verify(vectorTokenV2, trust, VerifyOptions{Now: time.Unix(1800000100, 0), Host: "build-1.example.com"})
	if err != nil {
		t.Fatalf("vector does not verify: %v", err)
	}
	if got.Users[0] != "uid:1000" || got.Links["spiffe_id"] == "" {
		t.Fatalf("bindings lost: %+v", got.Payload)
	}
}

func TestSpecVector(t *testing.T) {
	priv, pub := vectorKey(t)
	kid := KeyID(pub)
	token, err := Sign(priv, Payload{
		V: 1, ID: "agt_" + kid + "_0123456789ab", KID: kid, Owner: "Example Team", Agent: "release-bot",
		Kind: "claude-code", Purpose: "cut releases", IssuedAt: 1800000000, ExpiresAt: 1807776000,
		Hosts: []string{"build-1.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if token != vectorToken {
		t.Fatalf("token differs from the spec vector:\n%s", token)
	}
	trust := TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(vectorToken, trust, VerifyOptions{Now: time.Unix(1800000100, 0), Host: "build-1.example.com"}); err != nil {
		t.Fatalf("vector does not verify: %v", err)
	}
}
