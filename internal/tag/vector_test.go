package tag

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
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

// The registry index and org trust bundle worked examples in docs/spec.md
// (sections 10.8 and 11.5). The index lists the section 4.5 key and tag; the
// bundle is signed by an org key with seed bytes 0x20 through 0x3f.
const (
	vectorIndexPayload  = `{"v":1,"kid":"56475aa75463474c0285df5dbf2bcab7","seq":1,"iat":1800000000,"exp":1800604800,"next_update":1800086400,"files":[{"path":"jwks.json","size":158,"sha256":"afe9ec5c509cd289d0666718114a063964fe9f98b08035ca8bbad096ea698312"},{"path":"keys/56475aa75463.pub","size":68,"sha256":"215ad816f0752cee0784f27556741325f765b0754481a0883726b605fcd06dd1"},{"path":"tags/agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef.tag","size":827,"sha256":"21dc5e273aa1502eb2b77bdf21a5d7fb30b7bb5943112e4d01f7d686c23a71a4"}],"launcher_hashes":["cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"]}`
	vectorIndex         = `eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1pbmRleCtqd3QiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyJ9.eyJ2IjoxLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyIsInNlcSI6MSwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDA2MDQ4MDAsIm5leHRfdXBkYXRlIjoxODAwMDg2NDAwLCJmaWxlcyI6W3sicGF0aCI6Imp3a3MuanNvbiIsInNpemUiOjE1OCwic2hhMjU2IjoiYWZlOWVjNWM1MDljZDI4OWQwNjY2NzE4MTE0YTA2Mzk2NGZlOWY5OGIwODAzNWNhOGJiYWQwOTZlYTY5ODMxMiJ9LHsicGF0aCI6ImtleXMvNTY0NzVhYTc1NDYzLnB1YiIsInNpemUiOjY4LCJzaGEyNTYiOiIyMTVhZDgxNmYwNzUyY2VlMDc4NGYyNzU1Njc0MTMyNWY3NjViMDc1NDQ4MWEwODgzNzI2YjYwNWZjZDA2ZGQxIn0seyJwYXRoIjoidGFncy9hZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYudGFnIiwic2l6ZSI6ODI3LCJzaGEyNTYiOiIyMWRjNWUyNzNhYTE1MDJlYjJiNzdiZGYyMWE1ZDdmYjMwYjdiYjU5NDMxMTJlNGQwMWY3ZDY4NmMyM2E3MWE0In1dLCJsYXVuY2hlcl9oYXNoZXMiOlsiY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZGNkY2RjZCJdfQ.Bctnseb6hB7A6AT37nkY-yiWsNW3u5GtpuEF8Vu1bdrDe2fn_ABQN8Uikn_9eYXCecOpsl3Ropgg_wN952w5Ag`
	vectorBundlePayload = `{"v":1,"kid":"24f6ed6acbfe1009c030d7ca567c33ca","seq":1,"iat":1800000000,"exp":1802592000,"next_update":1800604800,"name":"Example Org","owners":[{"kty":"OKP","crv":"Ed25519","x":"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg","kid":"56475aa75463474c0285df5dbf2bcab7","alg":"EdDSA","use":"sig"}],"registries":["https://agents.example.com/release/"]}`
	vectorBundle        = `eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1idW5kbGUrand0Iiwia2lkIjoiMjRmNmVkNmFjYmZlMTAwOWMwMzBkN2NhNTY3YzMzY2EifQ.eyJ2IjoxLCJraWQiOiIyNGY2ZWQ2YWNiZmUxMDA5YzAzMGQ3Y2E1NjdjMzNjYSIsInNlcSI6MSwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDI1OTIwMDAsIm5leHRfdXBkYXRlIjoxODAwNjA0ODAwLCJuYW1lIjoiRXhhbXBsZSBPcmciLCJvd25lcnMiOlt7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiQTZFSHZfUE9FTDRkY04wWTUwdkFtV2ZrMWpDYnBRMWZIZHlHWkJKVk1iZyIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3IiwiYWxnIjoiRWREU0EiLCJ1c2UiOiJzaWcifV0sInJlZ2lzdHJpZXMiOlsiaHR0cHM6Ly9hZ2VudHMuZXhhbXBsZS5jb20vcmVsZWFzZS8iXX0.klxQiHzCkDup064AUnoxeesrDdUmwiL8jD4a492SNOLMWvY5b0wS1O7PhGCz1-0dpWT8fxjXN00-nd0GP3l2Ag`
)

func TestSpecVectorRegistry(t *testing.T) {
	priv, pub := vectorKey(t)
	files := map[string]string{
		"keys/56475aa75463.pub": vectorPublicKey + "\n",
		"tags/agt2_" + vectorFingerprint + "_0123456789abcdef.tag": vectorTokenV2 + "\n",
	}
	jwks, err := EncodeJWKSet(pub)
	if err != nil {
		t.Fatal(err)
	}
	files["jwks.json"] = string(jwks)
	var list []File
	for path, content := range files {
		sum := sha256.Sum256([]byte(content))
		list = append(list, File{Path: path, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])})
	}
	index, err := SignIndex(priv, Index{
		Validity:       Validity{Seq: 1, IssuedAt: 1800000000, ExpiresAt: 1800604800, NextUpdate: 1800086400},
		Files:          list,
		LauncherHashes: []string{strings.Repeat("cd", 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := payloadOf(t, index); index != vectorIndex || got != vectorIndexPayload {
		t.Errorf("index differs from the spec vector:\npayload %s\ntoken   %s", got, index)
	}
	trust := TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	if x, err := ParseIndex(vectorIndex, trust); err != nil || len(x.Files) != 3 {
		t.Fatalf("index vector does not verify: %v", err)
	}

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x20 + i)
	}
	org := ed25519.NewKeyFromSeed(seed)
	bundle, err := SignBundle(org, Bundle{
		Validity:   Validity{Seq: 1, IssuedAt: 1800000000, ExpiresAt: 1802592000, NextUpdate: 1800604800},
		Name:       "Example Org",
		Registries: []string{"https://agents.example.com/release/"},
	}, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if got := payloadOf(t, bundle); bundle != vectorBundle || got != vectorBundlePayload {
		t.Errorf("bundle differs from the spec vector:\npayload %s\ntoken   %s", got, bundle)
	}
	orgs := TrustSet{}
	if err := orgs.Add(org.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle(vectorBundle, orgs)
	if err != nil || len(b.OwnerKeys()) != 1 || !b.OwnerKeys()[0].Equal(pub) {
		t.Fatalf("bundle vector does not verify: %v", err)
	}
}

func payloadOf(t *testing.T, token string) string {
	t.Helper()
	raw, err := b64.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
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
