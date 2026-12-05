package httpsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The launch proof worked example in docs/spec.md (section 14.8). The owner
// key is the section 4.5 key (seed bytes 0x00 through 0x1f), the device key
// has seed bytes 0x40 through 0x5f and the per-launch key 0x60 through 0x7f.
const (
	vecOwnerFingerprint  = "56475aa75463474c0285df5dbf2bcab7"
	vecDevicePublicKey   = "agent-tag-public-key-v1 JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"
	vecDeviceFingerprint = "03396219237f75a64f12aeb7f39723ab"
	vecLaunchPublicKey   = "agent-tag-public-key-v1 F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U"
	vecLaunchFingerprint = "68894d58f18f2c34d49eb2f4b110e042"

	vecTagID        = "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"
	vecDelegationID = "agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210"
	vecLaunchID     = "00112233445566778899aabbccddeeff"
	vecHost         = "build-1.example.com"

	vecDelegationPayload = `{"v":1,"id":"agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210","kid":"56475aa75463474c0285df5dbf2bcab7","hosts":["build-1.example.com"],"tags":["agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"],"iat":1800000000,"exp":1802592000,"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0","kid":"03396219237f75a64f12aeb7f39723ab","alg":"EdDSA","use":"sig"}}}`
	vecDelegation        = `eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1kZWxlZ2F0aW9uK2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFnZF81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN19mZWRjYmE5ODc2NTQzMjEwIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInRhZ3MiOlsiYWd0Ml81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18wMTIzNDU2Nzg5YWJjZGVmIl0sImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODAyNTkyMDAwLCJjbmYiOnsiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiSlVPNUxfRUpWUkZIYXR5RGFkdHQzSk0yWmFFWmVOMmhRRTdoQm15cFZaMCIsImtpZCI6IjAzMzk2MjE5MjM3Zjc1YTY0ZjEyYWViN2YzOTcyM2FiIiwiYWxnIjoiRWREU0EiLCJ1c2UiOiJzaWcifX19.U5rDRBhTcOi1IEZoa2zG7JyqSRtRv-gaz-ulz8X0g3Gdu55TJXGth2ZUZtkmR819w5PqVYbW9DJke5DTED_YCw`

	vecCertPayload = `{"v":1,"kid":"03396219237f75a64f12aeb7f39723ab","tag":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","launch_id":"00112233445566778899aabbccddeeff","host":"build-1.example.com","launch":"run","delegation":"agd_56475aa75463474c0285df5dbf2bcab7_fedcba9876543210","iat":1800000100,"exp":1800003700,"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U","kid":"68894d58f18f2c34d49eb2f4b110e042","alg":"EdDSA","use":"sig"}}}`
	vecCert        = `eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1sYXVuY2grand0Iiwia2lkIjoiMDMzOTYyMTkyMzdmNzVhNjRmMTJhZWI3ZjM5NzIzYWIifQ.eyJ2IjoxLCJraWQiOiIwMzM5NjIxOTIzN2Y3NWE2NGYxMmFlYjdmMzk3MjNhYiIsInRhZyI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsImxhdW5jaF9pZCI6IjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZmIiwiaG9zdCI6ImJ1aWxkLTEuZXhhbXBsZS5jb20iLCJsYXVuY2giOiJydW4iLCJkZWxlZ2F0aW9uIjoiYWdkXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3X2ZlZGNiYTk4NzY1NDMyMTAiLCJpYXQiOjE4MDAwMDAxMDAsImV4cCI6MTgwMDAwMzcwMCwiY25mIjp7Imp3ayI6eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkYwVlR0RmJkMzhhUWpzcXh3UUgtYXJJZUs2b0dGM2xiZlVPbU5JS1pQOVUiLCJraWQiOiI2ODg5NGQ1OGYxOGYyYzM0ZDQ5ZWIyZjRiMTEwZTA0MiIsImFsZyI6IkVkRFNBIiwidXNlIjoic2lnIn19fQ.pRUVEBRDsQa7zsMevVpoJMpp1ijaLBZTeqZYMSF8PhaYVBgtEPgPJtx5uCk0Tg-YZzvGWUjrcwfvjUBMfZkYDw`

	vecBody          = `{"model":"example-model","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`
	vecURL           = "https://gateway.example.com/anthropic/v1/messages?beta=true"
	vecDigest        = "sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:"
	vecNonce         = "000102030405060708090a0b0c0d0e0f"
	vecSignatureBase = `"@method": POST
"@target-uri": https://gateway.example.com/anthropic/v1/messages?beta=true
"content-digest": sha-256=:eTnNFHWyIfM5AHv7QZVKvJDaRDjC4jjw5cJklw1XSRg=:
"@signature-params": ("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"`
	vecSignatureInput = `agent-tag=("@method" "@target-uri" "content-digest");created=1800000200;nonce="000102030405060708090a0b0c0d0e0f";keyid="68894d58f18f2c34d49eb2f4b110e042";alg="ed25519";tag="agent-tag"`
	vecSignature      = `agent-tag=:YFTt9ls1qRiSXjCy4laHgQURhI9q81c9bfG2nIgPjZEcN53K7ao7TKoT45yweKOhuDUZ0GX/eNpOp76HeBtECg==:`
)

func seeded(from byte) ed25519.PrivateKey {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = from + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestSpecVectorLaunchProof(t *testing.T) {
	owner, device, launch := seeded(0), seeded(0x40), seeded(0x60)
	ownerPub := owner.Public().(ed25519.PublicKey)
	devicePub := device.Public().(ed25519.PublicKey)
	launchPub := launch.Public().(ed25519.PublicKey)

	if tag.Fingerprint(ownerPub) != vecOwnerFingerprint ||
		tag.EncodePublicKey(devicePub) != vecDevicePublicKey+"\n" || tag.Fingerprint(devicePub) != vecDeviceFingerprint ||
		tag.EncodePublicKey(launchPub) != vecLaunchPublicKey+"\n" || tag.Fingerprint(launchPub) != vecLaunchFingerprint {
		t.Fatal("keys or fingerprints differ from the spec vector")
	}

	delegation, err := tag.SignDelegation(owner, tag.Delegation{
		ID: vecDelegationID, Hosts: []string{vecHost}, Tags: []string{vecTagID}, IssuedAt: 1800000000, ExpiresAt: 1802592000,
	}, devicePub)
	if err != nil {
		t.Fatal(err)
	}
	if delegation != vecDelegation || jwsPayload(t, delegation) != vecDelegationPayload {
		t.Errorf("delegation differs from the spec vector:\n%s", delegation)
	}
	cert, err := tag.SignLaunchCert(device, tag.LaunchCert{
		Tag: vecTagID, LaunchID: vecLaunchID, Host: vecHost, Launch: "run", Delegation: vecDelegationID, IssuedAt: 1800000100, ExpiresAt: 1800003700,
	}, launchPub)
	if err != nil {
		t.Fatal(err)
	}
	if cert != vecCert || jwsPayload(t, cert) != vecCertPayload {
		t.Errorf("launch certificate differs from the spec vector:\n%s", cert)
	}

	body := []byte(vecBody)
	h := http.Header{}
	h.Set("Content-Digest", ContentDigest(body))
	if h.Get("Content-Digest") != vecDigest {
		t.Errorf("content digest: %s", h.Get("Content-Digest"))
	}
	m := Message{Method: "POST", TargetURI: vecURL, Header: h}
	p := Params{Created: 1800000200, Nonce: vecNonce, KeyID: tag.Fingerprint(launchPub), Alg: Alg, Tag: ProofTag}
	base, err := SignatureBase(m, Components, p)
	if err != nil || base != vecSignatureBase {
		t.Errorf("signature base: %v\n%s", err, base)
	}
	input, sig, err := Sign(m, Label, Components, p, launch)
	if err != nil {
		t.Fatal(err)
	}
	if input != vecSignatureInput || sig != vecSignature {
		t.Errorf("signature fields differ from the spec vector:\n%s\n%s", input, sig)
	}

	// Verify the chain as a gateway does: delegation with the owner key,
	// certificate with the device key, request with the per-launch key.
	trust := tag.TrustSet{}
	if err := trust.Add(ownerPub); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000210, 0)
	d, err := tag.ParseDelegation(vecDelegation, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CheckTime(now); err != nil || !d.Covers(vecTagID) || !d.DeviceKey().Equal(devicePub) {
		t.Fatalf("delegation: %v", err)
	}
	c, err := tag.ParseLaunchCert(vecCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckTime(now); err != nil || !c.VerifySignature(d.DeviceKey()) || !c.LaunchKey().Equal(launchPub) || c.Delegation != d.ID {
		t.Fatalf("launch certificate does not verify: %v", err)
	}
	h.Set("Signature-Input", vecSignatureInput)
	h.Set("Signature", vecSignature)
	s, err := Parse(h, Label)
	if err != nil {
		t.Fatal(err)
	}
	if s.Params != p || strings.Join(s.Components, " ") != strings.Join(Components, " ") {
		t.Fatalf("parsed parameters: %+v", s)
	}
	if err := s.Verify(m, c.LaunchKey()); err != nil {
		t.Fatalf("request signature: %v", err)
	}
	if err := CheckContentDigest(h.Get("Content-Digest"), body); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(Message{Method: "GET", TargetURI: vecURL, Header: h}, c.LaunchKey()); err == nil {
		t.Error("a changed method verifies")
	}

	spec, err := os.ReadFile("../../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{
		vecDevicePublicKey, vecDeviceFingerprint, vecLaunchPublicKey, vecLaunchFingerprint, vecDelegationID, vecLaunchID,
		vecDelegationPayload, vecDelegation, vecCertPayload, vecCert, vecBody, vecURL, vecDigest, vecNonce,
		vecSignatureBase, vecSignatureInput, vecSignature,
	} {
		if !strings.Contains(string(spec), token) {
			t.Errorf("docs/spec.md lacks %.60q", token)
		}
	}
}

func jwsPayload(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("not a compact JWS")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
