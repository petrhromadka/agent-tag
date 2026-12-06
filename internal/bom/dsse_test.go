package bom

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// The example of the DSSE protocol (secure-systems-lab/dsse, protocol.md,
// version 1.0.2): PAE("http://example.com/HelloWorld", "hello world").
func TestPAEVector(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	if want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"; got != want {
		t.Errorf("PAE %q, want %q", got, want)
	}
	// Lengths are in bytes, not characters.
	if got := string(PAE("t", []byte("é"))); got != "DSSEv1 1 t 2 é" {
		t.Errorf("PAE %q", got)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Errorf("empty PAE %q", got)
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	priv := seedKey(0)
	pub := priv.Public().(ed25519.PublicKey)
	body := []byte(`{"hello":"world"}`)
	env, err := Sign(priv, PayloadType, body)
	if err != nil {
		t.Fatal(err)
	}
	data, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["payloadType"] != "application/vnd.in-toto+json" || raw["payload"] != base64.StdEncoding.EncodeToString(body) {
		t.Errorf("envelope %s", data)
	}
	sigs := raw["signatures"].([]any)
	if len(sigs) != 1 || sigs[0].(map[string]any)["keyid"] == "" || sigs[0].(map[string]any)["sig"] == "" {
		t.Errorf("signatures %v", sigs)
	}

	back, err := ParseEnvelope(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := back.Body()
	if err != nil || string(got) != string(body) {
		t.Fatalf("body %q %v", got, err)
	}
	res := back.Verify([]ed25519.PublicKey{pub})
	if len(res) != 1 || res[0].Err != nil || !res[0].Key.Equal(pub) {
		t.Errorf("verify %+v", res)
	}
}

func TestEnvelopeTamper(t *testing.T) {
	priv := seedKey(0)
	pub := priv.Public().(ed25519.PublicKey)
	other := seedKey(0x40).Public().(ed25519.PublicKey)
	env, _ := Sign(priv, PayloadType, []byte(`{"a":1}`))
	check := func(name string, e *Envelope, keys []ed25519.PublicKey, wantOK bool) {
		t.Helper()
		res := e.Verify(keys)
		if ok := len(res) == 1 && res[0].Err == nil; ok != wantOK {
			t.Errorf("%s: verified %v, want %v (%+v)", name, ok, wantOK, res)
		}
	}
	check("intact", env, []ed25519.PublicKey{pub}, true)

	changed := *env
	changed.Payload = base64.StdEncoding.EncodeToString([]byte(`{"a":2}`))
	check("payload changed", &changed, []ed25519.PublicKey{pub}, false)

	moved := *env
	moved.PayloadType = "application/json"
	check("payload type changed", &moved, []ed25519.PublicKey{pub}, false)

	check("another key", env, []ed25519.PublicKey{other}, false)
	check("no key", env, nil, false)
	check("the right key among others", env, []ed25519.PublicKey{other, pub}, true)

	nokid := *env
	nokid.Signatures = []Signature{{Sig: env.Signatures[0].Sig}}
	check("no key id hint", &nokid, []ed25519.PublicKey{other, pub}, true)

	wrongHint := *env
	wrongHint.Signatures = []Signature{{KeyID: "00000000000000000000000000000000", Sig: env.Signatures[0].Sig}}
	check("a hint that names no trusted key", &wrongHint, []ed25519.PublicKey{pub}, false)

	garbage := *env
	garbage.Signatures = []Signature{{KeyID: env.Signatures[0].KeyID, Sig: "!!!"}}
	check("a signature that is not base64", &garbage, []ed25519.PublicKey{pub}, false)

	// Two signatures: each is judged alone.
	two := *env
	two.Signatures = append([]Signature{{KeyID: "x", Sig: "AAAA"}}, env.Signatures...)
	res := two.Verify([]ed25519.PublicKey{pub})
	if len(res) != 2 || res[0].Err == nil || res[1].Err != nil {
		t.Errorf("two signatures %+v", res)
	}
}

// DSSE verifiers must accept either base64 alphabet, with or without padding.
func TestEnvelopeBase64Variants(t *testing.T) {
	priv := seedKey(0)
	pub := priv.Public().(ed25519.PublicKey)
	body := []byte{0xfb, 0xff, 0xfe, '?', '>', '>'}
	env, _ := Sign(priv, PayloadType, body)
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	for name, enc := range map[string]*base64.Encoding{"std": base64.StdEncoding, "raw std": base64.RawStdEncoding, "url": base64.URLEncoding, "raw url": base64.RawURLEncoding} {
		e := Envelope{PayloadType: PayloadType, Payload: enc.EncodeToString(body), Signatures: []Signature{{KeyID: env.Signatures[0].KeyID, Sig: enc.EncodeToString(sig)}}}
		if res := e.Verify([]ed25519.PublicKey{pub}); res[0].Err != nil {
			t.Errorf("%s: %v", name, res[0].Err)
		}
	}
}

func TestParseEnvelopeRefusals(t *testing.T) {
	for name, s := range map[string]string{
		"not JSON":        `x`,
		"no type":         `{"payload":"e30=","signatures":[{"sig":"AAAA"}]}`,
		"no payload":      `{"payloadType":"t","signatures":[{"sig":"AAAA"}]}`,
		"no signature":    `{"payloadType":"t","payload":"e30=","signatures":[]}`,
		"unknown member":  `{"payloadType":"t","payload":"e30=","signatures":[{"sig":"AAAA"}],"extra":1}`,
		"unknown in sig":  `{"payloadType":"t","payload":"e30=","signatures":[{"sig":"AAAA","note":"x"}]}`,
		"two documents":   `{"payloadType":"t","payload":"e30=","signatures":[{"sig":"AAAA"}]} {}`,
		"payload as list": `{"payloadType":"t","payload":[],"signatures":[{"sig":"AAAA"}]}`,
	} {
		if _, err := ParseEnvelope([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e, err := ParseEnvelope([]byte(`{"payloadType":"t","payload":"***","signatures":[{"sig":"AAAA"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Body(); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Errorf("a payload that is not base64: %v", err)
	}
	if res := e.Verify([]ed25519.PublicKey{seedKey(0).Public().(ed25519.PublicKey)}); res[0].Err == nil {
		t.Error("verifies a payload that is not base64")
	}
}

func TestSignRefusesAShortKey(t *testing.T) {
	if _, err := Sign(ed25519.PrivateKey{1, 2, 3}, PayloadType, nil); err == nil {
		t.Error("signs with a short key")
	}
}
