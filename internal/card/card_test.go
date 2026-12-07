package card

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// vector is what the reference library (a2a-go v2.9.0, a2acrypto) produced over
// testdata/a2a-card.json with the seed 0x00..0x1f key. Ed25519 is deterministic, so agent-tag must
// sign the same bytes and must verify what the library signed.
type vector struct {
	PublicKey  string               `json:"public_key"`
	KID        string               `json:"kid"`
	Signatures map[string]Signature `json:"signatures"`
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func loadVector(t *testing.T) (v vector, jku string) {
	t.Helper()
	data := readFile(t, "a2a-vector.json")
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Signatures map[string]struct {
			JKU string `json:"jku"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	return v, raw.Signatures["jku"].JKU
}

func seedKey() ed25519.PrivateKey {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(b)
}

func trust(kid string, pub ed25519.PublicKey) Resolver {
	return func(k string) (ed25519.PublicKey, bool) { return pub, k == kid }
}

func mustParse(t *testing.T, data []byte) *Document {
	t.Helper()
	d, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The payload is the RFC 8785 form, and the spec's own example (section 8.4.1) canonicalizes to
// the string the A2A specification prints.
func TestPayloadOfSpecExample(t *testing.T) {
	const in = `{"name":"Example Agent","description":"An example agent that echoes messages.","supportedInterfaces":[{"url":"https://example.com/a2a/v1","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],"version":"1.0.0","capabilities":{"streaming":false,"pushNotifications":false},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"echo","name":"Echo","description":"Echoes the input.","tags":["echo"]}],"signatures":[{"protected":"x","signature":"y"}]}`
	const want = `{"capabilities":{"pushNotifications":false,"streaming":false},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"description":"An example agent that echoes messages.","name":"Example Agent","skills":[{"description":"Echoes the input.","id":"echo","name":"Echo","tags":["echo"]}],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"https://example.com/a2a/v1"}],"version":"1.0.0"}`
	got, err := mustParse(t, []byte(in)).Payload()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("payload:\n got %s\nwant %s", got, want)
	}
}

func TestSignMatchesReferenceLibrary(t *testing.T) {
	v, jku := loadVector(t)
	d := mustParse(t, readFile(t, "a2a-card.json"))
	priv := seedKey()
	if got := b64.EncodeToString(priv.Public().(ed25519.PublicKey)); got != v.PublicKey {
		t.Fatalf("public key %s, want %s", got, v.PublicKey)
	}
	for name, want := range v.Signatures {
		u := ""
		if name == "jku" {
			u = jku
		}
		got, err := Sign(d, priv, v.KID, u)
		if err != nil {
			t.Fatal(err)
		}
		if got.Protected != want.Protected || got.Signature != want.Signature {
			t.Errorf("%s: signed differently from the reference library:\n got %+v\nwant %+v", name, got, want)
		}
	}
}

// A card signed by the reference library verifies, whether or not it names a jku.
func TestReferenceSignatureVerifies(t *testing.T) {
	v, _ := loadVector(t)
	pub := seedKey().Public().(ed25519.PublicKey)
	for name, sig := range v.Signatures {
		raw := readFile(t, "a2a-card.json")
		signed, err := mustParse(t, raw).WithSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		res := mustParse(t, signed).Verify(trust(v.KID, pub))
		if len(res) != 1 || res[0].Err != nil || res[0].Key == nil {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// A changed field fails: any member, at any depth, and the signatures of other members do not
// make up for it.
func TestChangedFieldFails(t *testing.T) {
	v, _ := loadVector(t)
	pub := seedKey().Public().(ed25519.PublicKey)
	signed, err := mustParse(t, readFile(t, "a2a-card.json")).WithSignature(v.Signatures["no_jku"])
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct{ from, to string }{
		{`"Example Agent"`, `"Evil Agent"`},
		{`"Example Org"`, `"Evil Org"`},
		{`https://example.com/a2a/v1`, `https://evil.example.com/a2a/v1`},
		{`"streaming": false`, `"streaming": true`},
		{`"tags": ["echo"]`, `"tags": ["echo", "extra"]`},
	} {
		if !strings.Contains(string(signed), edit.from) {
			t.Fatalf("test card lacks %s", edit.from)
		}
		bad := strings.Replace(string(signed), edit.from, edit.to, 1)
		res := mustParse(t, []byte(bad)).Verify(trust(v.KID, pub))
		if len(res) != 1 || res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "does not match the card") {
			t.Errorf("%s -> %s: %+v", edit.from, edit.to, res)
		}
	}
	// Reformatting is not a change: the payload is canonical.
	reformatted := strings.ReplaceAll(string(signed), "  ", "\t")
	if res := mustParse(t, []byte(reformatted)).Verify(trust(v.KID, pub)); res[0].Err != nil {
		t.Errorf("reformatted card: %v", res[0].Err)
	}
}

// The jku of a signature is shown and never used: a signature that names a key set elsewhere
// verifies only with a key the verifier already trusts.
func TestJKUIsIgnored(t *testing.T) {
	v, jku := loadVector(t)
	pub := seedKey().Public().(ed25519.PublicKey)
	signed, err := mustParse(t, readFile(t, "a2a-card.json")).WithSignature(v.Signatures["jku"])
	if err != nil {
		t.Fatal(err)
	}
	d := mustParse(t, signed)

	// Trusted key: verifies, and the jku is reported as information only.
	res := d.Verify(trust(v.KID, pub))
	if res[0].Err != nil || res[0].Jku != jku {
		t.Fatalf("%+v", res[0])
	}
	// The same signature made by an attacker's key, with a jku that points at the attacker's key
	// set: the resolver never sees the jku, so the attacker's key is not found.
	evil := ed25519.NewKeyFromSeed(make([]byte, 32))
	forged, err := Sign(mustParse(t, readFile(t, "a2a-card.json")), evil, v.KID, "https://evil.example.com/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := mustParse(t, readFile(t, "a2a-card.json")).WithSignature(forged)
	if err != nil {
		t.Fatal(err)
	}
	res = mustParse(t, fd).Verify(trust(v.KID, pub))
	if res[0].Err == nil || res[0].Key != nil {
		t.Errorf("a signature by another key was accepted: %+v", res[0])
	}
	if res[0].Jku != "https://evil.example.com/jwks.json" {
		t.Errorf("jku is reported as %q", res[0].Jku)
	}
	// A kid nobody trusts.
	res = d.Verify(trust("other", pub))
	if res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "not a key this machine trusts") {
		t.Errorf("%+v", res[0])
	}
}

func TestHeaderChecks(t *testing.T) {
	pub := seedKey().Public().(ed25519.PublicKey)
	card := readFile(t, "a2a-card.json")
	payload, err := mustParse(t, card).Payload()
	if err != nil {
		t.Fatal(err)
	}
	for name, hdr := range map[string]string{
		"alg none":   `{"alg":"none","kid":"k","typ":"JOSE"}`,
		"alg ES256":  `{"alg":"ES256","kid":"k","typ":"JOSE"}`,
		"no alg":     `{"kid":"k"}`,
		"no kid":     `{"alg":"EdDSA"}`,
		"crit":       `{"alg":"EdDSA","kid":"k","crit":["exp"],"exp":1}`,
		"not object": `[1]`,
	} {
		protected := b64.EncodeToString([]byte(hdr))
		sig := b64.EncodeToString(ed25519.Sign(seedKey(), []byte(protected+"."+b64.EncodeToString(payload))))
		signed, err := mustParse(t, card).WithSignature(Signature{Protected: protected, Signature: sig})
		if err != nil {
			t.Fatal(err)
		}
		res := mustParse(t, signed).Verify(trust("k", pub))
		if len(res) != 1 || res[0].Err == nil {
			t.Errorf("%s was accepted: %+v", name, res)
		}
	}
}

func TestWithSignaturePreservesLayout(t *testing.T) {
	v, _ := loadVector(t)
	sig := v.Signatures["no_jku"]
	card := readFile(t, "a2a-card.json")
	signed, err := mustParse(t, card).WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	// Everything before the new member is the card as written, with a comma added.
	body := strings.TrimSuffix(string(card), "\n}\n")
	if !strings.HasPrefix(string(signed), body+",\n  \"signatures\": [\n    {\n      \"protected\": ") {
		t.Errorf("layout changed:\n%s", signed)
	}
	if !json.Valid(signed) || !strings.HasSuffix(string(signed), "\n}\n") {
		t.Errorf("not valid JSON or lost the final newline:\n%s", signed)
	}
	// Signing again with the same kid replaces; another kid adds.
	again, err := mustParse(t, signed).WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(signed) {
		t.Errorf("signing twice changed the card:\n%s", again)
	}
	other, err := Sign(mustParse(t, signed), seedKey(), "second-key", "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := mustParse(t, signed).WithSignature(other)
	if err != nil {
		t.Fatal(err)
	}
	if d := mustParse(t, two); len(d.Signatures) != 2 {
		t.Errorf("want 2 signatures, got %d", len(d.Signatures))
	}
	// A compact card stays compact, and an empty object takes a member without a stray comma.
	for _, in := range []string{`{"name":"a"}`, `{}`} {
		out, err := mustParse(t, []byte(in)).WithSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(out) || strings.Contains(string(out), "\n") || strings.Contains(string(out), "{,") {
			t.Errorf("%s -> %s", in, out)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, in := range map[string]string{
		"array":         `[]`,
		"two values":    `{"name":"a"}{"name":"b"}`,
		"duplicate":     `{"name":"a","name":"b"}`,
		"nested dup":    `{"name":"a","skills":[{"id":"x","id":"y"}]}`,
		"bad signature": `{"name":"a","signatures":"x"}`,
		"invalid utf8":  "{\"name\":\"\xff\"}",
		"not json":      `{"name":`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The same member name in two different objects is fine.
	if _, err := Parse([]byte(`{"name":"a","provider":{"name":"b"},"skills":[{"name":"c"},{"name":"d"}]}`)); err != nil {
		t.Error(err)
	}
}

func TestDefaults(t *testing.T) {
	d := mustParse(t, []byte(`{"name":"a","capabilities":{"extensions":[],"streaming":false},"skills":[{"id":"x","examples":[]}],"description":"","signatures":[]}`))
	got := strings.Join(d.Defaults(), ",")
	if got != "capabilities.extensions,description,skills[0].examples" {
		t.Errorf("defaults: %s", got)
	}
}

// Numbers are written the way ECMAScript does (RFC 8785 section 3.2.2.3), so a card with a
// non-integer number is signed and verified, and the spelling of the number in the file does not
// change the payload.
func TestNonIntegerNumbersAreCanonicalized(t *testing.T) {
	if _, err := Parse([]byte(`{"name":"a","x":1e400}`)); err == nil {
		t.Error("a number outside the double range was parsed")
	}
	card := []byte(`{"name":"a","x":1.5e-7,"y":100,"z":[0.5,1E21,2.50,-0.0,0.000001,0.0000001]}`)
	d := mustParse(t, card)
	got, err := d.Payload()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"name":"a","x":1.5e-7,"y":100,"z":[0.5,1e+21,2.5,0,0.000001,1e-7]}`
	if string(got) != want {
		t.Errorf("payload:\n got %s\nwant %s", got, want)
	}

	priv := seedKey()
	pub := priv.Public().(ed25519.PublicKey)
	sig, err := Sign(d, priv, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := d.WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	if res := mustParse(t, signed).Verify(trust("k", pub)); len(res) != 1 || res[0].Err != nil {
		t.Errorf("verify: %+v", res)
	}
	// Another spelling of the same numbers has the same payload, so the signature still holds.
	respelled := strings.NewReplacer("1.5e-7", "0.00000015", "1E21", "1000000000000000000000", "2.50", "2.5").Replace(string(signed))
	if respelled == string(signed) {
		t.Fatal("the respelling changed nothing")
	}
	if res := mustParse(t, []byte(respelled)).Verify(trust("k", pub)); len(res) != 1 || res[0].Err != nil {
		t.Errorf("verify respelled: %+v", res)
	}
	// A changed number does not.
	changed := strings.Replace(string(signed), "1.5e-7", "1.6e-7", 1)
	if res := mustParse(t, []byte(changed)).Verify(trust("k", pub)); len(res) != 1 || res[0].Err == nil {
		t.Errorf("a changed number verified: %+v", res)
	}
}
