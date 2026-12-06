package tag

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	kid   string
	trust TrustSet
	now   time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{pub: pub, priv: priv, kid: Fingerprint(pub), trust: TrustSet{}, now: time.Unix(1_800_000_000, 0)}
	if err := f.trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) issue(t *testing.T, mutate func(*Payload)) string {
	t.Helper()
	id, err := NewID(f.kid)
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{
		V: Version, ID: id, KID: f.kid, Owner: "Petr", Agent: "release-bot", Kind: "claude-code",
		Purpose: "cut releases", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(),
	}
	if mutate != nil {
		mutate(&p)
	}
	token, err := Sign(f.priv, p)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestSignVerifyRoundTrip(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, func(p *Payload) { p.Hosts = []string{"build-1", "*.corp.example"} })
	got, err := Verify(token, f.trust, VerifyOptions{Now: f.now, Host: "ci.corp.example"})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Owner != "Petr" || got.Agent != "release-bot" || got.KID != f.kid {
		t.Fatalf("unexpected payload: %+v", got.Payload)
	}
	if !strings.HasPrefix(got.ID, "agt2_"+f.kid+"_") {
		t.Fatalf("tag id %q does not embed the key id", got.ID)
	}
}

func TestVerifyFailures(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	token := f.issue(t, func(p *Payload) { p.Hosts = []string{"build-1"} })

	tampered := func(s string) string {
		parts := strings.Split(s, ".")
		raw, _ := b64.DecodeString(parts[1])
		raw = []byte(strings.Replace(string(raw), "Petr", "Evil", 1))
		parts[1] = b64.EncodeToString(raw)
		return strings.Join(parts, ".")
	}

	cases := []struct {
		name  string
		token string
		trust TrustSet
		opts  VerifyOptions
		want  error
	}{
		{"expired", token, f.trust, VerifyOptions{Now: f.now.Add(2 * time.Hour), Host: "build-1"}, ErrExpired},
		{"exactly at expiry", token, f.trust, VerifyOptions{Now: f.now.Add(time.Hour), Host: "build-1"}, ErrExpired},
		{"issued in the future", token, f.trust, VerifyOptions{Now: f.now.Add(-time.Hour), Host: "build-1"}, ErrNotYetValid},
		{"untrusted key", token, other.trust, VerifyOptions{Now: f.now, Host: "build-1"}, ErrUntrustedKey},
		{"tampered payload", tampered(token), f.trust, VerifyOptions{Now: f.now, Host: "build-1"}, ErrBadSignature},
		{"wrong host", token, f.trust, VerifyOptions{Now: f.now, Host: "laptop"}, ErrHostNotAllow},
		{"garbage", "hello", f.trust, VerifyOptions{Now: f.now}, ErrMalformed},
		{"wrong prefix", "agtrl1.a.b", f.trust, VerifyOptions{Now: f.now}, ErrMalformed},
		{"version 2 refused below min version", token, f.trust, VerifyOptions{Now: f.now, Host: "build-1", MinVersion: 3}, ErrOldVersion},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(c.token, c.trust, c.opts)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestSignatureDoesNotTransferBetweenKeysOrDomains(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	// A tag signed by another key but claiming f's kid must not verify.
	id, _ := NewID(f.kid)
	p := Payload{V: Version, ID: id, KID: f.kid, Owner: "x", Agent: "y", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix()}
	if _, err := Sign(other.priv, p); err == nil {
		t.Fatal("Sign accepted a payload whose kid does not match the key")
	}
	// A revocation list signature must not be accepted as a tag signature,
	// in either format.
	list, err := SignRevocationList(f.priv, RevocationList{Seq: 1, IssuedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(list); err == nil {
		t.Fatal("revocation list parsed as a tag")
	}
	listV1, err := signRevocationListV1(f.priv, RevocationList{Seq: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(strings.Replace(listV1, RevocationPrefix, TokenPrefix, 1)); err == nil {
		t.Fatal("version 1 revocation list parsed as a tag")
	}
}

func TestValidate(t *testing.T) {
	f := newFixture(t)
	id, _ := NewID(f.kid)
	base := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: 10, ExpiresAt: 20}
	bad := map[string]func(*Payload){
		"empty owner":      func(p *Payload) { p.Owner = "" },
		"empty agent":      func(p *Payload) { p.Agent = "" },
		"control char":     func(p *Payload) { p.Purpose = "a\nb" },
		"exp before iat":   func(p *Payload) { p.ExpiresAt = 5 },
		"bad id":           func(p *Payload) { p.ID = "agt_nope" },
		"id kid mismatch":  func(p *Payload) { p.KID = strings.Repeat("0", 32) },
		"too many hosts":   func(p *Payload) { p.Hosts = make([]string, 33) },
		"wrong version":    func(p *Payload) { p.V = 3 },
		"v1 id in v2":      func(p *Payload) { p.ID = "agt_" + f.kid[:12] + "_0123456789ab" },
		"bad sha256":       func(p *Payload) { p.Exe = []string{"sha256:abc"} },
		"binding no kind":  func(p *Payload) { p.Users = []string{"alice"} },
		"bad launch":       func(p *Payload) { p.Launch = []string{"Run"} },
		"bad link name":    func(p *Payload) { p.Links = map[string]string{"Bad Key": "x"} },
		"owner too long":   func(p *Payload) { p.Owner = strings.Repeat("x", 201) },
		"empty host entry": func(p *Payload) { p.Hosts = []string{""} },
		"unknown config":   func(p *Payload) { p.Config = "yes" },
		"v1 with config":   func(p *Payload) { p.V, p.ID, p.Config = Version1, "agt_"+f.kid[:12]+"_0123456789ab", ConfigApproved },
	}
	for name, mutate := range bad {
		p := base
		mutate(&p)
		if err := p.Validate(); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base payload invalid: %v", err)
	}
}

// TestConfigClaim: the config claim is signed, survives a round trip, counts
// as a binding and takes only the value approved.
func TestConfigClaim(t *testing.T) {
	f := newFixture(t)
	id, _ := NewID(f.kid)
	p := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: 10, ExpiresAt: 20}
	if p.HasBindings() {
		t.Fatal("a plain payload has bindings")
	}
	p.Config = ConfigApproved
	if !p.HasBindings() {
		t.Error("config approved is not a binding")
	}
	token, err := Sign(f.priv, p)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	if tg.Config != ConfigApproved {
		t.Errorf("config after a round trip: %q", tg.Config)
	}
}

func TestRevocationList(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, nil)
	tg, _ := Parse(token)

	signed, err := SignRevocationList(f.priv, RevocationList{
		Seq: 1, IssuedAt: f.now.Unix(), Updated: f.now.Unix(),
		Revoked: []Revocation{{ID: tg.ID, At: f.now.Unix(), Reason: "leaked"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseRevocationList(signed, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, f.trust, VerifyOptions{Now: f.now, Revocations: Revocations{list}}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v, want ErrRevoked", err)
	}
	// Another tag of the same owner is unaffected.
	if _, err := Verify(f.issue(t, nil), f.trust, VerifyOptions{Now: f.now, Revocations: Revocations{list}}); err != nil {
		t.Fatalf("unrelated tag: %v", err)
	}

	// A list signed by an untrusted key, or edited after signing, is rejected.
	other := newFixture(t)
	if _, err := ParseRevocationList(signed, other.trust); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("untrusted list: got %v", err)
	}
	parts := strings.Split(signed, ".")
	raw, _ := b64.DecodeString(parts[1])
	parts[1] = b64.EncodeToString([]byte(strings.Replace(string(raw), `"seq":1`, `"seq":9`, 1)))
	if _, err := ParseRevocationList(strings.Join(parts, "."), f.trust); !errors.Is(err, ErrRevocationBad) {
		t.Fatalf("edited list: got %v", err)
	}
}

func TestRevocationListRejectsForeignEntries(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	foreignID, _ := NewID(other.kid)
	if _, err := SignRevocationList(f.priv, RevocationList{IssuedAt: 1, Revoked: []Revocation{{ID: foreignID, At: 1}}}); !errors.Is(err, ErrRevocationBad) {
		t.Fatalf("got %v, want ErrRevocationBad", err)
	}
}

func TestKeyFiles(t *testing.T) {
	f := newFixture(t)
	priv, err := ParsePrivateKey(EncodePrivateKey(f.priv))
	if err != nil || !priv.Equal(f.priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	pub, err := ParsePublicKey(EncodePublicKey(f.pub))
	if err != nil || !pub.Equal(f.pub) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePublicKey(EncodePrivateKey(f.priv)); err == nil {
		t.Fatal("private key file accepted as public key")
	}
}

func TestHostAllowed(t *testing.T) {
	allowed := []string{"Build-1", "*.corp.example"}
	for host, want := range map[string]bool{
		"build-1": true, "BUILD-1.": true, "ci.corp.example": true, "corp.example": false, "evil-corp.example": false, "laptop": false,
	} {
		if got := HostAllowed(allowed, host); got != want {
			t.Errorf("HostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}
