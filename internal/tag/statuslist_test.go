package tag

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

// statusFixture issues a tag with a status claim at the given entry and signs
// a status list in which that entry has the given status.
func (f *fixture) statusList(t *testing.T, uri string, size int, set map[int64]uint8, seq int64) statuslist.Lists {
	t.Helper()
	l, err := statuslist.NewList(1, size)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range set {
		if err := l.Set(i, v); err != nil {
			t.Fatal(err)
		}
	}
	token, err := SignStatusList(f.priv, uri, l, f.now, time.Hour, seq)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStatusList(token, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	return statuslist.Lists{parsed}
}

const testURI = "https://example.com/statuslists/1"

func TestVerifyConsultsStatusList(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, func(p *Payload) { p.Status = statuslist.NewClaim(testURI, 412) })
	opts := func(ls statuslist.Lists) VerifyOptions {
		return VerifyOptions{Now: f.now, Statuses: ls}
	}

	// Entry 412 is valid: the tag verifies.
	if _, err := Verify(token, f.trust, opts(f.statusList(t, testURI, 1000, nil, 1))); err != nil {
		t.Fatalf("valid entry: %v", err)
	}
	// Flipping that one bit turns the tag revoked.
	_, err := Verify(token, f.trust, opts(f.statusList(t, testURI, 1000, map[int64]uint8{412: statuslist.Invalid}, 2)))
	if !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), "says revoked at index 412") {
		t.Fatalf("revoked entry: %v", err)
	}
	// Another entry flipping changes nothing.
	if _, err := Verify(token, f.trust, opts(f.statusList(t, testURI, 1000, map[int64]uint8{411: statuslist.Invalid, 413: statuslist.Invalid}, 2))); err != nil {
		t.Fatalf("neighbouring entries: %v", err)
	}
	// SUSPENDED needs a 2 bit list; any status other than VALID refuses.
	two, _ := statuslist.NewList(2, 1000)
	if err := two.Set(412, statuslist.Suspended); err != nil {
		t.Fatal(err)
	}
	susp, _ := SignStatusList(f.priv, testURI, two, f.now, 0, 3)
	parsed, err := ParseStatusList(susp, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, f.trust, opts(statuslist.Lists{parsed})); !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), "suspended") {
		t.Fatalf("suspended entry: %v", err)
	}
	// A list too short for the index cannot answer: the tag is refused.
	if _, err := Verify(token, f.trust, opts(f.statusList(t, testURI, 100, nil, 1))); !errors.Is(err, ErrStatusBad) {
		t.Fatalf("index past the end: %v", err)
	}
	// An expired list cannot answer either.
	c, _ := statuslist.Make(testURI, mustList(t, 1000), f.now.Add(-2*time.Hour), 0, time.Hour, 1)
	expired, _ := statuslist.Sign(f.priv, f.kid, c)
	e, err := ParseStatusList(expired, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, f.trust, opts(statuslist.Lists{e})); !errors.Is(err, ErrStatusBad) {
		t.Fatalf("expired list: %v", err)
	}
	// No list for the tag's URI says nothing: the revocation lists decide.
	if _, err := Verify(token, f.trust, opts(f.statusList(t, "urn:other", 1000, map[int64]uint8{412: 1}, 1))); err != nil {
		t.Fatalf("a list of another URI: %v", err)
	}
	if _, err := Verify(token, f.trust, opts(nil)); err != nil {
		t.Fatalf("no lists: %v", err)
	}
	// The status claim is checked for tags that verify otherwise only: a
	// revocation list entry wins first.
	rl, _ := SignRevocationList(f.priv, RevocationList{Seq: 1, IssuedAt: f.now.Unix(), Updated: f.now.Unix(),
		Revoked: []Revocation{{ID: mustParse(t, token).ID, At: f.now.Unix()}}})
	list, err := ParseRevocationList(rl, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, f.trust, VerifyOptions{Now: f.now, Revocations: Revocations{list}, Statuses: f.statusList(t, testURI, 1000, nil, 1)}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revocation list: %v", err)
	}
}

func mustList(t *testing.T, size int) *statuslist.List {
	t.Helper()
	l, err := statuslist.NewList(1, size)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func mustParse(t *testing.T, token string) *Tag {
	t.Helper()
	p, err := Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A verifier that predates the status claim ignores it: the payload is JSON
// and unknown members are skipped, the signature covers the bytes as sent,
// and a verifier that has no status lists (or is not given any) accepts the
// tag. A tag with a status member for a mechanism this verifier does not know
// is as valid.
func TestOlderVerifiersIgnoreTheStatusClaim(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, func(p *Payload) { p.Status = statuslist.NewClaim(testURI, 7) })
	tg := mustParse(t, token)
	if ref := tg.StatusRef(); ref == nil || ref.Idx != 7 || ref.URI != testURI {
		t.Fatalf("status claim %+v", tg.Status)
	}

	// The payload of format 2 before v44, a struct without the member.
	type oldPayload struct {
		V         int               `json:"v"`
		ID        string            `json:"id"`
		KID       string            `json:"kid"`
		Owner     string            `json:"owner"`
		Agent     string            `json:"agent"`
		Kind      string            `json:"kind,omitempty"`
		Purpose   string            `json:"purpose,omitempty"`
		IssuedAt  int64             `json:"iat"`
		ExpiresAt int64             `json:"exp"`
		Hosts     []string          `json:"hosts,omitempty"`
		Users     []string          `json:"users,omitempty"`
		Exe       []string          `json:"exe,omitempty"`
		Launch    []string          `json:"launch,omitempty"`
		Links     map[string]string `json:"links,omitempty"`
	}
	body, err := b64.DecodeString(strings.Split(token, ".")[1])
	if err != nil || !strings.Contains(string(body), `"status":{"status_list":{"idx":7,"uri":"`+testURI+`"}}`) {
		t.Fatalf("payload %s: %v", body, err)
	}
	var old oldPayload
	if err := json.Unmarshal(body, &old); err != nil || old.ID != tg.ID || old.Owner != "Petr" {
		t.Fatalf("an older verifier cannot read the payload: %v %+v", err, old)
	}
	if _, err := Verify(token, f.trust, VerifyOptions{Now: f.now}); err != nil {
		t.Fatalf("verify without status lists: %v", err)
	}

	other := f.issue(t, func(p *Payload) { p.Status = &statuslist.Claim{} })
	if _, err := Verify(other, f.trust, VerifyOptions{Now: f.now, Statuses: f.statusList(t, testURI, 100, map[int64]uint8{7: 1}, 1)}); err != nil {
		t.Fatalf("a status claim of another mechanism: %v", err)
	}
}

func TestStatusClaimValidation(t *testing.T) {
	f := newFixture(t)
	id, _ := NewID(f.kid)
	base := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix()}
	for name, claim := range map[string]*statuslist.Claim{
		"negative idx": statuslist.NewClaim(testURI, -1),
		"empty uri":    statuslist.NewClaim("", 1),
		"no scheme":    statuslist.NewClaim("example.com/list", 1),
		"fragment":     statuslist.NewClaim(testURI+"#x", 1),
		"space":        statuslist.NewClaim("urn:a b", 1),
	} {
		p := base
		p.Status = claim
		if _, err := Sign(f.priv, p); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A version 1 tag cannot carry the claim, and a version 1 reader drops it.
	v1 := base
	v1.V, v1.KID = Version1, KeyID(f.pub)
	v1.ID, _ = NewID(v1.KID)
	v1.Status = statuslist.NewClaim(testURI, 1)
	if _, err := Sign(f.priv, v1); !errors.Is(err, ErrMalformed) {
		t.Errorf("a version 1 tag with a status claim: %v", err)
	}
	raw, _ := json.Marshal(v1)
	p, err := decodePayload(raw, Version1)
	if err != nil || p.Status != nil {
		t.Errorf("a version 1 payload keeps the status claim: %v %+v", err, p.Status)
	}
}

func TestParseStatusListChecksTheKey(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	l := mustList(t, 64)
	token, err := SignStatusList(f.priv, testURI, l, f.now, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !IsStatusList(token) || IsStatusList("a.b.c") {
		t.Error("IsStatusList")
	}
	if _, err := ParseStatusList(token, other.trust); !IsUntrusted(err) {
		t.Errorf("a list of an untrusted key: %v", err)
	}
	// A list signed by one key under the header of another does not verify.
	forged, _ := statuslist.Sign(other.priv, f.kid, mustClaims(t, l))
	if _, err := ParseStatusList(forged, f.trust); !errors.Is(err, ErrStatusBad) {
		t.Errorf("a list signed by another key under this key's kid: %v", err)
	}
	// A revocation list or a tag is not a status list.
	if _, err := ParseStatusList(f.issue(t, nil), f.trust); !errors.Is(err, ErrStatusBad) {
		t.Errorf("a tag read as a status list: %v", err)
	}
}

func mustClaims(t *testing.T, l *statuslist.List) statuslist.Claims {
	t.Helper()
	c, err := statuslist.Make(testURI, l, time.Unix(1_800_000_000, 0), 0, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
