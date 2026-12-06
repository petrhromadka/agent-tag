package tag

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The identities claim names the agent a cloud tag vouches for. The shape of
// every entry is checked, and a wildcard is refused everywhere except as the
// name of a repos entry.
func TestCloudIdentityClaims(t *testing.T) {
	f := newFixture(t)
	good := func(p *Payload) {
		p.Identities = []string{"github-app:release-bot", "github-bot:triage-agent[bot]", "github-actor-agent:Copilot", "git-email:cursoragent@cursor.com"}
		p.Repos = []string{"acme/web", "acme/*"}
		p.Requesters = []string{"github-user:alice"}
	}
	token := f.issue(t, good)
	got, err := Verify(token, f.trust, VerifyOptions{Now: f.now})
	if err != nil {
		t.Fatalf("a well-formed cloud claim: %v", err)
	}
	if len(got.Identities) != 4 || len(got.Repos) != 2 || got.Requesters[0] != "github-user:alice" || !got.HasCloudClaims() {
		t.Errorf("claims did not survive the round trip: %+v", got.Payload)
	}

	type bad struct {
		name   string
		mutate func(*Payload)
		want   string
	}
	for _, c := range []bad{
		{"wildcard in an app slug", func(p *Payload) { p.Identities = []string{"github-app:*"} }, "wildcard"},
		{"wildcard in a bot", func(p *Payload) { p.Identities = []string{"github-bot:*[bot]"} }, "wildcard"},
		{"wildcard in an actor", func(p *Payload) { p.Identities = []string{"github-actor-agent:Cop*"} }, "wildcard"},
		{"wildcard in an email", func(p *Payload) { p.Identities = []string{"git-email:*@cursor.com"} }, "wildcard"},
		{"a question mark is a wildcard", func(p *Payload) { p.Identities = []string{"github-app:bo?"} }, "wildcard"},
		{"wildcard in a requester", func(p *Payload) { p.Identities, p.Requesters = []string{"github-app:a"}, []string{"github-user:*"} }, "wildcard"},
		{"wildcard owner of a repo", func(p *Payload) { p.Identities, p.Repos = []string{"github-app:a"}, []string{"*/web"} }, "repos entry"},
		{"wildcard inside a repo name", func(p *Payload) { p.Identities, p.Repos = []string{"github-app:a"}, []string{"acme/we*"} }, "repos entry"},
		{"owner only", func(p *Payload) { p.Identities, p.Repos = []string{"github-app:a"}, []string{"acme"} }, "repos entry"},
		{"app slug in capitals", func(p *Payload) { p.Identities = []string{"github-app:Release_Bot"} }, "not the shape"},
		{"bot without the suffix", func(p *Payload) { p.Identities = []string{"github-bot:triage-agent"} }, "not the shape"},
		{"not an address", func(p *Payload) { p.Identities = []string{"git-email:cursor"} }, "not the shape"},
		{"no kind", func(p *Payload) { p.Identities = []string{"Copilot"} }, "identities"},
		{"listed twice", func(p *Payload) { p.Identities = []string{"github-app:a", "github-app:a"} }, "twice"},
		{"repos without identities", func(p *Payload) { p.Repos = []string{"acme/web"} }, "narrow the identities"},
		{"requesters without identities", func(p *Payload) { p.Requesters = []string{"github-user:alice"} }, "narrow the identities"},
	} {
		id, err := NewID(f.kid)
		if err != nil {
			t.Fatal(err)
		}
		p := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix()}
		c.mutate(&p)
		_, err = Sign(f.priv, p)
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: signed or wrong error: %v (want %q)", c.name, err, c.want)
		}
	}
}

// A tag of format version 1 cannot carry the cloud claims, and a kind this
// version does not know validates (an older verifier meets newer tags) but
// 'issue' refuses to sign it.
func TestCloudClaimsVersionsAndKinds(t *testing.T) {
	f := newFixture(t)
	p := Payload{V: Version1, ID: "agt1_0123456789abcdef0123456789abcdef_0123456789abcdef", KID: KeyID(f.pub), Owner: "o", Agent: "a",
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(), Identities: []string{"github-app:a"}}
	if err := p.Validate(); !errors.Is(err, ErrMalformed) {
		t.Errorf("a version 1 tag carries identities: %v", err)
	}

	p2 := Payload{Identities: []string{"gitlab-bot:x"}, Requesters: []string{"gitlab-user:y"}}
	if err := checkIdentities(p2.Identities); err != nil {
		t.Errorf("an unknown kind must validate for a newer tag: %v", err)
	}
	if err := p2.CheckIssuable(); err == nil || !strings.Contains(err.Error(), "the kind must be") {
		t.Errorf("issue signs an unknown kind: %v", err)
	}
	p3 := Payload{Identities: []string{"github-app:x"}, Requesters: []string{"gitlab-user:y"}}
	if err := p3.CheckIssuable(); err == nil {
		t.Error("issue signs an unknown requester kind")
	}
	if err := (&Payload{Identities: []string{"github-app:x"}, Requesters: []string{"github-user:y"}}).CheckIssuable(); err != nil {
		t.Errorf("a known claim is not issuable: %v", err)
	}
}

// The listen binding takes loopback or any, round-trips through a signature, and a format version 1
// tag cannot carry it.
func TestListenBinding(t *testing.T) {
	f := newFixture(t)
	for _, v := range []string{ListenLoopback, ListenAny} {
		token := f.issue(t, func(p *Payload) { p.Listen = v })
		got, err := Verify(token, f.trust, VerifyOptions{Now: f.now})
		if err != nil || got.Listen != v || !got.HasBindings() {
			t.Errorf("listen %q: %v, %+v", v, err, got)
		}
	}
	for _, v := range []string{"all", "0.0.0.0", "Loopback", " any"} {
		id, err := NewID(f.kid)
		if err != nil {
			t.Fatal(err)
		}
		p := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(), Listen: v}
		if _, err := Sign(f.priv, p); !errors.Is(err, ErrMalformed) {
			t.Errorf("listen %q was signed: %v", v, err)
		}
	}
	p := Payload{V: Version1, ID: "agt1_0123456789abcdef0123456789abcdef_0123456789abcdef", KID: KeyID(f.pub), Owner: "o", Agent: "a",
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(), Listen: ListenAny}
	if err := p.Validate(); !errors.Is(err, ErrMalformed) {
		t.Errorf("a version 1 tag carries listen: %v", err)
	}
}
