package approval

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

var now0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

const testTag = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"

type fixture struct {
	t     *testing.T
	dir   string
	priv  ed25519.PrivateKey
	trust tag.TrustSet
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, dir: filepath.Join(t.TempDir(), "approvals"), priv: priv, trust: trust}
}

func (f *fixture) request(detail string) Request {
	digest := CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("a", 64)})
	return Request{ID: tag.RequestID(digest), Digest: digest, Surface: SurfaceHook, Tag: testTag, Tool: "Bash", Detail: detail, Rule: "git-push"}
}

// approve signs an approval for the request, valid from iat to exp, and stores it as the grant.
func (f *fixture) approve(r Request, from, to time.Time, once bool) *tag.Approval {
	f.t.Helper()
	id, err := tag.NewApprovalID()
	if err != nil {
		f.t.Fatal(err)
	}
	tok, err := tag.SignApproval(f.priv, tag.Approval{ID: id, Request: r.ID, Digest: r.Digest, Subject: r.Tag, Once: once, IssuedAt: from.Unix(), ExpiresAt: to.Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	a, err := tag.ParseApproval(tok, f.trust)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := WriteGrant(f.dir, a); err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestDigestsAreStableAndSeparate(t *testing.T) {
	base := CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("a", 64)}
	d := CallDigest(testTag, base)
	if d != CallDigest(testTag, base) || len(d) != 64 {
		t.Fatalf("not stable: %s", d)
	}
	for name, other := range map[string]string{
		"another tag":     CallDigest("agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000000", base),
		"another args":    CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("b", 64)}),
		"another tool":    CallDigest(testTag, CallFacts{Tool: "Write", ArgsSHA256: base.ArgsSHA256}),
		"an MCP server":   CallDigest(testTag, CallFacts{Tool: "Bash", MCPServer: "prod", ArgsSHA256: base.ArgsSHA256}),
		"the gateway":     RouteDigest(testTag, "git-push"),
		"another gateway": RouteDigest(testTag, "other"),
	} {
		if other == d {
			t.Errorf("%s has the digest of the call", name)
		}
	}
	if r := RouteDigest(testTag, "r"); r != RouteDigest(strings.Clone(testTag), strings.Clone("r")) || len(r) != 64 {
		t.Error("route digest is not stable")
	}
}

func TestPutCountsRefusalsAndKeepsTheFirst(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	first, err := Put(f.dir, r, now0)
	if err != nil || first.Count != 1 {
		t.Fatalf("%+v %v", first, err)
	}
	again, err := Put(f.dir, r, now0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if again.Count != 2 || again.Created != first.Created || again.Last == first.Last {
		t.Errorf("second refusal: %+v", again)
	}
	// A request nobody answered for a week is removed when the next one is written.
	old := f.request("old")
	old.ID = "apr_1111111111111111"
	old.Digest = strings.Repeat("1", 64)
	if _, err := Put(f.dir, old, now0.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := Put(f.dir, r, now0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(requestPath(f.dir, old.ID)); !os.IsNotExist(err) {
		t.Errorf("the week-old request is still there: %v", err)
	}
	if _, err := Find(f.dir, r.ID); err != nil {
		t.Errorf("Find by id: %v", err)
	}
	if _, err := Find(f.dir, "apr_ffffffffffffffff"); err == nil || !strings.Contains(err.Error(), "no request") {
		t.Errorf("Find of an unknown id: %v", err)
	}
	if got, err := Find(f.dir, requestPath(f.dir, r.ID)); err != nil || got.ID != r.ID {
		t.Errorf("Find by file: %v", err)
	}
}

func TestLookupStates(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	look := func(at time.Time) (*tag.Approval, error) {
		return Lookup(f.dir, "", r.Digest, r.Tag, f.trust, at)
	}
	if _, err := look(now0); !errors.Is(err, ErrNone) {
		t.Fatalf("no grant: %v", err)
	}
	a := f.approve(r, now0, now0.Add(10*time.Minute), false)
	for i := range 3 { // an approval for repeated use stays good
		if got, err := look(now0.Add(time.Duration(i) * time.Minute)); err != nil || got.ID != a.ID {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	if _, err := look(now0.Add(11 * time.Minute)); !errors.Is(err, ErrExpired) {
		t.Errorf("after the ttl: %v", err)
	}
	if _, err := look(now0.Add(-time.Hour)); !errors.Is(err, tag.ErrApprovalBad) {
		t.Errorf("before it starts: %v", err)
	}
}

func TestOnceIsUsedOnce(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	f.approve(r, now0, now0.Add(10*time.Minute), true)
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, f.trust, now0); err != nil {
		t.Fatal(err)
	}
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, f.trust, now0); !errors.Is(err, ErrUsed) {
		t.Errorf("second use: %v", err)
	}
	// Approving again is a new approval with a new id: it is good for one more use.
	f.approve(r, now0, now0.Add(10*time.Minute), true)
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, f.trust, now0); err != nil {
		t.Errorf("after a new approval: %v", err)
	}
}

// Two calls that retry at once do not both pass a once-approval.
func TestOnceHasOneWinner(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	f.approve(r, now0, now0.Add(10*time.Minute), true)
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Lookup(f.dir, "", r.Digest, r.Tag, f.trust, now0); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := wins.Load(); n != 1 {
		t.Errorf("%d calls passed a once-approval", n)
	}
}

func TestAnApprovalOfAnotherRequestFails(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	other := f.request("git push --force")
	other.Digest = CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("c", 64)})
	other.ID = tag.RequestID(other.Digest)
	a := f.approve(other, now0, now0.Add(10*time.Minute), false)
	// The approval of the other call, put where this call's grant is read: the digest does not match.
	data, err := os.ReadFile(grantPath(f.dir, other.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grantPath(f.dir, r.ID), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, f.trust, now0); !errors.Is(err, ErrWrongRequest) {
		t.Errorf("replayed approval %s: %v", a.ID, err)
	}
	// The same through the token a client sends.
	if _, err := Lookup(f.dir, a.Token, r.Digest, r.Tag, f.trust, now0); !errors.Is(err, ErrWrongRequest) {
		t.Errorf("replayed token: %v", err)
	}
	// An approval for the same call under another tag.
	f.approve(r, now0, now0.Add(time.Minute), false)
	if _, err := Lookup(f.dir, "", r.Digest, "agt2_56475aa75463474c0285df5dbf2bcab7_ffffffffffffffff", f.trust, now0); !errors.Is(err, ErrWrongRequest) {
		t.Errorf("another tag: %v", err)
	}
}

func TestAnApprovalFromAnUntrustedKeyFails(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	f.approve(r, now0, now0.Add(10*time.Minute), false)
	_, _, other := func() (ed25519.PublicKey, ed25519.PrivateKey, tag.TrustSet) {
		pub, priv, _ := tag.GenerateKey()
		s := tag.TrustSet{}
		_ = s.Add(pub)
		return pub, priv, s
	}()
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, other, now0); !errors.Is(err, tag.ErrUntrustedKey) {
		t.Errorf("an approver that is not trusted: %v", err)
	}
	if _, err := Lookup(f.dir, "", r.Digest, r.Tag, nil, now0); !errors.Is(err, tag.ErrUntrustedKey) {
		t.Errorf("no approvers at all: %v", err)
	}
}

func TestScanStates(t *testing.T) {
	f := newFixture(t)
	pending := f.request("pending one")
	if _, err := Put(f.dir, pending, now0); err != nil {
		t.Fatal(err)
	}
	approved := f.request("approved")
	approved.Digest = CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("d", 64)})
	approved.ID = tag.RequestID(approved.Digest)
	if _, err := Put(f.dir, approved, now0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.approve(approved, now0, now0.Add(10*time.Minute), false)
	lapsed := f.request("lapsed")
	lapsed.Digest = CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("e", 64)})
	lapsed.ID = tag.RequestID(lapsed.Digest)
	if _, err := Put(f.dir, lapsed, now0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.approve(lapsed, now0.Add(-time.Hour), now0.Add(-50*time.Minute), false)
	stale := f.request("stale")
	stale.Digest = CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("f", 64)})
	stale.ID = tag.RequestID(stale.Digest)
	if _, err := Put(f.dir, stale, now0.Add(-2*RequestTTL)); err != nil {
		t.Fatal(err)
	}

	es, err := Scan(f.dir, now0.Add(3*time.Minute), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Entry{}
	for _, e := range es {
		got[e.Request.Detail] = e
	}
	if len(es) != 3 {
		t.Fatalf("%d entries, want 3 (a request nobody asked about for a day is left out): %v", len(es), got)
	}
	if e := got["pending one"]; e.State != Pending || e.Approval != nil {
		t.Errorf("pending: %+v", e)
	}
	if e := got["approved"]; e.State != Approved || e.Approval == nil {
		t.Errorf("approved: %+v", e)
	}
	if e := got["lapsed"]; e.State != Pending || e.Previous != "expired" {
		t.Errorf("lapsed: %+v", e)
	}
	if es[0].Request.Detail != "lapsed" {
		t.Errorf("newest refusal first, got %s", es[0].Request.Detail)
	}
	// With no trusted approver nothing counts as approved.
	es, err = Scan(f.dir, now0.Add(3*time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.State == Approved {
			t.Errorf("%s is approved without a trusted approver", e.Request.Detail)
		}
	}
	// A once-approval that was used reads as pending again, with the reason.
	used := f.request("used")
	used.Digest = CallDigest(testTag, CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("9", 64)})
	used.ID = tag.RequestID(used.Digest)
	if _, err := Put(f.dir, used, now0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.approve(used, now0, now0.Add(10*time.Minute), true)
	if _, err := Lookup(f.dir, "", used.Digest, used.Tag, f.trust, now0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	es, _ = Scan(f.dir, now0.Add(6*time.Minute), f.trust)
	for _, e := range es {
		if e.Request.Detail == "used" && (e.State != Pending || e.Previous != "used") {
			t.Errorf("used: %+v", e)
		}
	}
}

func TestInstall(t *testing.T) {
	f := newFixture(t)
	r := f.request("git push")
	id, _ := tag.NewApprovalID()
	tok, err := tag.SignApproval(f.priv, tag.Approval{ID: id, Request: r.ID, Digest: r.Digest, IssuedAt: now0.Unix(), ExpiresAt: now0.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Install(f.dir, tok, nil, now0); !errors.Is(err, tag.ErrUntrustedKey) {
		t.Errorf("install without trust: %v", err)
	}
	if _, err := Install(f.dir, tok, f.trust, now0.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Errorf("install of an expired approval: %v", err)
	}
	if _, err := Install(f.dir, tok, f.trust, now0); err != nil {
		t.Fatal(err)
	}
	if _, err := Lookup(f.dir, "", r.Digest, "", f.trust, now0); err != nil {
		t.Errorf("after install: %v", err)
	}
}

func TestDetailRedactsAndBounds(t *testing.T) {
	call := func(cmd string) audit.Call {
		return audit.Parse(audit.Options{Kind: "claude-code", Phase: audit.Pre}, []byte(`{"tool_name":"Bash","tool_input":{"command":`+jsonString(cmd)+`}}`), true)
	}
	for in, want := range map[string]string{
		"curl -H 'Authorization: Bearer abcdefghijklmnop' https://x.example":            "Bearer ***",
		"API_TOKEN=abc123 npm publish":                                                  "API_TOKEN=*** npm publish",
		"deploy --password hunter2 prod":                                                "--password ***",
		"git clone https://user:pw@github.com/x/y":                                      "https://***@github.com/x/y",
		"echo ghp_abcdefghijklmnopqrstuvwxyz0123456789":                                 "echo ***",
		"git push origin main":                                                          "git push origin main",
		"echo \x1b[31mred\x1b[0m\nand a second line with a newline that stays one line": "echo [31mred[0m and a second line",
	} {
		got := Detail(call(in))
		if !strings.Contains(got, want) {
			t.Errorf("Detail(%q) = %q, want it to contain %q", in, got, want)
		}
		if strings.ContainsAny(got, "\x1b\n") {
			t.Errorf("Detail(%q) = %q has a control character", in, got)
		}
	}
	long := Detail(call(strings.Repeat("x", 5000)))
	if len(long) > MaxDetail {
		t.Errorf("detail of %d bytes", len(long))
	}
	web := audit.Parse(audit.Options{Kind: "claude-code", Phase: audit.Pre}, []byte(`{"tool_name":"WebFetch","tool_input":{"url":"https://u:p@example.com/a?token=secret#x"}}`), true)
	if got := Detail(web); got != "https://example.com/a" {
		t.Errorf("web detail %q", got)
	}
}

func jsonString(s string) string {
	b := strings.Builder{}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case 0x1b:
			b.WriteString(`\u001b`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
