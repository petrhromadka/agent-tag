package tag

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

// receiptFixture is an owner key, a tag and the means to hang receipts under it.
type receiptFixture struct {
	*fixture
	token string
	root  *Tag
}

func newReceiptFixture(t *testing.T, mutate func(*Payload)) *receiptFixture {
	t.Helper()
	f := newFixture(t)
	token := f.issue(t, func(p *Payload) {
		p.ExpiresAt = f.now.Add(24 * time.Hour).Unix()
		p.Hosts = []string{"*.example.com"}
		if mutate != nil {
			mutate(p)
		}
	})
	root, err := Verify(token, f.trust, VerifyOptions{Now: f.now, Host: "build.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return &receiptFixture{fixture: f, token: token, root: root}
}

func (f *receiptFixture) opts() ChainOptions {
	return ChainOptions{Now: f.now.Add(time.Minute), Host: "build.example.com"}
}

// extend signs the receipt that req asks for under chain, with the fixture
// key, and returns the chain with it added.
func (f *receiptFixture) extend(t *testing.T, c *Chain, req ReceiptRequest) *Chain {
	t.Helper()
	p, err := c.Extend(req, f.now)
	if err != nil {
		t.Fatalf("extend %s: %v", req.Agent, err)
	}
	return f.sign(t, c, p, f.priv)
}

func (f *receiptFixture) sign(t *testing.T, c *Chain, p Receipt, key ed25519.PrivateKey) *Chain {
	t.Helper()
	id, err := NewReceiptID(Fingerprint(key.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	token, err := SignReceipt(key, p)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReceipt(token)
	if err != nil {
		t.Fatal(err)
	}
	return &Chain{Root: c.Root, Receipts: append(append([]*Receipt(nil), c.Receipts...), r)}
}

// threeHops is tag -> planner -> reviewer -> scribe, each narrower than the last.
func (f *receiptFixture) threeHops(t *testing.T) *Chain {
	t.Helper()
	c := &Chain{Root: f.root}
	c = f.extend(t, c, ReceiptRequest{Agent: "planner", Routes: []string{"/anthropic/", "/openai/"}, TTL: 12 * time.Hour, MaxDepth: 3})
	c = f.extend(t, c, ReceiptRequest{Agent: "reviewer", Routes: []string{"/anthropic/"}, Hosts: []string{"build.example.com"}, TTL: 6 * time.Hour})
	return f.extend(t, c, ReceiptRequest{Agent: "scribe", Routes: []string{"/anthropic/v1/messages"}, Purposes: []string{"cut releases"}, TTL: time.Hour})
}

func TestThreeHopChainVerifies(t *testing.T) {
	f := newReceiptFixture(t, nil)
	built := f.threeHops(t)
	got, err := VerifyChain(f.token, built.Tokens(), f.trust, f.opts())
	if err != nil {
		t.Fatalf("a three hop chain does not verify: %v", err)
	}
	leaf := got.Leaf()
	switch {
	case got.Depth() != 3 || leaf.Agent != "scribe" || got.Agent() != "scribe":
		t.Fatalf("chain ends at %q after %d hops", got.Agent(), got.Depth())
	case got.Hash() != ChainHash(leaf.Token) || !IsChainHash(got.Hash()):
		t.Fatalf("chain hash %q", got.Hash())
	case leaf.MaxDepth != 3 || leaf.Depth != 3:
		t.Fatalf("depth %d of %d", leaf.Depth, leaf.MaxDepth)
	case strings.Join(got.Scope().Routes, ",") != "/anthropic/v1/messages" || strings.Join(got.Scope().Hosts, ",") != "build.example.com":
		t.Fatalf("scope %+v", got.Scope())
	case !got.Expires().Equal(f.now.Add(time.Hour)):
		t.Fatalf("expires %s", got.Expires())
	}
	// A chain of the tag alone is a chain too.
	if c, err := VerifyChain(f.token, nil, f.trust, f.opts()); err != nil || c.Hash() != "" || c.Agent() != "release-bot" {
		t.Fatalf("tag alone: %v %+v", err, c)
	}
}

func TestChainFailures(t *testing.T) {
	f := newReceiptFixture(t, nil)
	built := f.threeHops(t)
	tokens := built.Tokens()

	// A second owner key the verifier trusts as well.
	otherPub, otherPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	trust2 := TrustSet{}
	for kid, k := range f.trust {
		trust2[kid] = k
	}
	if err := trust2.Add(otherPub); err != nil {
		t.Fatal(err)
	}

	// forged builds a chain whose second receipt is the one the case alters,
	// signed with key; its children are re-linked so only that hop is wrong.
	forged := func(alter func(*Receipt), key ed25519.PrivateKey) []string {
		c := &Chain{Root: f.root, Receipts: built.Receipts[:1]}
		p, err := c.Extend(ReceiptRequest{Agent: "reviewer", Routes: []string{"/anthropic/"}, TTL: 6 * time.Hour}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		alter(&p)
		return f.sign(t, c, p, key).Tokens()
	}

	cases := []struct {
		name   string
		tokens []string
		trust  TrustSet
		opts   func(*ChainOptions)
		hop    int
		is     error
		reason string
	}{
		{"widened routes", forged(func(p *Receipt) { p.Routes = []string{"/anthropic/", "/gemini/"} }, f.priv), f.trust, nil, 2, ErrWidened, "widened"},
		{"routes dropped", forged(func(p *Receipt) { p.Routes = nil }, f.priv), f.trust, nil, 2, ErrWidened, "widened"},
		{"widened purposes", forged(func(p *Receipt) { p.Purposes = []string{"cut releases", "delete everything"} }, f.priv), f.trust, nil, 2, ErrWidened, "widened"},
		{"widened hosts", forged(func(p *Receipt) { p.Hosts = []string{"*.example.org"} }, f.priv), f.trust, nil, 2, ErrWidened, "widened"},
		{"depth limit raised", forged(func(p *Receipt) { p.MaxDepth = 5 }, f.priv), f.trust, nil, 2, ErrWidened, "widened"},
		{"outlives the parent", forged(func(p *Receipt) { p.ExpiresAt = built.Receipts[0].ExpiresAt + 60 }, f.priv), f.trust, nil, 2, ErrOutlives, "outlives-parent"},
		{"another owner name", forged(func(p *Receipt) { p.Owner = "Somebody Else" }, f.priv), f.trust, nil, 2, ErrPrincipalChanged, "principal-changed"},
		{"another trusted key", forged(func(p *Receipt) { p.KID = Fingerprint(otherPub) }, otherPriv), trust2, nil, 2, ErrPrincipalChanged, "principal-changed"},
		{"another root tag", forged(func(p *Receipt) { p.Root = "agt2_" + f.kid + "_ffffffffffffffff" }, f.priv), f.trust, nil, 2, ErrPrincipalChanged, "principal-changed"},
		{"depth over the limit", forged(func(p *Receipt) { p.Depth, p.MaxDepth = 2, 1 }, f.priv), f.trust, nil, 2, ErrDepthExceeded, "depth-exceeded"},
		{"wrong parent hash", forged(func(p *Receipt) { p.ParentHash = ParentHash("something else") }, f.priv), f.trust, nil, 2, ErrParentMismatch, "parent-mismatch"},
		{"wrong parent id", forged(func(p *Receipt) { p.Parent = built.Receipts[2].ID }, f.priv), f.trust, nil, 2, ErrParentMismatch, "parent-mismatch"},
		{"wrong depth", forged(func(p *Receipt) { p.Depth = 3 }, f.priv), f.trust, nil, 2, ErrParentMismatch, "parent-mismatch"},
		{"reordered", []string{tokens[1], tokens[0], tokens[2]}, f.trust, nil, 1, ErrParentMismatch, "parent-mismatch"},
		{"a hop left out", []string{tokens[0], tokens[2]}, f.trust, nil, 2, ErrParentMismatch, "parent-mismatch"},
		{"unknown signer", tokens, TrustSet{}, nil, 0, ErrUntrustedKey, "tag-invalid"},
		{"forged signature", []string{tokens[0], tokens[1][:len(tokens[1])-4] + "AAAA", tokens[2]}, f.trust, nil, 2, ErrBadSignature, "bad-signature"},
		{"expired middle hop", tokens, f.trust, func(o *ChainOptions) { o.Now = f.now.Add(7 * time.Hour) }, 2, ErrExpired, "expired"},
		{"wrong host", tokens, f.trust, func(o *ChainOptions) { o.Host = "other.example.com" }, 2, ErrHostNotAllow, "host"},
		{"revoked middle hop", tokens, f.trust, func(o *ChainOptions) {
			o.Revocations = Revocations{{Receipts: []Revocation{{ID: built.Receipts[1].ID}}}}
		}, 2, ErrRevoked, "revoked"},
		{"revoked first hop", tokens, f.trust, func(o *ChainOptions) {
			o.Revocations = Revocations{{Receipts: []Revocation{{ID: built.Receipts[0].ID}}}}
		}, 1, ErrRevoked, "revoked"},
		{"revoked tag", tokens, f.trust, func(o *ChainOptions) { o.Revocations = Revocations{{Revoked: []Revocation{{ID: f.root.ID}}}} }, 0, ErrRevoked, "tag-invalid"},
		{"not a receipt", []string{f.token}, f.trust, nil, 1, ErrReceiptBad, "malformed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := f.opts()
			if c.opts != nil {
				c.opts(&opts)
			}
			_, err := VerifyChain(f.token, c.tokens, c.trust, opts)
			var ce *ChainError
			switch {
			case err == nil:
				t.Fatal("the chain verifies")
			case !errors.As(err, &ce) || ce.Hop != c.hop:
				t.Fatalf("failed at the wrong hop: %v", err)
			case !errors.Is(err, c.is):
				t.Fatalf("reason: %v, want %v", err, c.is)
			case ReceiptReason(err) != c.reason:
				t.Fatalf("reason word %q, want %q (%v)", ReceiptReason(err), c.reason, err)
			}
			// Every case other than the wrong errors must name its own reason,
			// not another case's: the five the task names stay distinct.
			for _, other := range []error{ErrWidened, ErrOutlives, ErrPrincipalChanged, ErrDepthExceeded, ErrRevoked} {
				if !errors.Is(c.is, other) && errors.Is(err, other) {
					t.Errorf("%v also matches %v", err, other)
				}
			}
		})
	}
}

func TestChainStatusList(t *testing.T) {
	f := newReceiptFixture(t, nil)
	uri := "https://agents.example.com/status/1"
	c := &Chain{Root: f.root}
	c = f.extend(t, c, ReceiptRequest{Agent: "planner", Status: statuslist.NewClaim(uri, 7)})
	c = f.extend(t, c, ReceiptRequest{Agent: "reviewer", Status: statuslist.NewClaim(uri, 8)})

	list, err := statuslist.NewList(1, 16)
	if err != nil {
		t.Fatal(err)
	}
	if err := list.Set(8, statuslist.Invalid); err != nil {
		t.Fatal(err)
	}
	tok, err := SignStatusList(f.priv, uri, list, f.now, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStatusList(tok, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	opts := f.opts()
	opts.Statuses = statuslist.Lists{parsed}
	_, err = VerifyChain(f.token, c.Tokens(), f.trust, opts)
	var ce *ChainError
	if !errors.Is(err, ErrRevoked) || !errors.As(err, &ce) || ce.Hop != 2 {
		t.Fatalf("a revoked status entry of the second receipt: %v", err)
	}
	if _, err := VerifyChain(f.token, c.Tokens()[:1], f.trust, opts); err != nil {
		t.Fatalf("the first receipt alone is not revoked: %v", err)
	}
}

func TestExtendRefusesWidening(t *testing.T) {
	f := newReceiptFixture(t, nil)
	root := &Chain{Root: f.root}
	first := f.extend(t, root, ReceiptRequest{Agent: "planner", Routes: []string{"/anthropic/"}, Hosts: []string{"build.example.com"}, TTL: 2 * time.Hour, MaxDepth: 2})

	// Narrowing and inheriting are fine: the empty request keeps every restriction.
	same := f.extend(t, first, ReceiptRequest{Agent: "inherits"})
	if l := same.Leaf(); strings.Join(l.Routes, ",") != "/anthropic/" || strings.Join(l.Hosts, ",") != "build.example.com" ||
		strings.Join(l.Purposes, ",") != "cut releases" || l.ExpiresAt != first.Leaf().ExpiresAt || l.MaxDepth != 2 || l.Depth != 2 {
		t.Fatalf("inherited %+v", l)
	}

	cases := []struct {
		name string
		from *Chain
		req  ReceiptRequest
		is   error
	}{
		{"route outside", first, ReceiptRequest{Agent: "x", Routes: []string{"/openai/"}}, ErrWidened},
		{"a route that is a prefix of the parent's", first, ReceiptRequest{Agent: "x", Routes: []string{"/anth"}}, ErrWidened},
		{"purpose outside", root, ReceiptRequest{Agent: "x", Purposes: []string{"cut releases", "mine coins"}}, ErrWidened},
		{"host outside", first, ReceiptRequest{Agent: "x", Hosts: []string{"build.example.org"}}, ErrWidened},
		{"host wildcard wider than parent's host", first, ReceiptRequest{Agent: "x", Hosts: []string{"*.example.com"}}, ErrWidened},
		{"longer than the parent", first, ReceiptRequest{Agent: "x", TTL: 3 * time.Hour}, ErrOutlives},
		{"deeper limit", first, ReceiptRequest{Agent: "x", MaxDepth: 3}, ErrWidened},
		{"limit that forbids itself", root, ReceiptRequest{Agent: "x", MaxDepth: 0, TTL: time.Hour, Routes: nil}, nil},
		{"beyond the limit", same, ReceiptRequest{Agent: "x"}, ErrDepthExceeded},
		{"limit above the maximum", root, ReceiptRequest{Agent: "x", MaxDepth: MaxReceiptDepth + 1}, ErrDepthExceeded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := c.from.Extend(c.req, f.now)
			if c.is == nil {
				if err != nil {
					t.Fatalf("unexpected: %v", err)
				}
				return
			}
			if !errors.Is(err, c.is) {
				t.Fatalf("got %v, want %v", err, c.is)
			}
		})
	}
}

func TestExtendUnderTagWithoutRestrictions(t *testing.T) {
	// A tag that restricts nothing lets a receipt pick any purpose, route and
	// host; the receipt then restricts what it names.
	f := newReceiptFixture(t, func(p *Payload) { p.Purpose, p.Hosts = "", nil })
	c := f.extend(t, &Chain{Root: f.root}, ReceiptRequest{Agent: "a", Purposes: []string{"anything"}, Routes: []string{"/x/"}, Hosts: []string{"h.example.net"}})
	if _, err := VerifyChain(f.token, c.Tokens(), f.trust, ChainOptions{Now: f.now.Add(time.Minute), Host: "h.example.net"}); err != nil {
		t.Fatal(err)
	}
	// And a receipt must not exceed the tag's own life.
	if _, err := (&Chain{Root: f.root}).Extend(ReceiptRequest{Agent: "a", TTL: 48 * time.Hour}, f.now); !errors.Is(err, ErrOutlives) {
		t.Fatalf("a receipt that outlives the tag: %v", err)
	}
	// The default is the rest of the parent's life, at most a day.
	p, err := (&Chain{Root: f.root}).Extend(ReceiptRequest{Agent: "a"}, f.now)
	if err != nil || p.ExpiresAt != f.now.Add(24*time.Hour).Unix() || p.MaxDepth != DefaultReceiptDepth || p.Depth != 1 {
		t.Fatalf("defaults: %+v %v", p, err)
	}
}

func TestReceiptIsNotATagAndTheOtherWayRound(t *testing.T) {
	f := newReceiptFixture(t, nil)
	c := f.extend(t, &Chain{Root: f.root}, ReceiptRequest{Agent: "a"})
	tok := c.Leaf().Token
	if !IsReceiptToken(tok) || IsReceiptToken(f.token) || IsToken(tok) && IsReceiptID(tok) {
		t.Fatalf("IsReceiptToken: %v %v", IsReceiptToken(tok), IsReceiptToken(f.token))
	}
	if _, err := Parse(tok); err == nil {
		t.Error("a receipt parses as a tag")
	}
	if _, err := ParseReceipt(f.token); err == nil {
		t.Error("a tag parses as a receipt")
	}
	if _, err := ParseLaunchCert(tok); err == nil {
		t.Error("a receipt parses as a launch certificate")
	}
	if IsID(c.Leaf().ID) || !IsReceiptID(c.Leaf().ID) {
		t.Errorf("id %q", c.Leaf().ID)
	}
}

func TestRevocationListCarriesReceipts(t *testing.T) {
	f := newReceiptFixture(t, nil)
	c := f.threeHops(t)
	mid := c.Receipts[1].ID
	token, err := SignRevocationList(f.priv, RevocationList{IssuedAt: f.now.Unix(), Updated: f.now.Unix(), Seq: 1,
		Receipts: []Revocation{{ID: mid, At: f.now.Unix(), Reason: "task cancelled"}}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseRevocationList(token, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if !l.IsRevoked(mid) || l.IsRevoked(c.Receipts[0].ID) || l.IsRevoked(f.root.ID) {
		t.Fatal("only the middle receipt is revoked")
	}
	// A receipt of another key cannot be in the list.
	other := "agr_" + strings.Repeat("a", 32) + "_" + strings.Repeat("b", 16)
	if _, err := SignRevocationList(f.priv, RevocationList{IssuedAt: f.now.Unix(), Receipts: []Revocation{{ID: other}}}); !errors.Is(err, ErrRevocationBad) {
		t.Fatalf("foreign receipt: %v", err)
	}
	// Old verifiers read lists without a "receipts" member and the other way round.
	plain, err := SignRevocationList(f.priv, RevocationList{IssuedAt: f.now.Unix(), Updated: f.now.Unix(), Seq: 2})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustPayload(t, plain)), "receipts") {
		t.Error("an empty receipts member is written")
	}
}

func mustPayload(t *testing.T, token string) []byte {
	t.Helper()
	b, err := b64.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLaunchCertChain(t *testing.T) {
	f := newReceiptFixture(t, nil)
	c := f.threeHops(t)
	launchPub, _, _ := GenerateKey()
	cert := LaunchCert{Tag: f.root.ID, LaunchID: strings.Repeat("0a", 16), Host: "build.example.com", Launch: "run",
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(), Chain: c.Hash()}
	token, err := SignLaunchCert(f.priv, cert, launchPub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseLaunchCert(token)
	if err != nil || got.Chain != c.Hash() {
		t.Fatalf("chain claim lost: %v %q", err, got.Chain)
	}
	cert.Chain = "xyz"
	if _, err := SignLaunchCert(f.priv, cert, launchPub); !errors.Is(err, ErrLaunchCertBad) {
		t.Fatalf("a chain hash that is not a hash: %v", err)
	}
}
