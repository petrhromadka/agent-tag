package tag

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func toolScope(t *testing.T, doc string) *ToolScope {
	t.Helper()
	var s ToolScope
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		t.Fatalf("%s: %v", doc, err)
	}
	return &s
}

func TestScopeValidate(t *testing.T) {
	for name, doc := range map[string]string{
		"an empty entry":            `{"tools":{"allow":[" "]}}`,
		"a control character":       "{\"tools\":{\"deny\":[\"a\\nb\"]}}",
		"an unknown class":          `{"classes":{"allow":["network"]}}`,
		"a relative path":           `{"paths":{"deny":["etc/*"]}}`,
		"an empty command":          `{"commands":{"deny":["  "]}}`,
		"a pointer without a slash": `{"args":{"deny":[{"pointer":"command","glob":"x"}]}}`,
		"a bad pointer escape":      `{"args":{"deny":[{"pointer":"/a~","glob":"x"}]}}`,
		"an empty glob":             `{"args":{"deny":[{"pointer":"/a","glob":""}]}}`,
		"too many entries":          `{"tools":{"deny":[` + strings.TrimSuffix(strings.Repeat(`"x",`, 65), ",") + `]}}`,
		"a long entry":              `{"tools":{"deny":["` + strings.Repeat("x", 300) + `"]}}`,
	} {
		s := toolScope(t, doc)
		if err := s.Validate(); err == nil || !errors.Is(err, ErrScopeBad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := toolScope(t, `{"tools":{"allow":["Read"],"deny":["mcp__prod__*"]},"classes":{"deny":["web"]},"commands":{"deny":["git push"]},
		"paths":{"deny":["~/.ssh/*","*/.env","/etc/*"]},"hosts":{"allow":["*.example.com"]},"args":{"deny":[{"pointer":"/command","glob":"*--force*"}]},
		"outside_workspace":false,"strict":true}`)
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if good.Empty() || good.Summary() == "" {
		t.Errorf("a scope with lists is empty: %q", good.Summary())
	}
	if !toolScope(t, `{}`).Empty() || !toolScope(t, `{"outside_workspace":true}`).Empty() || !(*ToolScope)(nil).Empty() {
		t.Error("a scope that restricts nothing is not empty")
	}
}

// A receipt may narrow the scope of its parent and never widen it. Each case
// is parent, child and whether the child is allowed.
func TestScopeNarrows(t *testing.T) {
	for _, c := range []struct {
		name          string
		parent, child string
		ok            bool
	}{
		{"nothing under nothing", `{}`, `{"tools":{"allow":["Read"]}}`, true},
		{"the same scope", `{"tools":{"allow":["Read","Grep"]}}`, `{"tools":{"allow":["Read","Grep"]}}`, true},
		{"a subset of an allow list", `{"tools":{"allow":["Read","Grep"]}}`, `{"tools":{"allow":["Read"]}}`, true},
		{"an extra allow entry", `{"tools":{"allow":["Read"]}}`, `{"tools":{"allow":["Read","Write"]}}`, false},
		{"no allow list under an allow list", `{"tools":{"allow":["Read"]}}`, `{"tools":{"deny":["Write"]}}`, false},
		{"tool names without case", `{"tools":{"allow":["Read"]}}`, `{"tools":{"allow":["read"]}}`, true},
		{"a narrower glob", `{"mcp_servers":{"allow":["prod-*"]}}`, `{"mcp_servers":{"allow":["prod-db"]}}`, true},
		{"a wider glob", `{"mcp_servers":{"allow":["prod-db"]}}`, `{"mcp_servers":{"allow":["prod-*"]}}`, false},
		{"a glob inside a glob", `{"paths":{"allow":["/work/*"]}}`, `{"paths":{"allow":["/work/proj/*"]}}`, true},
		{"a glob outside a glob", `{"paths":{"allow":["/work/proj/*"]}}`, `{"paths":{"allow":["/work/*"]}}`, false},
		{"a parent star allows every path", `{"paths":{"allow":["*"]}}`, `{"paths":{"allow":["/x/*"]}}`, true},
		{"a middle star", `{"paths":{"allow":["/work/*/src"]}}`, `{"paths":{"allow":["/work/a/src"]}}`, true},
		{"a middle star that does not cover", `{"paths":{"allow":["/work/*/src"]}}`, `{"paths":{"allow":["/work/a/lib"]}}`, false},
		{"the parent's deny is kept", `{"paths":{"deny":["/etc/*"]}}`, `{"paths":{"deny":["/etc/*","/var/*"]}}`, true},
		{"the parent's deny is dropped", `{"paths":{"deny":["/etc/*"]}}`, `{"paths":{"deny":["/var/*"]}}`, false},
		{"the parent's deny is covered by a wider deny", `{"paths":{"deny":["/etc/ssh/*"]}}`, `{"paths":{"deny":["/etc/*"]}}`, true},
		{"no deny list under a deny list", `{"hosts":{"deny":["*.evil.test"]}}`, `{"tools":{"allow":["Read"]}}`, false},
		{"commands: a longer prefix under an allow", `{"commands":{"allow":["git"]}}`, `{"commands":{"allow":["git status"]}}`, true},
		{"commands: a shorter prefix under an allow", `{"commands":{"allow":["git status"]}}`, `{"commands":{"allow":["git"]}}`, false},
		{"commands: a shorter deny covers a longer one", `{"commands":{"deny":["git push"]}}`, `{"commands":{"deny":["git"]}}`, true},
		{"commands: a longer deny does not cover a shorter one", `{"commands":{"deny":["git"]}}`, `{"commands":{"deny":["git push"]}}`, false},
		{"classes", `{"classes":{"allow":["file","shell"]}}`, `{"classes":{"allow":["file"]}}`, true},
		{"classes widened", `{"classes":{"allow":["file"]}}`, `{"classes":{"allow":["file","web"]}}`, false},
		{"args: the same entry", `{"args":{"deny":[{"pointer":"/command","glob":"*-f*"}]}}`, `{"args":{"deny":[{"pointer":"/command","glob":"*-f*"}]}}`, true},
		{"args: another pointer", `{"args":{"deny":[{"pointer":"/command","glob":"*-f*"}]}}`, `{"args":{"deny":[{"pointer":"/cmd","glob":"*-f*"}]}}`, false},
		{"args: an allow entry inside the parent's", `{"args":{"allow":[{"pointer":"/path","glob":"/work/*"}]}}`, `{"args":{"allow":[{"pointer":"/path","glob":"/work/a/*"}]}}`, true},
		{"outside_workspace kept", `{"outside_workspace":false}`, `{"outside_workspace":false}`, true},
		{"outside_workspace dropped", `{"outside_workspace":false}`, `{"tools":{"allow":["Read"]}}`, false},
		{"outside_workspace allowed again", `{"outside_workspace":false}`, `{"outside_workspace":true}`, false},
		{"strict kept", `{"strict":true,"tools":{"deny":["x"]}}`, `{"strict":true,"tools":{"deny":["x"]}}`, true},
		{"strict dropped", `{"strict":true,"tools":{"deny":["x"]}}`, `{"tools":{"deny":["x"]}}`, false},
		{"a nil child under a restricting parent", `{"tools":{"deny":["x"]}}`, `null`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var child *ToolScope
			if c.child != "null" {
				child = toolScope(t, c.child)
			}
			err := toolScope(t, c.parent).Narrows(child)
			switch {
			case c.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !c.ok && err == nil:
				t.Error("a widening scope was accepted")
			case !c.ok && (!errors.Is(err, ErrScopeWidened) || !errors.Is(err, ErrWidened)):
				t.Errorf("the error %v does not wrap ErrScopeWidened and ErrWidened", err)
			}
		})
	}
}

// A tag carries the scope in its signed payload, a version 1 tag drops it,
// and a payload that cannot be read is refused.
func TestScopeIsPartOfTheSignedTag(t *testing.T) {
	f := newFixture(t)
	scope := toolScope(t, `{"paths":{"deny":["~/.ssh/*"]},"tools":{"deny":["WebFetch"]}}`)
	token := f.issue(t, func(p *Payload) { p.ToolScope = scope })
	got, err := Verify(token, f.trust, VerifyOptions{Now: f.now, Host: "build.example.com", AnyHost: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.ToolScope == nil || got.ToolScope.Paths == nil || got.ToolScope.Paths.Deny[0] != "~/.ssh/*" || got.ToolScope.Tools.Deny[0] != "WebFetch" {
		t.Fatalf("scope %+v", got.ToolScope)
	}
	// The scope is covered by the signature: changing one entry of the payload breaks it.
	parts := strings.Split(token, ".")
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), `~/.ssh/*`, `~/.ssh/x`, 1)
	if forged == string(raw) {
		t.Fatal("the payload does not hold the scope")
	}
	parts[1] = b64.EncodeToString([]byte(forged))
	if _, err := Verify(strings.Join(parts, "."), f.trust, VerifyOptions{Now: f.now, AnyHost: true}); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a tag with an edited scope: %v", err)
	}
	// A tag that carries a malformed scope is not signed.
	id, _ := NewID(f.kid)
	for _, doc := range []string{`{"paths":{"deny":["relative/*"]}}`, `{"classes":{"allow":["network"]}}`} {
		p := Payload{V: Version, ID: id, KID: f.kid, Owner: "o", Agent: "a", IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Hour).Unix(), ToolScope: toolScope(t, doc)}
		if _, err := Sign(f.priv, p); !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrScopeBad) {
			t.Errorf("a tag with the scope %s was signed: %v", doc, err)
		}
	}
	// A version 1 tag has no scope: Validate refuses it, and a verifier that reads one drops it.
	p1 := Payload{V: Version1, ToolScope: toolScope(t, `{"tools":{"deny":["x"]}}`)}
	if err := p1.Validate(); err == nil {
		t.Error("a version 1 payload with a scope validates")
	}
}

// A receipt that widens the scope of its parent fails the chain with its own
// reason, scope-widened, and not the reason of a widened route or purpose.
func TestReceiptCannotWidenTheToolScope(t *testing.T) {
	f := newReceiptFixture(t, func(p *Payload) {
		p.ToolScope = toolScope(t, `{"tools":{"allow":["Read","Grep","Edit"]},"paths":{"deny":["~/.ssh/*"]},"strict":true}`)
	})
	root := &Chain{Root: f.root}
	narrow := f.extend(t, root, ReceiptRequest{Agent: "reader", TTL: time.Hour,
		ToolScope: toolScope(t, `{"tools":{"allow":["Read"]},"paths":{"deny":["~/.ssh/*","/etc/*"]},"strict":true}`)})
	if _, err := VerifyChain(f.token, narrow.Tokens(), f.trust, f.opts()); err != nil {
		t.Fatalf("a narrower scope does not verify: %v", err)
	}
	if got := narrow.ToolScope(); got == nil || len(got.Tools.Allow) != 1 {
		t.Errorf("the chain's scope %+v is not the leaf's", got)
	}
	// A receipt without a scope inherits the parent's (Extend copies it).
	inherit := f.extend(t, root, ReceiptRequest{Agent: "same", TTL: time.Hour})
	if got := inherit.Leaf().ToolScope; got == nil || len(got.Tools.Allow) != 3 {
		t.Errorf("an inherited scope: %+v", got)
	}
	// Extend refuses to build a widening receipt.
	if _, err := root.Extend(ReceiptRequest{Agent: "wide", ToolScope: toolScope(t, `{"tools":{"allow":["Read","Write"]},"paths":{"deny":["~/.ssh/*"]},"strict":true}`)}, f.now); !errors.Is(err, ErrScopeWidened) {
		t.Errorf("Extend built a widening receipt: %v", err)
	}
	// A hand-made widening receipt, signed with the owner key, fails verification with its own reason.
	for name, req := range map[string]*ToolScope{
		"an extra tool":                       toolScope(t, `{"tools":{"allow":["Read","Write"]},"paths":{"deny":["~/.ssh/*"]},"strict":true}`),
		"a dropped deny":                      toolScope(t, `{"tools":{"allow":["Read"]},"strict":true}`),
		"strict dropped":                      toolScope(t, `{"tools":{"allow":["Read"]},"paths":{"deny":["~/.ssh/*"]}}`),
		"no scope at all":                     nil,
		"a scope that is a different matcher": toolScope(t, `{"hosts":{"allow":["x.test"]}}`),
	} {
		p, err := root.Extend(ReceiptRequest{Agent: "sneak", TTL: time.Hour}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		p.ToolScope = req
		wide := f.sign(t, root, p, f.priv)
		_, err = VerifyChain(f.token, wide.Tokens(), f.trust, f.opts())
		if !errors.Is(err, ErrScopeWidened) || ReceiptReason(err) != ReceiptReasonScopeWidened {
			t.Errorf("%s: %v (reason %q), want %q", name, err, ReceiptReason(err), ReceiptReasonScopeWidened)
		}
		var ce *ChainError
		if !errors.As(err, &ce) || ce.Hop != 1 {
			t.Errorf("%s: the failing hop is %v, want 1", name, ce)
		}
	}
	// A chain of three: the second receipt narrows, the third widens back past the second.
	second := f.extend(t, narrow, ReceiptRequest{Agent: "scribe", TTL: 30 * time.Minute,
		ToolScope: toolScope(t, `{"tools":{"allow":["Read"]},"paths":{"deny":["~/.ssh/*","/etc/*","/var/*"]},"strict":true}`)})
	p, err := second.Extend(ReceiptRequest{Agent: "third", TTL: 10 * time.Minute}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	p.ToolScope = toolScope(t, `{"tools":{"allow":["Read","Grep"]},"paths":{"deny":["~/.ssh/*","/etc/*","/var/*"]},"strict":true}`)
	third := f.sign(t, second, p, f.priv)
	_, err = VerifyChain(f.token, third.Tokens(), f.trust, f.opts())
	var ce *ChainError
	if !errors.As(err, &ce) || ce.Hop != 3 || ReceiptReason(err) != ReceiptReasonScopeWidened {
		t.Errorf("a third receipt that widens the second: %v", err)
	}
}
