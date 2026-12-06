package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPolicy = `{
  "version": 1,
  "deny": [
    {"id": "no-openai-for-partners", "owners": ["Partner *"], "routes": ["/openai/"], "reason": "partners use the Anthropic route only"}
  ],
  "allow": [
    {"id": "platform", "owners": ["Platform team"], "purposes": ["ci", "review-*"], "routes": ["/anthropic/", "/openai/"]},
    {"id": "partner", "owners": ["Partner *"], "routes": ["/anthropic/"]},
    {"id": "gemini-pro-only", "owner_keys": ["56475AA75463"], "routes": ["/gemini/v1beta/models/gemini-2.5-pro"]}
  ]
}`

func TestPolicyEval(t *testing.T) {
	p, err := ParsePolicy([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if d, a := p.Rules(); d != 1 || a != 3 {
		t.Fatalf("rules: %d deny, %d allow", d, a)
	}
	platform := Result{Verdict: VerdictVerified, Owner: "Platform team", Purpose: "ci", KID: "56475aa75463474c0285df5dbf2bcab7"}
	cases := []struct {
		name     string
		res      Result
		path     string
		action   string
		rule     string
		contains string
	}{
		{"allowed by owner, purpose and route", platform, "/anthropic/v1/messages", PolicyAllow, "platform", ""},
		{"purpose glob", withPurpose(platform, "review-pr"), "/openai/v1/chat", PolicyAllow, "platform", ""},
		{"other purpose", withPurpose(platform, "deploy"), "/anthropic/v1/messages", PolicyDeny, "", "no allow rule"},
		{"no purpose at all", withPurpose(platform, ""), "/anthropic/v1/messages", PolicyDeny, "", "no allow rule"},
		{"route not listed", platform, "/gemini/v1beta/models/x:generateContent", PolicyDeny, "", "no allow rule"},
		{"a deny rule wins over an allow rule", Result{Owner: "Partner One"}, "/openai/v1/chat", PolicyDeny, "no-openai-for-partners", "partners use the Anthropic route only"},
		{"allowed without purposes in the rule", Result{Owner: "Partner One", Purpose: "whatever"}, "/anthropic/v1/messages", PolicyAllow, "partner", ""},
		{"owner key by short id, upper case in the file", Result{Owner: "someone", KID: "56475aa75463474c0285df5dbf2bcab7"}, "/gemini/v1beta/models/gemini-2.5-pro:generateContent", PolicyAllow, "gemini-pro-only", ""},
		{"owner key: another key", Result{Owner: "someone", KID: "ffffffffffffffffffffffffffffffff"}, "/gemini/v1beta/models/gemini-2.5-pro:generateContent", PolicyDeny, "", "no allow rule"},
		{"owner key: right key, other model", Result{KID: "56475aa75463474c0285df5dbf2bcab7"}, "/gemini/v1beta/models/gemini-2.5-flash:generateContent", PolicyDeny, "", "no allow rule"},
		{"owner names are exact", Result{Owner: "platform team", Purpose: "ci"}, "/anthropic/v1/messages", PolicyDeny, "", "no allow rule"},
	}
	for _, c := range cases {
		d := p.Eval(c.res, c.path)
		if d.Action != c.action || d.Rule != c.rule || !strings.Contains(d.Reason, c.contains) {
			t.Errorf("%s: %+v, want %s rule %q reason containing %q", c.name, d, c.action, c.rule, c.contains)
		}
		if c.action == PolicyAllow && d.Reason != "" {
			t.Errorf("%s: an allow has the reason %q", c.name, d.Reason)
		}
	}
}

func withPurpose(r Result, p string) Result { r.Purpose = p; return r }

func TestPolicyDenyOnlyAndAllowAll(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"version":1,"deny":[{"id":"d","agents":["rogue-*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Eval(Result{Agent: "release-bot"}, "/x"); d.Action != PolicyAllow || d.Rule != "" {
		t.Errorf("deny-only policy, no match: %+v", d)
	}
	if d := p.Eval(Result{Agent: "rogue-1"}, "/x"); d.Action != PolicyDeny || d.Rule != "d" || d.Reason != "denied by policy" {
		t.Errorf("deny-only policy, match: %+v", d)
	}
}

func TestParsePolicyRejects(t *testing.T) {
	for name, in := range map[string]string{
		"not json":           `nope`,
		"no version":         `{"allow":[{"id":"a","owners":["x"]}]}`,
		"wrong version":      `{"version":2}`,
		"unknown member":     `{"version":1,"allowed":[]}`,
		"unknown rule field": `{"version":1,"allow":[{"id":"a","owner":["x"]}]}`,
		"trailing value":     `{"version":1} {"version":1}`,
		"no id":              `{"version":1,"allow":[{"owners":["x"]}]}`,
		"repeated id":        `{"version":1,"deny":[{"id":"a","owners":["x"]}],"allow":[{"id":"a","owners":["y"]}]}`,
		"no matcher":         `{"version":1,"allow":[{"id":"everything"}]}`,
		"reason on allow":    `{"version":1,"allow":[{"id":"a","owners":["x"],"reason":"r"}]}`,
		"bad owner key":      `{"version":1,"allow":[{"id":"a","owner_keys":["abc"]}]}`,
		"route without /":    `{"version":1,"allow":[{"id":"a","routes":["anthropic/"]}]}`,
		"empty entry":        `{"version":1,"allow":[{"id":"a","owners":[""]}]}`,
	} {
		if _, err := ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if _, err := LoadPolicy(path); err == nil {
		t.Error("a missing file loaded")
	}
	if err := os.WriteFile(path, []byte(testPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	var s PolicyStore
	if s.Load() != nil {
		t.Error("the zero PolicyStore holds a policy")
	}
	s.Store(p)
	if s.Load() != p {
		t.Error("Store/Load")
	}
	var nilStore *PolicyStore
	if nilStore.Load() != nil {
		t.Error("a nil PolicyStore holds a policy")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maxPolicySize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized file: %v", err)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pat, s string
		want   bool
	}{
		{"abc", "abc", true}, {"abc", "abcd", false}, {"*", "", true}, {"*", "anything", true},
		{"a*", "abc", true}, {"*c", "abc", true}, {"a*c", "ac", true}, {"a*c", "abbc", true}, {"a*c", "ab", false},
		{"a*b*c", "aXbYc", true}, {"a*b*c", "acb", false}, {"a*a", "a", false}, {"**", "x", true},
		{"a.c", "abc", false}, {"é*", "éa", true},
	} {
		if got := glob(c.pat, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}

// A policy never applies to a request without a valid proof, and in
// observe mode it only logs.
func TestApplyPolicyModes(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"version":1,"allow":[{"id":"a","owners":["nobody"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	store := new(PolicyStore)
	store.Store(p)
	ok := Result{Verdict: VerdictVerified, Owner: "Platform team"}

	b := base{policy: store, require: true}
	rec := &LogRecord{}
	if b.applyPolicy(rec, ok, "/anthropic/x") == nil || rec.Policy != PolicyDeny || rec.PolicyReason == "" || rec.PolicyRule != "" {
		t.Errorf("require: %+v", rec)
	}
	rec = &LogRecord{}
	if b.applyPolicy(rec, Result{Verdict: VerdictUntagged}, "/anthropic/x") != nil || rec.Policy != "" {
		t.Errorf("an untagged request was evaluated: %+v", rec)
	}
	b.require = false
	rec = &LogRecord{}
	if b.applyPolicy(rec, ok, "/anthropic/x") != nil || rec.Policy != PolicyDeny {
		t.Errorf("observe: refused or not logged: %+v", rec)
	}
	b.policy = nil
	rec = &LogRecord{}
	if b.applyPolicy(rec, ok, "/anthropic/x") != nil || rec.Policy != "" {
		t.Errorf("no policy: %+v", rec)
	}
}

func TestPolicyDeniedBody(t *testing.T) {
	rec := httptest.NewRecorder()
	writeDeny(rec, *policyDeny(PolicyDecision{Action: PolicyDeny, Reason: "partners use the Anthropic route only"}))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"agent_tag_policy_denied"`) ||
		!strings.Contains(rec.Body.String(), "partners use the Anthropic route only") {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
