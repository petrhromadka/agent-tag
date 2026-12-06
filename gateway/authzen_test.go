package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/authzen"
)

// pdpFor returns the URL of a PDP that denies the paths under /blocked, and
// the requests it was asked.
func pdpFor(t *testing.T) (string, *[]authzen.Request) {
	t.Helper()
	var asked []authzen.Request
	h, err := authzen.NewServer(authzen.ServerConfig{Decider: authzen.DeciderFunc(func(_ context.Context, r authzen.Request) authzen.Decision {
		asked = append(asked, r)
		if strings.HasPrefix(r.Resource.ID, "/blocked") {
			return authzen.Decision{Context: map[string]any{"reason": "closed by the PDP"}}
		}
		return authzen.Decision{Decision: true}
	})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, &asked
}

func baseWith(t *testing.T, require bool, policy string) *base {
	t.Helper()
	pol, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	b := &base{require: require, policy: &PolicyStore{}}
	b.policy.Store(pol)
	return b
}

func TestAuthZENApply(t *testing.T) {
	url, asked := pdpFor(t)
	res := Result{Verdict: VerdictVerified, TagID: "agt2_aa_bb", KID: strings.Repeat("a", 32), Owner: "Petr", Agent: "bot", Kind: "claude-code", Purpose: "ci",
		Receipt: "agr_x", ChainDepth: 2, SubAgent: "reader", LaunchID: strings.Repeat("c", 32)}
	policy := `{"version":1,"authzen":{"url":"` + url + `"}}`
	post := func(path string) *http.Request { return httptest.NewRequest(http.MethodPost, path, nil) }
	route, err := ParseRoute("/mcp/docs/=https://docs.example.com/mcp")
	if err != nil {
		t.Fatal(err)
	}

	// A denial refuses in require mode, with the PDP's reason, and is only logged in observe mode.
	b := baseWith(t, true, policy)
	rec := &LogRecord{}
	d := b.applyAuthZEN(rec, res, &route, post("/mcp/docs/search"), "/mcp/docs/search")
	if d != nil || rec.AuthZEN != "allow" || rec.AuthZENReason != "" {
		t.Fatalf("an open route: %+v %+v", d, rec)
	}
	rec = &LogRecord{}
	d = b.applyAuthZEN(rec, res, nil, post("/blocked/x"), "/blocked/x")
	if d == nil || d.Status != http.StatusForbidden || d.Reason != DenyAuthZEN || !strings.Contains(d.Message, "closed by the PDP") || rec.AuthZEN != "deny" || rec.AuthZENReason != "closed by the PDP" {
		t.Fatalf("a denied route: %+v %+v", d, rec)
	}
	obs := baseWith(t, false, policy)
	rec = &LogRecord{}
	if d := obs.applyAuthZEN(rec, res, nil, post("/blocked/x"), "/blocked/x"); d != nil || rec.AuthZEN != "deny" {
		t.Fatalf("observe mode: %+v %+v", d, rec)
	}
	// An unverified request is not asked about.
	n := len(*asked)
	if d := b.applyAuthZEN(&LogRecord{}, Result{Verdict: VerdictUntagged}, nil, post("/blocked/x"), "/blocked/x"); d != nil || len(*asked) != n {
		t.Errorf("an untagged request must not reach the PDP: %+v", d)
	}
	// No authzen member, no question.
	if d := baseWith(t, true, `{"version":1}`).applyAuthZEN(&LogRecord{}, res, nil, post("/blocked/x"), "/blocked/x"); d != nil || len(*asked) != n {
		t.Errorf("a policy without authzen: %+v", d)
	}

	// What the PDP is told.
	req := (*asked)[0]
	p := req.Subject.Properties
	if req.Subject.Type != "agent" || req.Subject.ID != "agt2_aa_bb" || p["owner"] != "Petr" || p["kind"] != "claude-code" || p["purpose"] != "ci" ||
		p["receipt"] != "agr_x" || p["receipt_depth"] != float64(2) || p["sub_agent"] != "reader" || p["owner_key"] != strings.Repeat("a", 12) {
		t.Errorf("subject %+v", req.Subject)
	}
	if req.Action.Name != "http.request" || req.Action.Properties["method"] != "POST" || req.Resource.Type != "route" || req.Resource.ID != "/mcp/docs/search" ||
		req.Resource.Properties["host"] != "docs.example.com" || req.Resource.Properties["mcp_server"] != "docs" {
		t.Errorf("action and resource %+v %+v", req.Action, req.Resource)
	}
	if req.Context["source"] != "gateway" || req.Context["verdict"] != "verified" || req.Context["launch_id"] != res.LaunchID {
		t.Errorf("context %+v", req.Context)
	}
}

func TestAuthZENApplyOnError(t *testing.T) {
	down := httptest.NewServer(nil)
	url := down.URL
	down.Close()
	res := Result{Verdict: VerdictVerified, TagID: "agt2_aa_bb"}
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	for _, c := range []struct {
		onError string
		require bool
		refused bool
	}{{"deny", true, true}, {"deny", false, false}, {"allow", true, false}} {
		b := baseWith(t, c.require, `{"version":1,"authzen":{"url":"`+url+`","on_error":"`+c.onError+`","timeout":"200ms"}}`)
		rec := &LogRecord{}
		d := b.applyAuthZEN(rec, res, nil, r, "/x")
		if (d != nil) != c.refused || rec.AuthZEN != "error" || rec.AuthZENReason == "" {
			t.Errorf("on_error %s, require %v: %+v %+v", c.onError, c.require, d, rec)
		}
		if d != nil && (d.Status != http.StatusServiceUnavailable || d.Reason != DenyAuthZENError) {
			t.Errorf("refusal %+v", d)
		}
	}
}

func TestAuthZENPolicyParse(t *testing.T) {
	for doc, ok := range map[string]bool{
		`{"version":1,"authzen":{"url":"https://pdp.example.com","timeout":"1s","on_error":"allow","cache_ttl":"30s"}}`: true,
		`{"version":1,"authzen":{"url":"http://127.0.0.1:8181"}}`:                                                       true,
		`{"version":1,"authzen":{"url":"http://pdp.example.com"}}`:                                                      false,
		`{"version":1,"authzen":{}}`: false,
		`{"version":1,"authzen":{"url":"https://pdp.example.com","on_error":"shrug"}}`: false,
		`{"version":1,"authzen":{"url":"https://pdp.example.com","launch":true}}`:      false,
		`{"version":1,"authzen":{"url":"https://pdp.example.com","timeout":"never"}}`:  false,
		`{"version":1,"authzen":{"url":"https://pdp.example.com","surprise":1}}`:       false,
	} {
		if _, err := ParsePolicy([]byte(doc)); (err == nil) != ok {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestAuthZENObserveDenialIsCounted(t *testing.T) {
	agg := NewAggregator()
	agg.Add(LogRecord{Decision: DecisionForwarded, AuthZEN: "deny"})
	agg.Add(LogRecord{Decision: DecisionRejected, AuthZEN: "deny", DenyReason: DenyAuthZEN, Status: 403})
	s := agg.Summary()
	var found bool
	for _, d := range s.Denials {
		if d.Reason == DenyAuthZEN {
			found = true
		}
	}
	if !found {
		t.Errorf("no authzen-denied in the summary: %+v", s.Denials)
	}
}
