package dashboard

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func sampleApprovals() *ApprovalsPayload {
	return &ApprovalsPayload{
		Dir: "/home/u/.local/state/agent-tag/approvals",
		Requests: []Approval{
			{Request: "apr_1111111111111111", Surface: "hook", State: "approved", Tool: "Bash", Detail: "git push origin main", Rule: "git-push",
				Command: "agent-tag approve apr_1111111111111111", Last: "2026-12-06T09:00:00Z", Created: "2026-12-06T09:00:00Z", Count: 1,
				Expires: "2026-12-06T09:10:00Z", ApprovedBy: "0d3f2c1a9b8e"},
			{Request: "apr_2222222222222222", Surface: "hook", State: "pending", Tool: "Bash", Detail: "terraform apply -auto-approve", Rule: "terraform",
				Command: "agent-tag approve apr_2222222222222222", Last: "2026-12-06T09:30:00Z", Created: "2026-12-06T09:20:00Z", Count: 3},
			{Request: "apr_3333333333333333", Surface: "gateway", State: "pending", Tool: "/anthropic/v1/messages", Rule: "large-model",
				Command: "agent-tag approve apr_3333333333333333", Last: "2026-12-06T09:45:00Z", Created: "2026-12-06T09:45:00Z", Count: 1, Previous: "expired"},
		},
	}
}

// The payload counts what waits and what is approved, lists the requests that wait first (newest first),
// then the approved ones, and carries the command that approves each as text.
func TestApprovalsPayload(t *testing.T) {
	calls := 0
	s := newServer(t, Source{Approvals: func(time.Time) (*ApprovalsPayload, error) { calls++; return sampleApprovals(), nil }})
	var p ApprovalsPayload
	w := get(t, s, "/api/approvals", bearer)
	decode(t, w, &p)
	if p.Pending != 2 || p.Approved != 1 || len(p.Requests) != 3 || p.Dir == "" {
		t.Fatalf("%+v", p)
	}
	for i, want := range []string{"apr_3333333333333333", "apr_2222222222222222", "apr_1111111111111111"} {
		if p.Requests[i].Request != want {
			t.Errorf("request %d is %s, want %s", i, p.Requests[i].Request, want)
		}
	}
	for _, r := range p.Requests {
		if r.Command != "agent-tag approve "+r.Request {
			t.Errorf("command of %s: %q", r.Request, r.Command)
		}
	}
	if r := p.Requests[0]; r.Previous != "expired" || r.Surface != "gateway" {
		t.Errorf("%+v", r)
	}
	if r := p.Requests[2]; r.ApprovedBy == "" || r.Expires == "" {
		t.Errorf("%+v", r)
	}
	if w.Header().Get("Cache-Control") == "" && w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("headers %v", w.Header())
	}
	// A second request inside the memo time reads the directory once.
	get(t, s, "/api/approvals", bearer)
	if calls != 1 {
		t.Errorf("the directory was read %d times", calls)
	}
}

// A dashboard without a source answers an empty list, so the page can say how to set approvals up; a failing
// source is a JSON error; the route accepts no write and no unauthenticated read.
func TestApprovalsEmptyAndErrors(t *testing.T) {
	var p ApprovalsPayload
	decode(t, get(t, newServer(t, Source{}), "/api/approvals", bearer), &p)
	if p.Requests == nil || len(p.Requests) != 0 || p.Pending != 0 {
		t.Errorf("%+v", p)
	}
	bad := newServer(t, Source{Approvals: func(time.Time) (*ApprovalsPayload, error) { return nil, errors.New("boom") }})
	if w := get(t, bad, "/api/approvals", bearer); w.Code != http.StatusInternalServerError {
		t.Errorf("a failing source: %d", w.Code)
	}
	if w := get(t, newServer(t, Source{}), "/api/approvals", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", w.Code)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := serve(t, newServer(t, Source{}), m, "/api/approvals", bearer); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
}
