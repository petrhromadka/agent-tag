// Package connectortest holds what the connector contract tests share: an
// environment with a recorded clock and sleep, a sink that records what a
// source delivers, and an OAuth token endpoint whose tokens can be expired
// on demand.
package connectortest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Now is the fixed clock of Env.
var Now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// Sleeps records the waits of a client instead of waiting.
type Sleeps struct {
	mu    sync.Mutex
	Waits []time.Duration
}

// Sleep records d and returns at once.
func (s *Sleeps) Sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.Waits = append(s.Waits, d)
	s.mu.Unlock()
	return ctx.Err()
}

// All returns the recorded waits.
func (s *Sleeps) All() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.Waits...)
}

// Env returns an environment for a connector named name: a fixed clock,
// recorded sleeps, a redactor, and logs to t.
func Env(t testing.TB, name string) (*connector.Env, *Sleeps) {
	t.Helper()
	sl := &Sleeps{}
	r := &connector.Redactor{}
	return &connector.Env{
		Name: name, Dir: t.TempDir(), UserAgent: "agent-tag/test", Redactor: r,
		Logf:  func(format string, args ...any) { t.Logf("%s", r.Redact(fmt.Sprintf(format, args...))) },
		Now:   func() time.Time { return Now },
		Sleep: sl.Sleep,
	}, sl
}

// Sink records what a source delivers.
type Sink struct {
	Events   []telemetry.ProcessEvent
	Throughs []time.Time
}

func (s *Sink) Event(e telemetry.ProcessEvent) error {
	s.Events = append(s.Events, e)
	return nil
}

func (s *Sink) Through(t time.Time) { s.Throughs = append(s.Throughs, t) }

// Tokens is an OAuth 2.0 client credentials token endpoint. Each request
// issues a new token "token-<n>"; Expire makes the API reject every token
// issued so far, as if they had expired.
type Tokens struct {
	ClientID, Secret string
	// ExpiresIn is the lifetime the endpoint announces, in seconds.
	ExpiresIn int

	mu      sync.Mutex
	issued  int
	expired int // tokens up to this number are rejected
	Forms   []map[string]string
}

// ServeHTTP issues a token for a valid client_credentials request.
func (tk *Tokens) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}
	tk.mu.Lock()
	tk.Forms = append(tk.Forms, form)
	tk.mu.Unlock()
	if form["grant_type"] != "client_credentials" || form["client_id"] != tk.ClientID || form["client_secret"] != tk.Secret {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad client credentials"}`))
		return
	}
	tk.mu.Lock()
	tk.issued++
	n := tk.issued
	tk.mu.Unlock()
	exp := tk.ExpiresIn
	if exp == 0 {
		exp = 3599
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": exp, "access_token": fmt.Sprintf("token-%d", n)})
}

// Expire makes every token issued so far invalid.
func (tk *Tokens) Expire() {
	tk.mu.Lock()
	tk.expired = tk.issued
	tk.mu.Unlock()
}

// Issued returns how many tokens were issued.
func (tk *Tokens) Issued() int {
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return tk.issued
}

// Valid reports whether a request carries a current bearer token.
func (tk *Tokens) Valid(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	var n int
	if _, err := fmt.Sscanf(tok, "token-%d", &n); err != nil {
		return false
	}
	tk.mu.Lock()
	defer tk.mu.Unlock()
	return n > tk.expired && n <= tk.issued
}

// Unauthorized writes the 401 an API answers an expired token with.
func Unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="The access token expired"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":{"code":"InvalidAuthenticationToken","message":"Access token has expired or is not yet valid."}}`))
}

// TooMany writes a 429 with Retry-After in seconds.
func TooMany(w http.ResponseWriter, seconds int) {
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":{"code":"TooManyRequests","message":"Too many requests"}}`))
}

// Events returns n events of the kinds the logs hold, in order, one second
// apart from Now: verdicts (an untagged and a claim that does not hold),
// findings, enforcement records, tool calls (allowed and denied) and gateway
// decisions. Each has a distinct Seq (1 to n) and Key, so each has its own id.
func Events(n int) []siemfmt.Event {
	out := make([]siemfmt.Event, n)
	for i := range out {
		seq := uint64(i + 1)
		e := siemfmt.Event{
			Time: Now.Add(time.Duration(i) * time.Second), Seq: seq, Key: fmt.Sprintf("test|%d", i+1),
			Device: "host-" + string(rune('a'+i%3)) + ".corp", TagID: "agt2_0123456789abcdef0123456789abcdef_0011223344556677",
			LaunchID: fmt.Sprintf("%032x", i+1), Agent: "claude-code", AgentKind: "claude-code", Owner: "Platform team", Purpose: "release bot",
		}
		switch i % 6 {
		case 0:
			e.Kind, e.Source, e.Verdict, e.Reason, e.Mine = siemfmt.KindVerdict, "launchlog", "verified", "tag-valid", true
			e.PID, e.Start = 4000+i, Now.Add(-time.Hour).Format(time.RFC3339)
		case 1:
			e.Kind, e.Source, e.Verdict, e.Reason = siemfmt.KindVerdict, "launchlog", "claim-invalid", "bad-signature"
			e.PID, e.Image = 4000+i, `C:\tools\claude.exe`
		case 2:
			e.Kind, e.Source, e.Finding, e.Mode, e.Flags = siemfmt.KindFinding, "launchlog", "unsafe-mode", "bypassPermissions", []string{"--dangerously-skip-permissions"}
		case 3:
			e.Kind, e.Source, e.Phase, e.Tool, e.ToolClass, e.Decision, e.Summary = siemfmt.KindAction, "actionlog", "pre", "Bash", "shell", "allow", "git"
		case 4:
			e.Kind, e.Source, e.Phase, e.Tool, e.ToolClass, e.Decision, e.Summary = siemfmt.KindAction, "actionlog", "pre", "Bash", "shell", "denied:scope", "curl"
		case 5:
			e.Kind, e.Source, e.GWDecision, e.HTTPStatus, e.Method, e.Path, e.Route = siemfmt.KindGateway, "gatewaylog", "rejected", 403, "POST", "/v1/messages", "anthropic"
		}
		out[i] = e
	}
	return out
}
