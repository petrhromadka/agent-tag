package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
)

// fakePDP is an AuthZEN PDP in httptest that denies what deny says, and keeps
// the requests it was asked.
type fakePDP struct {
	srv   *httptest.Server
	mu    sync.Mutex
	asked []authzen.Request
}

func newFakePDP(t *testing.T, deny func(authzen.Request) string) *fakePDP {
	t.Helper()
	p := &fakePDP{}
	h, err := authzen.NewServer(authzen.ServerConfig{Decider: authzen.DeciderFunc(func(_ context.Context, r authzen.Request) authzen.Decision {
		p.mu.Lock()
		p.asked = append(p.asked, r)
		p.mu.Unlock()
		if why := deny(r); why != "" {
			return authzen.Decision{Context: map[string]any{"reason": why}}
		}
		return authzen.Decision{Decision: true}
	})})
	if err != nil {
		t.Fatal(err)
	}
	p.srv = httptest.NewServer(h)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakePDP) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

func denyTool(name string) func(authzen.Request) string {
	return func(r authzen.Request) string {
		if r.Resource.ID == name {
			return "the PDP does not allow " + name
		}
		return ""
	}
}

func authzenPolicy(url, extra string) string {
	return fmt.Sprintf(`{"v":1%s,"authzen":{"url":%q%s}}`, "", url, extra)
}

const (
	bashInput = `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls -la"},"tool_use_id":"t1"}`
	readInput = `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Read","tool_input":{"file_path":"/work/main.go"},"tool_use_id":"t2"}`
)

// The success check of v60: with a PDP that denies Bash, every Bash call is
// refused with the PDP's reason and no Read call is.
func TestAuthZENHookDeniesWhatThePDPDenies(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"allow":["*"]}}`, "--purpose", "release engineering")
	pdp := newFakePDP(t, denyTool("Bash"))
	e.policy(`{"v":1,"scope_mode":"enforce","authzen":{"url":"` + pdp.srv.URL + `"}}`)
	denied, allowed := 0, 0
	for range 5 {
		code, stdout, stderr, rec := e.call(id, bashInput, "pre", "--agent", "claude-code")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "the PDP does not allow Bash") || !strings.Contains(stderr, "AuthZEN") {
			t.Fatalf("Bash: exit %d stdout %q stderr %q", code, stdout, stderr)
		}
		if rec.Decision != audit.DeniedAuthZEN || rec.AuthZEN != audit.AuthZENDeny || rec.AuthZENReason != "the PDP does not allow Bash" {
			t.Fatalf("Bash record: %+v", rec)
		}
		denied++
		code, stdout, stderr, rec = e.call(id, readInput, "pre", "--agent", "claude-code")
		if code != 0 || stdout != "" || stderr != "" || rec.Decision != audit.Allow || rec.AuthZEN != audit.AuthZENAllow {
			t.Fatalf("Read: exit %d stdout %q stderr %q record %+v", code, stdout, stderr, rec)
		}
		allowed++
	}
	if denied != 5 || allowed != 5 {
		t.Fatal("counts")
	}
	// What the PDP was told: the verified owner and agent, the tool, the scope result.
	first := pdp.asked[0]
	b, _ := json.Marshal(first)
	var got struct {
		Subject struct {
			Type, ID   string
			Properties map[string]any
		}
		Action   struct{ Name string }
		Resource struct {
			Type, ID   string
			Properties map[string]any
		}
		Context map[string]any
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	p := got.Subject.Properties
	if got.Subject.Type != "agent" || got.Subject.ID != id || p["owner"] != "Petr" || p["agent"] != "scoped-bot" || p["kind"] != "claude-code" ||
		p["purpose"] != "release engineering" || p["receipt_depth"] != float64(0) || p["owner_key"] == nil {
		t.Errorf("subject: %s", b)
	}
	if got.Action.Name != "tool.call" || got.Resource.Type != "tool" || got.Resource.ID != "Bash" || got.Resource.Properties["class"] != "shell" || got.Resource.Properties["summary"] != "ls" {
		t.Errorf("action and resource: %s", b)
	}
	if got.Context["source"] != "hook" || got.Context["verdict"] != "verified" || got.Context["scope"] != "allow" {
		t.Errorf("context: %s", b)
	}
	if strings.Contains(string(b), "-la") {
		t.Errorf("the arguments of the call must not reach the PDP: %s", b)
	}
}

// In report mode (no scope_mode: enforce) the call runs and the record says what the PDP would have done.
func TestAuthZENHookReportModePasses(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"allow":["*"]}}`)
	e.policy(authzenPolicy(newFakePDP(t, denyTool("Bash")).srv.URL, ""))
	code, stdout, stderr, rec := e.call(id, bashInput, "pre", "--agent", "claude-code")
	if code != 0 || stdout != "" || stderr != "" || rec.Decision != audit.Allow || rec.AuthZEN != audit.AuthZENWouldDeny || rec.AuthZENReason == "" {
		t.Errorf("exit %d stdout %q stderr %q record %+v", code, stdout, stderr, rec)
	}
}

// A PDP that is slow, or down, or wrong: on_error decides, and the record says error either way.
func TestAuthZENHookOnError(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(500 * time.Millisecond) }))
	defer slow.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }))
	defer broken.Close()
	for _, c := range []struct {
		name, url, onError, mode string
		code                     int
		decision                 string
	}{
		{"timeout, deny", slow.URL, "deny", "enforce", 2, audit.DeniedAuthZEN},
		{"timeout, allow", slow.URL, "allow", "enforce", 0, audit.Allow},
		{"timeout, default is deny", slow.URL, "", "enforce", 2, audit.DeniedAuthZEN},
		{"500, deny", broken.URL, "deny", "enforce", 2, audit.DeniedAuthZEN},
		{"500, allow", broken.URL, "allow", "enforce", 0, audit.Allow},
		{"timeout, deny, report mode", slow.URL, "deny", "report", 0, audit.Allow},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newScopeEnv(t)
			id := e.issue(`{"tools":{"allow":["*"]}}`)
			extra := `,"timeout":"100ms"`
			if c.onError != "" {
				extra += `,"on_error":"` + c.onError + `"`
			}
			e.policy(fmt.Sprintf(`{"v":1,"scope_mode":%q,"authzen":{"url":%q%s}}`, c.mode, c.url, extra))
			code, stdout, stderr, rec := e.call(id, readInput, "pre", "--agent", "claude-code")
			if code != c.code || stdout != "" || rec.Decision != c.decision || rec.AuthZEN != audit.AuthZENError || rec.AuthZENReason == "" {
				t.Fatalf("exit %d stdout %q stderr %q record %+v", code, stdout, stderr, rec)
			}
			if c.code == 2 && !strings.Contains(stderr, "could not be asked") {
				t.Errorf("stderr %q", stderr)
			}
		})
	}
}

// cache_ttl keeps the answer across hook runs, and every member of the call is part of the key.
func TestAuthZENHookCache(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"allow":["*"]}}`)
	pdp := newFakePDP(t, denyTool("Bash"))
	e.policy(`{"v":1,"scope_mode":"enforce","authzen":{"url":"` + pdp.srv.URL + `","cache_ttl":"1m"}}`)
	_, _, _, rec := e.call(id, bashInput, "pre", "--agent", "claude-code")
	if rec.AuthZENCached || pdp.count() != 1 {
		t.Fatalf("first: %+v asked %d", rec, pdp.count())
	}
	code, _, stderr, rec := e.call(id, bashInput, "pre", "--agent", "claude-code")
	if code != 2 || !rec.AuthZENCached || rec.AuthZENReason != "the PDP does not allow Bash" || pdp.count() != 1 || !strings.Contains(stderr, "does not allow Bash") {
		t.Fatalf("second must come from the cache: exit %d %+v asked %d", code, rec, pdp.count())
	}
	if _, _, _, rec = e.call(id, readInput, "pre", "--agent", "claude-code"); rec.AuthZENCached || pdp.count() != 2 {
		t.Fatalf("another tool is another request: %+v asked %d", rec, pdp.count())
	}
	other := `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"rm -rf x"},"tool_use_id":"t3"}`
	if _, _, _, rec = e.call(id, other, "pre", "--agent", "claude-code"); rec.AuthZENCached || pdp.count() != 3 {
		t.Fatalf("another command word is another request: %+v asked %d", rec, pdp.count())
	}
}

// The post event is not a decision: the PDP is asked before the tool runs only.
func TestAuthZENHookAsksOnPreOnly(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"allow":["*"]}}`)
	pdp := newFakePDP(t, denyTool("Bash"))
	e.policy(`{"v":1,"scope_mode":"enforce","authzen":{"url":"` + pdp.srv.URL + `"}}`)
	post := `{"hook_event_name":"PostToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{},"tool_use_id":"t1"}`
	code, _, _, rec := e.call(id, post, "post", "--agent", "claude-code")
	if code != 0 || rec.AuthZEN != "" || pdp.count() != 0 {
		t.Errorf("post: exit %d %+v asked %d", code, rec, pdp.count())
	}
}

// Every agent's documented PreToolUse input: with a PDP that denies the shell class, the shell tool of each
// dialect is refused and its file tools are not.
func TestAuthZENHookContractPerDialect(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"allow":["*"]}}`)
	pdp := newFakePDP(t, func(r authzen.Request) string {
		if r.Resource.Properties["class"] == "shell" {
			return "no shell"
		}
		return ""
	})
	e.policy(`{"v":1,"scope_mode":"enforce","authzen":{"url":"` + pdp.srv.URL + `"}}`)
	shell, other := 0, 0
	for _, c := range scopeCases(t) {
		code, _, stderr, rec := e.call(id, string(c.Input), c.Event, "--agent", c.Agent)
		switch c.Want.Class {
		case audit.ClassShell:
			shell++
			if code != 2 || rec.Decision != audit.DeniedAuthZEN || !strings.Contains(stderr, "no shell") {
				t.Errorf("%s/%s: shell call: exit %d stderr %q record %+v", c.Agent, c.Event, code, stderr, rec)
			}
		default:
			other++
			if code != 0 || rec.AuthZEN != audit.AuthZENAllow {
				t.Errorf("%s/%s: %s call: exit %d stderr %q record %+v", c.Agent, c.Event, c.Want.Class, code, stderr, rec)
			}
		}
	}
	if shell < 10 || other < 5 {
		t.Errorf("the contract has %d shell and %d other calls", shell, other)
	}
}
