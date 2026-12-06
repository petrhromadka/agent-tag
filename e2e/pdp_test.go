package e2e

// End-to-end tests of 'agent-tag pdp serve' (docs/authzen.md): the real binary serves AuthZEN 1.0 and answers
// from the tag's signed scope, its revocation and a halt; the examples of the specification round-trip; and
// the hook of the same binary asks it, as a policy enforcement point asks a policy decision point.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
)

type pdpProc struct {
	url  string
	out  *pdpOut
	done chan error
}

type pdpOut struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	found chan string
	sent  bool
}

var pdpListeningRe = regexp.MustCompile(`agent-tag pdp: listening on (http://\S+)`)

func (o *pdpOut) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.buf.Write(p)
	if m := pdpListeningRe.FindSubmatch(o.buf.Bytes()); m != nil && !o.sent {
		o.sent = true
		o.found <- string(m[1])
	}
	return len(p), nil
}

func (o *pdpOut) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

func startPDP(t *testing.T, e *env, extra ...string) *pdpProc {
	t.Helper()
	c := e.cmd(append([]string{"pdp", "serve", "--listen", "127.0.0.1:0"}, extra...)...)
	out := &pdpOut{found: make(chan string, 1)}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() {
		_ = c.Process.Kill()
		t.Logf("pdp serve ended: %v", <-done)
	})
	select {
	case url := <-out.found:
		return &pdpProc{url: url, out: out, done: done}
	case err := <-done:
		t.Fatalf("pdp serve exited: %v\n%s", err, out.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("pdp serve did not start:\n%s", out.String())
	}
	return nil
}

// ask posts a JSON body and returns the status and the decoded answer.
func (p *pdpProc) ask(t *testing.T, path, body string, hdr ...string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, p.url+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var v map[string]any
	_ = json.Unmarshal(data, &v)
	return resp.StatusCode, v
}

func evalBody(tagID, action, resType, resID, props string) string {
	if props == "" {
		props = "{}"
	}
	return `{"subject":{"type":"agent","id":"` + tagID + `"},"action":{"name":"` + action + `"},"resource":{"type":"` + resType + `","id":"` + resID + `","properties":` + props + `}}`
}

func decisionOf(v map[string]any) (bool, string) {
	d, _ := v["decision"].(bool)
	ctx, _ := v["context"].(map[string]any)
	reason, _ := ctx["reason"].(string)
	return d, reason
}

func TestAuthZENPDPServe(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id := issueScoped(t, e, `{"tools":{"deny":["Bash"]},"hosts":{"allow":["api.anthropic.com"]},"mcp_servers":{"deny":["prod-*"]}}`, "--purpose", "release")
	pdp := startPDP(t, e, "--reload", "0")

	t.Run("metadata", func(t *testing.T) {
		resp, err := http.Get(pdp.url + "/.well-known/authzen-configuration")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil || resp.StatusCode != http.StatusOK || m["policy_decision_point"] != pdp.url ||
			m["access_evaluation_endpoint"] != pdp.url+"/access/v1/evaluation" || m["access_evaluations_endpoint"] != pdp.url+"/access/v1/evaluations" {
			t.Errorf("metadata: %d %v %v", resp.StatusCode, m, err)
		}
	})

	for _, c := range []struct {
		name, body string
		allow      bool
		reason     string
	}{
		{"a tool in scope", evalBody(id, "tool.call", "tool", "Read", `{"class":"file"}`), true, ""},
		{"a tool the scope denies", evalBody(id, "tool.call", "tool", "Bash", `{"class":"shell","summary":"ls"}`), false, "tools.deny"},
		{"an MCP tool of a denied server", evalBody(id, "tool.call", "mcp_tool", "prod-db/query", `{"mcp_server":"prod-db","mcp_tool":"query"}`), false, "mcp_servers.deny"},
		{"a route to an allowed host", evalBody(id, "http.request", "route", "/anthropic/v1/messages", `{"host":"api.anthropic.com"}`), true, ""},
		{"a route to another host", evalBody(id, "http.request", "route", "/openai/v1/responses", `{"host":"api.openai.com"}`), false, "hosts.allow"},
		{"a launch", evalBody(id, "agent.launch", "program", "claude", ""), true, ""},
		{"a tag the PDP does not have", evalBody("agt2_00000000000000000000000000000000_0000000000000000", "tool.call", "tool", "Read", ""), false, "no tag"},
		{"an action it does not decide", evalBody(id, "can_read", "document", "1", ""), false, "can_read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, v := pdp.ask(t, "/access/v1/evaluation", c.body)
			allow, reason := decisionOf(v)
			if status != 200 || allow != c.allow || (c.reason != "" && !strings.Contains(reason, c.reason)) {
				t.Errorf("status %d, decision %v, reason %q (%v)", status, allow, reason, v)
			}
			if !allow && v["context"].(map[string]any)["source"] != "agent-tag" {
				t.Errorf("context %v", v["context"])
			}
		})
	}

	t.Run("the examples of the specification", func(t *testing.T) {
		// The single evaluation example: a user, which this PDP does not decide about, is a denial and not an error.
		status, v := pdp.ask(t, "/access/v1/evaluation", `{"subject":{"type":"user","id":"alice@example.com"},"resource":{"type":"account","id":"123"},"action":{"name":"can_read","properties":{"method":"GET"}},"context":{"time":"1985-10-26T01:22-07:00"}}`,
			"X-Request-ID", "bfe9eb29-ab87-4ca3-be83-a1d5d8305716")
		allow, reason := decisionOf(v)
		if status != 200 || allow || !strings.Contains(reason, "agents") {
			t.Errorf("spec example: %d %v", status, v)
		}
		// The boxcarring example with defaults and a default context.
		status, v = pdp.ask(t, "/access/v1/evaluations", `{"subject":{"type":"agent","id":"`+id+`"},"context":{"time":"2024-05-31T15:22-07:00"},"action":{"name":"tool.call"},"evaluations":[
 {"resource":{"type":"tool","id":"Read"}},{"resource":{"type":"tool","id":"Bash"}},{"resource":{"type":"tool","id":"Grep"}}]}`)
		evs, _ := v["evaluations"].([]any)
		if status != 200 || len(evs) != 3 || evs[0].(map[string]any)["decision"] != true || evs[1].(map[string]any)["decision"] != false || evs[2].(map[string]any)["decision"] != true {
			t.Errorf("evaluations: %d %v", status, v)
		}
		// deny_on_first_deny stops at the denial.
		_, v = pdp.ask(t, "/access/v1/evaluations", `{"subject":{"type":"agent","id":"`+id+`"},"action":{"name":"tool.call"},"options":{"evaluations_semantic":"deny_on_first_deny"},"evaluations":[
 {"resource":{"type":"tool","id":"Read"}},{"resource":{"type":"tool","id":"Bash"}},{"resource":{"type":"tool","id":"Grep"}}]}`)
		if evs, _ = v["evaluations"].([]any); len(evs) != 2 {
			t.Errorf("deny_on_first_deny: %v", v)
		}
		// A missing member is a 400 with a message.
		if status, _ = pdp.ask(t, "/access/v1/evaluation", `{"subject":{"type":"agent","id":"x"}}`); status != 400 {
			t.Errorf("a request without an action and a resource: %d", status)
		}
	})

	t.Run("a deny rule of the hook policy is read again for every evaluation", func(t *testing.T) {
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1,"deny":[{"id":"no-curl","commands":["curl"],"message":"use the proxy"}]}`)
		defer writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1}`)
		status, v := pdp.ask(t, "/access/v1/evaluation", evalBody(id, "tool.call", "tool", "Terminal", `{"class":"shell","summary":"curl"}`))
		allow, reason := decisionOf(v)
		ctx, _ := v["context"].(map[string]any)
		if status != 200 || allow || !strings.Contains(reason, "no-curl") || !strings.Contains(reason, "use the proxy") || ctx["rule"] != "no-curl" {
			t.Errorf("curl: %d %v", status, v)
		}
		if _, v = pdp.ask(t, "/access/v1/evaluation", evalBody(id, "tool.call", "tool", "Terminal", `{"class":"shell","summary":"git"}`)); v["decision"] != true {
			t.Errorf("git: %v", v)
		}
	})

	t.Run("a revoked tag is denied, and the hook that asks the PDP refuses its calls", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "actions.jsonl")
		e.extra = []string{audit.EnvPath + "=" + logPath}
		defer func() { e.extra = nil }()
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1,"scope_mode":"enforce","authzen":{"url":"`+pdp.url+`"}}`)
		read := fileCall("Read", "/work/main.go")
		if code, stderr := hookAs(t, e, id, read); code != 0 || stderr != "" {
			t.Fatalf("before the revocation: exit %d\n%s", code, stderr)
		}
		e.mustDo("revoke", id, "--reason", "e2e")
		code, stderr := hookAs(t, e, id, read)
		if code != 2 || !strings.Contains(stderr, "AuthZEN") || !strings.Contains(stderr, "revoked") {
			t.Fatalf("after the revocation: exit %d\n%s", code, stderr)
		}
		recs := actionRecords(t, logPath)
		if len(recs) != 2 || recs[0].AuthZEN != "allow" || recs[1].AuthZEN != "deny" || recs[1].Decision != "denied:authzen" || !strings.Contains(recs[1].AuthZENReason, "revoked") {
			t.Errorf("records %+v", recs)
		}
		if out, errs, code := e.do("audit", "verify", logPath); code != 0 {
			t.Errorf("audit verify: exit %d\n%s%s", code, out, errs)
		}
	})
}

func TestAuthZENPDPHaltAndAuth(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id := issueScoped(t, e, `{"tools":{"allow":["*"]}}`)
	e.extra = []string{"PDP_BEARER=s3cret"}
	pdp := startPDP(t, e, "--token-env", "PDP_BEARER")
	body := evalBody(id, "tool.call", "tool", "Read", "")

	if status, _ := pdp.ask(t, "/access/v1/evaluation", body); status != 401 {
		t.Errorf("no token: %d", status)
	}
	if status, _ := pdp.ask(t, "/access/v1/evaluation", body, "Authorization", "Bearer nope"); status != 401 {
		t.Errorf("wrong token: %d", status)
	}
	auth := []string{"Authorization", "Bearer s3cret"}
	if status, v := pdp.ask(t, "/access/v1/evaluation", body, auth...); status != 200 || v["decision"] != true {
		t.Fatalf("with the token: %d %v", status, v)
	}
	e.mustDo("halt", "--reason", "drill")
	status, v := pdp.ask(t, "/access/v1/evaluation", body, auth...)
	if allow, reason := decisionOf(v); status != 200 || allow || !strings.Contains(reason, "halted") {
		t.Errorf("under a halt: %d %v", status, v)
	}
	e.mustDo("halt", "--clear")
	if status, v = pdp.ask(t, "/access/v1/evaluation", body, auth...); status != 200 || v["decision"] != true {
		t.Errorf("after the halt: %d %v", status, v)
	}
}

func TestAuthZENPDPRefusesAnOpenListener(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	_, errs, code := e.do("pdp", "serve", "--listen", "0.0.0.0:0")
	if code == 0 || !strings.Contains(errs, "--token-env") {
		t.Errorf("a PDP on every interface without a token: exit %d\n%s", code, errs)
	}
}
