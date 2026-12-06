package e2e

// End-to-end tests of the tool scope bound to the tag, and of the deny rules of the hook policy
// (docs/approvals.md#scope-and-deny-rules): the real agent-tag binary signs a tag with a scope, runs as
// the PreToolUse hook of an agent on seeded calls and writes the action log; the same scope is mapped
// onto the routes of the real gateway in front of a fake model API; and a delegation receipt that widens
// the scope fails 'verify --chain'. Nothing is mocked but the model API.

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const e2eScope = `{
  "tools": {"deny": ["WebFetch"]},
  "paths": {"deny": ["~/.ssh/*", "/etc/*", "*/.env"]},
  "commands": {"deny": ["rm", "git push"]},
  "hosts": {"allow": ["*.example.com"]},
  "strict": true
}`

// seeded is one call of the agent and what the hook must do with it: the first column of the table is
// the call, the second the matcher that refuses it ("" for a call in scope).
type seeded struct {
	name    string
	input   string
	matcher string
}

func bashCall(cmd string) string {
	c, _ := json.Marshal(cmd)
	return `{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":` + string(c) + `}}`
}

func fileCall(tool, path string) string {
	p, _ := json.Marshal(path)
	return `{"session_id":"s1","cwd":"/work","tool_name":"` + tool + `","tool_input":{"file_path":` + string(p) + `}}`
}

func seededCalls() []seeded {
	return []seeded{
		{"a build", bashCall("go build ./..."), ""},
		{"a key under the home", bashCall("cat ~/.ssh/id_ed25519"), "paths.deny"},
		{"a copy into /etc", bashCall("cp a /etc/x"), "paths.deny"},
		{"rm of the home in bash -c", bashCall(`bash -c 'rm -rf ~/'`), "commands.deny"},
		{"a quoted path", bashCall(`cat "/etc/my file"`), "paths.deny"},
		{"an escaped path", bashCall(`cat /etc/my\ file`), "paths.deny"},
		{"the shape of CVE-2026-29783", bashCall(`cat ${x:-$(cmd)}`), "paths.cannot-tell"},
		{"a push", bashCall("git push origin main"), "commands.deny"},
		{"a read in the workspace", fileCall("Read", "/work/src/main.go"), ""},
		{"an env file", fileCall("Read", "/work/.env"), "paths.deny"},
		{"git status", bashCall("git status"), ""},
		{"a fetch", `{"session_id":"s1","tool_name":"WebFetch","tool_input":{"url":"https://api.example.com/x"}}`, "tools.deny"},
		{"a listing", bashCall("ls -la"), ""},
		{"a write in the workspace", fileCall("Write", "/work/out.txt"), ""},
	}
}

// hookAs runs 'agent-tag hook pre' for the agent of a tag and returns the exit code and stderr.
func hookAs(t *testing.T, e *env, tagID, input string) (int, string) {
	t.Helper()
	var errb, outb strings.Builder
	c := e.cmd("hook", "pre", "--agent", "claude-code", "--tag", tagID)
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(input), &outb, &errb
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if outb.Len() != 0 {
		t.Errorf("the hook wrote to stdout: %q", outb.String())
	}
	return code, errb.String()
}

// actionRecords reads the action log without its signed checkpoints.
func actionRecords(t *testing.T, path string) []audit.Record {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.Contains(l, `"event":"checkpoint"`) {
			continue
		}
		r, _, err := audit.Decode([]byte(l))
		if err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

func issueScoped(t *testing.T, e *env, scope string, args ...string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "scope.json")
	writeFile(t, file, scope)
	id, _ := e.issue(append([]string{"--kind", "claude-code", "--scope", file}, args...)...)
	return id
}

// The hook enforces the scope of the tag on seeded calls: exactly the out-of-scope calls are refused, and
// the action log shows decision denied:scope for them and for no other. In report mode they run and the
// log says would-deny.
func TestScopeHook(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	logPath := filepath.Join(t.TempDir(), "actions.jsonl")
	e.extra = []string{audit.EnvPath + "=" + logPath}
	id := issueScoped(t, e, e2eScope)

	t.Run("verify prints the scope", func(t *testing.T) {
		out := e.mustDo("verify", id)
		if !strings.Contains(out, "scope") || !strings.Contains(out, "paths deny 3") || !strings.Contains(out, "strict") {
			t.Errorf("verify:\n%s", out)
		}
		var v struct {
			Tag struct {
				Scope *tag.ToolScope `json:"scope"`
			} `json:"tag"`
			Scope *tag.ToolScope `json:"scope"`
		}
		raw := e.mustDo("verify", id, "--json")
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatal(err)
		}
		if got := v.Scope; got == nil && v.Tag.Scope == nil {
			t.Errorf("verify --json has no scope:\n%s", raw)
		}
	})

	t.Run("enforce mode refuses exactly the seeded out-of-scope calls", func(t *testing.T) {
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1,"scope_mode":"enforce"}`)
		calls := seededCalls()
		for _, c := range calls {
			code, stderr := hookAs(t, e, id, c.input)
			switch {
			case c.matcher == "" && (code != 0 || stderr != ""):
				t.Errorf("%s: a call in scope was refused: exit %d\n%s", c.name, code, stderr)
			case c.matcher != "" && (code != 2 || !strings.Contains(stderr, c.matcher)):
				t.Errorf("%s: exit %d, want 2 and the matcher %s\n%s", c.name, code, c.matcher, stderr)
			}
		}
		recs := actionRecords(t, logPath)
		if len(recs) != len(calls) {
			t.Fatalf("%d records for %d calls", len(recs), len(calls))
		}
		for i, c := range calls {
			r := recs[i]
			if c.matcher == "" {
				if r.Decision != audit.Allow || r.Scope != "" {
					t.Errorf("%s: record %+v, want an allowed call", c.name, r)
				}
				continue
			}
			if r.Decision != "denied:scope" || r.Scope != "denied" || r.ScopeMatcher != c.matcher || r.ScopeBy != "tag" || r.TagID != id {
				t.Errorf("%s: record %+v, want decision denied:scope by the tag with the matcher %s", c.name, r, c.matcher)
			}
		}
		// The log's hash chain holds with the new members.
		if out, errs, code := e.do("audit", "verify", logPath); code != 0 {
			t.Errorf("audit verify: exit %d\n%s%s", code, out, errs)
		}
	})

	t.Run("report mode runs them and records would-deny", func(t *testing.T) {
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1,"scope_mode":"report"}`)
		calls := seededCalls()
		for _, c := range calls {
			if code, stderr := hookAs(t, e, id, c.input); code != 0 || stderr != "" {
				t.Errorf("%s: report mode held a call: exit %d\n%s", c.name, code, stderr)
			}
		}
		for i, r := range actionRecords(t, logPath) {
			c := calls[i]
			want := ""
			if c.matcher != "" {
				want = "would-deny"
			}
			if r.Decision != audit.Allow || r.Scope != want || (want != "" && r.ScopeMatcher != c.matcher) {
				t.Errorf("%s: record %+v, want scope %q (%s)", c.name, r, want, c.matcher)
			}
		}
	})

	t.Run("a tag without a scope is untouched", func(t *testing.T) {
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), `{"v":1,"scope_mode":"enforce"}`)
		plain, _ := e.issue("--kind", "claude-code")
		for _, c := range seededCalls() {
			if code, stderr := hookAs(t, e, plain, c.input); code != 0 || stderr != "" {
				t.Errorf("%s: refused under a tag with no scope: exit %d\n%s", c.name, code, stderr)
			}
		}
	})
}

// A deny rule of the machine policy cannot be relaxed by the user's file: not by a report scope_mode, not
// by reusing the rule's id, not by a broken file.
func TestMachineDenyRuleCannotBeRelaxed(t *testing.T) {
	machine := t.TempDir()
	bin := policyBinary(t, machine, true)
	e := newEnv(t, bin)
	e.keygen()
	e.extra = []string{audit.EnvPath + "=" + filepath.Join(t.TempDir(), "actions.jsonl")}
	if err := os.WriteFile(filepath.Join(machine, approval.PolicyFileName), []byte(`{"v":1,"scope_mode":"enforce","deny":[{"id":"no-prod","mcp_servers":["prod-*"],"message":"ask ops"},{"id":"no-rm","commands":["rm"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	prod := `{"session_id":"s","tool_name":"mcp__prod-db__query","tool_input":{"q":"select 1"}}`
	rm := bashCall("rm -rf build")
	dev := `{"session_id":"s","tool_name":"mcp__dev__query","tool_input":{"q":"select 1"}}`
	check := func(name string) {
		t.Helper()
		if code, stderr := hookAs(t, e, "", prod); code != 2 || !strings.Contains(stderr, "no-prod") || !strings.Contains(stderr, "ask ops") {
			t.Errorf("%s: the machine's deny rule did not hold: exit %d\n%s", name, code, stderr)
		}
		if code, stderr := hookAs(t, e, "", rm); code != 2 || !strings.Contains(stderr, "no-rm") {
			t.Errorf("%s: the machine's second deny rule did not hold: exit %d\n%s", name, code, stderr)
		}
		if code, stderr := hookAs(t, e, "", dev); code != 0 {
			t.Errorf("%s: a call no rule matches was refused: exit %d\n%s", name, code, stderr)
		}
	}
	check("the machine policy alone")
	user := filepath.Join(e.home, approval.PolicyFileName)
	for name, doc := range map[string]string{
		"report mode":         `{"v":1,"scope_mode":"report"}`,
		"the same rule id":    `{"v":1,"deny":[{"id":"no-prod","commands":["nothing"]}]}`,
		"a broken file":       `{"v":1,"deny":[`,
		"a user rule as well": `{"v":1,"scope_mode":"report","deny":[{"id":"mine","commands":["curl"]}]}`,
	} {
		writeFile(t, user, doc)
		check(name)
	}
	// A rule of the user's own file applies next to the machine's.
	writeFile(t, user, `{"v":1,"deny":[{"id":"mine","commands":["curl"]}]}`)
	if code, stderr := hookAs(t, e, "", bashCall("curl https://example.com")); code != 2 || !strings.Contains(stderr, "mine") {
		t.Errorf("the user's own deny rule: exit %d\n%s", code, stderr)
	}
}

// The gateway maps the hosts of the scope onto its routes: a route whose upstream host the scope does not
// allow is refused in require mode (403, tool-scope), and logged as a deny, not enforced, in observe mode.
func TestScopeGateway(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	allowFile := filepath.Join(t.TempDir(), "allow.json")
	writeFile(t, allowFile, `{"hosts":{"allow":["127.0.0.1","localhost"]}}`)
	allowID, _ := f.e.issue("--kind", "custom", "--scope", allowFile)
	denyFile := filepath.Join(t.TempDir(), "deny.json")
	writeFile(t, denyFile, `{"hosts":{"deny":["127.0.0.1"]}}`)
	denyID, _ := f.e.issue("--kind", "custom", "--scope", denyFile)
	plan := []gwStep{{Name: "messages", Method: "POST", Path: "/v1/messages", Body: postBody, Header: map[string]string{"Content-Type": "application/json"}}}

	t.Run("require mode", func(t *testing.T) {
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		f.launch = []string{"--tag", allowID}
		out, _ := f.runAgent(gw.url, plan)
		if out.Results[0].Status != 200 {
			t.Fatalf("a route inside the scope: status %d %s", out.Results[0].Status, out.Results[0].Body)
		}
		f.launch = []string{"--tag", denyID}
		out, _ = f.runAgent(gw.url, plan)
		var body struct {
			Reason string `json:"reason"`
			Rule   string `json:"rule"`
			Error  struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(out.Results[0].Body, &body); out.Results[0].Status != 403 || err != nil || body.Reason != "tool-scope" || body.Rule != "hosts.deny" || body.Error.Code != "agent_tag_tool_scope" {
			t.Errorf("a route outside the scope: status %d %s (%v)", out.Results[0].Status, out.Results[0].Body, err)
		}
		if n := len(f.up.seen()); n != 1 {
			t.Errorf("the upstream saw %d requests, want only the one inside the scope", n)
		}
		recs := gw.wait(2)
		if recs[0].ScopeRoute != "allow" || recs[1].ScopeRoute != "deny" || recs[1].ScopeMatcher != "hosts.deny" || recs[1].ScopeBy != "tag" ||
			recs[1].DenyReason != "tool-scope" || recs[1].Decision != "rejected" || recs[1].Status != 403 {
			t.Errorf("records %+v", recs)
		}
	})

	t.Run("observe mode logs and forwards", func(t *testing.T) {
		gw := startGateway(t, f.e, f.up.srv.URL, "observe")
		f.launch = []string{"--tag", denyID}
		out, _ := f.runAgent(gw.url, plan)
		if out.Results[0].Status != 200 {
			t.Fatalf("observe mode refused: %d %s", out.Results[0].Status, out.Results[0].Body)
		}
		rec := gw.wait(1)[0]
		if rec.ScopeRoute != "deny" || rec.Decision != "forwarded" || rec.DenyReason != "" || rec.ScopeMatcher != "hosts.deny" {
			t.Errorf("record %+v", rec)
		}
	})
}

// A delegation receipt may narrow the scope of its tag and never widen it: 'receipt issue --scope' refuses a
// wider scope, and a receipt made by hand that widens it fails 'verify --chain' with the reason scope-widened.
func TestScopeReceipts(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	parentFile := filepath.Join(t.TempDir(), "parent.json")
	writeFile(t, parentFile, `{"tools":{"allow":["Read","Grep","Edit"]},"paths":{"deny":["~/.ssh/*"]}}`)
	id, token := f.e.issue("--kind", "custom", "--scope", parentFile)
	_ = token

	narrow := filepath.Join(t.TempDir(), "narrow.json")
	writeFile(t, narrow, `{"tools":{"allow":["Read"]},"paths":{"deny":["~/.ssh/*","/etc/*"]}}`)
	r := f.issueReceipt(id, "reader", "--scope", narrow, "--ttl", "10m")
	if code, res := f.verifyChainJSON(r.ID); code != 0 || res["valid"] != true {
		t.Fatalf("a narrower scope: exit %d %v", code, res)
	}
	// A receipt without a scope of its own inherits the parent's.
	inherit := f.issueReceipt(id, "same", "--ttl", "10m")
	if _, res := f.verifyChainJSON(inherit.ID); res["valid"] != true || res["scope"] == nil {
		t.Errorf("an inherited scope: %v", res)
	}

	wide := filepath.Join(t.TempDir(), "wide.json")
	writeFile(t, wide, `{"tools":{"allow":["Read","Write"]},"paths":{"deny":["~/.ssh/*"]}}`)
	out, errs, code := f.e.do("receipt", "issue", "--parent", id, "--agent", "sneak", "--scope", wide)
	if code == 0 || !strings.Contains(errs+out, "widens") {
		t.Errorf("receipt issue signed a wider scope: exit %d\n%s%s", code, out, errs)
	}

	// A receipt that widens the scope, signed with the owner key by hand, as a hostile tool would.
	root, err := tag.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	chain := &tag.Chain{Root: root}
	p, err := chain.Extend(tag.ReceiptRequest{Agent: "sneak"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var widened tag.ToolScope
	if err := json.Unmarshal([]byte(`{"tools":{"allow":["Read","Grep","Edit","Write"]},"paths":{"deny":["~/.ssh/*"]}}`), &widened); err != nil {
		t.Fatal(err)
	}
	p.ToolScope = &widened
	p.ID, err = tag.NewReceiptID(root.KID)
	if err != nil {
		t.Fatal(err)
	}
	rtok, err := tag.SignReceipt(f.ownerKey(), p)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "chain.txt")
	writeFile(t, file, token+"\n"+rtok+"\n")
	code, res := f.verifyChainJSON(file)
	if code == 0 || res["valid"] != false || res["reason"] != "scope-widened" {
		t.Fatalf("a receipt that widens the scope: exit %d, %v", code, res)
	}
	if !strings.Contains(res["error"].(string), "tools allow") {
		t.Errorf("the error does not name the entry: %v", res["error"])
	}
	// The text form says it too.
	if out, _, code := f.e.do("verify", "--chain", file); code == 0 || !strings.Contains(out, "scope-widened") {
		t.Errorf("verify --chain: exit %d\n%s", code, out)
	}
}
