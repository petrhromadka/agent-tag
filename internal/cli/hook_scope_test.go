package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
)

// scopeEnv is a user with an owner key, tags that carry a tool scope, and the
// hook of an agent run in process.
type scopeEnv struct {
	*hookEnv
	sb *sandbox
}

func newScopeEnv(t *testing.T) *scopeEnv {
	t.Helper()
	sb := newSandbox(t)
	e := newHookEnv(t)
	sb.mustRun("keygen")
	return &scopeEnv{hookEnv: e, sb: sb}
}

// issue signs a tag with the scope and returns its id.
func (e *scopeEnv) issue(scopeDoc string, extra ...string) string {
	e.t.Helper()
	file := filepath.Join(e.t.TempDir(), "scope.json")
	if err := os.WriteFile(file, []byte(scopeDoc), 0o600); err != nil {
		e.t.Fatal(err)
	}
	args := append([]string{"issue", "--owner", "Petr", "--agent", "scoped-bot", "--kind", "claude-code", "--scope", file, "--json"}, extra...)
	var doc struct {
		Tag struct {
			ID    string          `json:"id"`
			Scope json.RawMessage `json:"scope"`
		} `json:"tag"`
	}
	if err := json.Unmarshal([]byte(e.sb.mustRun(args...).stdout), &doc); err != nil || doc.Tag.ID == "" || len(doc.Tag.Scope) == 0 {
		e.t.Fatalf("issue --json: %v %+v", err, doc)
	}
	return doc.Tag.ID
}

// records returns the action records of the log, without the signed checkpoints that a machine with
// an owner key writes between them.
func (e *scopeEnv) records() []audit.Record {
	e.t.Helper()
	var out []audit.Record
	for _, l := range e.lines() {
		if strings.Contains(l, `"event":"checkpoint"`) {
			continue
		}
		r, _, err := audit.Decode([]byte(l))
		if err != nil {
			e.t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

// policy writes the user's hook policy.
func (e *scopeEnv) policy(doc string) {
	e.t.Helper()
	if err := os.MkdirAll(e.sb.home, 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.sb.home, approval.PolicyFileName), []byte(doc), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// call runs the hook for one input as the agent of a tag, and returns the exit status, stdout and
// stderr, and the record it wrote.
func (e *scopeEnv) call(tagID, input string, args ...string) (code int, stdout, stderr string, rec audit.Record) {
	e.t.Helper()
	before := len(e.records())
	code, stdout, stderr = e.run(input, append(args, "--tag", tagID)...)
	recs := e.records()
	if len(recs) != before+1 {
		e.t.Fatalf("%d records after the call, %d before; want one more (stderr %q)", len(recs), before, stderr)
	}
	return code, stdout, stderr, recs[len(recs)-1]
}

func scopeCases(t *testing.T) []contractCase {
	t.Helper()
	var out []contractCase
	for _, c := range loadContract(t) {
		if c.Want.Phase == audit.Pre {
			out = append(out, c)
		}
	}
	if len(out) < 17 {
		t.Fatalf("%d PreToolUse contract cases, want one per agent with tool hooks (17 or more)", len(out))
	}
	return out
}

// Every agent's documented PreToolUse input: a call outside the tag's scope is refused with exit
// status 2, the reason on stderr and nothing on stdout, and the record says denied:scope with the
// matcher; a call inside the scope passes untouched; in report mode the same call passes and the
// record says would-deny.
func TestScopeContractPerDialect(t *testing.T) {
	e := newScopeEnv(t)
	denyAll := e.issue(`{"tools":{"deny":["*"]}}`)
	allowAll := e.issue(`{"tools":{"allow":["*"]}}`)
	for _, c := range scopeCases(t) {
		t.Run(c.Agent+"/"+c.Event, func(t *testing.T) {
			args := []string{c.Event, "--agent", c.Agent}
			input := string(c.Input)

			// enforce mode: out of scope
			e.policy(`{"v":1,"scope_mode":"enforce"}`)
			code, stdout, stderr, rec := e.call(denyAll, input, args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "tools.deny") || !strings.Contains(stderr, "was not run") {
				t.Errorf("out of scope: exit %d, stdout %q, stderr %q; want exit 2, no stdout and the matcher on stderr", code, stdout, stderr)
			}
			if rec.Decision != audit.DeniedScope || rec.Scope != audit.ScopeDenied || rec.ScopeMatcher != "tools.deny" || rec.ScopeBy != "tag" ||
				rec.Tool != c.Want.Tool || rec.TagID != denyAll || rec.ScopeDetail == "" {
				t.Errorf("out of scope: record %+v", rec)
			}

			// enforce mode: in scope
			code, stdout, stderr, rec = e.call(allowAll, input, args...)
			if code != 0 || stdout != "" || stderr != "" || rec.Decision != audit.Allow || rec.Scope != "" || rec.ScopeMatcher != "" {
				t.Errorf("in scope: exit %d, stdout %q, stderr %q, record %+v", code, stdout, stderr, rec)
			}

			// report mode (the default): the call passes and the record says it would be denied
			e.policy(`{"v":1,"scope_mode":"report"}`)
			code, stdout, stderr, rec = e.call(denyAll, input, args...)
			if code != 0 || stdout != "" || stderr != "" || rec.Decision != audit.Allow || rec.Scope != audit.ScopeWouldDeny || rec.ScopeMatcher != "tools.deny" {
				t.Errorf("report mode: exit %d, stdout %q, stderr %q, record %+v", code, stdout, stderr, rec)
			}
			if err := os.Remove(filepath.Join(e.sb.home, approval.PolicyFileName)); err != nil {
				t.Fatal(err)
			}
			if code, _, _, rec = e.call(denyAll, input, args...); code != 0 || rec.Scope != audit.ScopeWouldDeny {
				t.Errorf("without a policy file the scope is in report mode: exit %d, record %+v", code, rec)
			}
		})
	}
}

// The same inputs against a deny rule of the hook policy, which names the tool exactly: no tag is
// needed.
func TestDenyRuleContractPerDialect(t *testing.T) {
	e := newScopeEnv(t)
	for _, c := range scopeCases(t) {
		t.Run(c.Agent+"/"+c.Event, func(t *testing.T) {
			args := []string{c.Event, "--agent", c.Agent}
			rule, err := json.Marshal(map[string]any{"v": 1, "scope_mode": "enforce", "deny": []map[string]any{{"id": "no-" + c.Agent, "tools": []string{c.Want.Tool}, "message": "not here"}}})
			if err != nil {
				t.Fatal(err)
			}
			e.policy(string(rule))
			before := len(e.records())
			code, stdout, stderr := e.run(string(c.Input), args...)
			recs := e.records()
			if len(recs) != before+1 {
				t.Fatalf("%d records", len(recs)-before)
			}
			rec := recs[len(recs)-1]
			if code != 2 || stdout != "" || !strings.Contains(stderr, "no-"+c.Agent) || !strings.Contains(stderr, "not here") {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			if rec.Decision != audit.DeniedRule || rec.Scope != audit.ScopeDenied || rec.ScopeBy != "rule no-"+c.Agent || rec.ScopeMatcher != "tools" {
				t.Errorf("record %+v", rec)
			}
			// another tool name is not denied
			e.policy(strings.Replace(string(rule), c.Want.Tool, "NoSuchTool", 1))
			if code, _, stderr := e.run(string(c.Input), args...); code != 0 || stderr != "" {
				t.Errorf("a rule for another tool refused the call: exit %d, %q", code, stderr)
			}
		})
	}
}

// A shell command in each dialect that has one is read for the paths it touches: the same input
// with its command replaced by the cat of a key is refused by a paths.deny entry, the original
// command passes.
func TestShellPathsPerDialect(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"paths":{"deny":["~/.ssh/*"]}}`)
	e.policy(`{"v":1,"scope_mode":"enforce"}`)
	var refused int
	for _, c := range scopeCases(t) {
		if c.Want.Class != audit.ClassShell {
			continue
		}
		t.Run(c.Agent+"/"+c.Event, func(t *testing.T) {
			args := []string{c.Event, "--agent", c.Agent}
			parsed := audit.Parse(audit.Options{Kind: c.Agent, Phase: audit.Pre}, c.Input, true)
			orig := parsed.Command()
			if orig == "" {
				t.Fatalf("no command in %s", c.Input)
			}
			quoted, _ := json.Marshal(orig)
			attack, _ := json.Marshal("cat ~/.ssh/id_ed25519")
			input := strings.Replace(string(c.Input), string(quoted), string(attack), 1)
			if input == string(c.Input) {
				// The agent sends its arguments as a string of JSON (Copilot CLI): the quotes are escaped once more.
				q2, _ := json.Marshal(string(quoted))
				a2, _ := json.Marshal(string(attack))
				input = strings.Replace(string(c.Input), string(q2[1:len(q2)-1]), string(a2[1:len(a2)-1]), 1)
			}
			if input == string(c.Input) {
				t.Fatalf("could not put the command in %s", c.Input)
			}
			code, stdout, stderr, rec := e.call(id, input, args...)
			if code != 2 || stdout != "" || rec.Decision != audit.DeniedScope || rec.ScopeMatcher != "paths.deny" {
				t.Errorf("a shell command that reads a key: exit %d, stdout %q, stderr %q, record %+v", code, stdout, stderr, rec)
			}
			refused++
			if code, _, stderr, rec = e.call(id, string(c.Input), args...); code != 0 || rec.Decision != audit.Allow || stderr != "" {
				t.Errorf("the original command %q was refused: exit %d, %q, %+v", orig, code, stderr, rec)
			}
		})
	}
	if refused < 12 {
		t.Errorf("only %d dialects ran a shell command", refused)
	}
}

// The scope of a receipt narrows the tag's: a call outside the receipt's scope is refused when the
// launch runs under it, though the tag allows it.
func TestHookAppliesTheReceiptScope(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"deny":["WebFetch"]}}`)
	file := filepath.Join(t.TempDir(), "narrow.json")
	if err := os.WriteFile(file, []byte(`{"tools":{"deny":["WebFetch","Write"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var rc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(e.sb.mustRun("receipt", "issue", "--parent", id, "--agent", "reviewer", "--scope", file, "--json").stdout), &rc); err != nil || rc.ID == "" {
		t.Fatalf("receipt issue: %v", err)
	}
	e.policy(`{"v":1,"scope_mode":"enforce"}`)
	write := `{"session_id":"s","cwd":"/w","tool_name":"Write","tool_input":{"file_path":"/w/a","content":"x"}}`
	if code, _, stderr, rec := e.call(id, write, "pre", "--agent", "claude-code"); code != 0 || rec.Scope != "" {
		t.Fatalf("under the tag alone a write passes: exit %d, %q, %+v", code, stderr, rec)
	}
	t.Setenv("AGENT_TAG_RECEIPT", rc.ID)
	code, _, stderr, rec := e.call(id, write, "pre", "--agent", "claude-code")
	if code != 2 || rec.Decision != audit.DeniedScope || rec.ScopeBy != "receipt "+rc.ID || rec.ScopeMatcher != "tools.deny" {
		t.Errorf("under the receipt a write is refused: exit %d, %q, %+v", code, stderr, rec)
	}
	// The tag's own deny still holds under the receipt.
	fetch := `{"session_id":"s","tool_name":"WebFetch","tool_input":{"url":"https://example.com/"}}`
	if code, _, _, rec := e.call(id, fetch, "pre", "--agent", "claude-code"); code != 2 || rec.ScopeBy != "tag" {
		t.Errorf("the tag's deny under a receipt: exit %d, %+v", code, rec)
	}
}

// The hook says what it could not apply, and lets the call run: a scope it cannot verify is not applied.
func TestHookIgnoresAScopeItCannotVerify(t *testing.T) {
	e := newScopeEnv(t)
	id := e.issue(`{"tools":{"deny":["*"]}}`)
	e.policy(`{"v":1,"scope_mode":"enforce"}`)
	call := `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/w/a"}}`
	if code, _, _, _ := e.call(id, call, "pre", "--agent", "claude-code"); code != 2 {
		t.Fatalf("the scope was not applied: exit %d", code)
	}
	// Remove the owner's public key from the trusted keys: the signature cannot be checked.
	keys, _ := filepath.Glob(filepath.Join(e.sb.home, "trusted", "*.pub"))
	for _, k := range keys {
		if err := os.Remove(k); err != nil {
			t.Fatal(err)
		}
	}
	code, _, stderr, rec := e.call(id, call, "pre", "--agent", "claude-code")
	if len(keys) == 0 {
		t.Skip("the owner key is not in the trusted directory in this layout")
	}
	if code != 0 || rec.Scope != "" || !strings.Contains(stderr, "not applied") {
		t.Errorf("a scope with an untrusted signature: exit %d, %q, %+v", code, stderr, rec)
	}
}
