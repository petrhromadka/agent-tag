package e2e

// End-to-end tests of the emergency halt (docs/halt.md): the real agent-tag binary as the hook of an
// agent, as 'run', as a gateway in front of a fake model API and as 'watch --enforce=stop'. The halt
// order is signed with a real owner key; nothing is mocked but the model API.

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

var haltID = regexp.MustCompile(`hlt_[0-9a-f]{16}`)

// haltHook runs 'agent-tag hook pre' of an agent under the tag and returns the exit code and stderr.
func haltHook(t *testing.T, e *env, tagID string) (int, string) {
	t.Helper()
	const call = `{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"ls"}}`
	args := []string{"hook", "pre", "--agent", "claude-code"}
	if tagID != "" {
		args = append(args, "--tag", tagID)
	}
	out, errs, code := e.doStdin(call, args...)
	if out != "" {
		t.Errorf("the hook wrote to stdout: %q", out)
	}
	return code, errs
}

// TestHaltEndToEnd is the acceptance test of the emergency halt. After 'halt', a tool call is refused by the
// hook, 'run' exits 125 and the gateway answers 503 with the reason halted; after 'halt --clear' all three
// pass again. An order for one owner halts only that owner's agents, and a halt file that cannot be
// verified halts everything until it is cleared.
func TestHaltEndToEnd(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	e := f.e
	runEnv := *e
	runEnv.extra = []string{helperEnv + "=agent"}
	up := newUsageUpstream(t)
	gw := startGateway(t, e, up.srv.URL, "observe")
	target := gw.url + "/anthropic/v1/messages"
	send := func() (int, http.Header, []byte) {
		return post(t, f.valid(target, []byte(postBody)))
	}
	// The gateway reads the orders at most once a second: a halt, and its clearing, reach it within moments.
	gatewayStatus := func(want int) (http.Header, []byte) {
		t.Helper()
		var hdr http.Header
		var body []byte
		waitFor(t, "the gateway to answer "+http.StatusText(want), func() bool {
			var status int
			status, hdr, body = send()
			return status == want
		})
		return hdr, body
	}
	run := func() (int, string) {
		_, errs, code := runEnv.do("run", "--tag", f.id, "--", selfExe(t))
		return code, errs
	}

	// 1. nothing is halted: all three pass
	if code, errs := haltHook(t, e, f.id); code != 0 || errs != "" {
		t.Fatalf("hook before the halt: exit %d\n%s", code, errs)
	}
	if code, errs := run(); code != 0 {
		t.Fatalf("run before the halt: exit %d\n%s", code, errs)
	}
	gatewayStatus(200)
	if out := e.mustDo("halt", "--status"); !strings.Contains(out, "not halted") {
		t.Errorf("halt --status before: %q", out)
	}

	// 2. halted: the hook refuses, run exits 125, the gateway answers 503
	out := e.mustDo("halt", "--reason", "leaked API key, investigating")
	id := haltID.FindString(out)
	if id == "" || !strings.Contains(out, "halted every agent") || !strings.Contains(out, "agent-tag halt --clear") {
		t.Fatalf("halt output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(e.home, "halt.jws")); err != nil {
		t.Errorf("the order is not in the store: %v", err)
	}
	code, errs := haltHook(t, e, f.id)
	if code != 2 || !strings.Contains(errs, id) || !strings.Contains(errs, "leaked API key, investigating") || !strings.Contains(errs, "agent-tag halt --clear") {
		t.Errorf("hook under the halt: exit %d\n%s", code, errs)
	}
	if code, errs := haltHook(t, e, ""); code != 2 {
		t.Errorf("hook of an agent without a tag under the halt: exit %d\n%s", code, errs)
	}
	code, errs = run()
	if code != 125 || !strings.Contains(errs, "halted") || !strings.Contains(errs, id) || !strings.Contains(errs, "leaked API key, investigating") {
		t.Errorf("run under the halt: exit %d\n%s", code, errs)
	}
	hdr, body := gatewayStatus(503)
	d := wantDeny(t, "the gateway under the halt", 503, hdr, body, 503, "halted", "verified", id)
	if !strings.Contains(d.Error.Message, "leaked API key, investigating") {
		t.Errorf("the refusal does not carry the reason: %+v", d)
	}
	n := len(up.seen())
	if _, _, body := send(); len(up.seen()) != n {
		t.Errorf("the upstream saw a request under the halt: %s", body)
	}
	if out := e.mustDo("halt", "--status", "--json"); !strings.Contains(out, `"halted": true`) || !strings.Contains(out, id) {
		t.Errorf("halt --status --json: %s", out)
	}

	// The action log says why.
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"decision":"denied:halt"`) || !strings.Contains(string(data), `"halt":"`+id+`"`) {
		t.Errorf("the action log does not record the halt:\n%s", data)
	}
	waitFor(t, "the halt in the gateway log", func() bool { return hasHaltRecord(gw, id) })

	// 3. cleared: all three pass again
	if out := e.mustDo("halt", "--clear"); !strings.Contains(out, "cleared") {
		t.Errorf("halt --clear: %q", out)
	}
	if code, errs := haltHook(t, e, f.id); code != 0 || errs != "" {
		t.Errorf("hook after the halt: exit %d\n%s", code, errs)
	}
	if code, errs := run(); code != 0 {
		t.Errorf("run after the halt: exit %d\n%s", code, errs)
	}
	gatewayStatus(200)
	if out := e.mustDo("halt", "--clear"); !strings.Contains(out, "no halt order") {
		t.Errorf("a second halt --clear: %q", out)
	}

	// 4. an order for one owner halts that owner's agents only
	other := strings.Repeat("ab", 6)
	e.mustDo("halt", "--owner", other)
	if code, errs := haltHook(t, e, f.id); code != 0 {
		t.Errorf("hook of another owner's halt: exit %d\n%s", code, errs)
	}
	if _, errs, code := e.do("halt", "--owner", f.kid); code == 0 || !strings.Contains(errs, "in force already") {
		t.Errorf("a second halt over the first: exit %d\n%s", code, errs)
	}
	e.mustDo("halt", "--clear")
	e.mustDo("halt", "--owner", f.kid)
	if code, _ := haltHook(t, e, f.id); code != 2 {
		t.Errorf("hook under the halt of its owner: exit %d", code)
	}
	if code, _ := haltHook(t, e, ""); code != 0 {
		t.Errorf("hook of an agent without a tag under an owner's halt: exit %d", code)
	}
	e.mustDo("halt", "--clear")

	// 5. a file that is not a valid order halts every agent, and says why
	if err := os.WriteFile(filepath.Join(e.home, "halt.jws"), []byte("not an order\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, errs := haltHook(t, e, f.id); code != 2 || !strings.Contains(errs, "cannot be used") {
		t.Errorf("hook under an invalid halt file: exit %d\n%s", code, errs)
	}
	if out := e.mustDo("halt", "--status"); !strings.Contains(out, "invalid") {
		t.Errorf("halt --status of an invalid file: %q", out)
	}
	e.mustDo("halt", "--clear")
	if code, errs := haltHook(t, e, f.id); code != 0 {
		t.Errorf("hook after clearing the invalid file: exit %d\n%s", code, errs)
	}

	// 6. a halt signed by a key this machine does not trust is not written
	if _, errs, code := e.do("halt", "--key", "ffffffffffff"); code == 0 || errs == "" {
		t.Errorf("halt with a key that does not exist: exit %d", code)
	}
}

// hasHaltRecord reports whether the gateway log has a request that the halt refused.
func hasHaltRecord(g *gwProc, id string) bool {
	data, err := os.ReadFile(g.log)
	return err == nil && strings.Contains(string(data), `"deny_reason":"halted"`) && strings.Contains(string(data), `"halt":"`+id+`"`)
}

// doStdin is do with standard input.
func (e *env) doStdin(stdin string, args ...string) (string, string, int) {
	e.t.Helper()
	var out, errb bytes.Buffer
	c := e.cmd(args...)
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(stdin), &out, &errb
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatalf("agent-tag %v: %v", args, err)
	}
	return out.String(), errb.String(), code
}

// TestHaltStopsTaggedAgents: 'watch --enforce=stop' ends the tagged agents that run when a halt is in
// force, and records them with the reason halted; an untagged agent beside them is not touched.
func TestHaltStopsTaggedAgents(t *testing.T) {
	f := newEnforceFixture(t)
	a := startTree(t, f.owner, f.id, f.claude, f.child, false)
	fake := buildStub(t, "fake", "agent-tag")
	b := newStubs(t).start("untagged", detached(fake, f.claude))

	const grace = 2 * time.Second
	f.owner.startEnforceWatch("--enforce=stop", "--grace", grace.String())
	if r := f.owner.waitRecord("agent-start", a.pid); r.Verdict != "verified" {
		t.Fatalf("before the halt: %+v", r)
	}
	time.Sleep(2500 * time.Millisecond)
	if !a.alive() {
		t.Fatal("the agent was stopped without a halt")
	}
	f.owner.mustDo("halt", "--reason", "e2e: stop everything")

	rec := f.owner.waitEnforced(a.pid, 1)
	if rec.Action != "stop" || rec.Reason != "halted" || rec.TagID != f.id {
		t.Errorf("enforced record: %+v", rec)
	}
	waitFor(t, "the agent and its child to be gone", func() bool { return a.gone() })
	if !proc.Alive(b) {
		t.Errorf("the untagged agent (pid %d) was stopped by a halt", b)
	}
	f.owner.mustDo("halt", "--clear")
}

// TestHaltMachine: with --machine the order sits in the machine policy directory, binds an account that has
// no order of its own, and is verified with the keys the machine policy trusts. A key the policy does not
// trust cannot sign one.
func TestHaltMachine(t *testing.T) {
	policyDir := filepath.Join(t.TempDir(), "policy")
	bin := policyBinary(t, policyDir, true)
	e := newEnv(t, bin)
	kid := e.keygen()
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v":1}`)

	// The policy trusts no key yet: a halt signed by this one would not count, so it is not written.
	if _, errs, code := e.do("halt", "--machine"); code == 0 || !strings.Contains(errs, "does not trust") {
		t.Fatalf("halt --machine with an untrusted key: exit %d\n%s", code, errs)
	}
	pub, err := os.ReadFile(filepath.Join(e.home, "keys", kid[:12]+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(policyDir, "trusted", kid[:12]+".pub"), string(pub))

	out := e.mustDo("halt", "--machine", "--reason", "e2e: machine wide")
	if !strings.Contains(out, "(machine)") {
		t.Errorf("halt --machine:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(policyDir, "halt.jws")); err != nil {
		t.Fatalf("the order is not in the machine policy directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.home, "halt.jws")); err == nil {
		t.Error("a machine order was also written to the store")
	}
	if code, errs := haltHook(t, e, ""); code != 2 || !strings.Contains(errs, "e2e: machine wide") {
		t.Errorf("hook under a machine halt: exit %d\n%s", code, errs)
	}
	// An account with a store of its own (and no key) is bound by it too.
	other := newEnv(t, bin)
	if code, _ := haltHook(t, other, ""); code != 2 {
		t.Errorf("hook of another account under the machine halt: exit %d", code)
	}
	if out := other.mustDo("halt", "--status"); !strings.Contains(out, "(machine)") {
		t.Errorf("halt --status of another account:\n%s", out)
	}
	e.mustDo("halt", "--clear")
	if code, errs := haltHook(t, other, ""); code != 0 {
		t.Errorf("hook after the machine halt was cleared: exit %d\n%s", code, errs)
	}
}
