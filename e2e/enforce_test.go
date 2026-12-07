package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// enforceSlack is what the tests allow on top of the interval and the grace
// period of the acceptance criterion ("gone within interval plus grace"): a
// loaded CI runner needs a few seconds to start a process and read its table.
const enforceSlack = 8 * time.Second

// treeAgent is a stub agent with a child: it starts $E2E_CHILD, writes both
// process ids to $E2E_OUT, then runs until $E2E_STOP exists. With
// E2E_IGNORE_TERM=1 it ignores SIGTERM, as an agent that does not stop when
// asked.
func treeAgent() int {
	if os.Getenv("E2E_IGNORE_TERM") == "1" {
		signal.Ignore(syscall.SIGTERM)
	}
	out := os.Getenv("E2E_OUT")
	child := exec.Command(os.Getenv("E2E_CHILD"))
	child.Env = append(os.Environ(), helperEnv+"=1", "E2E_OUT="+out+".child")
	if err := child.Start(); err != nil {
		return 3
	}
	data, _ := json.Marshal(struct {
		PID   int `json:"pid"`
		Child int `json:"child"`
	}{os.Getpid(), child.Process.Pid})
	if os.WriteFile(out+".tmp", data, 0o644) != nil || os.Rename(out+".tmp", out) != nil {
		return 3
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) && !exists(os.Getenv("E2E_STOP")) {
		time.Sleep(20 * time.Millisecond)
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	return 0
}

// alertSink is the program --alert-exec runs in the tests: it appends what it
// reads on stdin to $E2E_ALERT.
func alertSink() int {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 3
	}
	f, err := os.OpenFile(os.Getenv("E2E_ALERT"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return 3
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return 3
	}
	return 0
}

// treeStub is a running stub agent with its child.
type treeStub struct {
	pid, child           int
	pidStart, childStart time.Time
	stop                 string
}

// gone reports whether neither process runs any more.
func (s *treeStub) gone() bool {
	return !proc.Running(s.pid, s.pidStart) && !proc.Running(s.child, s.childStart)
}

// alive reports whether both processes run.
func (s *treeStub) alive() bool {
	return proc.Running(s.pid, s.pidStart) && proc.Running(s.child, s.childStart)
}

// startTree launches a stub agent with a child through 'agent-tag run' of
// owner, under the tag id.
func startTree(t *testing.T, owner *env, id, agent, child string, ignoreTerm bool) *treeStub {
	t.Helper()
	dir := t.TempDir()
	out, stop := filepath.Join(dir, "tree.json"), filepath.Join(dir, "stop")
	c := owner.cmd("run", "--tag", id, "--", agent)
	c.Env = append(c.Env, helperEnv+"=tree", "E2E_OUT="+out, "E2E_STOP="+stop, "E2E_CHILD="+child)
	if ignoreTerm {
		c.Env = append(c.Env, "E2E_IGNORE_TERM=1")
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(stop, nil, 0o644)
		done := make(chan struct{})
		go func() { _ = c.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = c.Process.Kill()
		}
	})
	s := &treeStub{stop: stop}
	waitFor(t, "the stub agent with its child", func() bool {
		data, err := os.ReadFile(out)
		var got struct{ PID, Child int }
		if err != nil || json.Unmarshal(data, &got) != nil || got.PID == 0 || got.Child == 0 {
			return false
		}
		s.pid, s.child = got.PID, got.Child
		return true
	})
	var err error
	if s.pidStart, err = proc.StartTime(s.pid); err != nil {
		t.Fatal(err)
	}
	if s.childStart, err = proc.StartTime(s.child); err != nil {
		t.Fatal(err)
	}
	return s
}

// enforceRecords returns the enforced records of the launch log of e.
func (e *env) enforceRecords(pid int) []launchRecord {
	var out []launchRecord
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		return nil
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		var r launchRecord
		if json.Unmarshal(line, &r) == nil && r.Event == "enforced" && r.AgentPID == pid {
			out = append(out, r)
		}
	}
	return out
}

// waitEnforced waits for the n-th enforced record of an agent.
func (e *env) waitEnforced(pid, n int) launchRecord {
	e.t.Helper()
	var found launchRecord
	waitFor(e.t, "an enforced record of pid "+itoa(pid), func() bool {
		recs := e.enforceRecords(pid)
		if len(recs) < n {
			return false
		}
		found = recs[n-1]
		return true
	})
	return found
}

// enforceFixture is an owner who launched agents under a tag the analyst
// trusts, and what it takes to revoke the tag the way a revocation reaches
// a machine: the owner revokes and publishes, the analyst pulls.
type enforceFixture struct {
	owner, analyst *env
	id             string
	reg            string
	claude, child  string
}

func newEnforceFixture(t *testing.T) *enforceFixture {
	t.Helper()
	bin := buildBinary(t)
	f := &enforceFixture{owner: newEnv(t, bin), analyst: newEnv(t, bin)}
	kid := f.owner.keygen()
	f.id, _ = f.owner.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "run")
	f.reg = filepath.Join(t.TempDir(), "reg")
	f.owner.mustDo("publish", "--to", f.reg)
	f.analyst.mustDo("trust", filepath.Join(f.owner.home, "keys", kid[:12]+".pub"))
	f.analyst.mustDo("pull", f.reg)
	f.claude = fakeAgent(t, "claude")
	f.child = fakeAgent(t, "sleeper")
	return f
}

// revoke revokes the tag, publishes the list and lets the analyst pull it.
func (f *enforceFixture) revoke() {
	f.owner.mustDo("revoke", f.id, "--reason", "e2e: agent retired")
	f.owner.mustDo("publish", "--to", f.reg)
	f.analyst.mustDo("pull", f.reg)
}

func (e *env) startEnforceWatch(args ...string) *exec.Cmd {
	e.t.Helper()
	c := e.cmd(append([]string{"watch", "--interval", "1s"}, args...)...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		if c.ProcessState == nil {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
		if e.t.Failed() {
			e.t.Logf("watch output:\n%s", out.String())
		}
	})
	return c
}

// TestEnforceWatch is the acceptance test of 'watch --enforce' (roadmap v40).
// An agent with a child runs under a tag that is then revoked and pulled.
// Under report (the default of --enforce) watch records and alerts, once, and
// both processes keep running; under stop both are gone within the interval
// plus the grace period. An untagged agent next to them is not touched.
func TestEnforceWatch(t *testing.T) {
	f := newEnforceFixture(t)
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	alerter := fakeAgent(t, "alerter")
	f.analyst.extra = []string{helperEnv + "=alert", "E2E_ALERT=" + alerts}
	fake := buildStub(t, "fake", "agent-tag")

	a := startTree(t, f.owner, f.id, f.claude, f.child, false)
	untagged := newStubs(t)
	b := untagged.start("untagged", detached(fake, f.claude))

	const grace = 2 * time.Second
	w := f.analyst.startEnforceWatch("--enforce", "--grace", grace.String(), "--alert-exec", alerter)
	if r := f.analyst.waitRecord("agent-start", a.pid); r.Verdict != "verified" || r.TagID != f.id {
		t.Fatalf("before the revocation: %+v", r)
	}
	f.revoke()

	rec := f.analyst.waitEnforced(a.pid, 1)
	if rec.Action != "report" || rec.Outcome != "reported" || rec.Reason != "revoked" || rec.TagID != f.id {
		t.Errorf("report record: %+v", rec)
	}
	if !contains(rec.Pids, a.pid) || !contains(rec.Pids, a.child) {
		t.Errorf("the record names pids %v, want the agent %d and its child %d", rec.Pids, a.pid, a.child)
	}
	waitFor(t, "the alert", func() bool {
		data, _ := os.ReadFile(alerts)
		return strings.Contains(string(data), `"event":"enforced"`) && strings.Contains(string(data), `"outcome":"reported"`)
	})
	// Report mode ends nothing, and records once however long the agent runs.
	time.Sleep(3500 * time.Millisecond)
	if !a.alive() {
		t.Fatalf("report mode ended the agent (pid %d, child %d)", a.pid, a.child)
	}
	if n := len(f.analyst.enforceRecords(a.pid)); n != 1 {
		t.Errorf("%d enforced records after three more scans, want 1", n)
	}
	if n := len(f.analyst.enforceRecords(b)); n != 0 || !proc.Alive(b) {
		t.Errorf("the untagged agent was touched: %d records, alive %v", n, proc.Alive(b))
	}

	// Stop: the same agent, now with --enforce=stop.
	stopWatch(w)
	began := time.Now()
	w = f.analyst.startEnforceWatch("--enforce=stop", "--grace", grace.String(), "--alert-exec", alerter)
	waitFor(t, "the agent and its child to be gone", a.gone)
	if took := time.Since(began); took > time.Second+grace+enforceSlack {
		t.Errorf("the agent was gone after %s, want within the interval plus the grace period of %s (plus %s slack)", took, time.Second+grace, enforceSlack)
	}
	rec = f.analyst.waitEnforced(a.pid, 2)
	wantOutcome := "terminated"
	if runtime.GOOS == "windows" {
		wantOutcome = "killed" // there is no polite request to a process without a window
	}
	if rec.Action != "stop" || rec.Outcome != wantOutcome || rec.Reason != "revoked" {
		t.Errorf("stop record: %+v, want outcome %s", rec, wantOutcome)
	}
	f.analyst.waitRecord("agent-stop", a.pid)
	if !proc.Alive(b) {
		t.Errorf("the untagged agent (pid %d) was ended although the machine policy has no untagged: stop", b)
	}
	waitFor(t, "the alert of the stop", func() bool {
		data, _ := os.ReadFile(alerts)
		return strings.Contains(string(data), `"outcome":"`+wantOutcome+`"`)
	})
	stopWatch(w)
	untagged.stopAll()
}

// TestEnforceOnce runs 'agent-tag enforce' against an agent that ignores
// SIGTERM: without --stop it only reports (the dry run is the default), with
// --stop it waits out --grace and kills the agent and its child.
func TestEnforceOnce(t *testing.T) {
	f := newEnforceFixture(t)
	a := startTree(t, f.owner, f.id, f.claude, f.child, runtime.GOOS != "windows")
	if out := f.analyst.mustDo("enforce"); !strings.Contains(out, "none fails its tag") {
		t.Errorf("enforce before the revocation:\n%s", out)
	}
	f.revoke()

	out := f.analyst.mustDo("enforce")
	if !strings.Contains(out, "revoked, reported (report)") || !strings.Contains(out, "Nothing was stopped") {
		t.Errorf("enforce without --stop:\n%s", out)
	}
	if !a.alive() {
		t.Fatal("enforce without --stop ended the agent")
	}

	began := time.Now()
	out = f.analyst.mustDo("enforce", "--stop", "--grace", "1s", "--json")
	var recs []launchRecord
	if err := json.Unmarshal([]byte(out), &recs); err != nil || len(recs) != 1 {
		t.Fatalf("enforce --stop --json: %v\n%s", err, out)
	}
	if recs[0].Outcome != "killed" || recs[0].Action != "stop" || recs[0].AgentPID != a.pid {
		t.Errorf("record of the stop: %+v", recs[0])
	}
	if !a.gone() {
		t.Errorf("the agent (pid %d) or its child (pid %d) still runs after enforce --stop", a.pid, a.child)
	}
	if runtime.GOOS != "windows" && time.Since(began) < time.Second {
		t.Errorf("enforce --stop took %s: an agent that ignores SIGTERM must be given the grace period of 1s", time.Since(began))
	}
	if n := len(f.analyst.enforceRecords(a.pid)); n != 2 {
		t.Errorf("%d enforced records in the launch log, want the report and the stop", n)
	}
}

// TestEnforceMaxStops is the circuit breaker of 'enforce --stop': with two
// revoked agents and --max-stops 1 one pass ends one agent, says in an
// enforce-suspended record that the other waits (and exits 1), and the next
// pass ends the other.
func TestEnforceMaxStops(t *testing.T) {
	f := newEnforceFixture(t)
	a := startTree(t, f.owner, f.id, f.claude, f.child, false)
	b := startTree(t, f.owner, f.id, f.claude, f.child, false)
	f.revoke()

	pass := func() (enforced, suspended []launchRecord, code int) {
		out, errs, code := f.analyst.do("enforce", "--stop", "--max-stops", "1", "--grace", "1s", "--json")
		var recs []launchRecord
		if err := json.Unmarshal([]byte(out), &recs); err != nil {
			t.Fatalf("enforce --json: %v\nstdout: %s\nstderr: %s", err, out, errs)
		}
		for _, r := range recs {
			if r.Event == "enforce-suspended" {
				suspended = append(suspended, r)
			} else {
				enforced = append(enforced, r)
			}
		}
		return enforced, suspended, code
	}
	enforced, suspended, code := pass()
	if len(enforced) != 1 || len(suspended) != 1 || code != 1 {
		t.Fatalf("first pass: %d enforced records, %d enforce-suspended, exit %d; want 1, 1, 1", len(enforced), len(suspended), code)
	}
	if s := suspended[0]; s.Reason != "max-stops" || s.Outcome != "limited" || s.Action != "stop" || len(s.Pids) != 1 || !strings.Contains(s.Detail, "--max-stops is 1") {
		t.Errorf("enforce-suspended record: %+v", s)
	}
	first, second := a, b
	if enforced[0].AgentPID == b.pid {
		first, second = b, a
	}
	waitFor(t, "the first agent to be gone", first.gone)
	if !second.alive() {
		t.Errorf("the second agent (pid %d) was ended although --max-stops is 1", second.pid)
	}
	if suspended[0].Pids[0] != second.pid {
		t.Errorf("the record holds back pid %v, want %d", suspended[0].Pids, second.pid)
	}
	enforced, suspended, code = pass()
	if len(enforced) != 1 || enforced[0].AgentPID != second.pid || len(suspended) != 0 || code != 0 {
		t.Fatalf("second pass: %+v, %d enforce-suspended, exit %d", enforced, len(suspended), code)
	}
	waitFor(t, "the second agent to be gone", second.gone)
}

// TestEnforcePolicy shows what the machine policy adds: enforce: stop makes
// 'enforce' end agents without --stop, and untagged: stop puts untagged
// agents in scope. The scan reads a catalog of its own that knows only the
// stub, so that the real agents of the machine that runs the test are out of
// scope: with this policy they would be ended.
func TestEnforcePolicy(t *testing.T) {
	policyDir := filepath.Join(t.TempDir(), "policy")
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "enforce": "stop", "untagged": "stop"}`)
	cat := filepath.Join(t.TempDir(), "catalog.json")
	writeFile(t, cat, `{"v": 2, "agents": [{"kind": "e2e-stub", "name": "E2E stub", "process_names": ["e2estub", "e2estub.exe"]}]}`)
	bin := policyBinary(t, policyDir, true)
	e := newEnv(t, bin)
	stub := fakeAgent(t, "e2estub")
	fake := buildStub(t, "fake", "agent-tag")
	stubs := newStubs(t)
	pid := stubs.start("untagged", detached(fake, stub))
	start, err := proc.StartTime(pid)
	if err != nil {
		t.Fatal(err)
	}

	if _, errs, code := e.do("watch", "--interval", "1s", "--catalog", cat, "--alert-exec", filepath.Join(t.TempDir(), "missing")); code == 0 || !strings.Contains(errs, "--alert-exec") {
		t.Errorf("watch with an alert program that does not exist: exit %d, %s", code, errs)
	}
	out := e.mustDo("enforce", "--catalog", cat, "--json")
	var recs []launchRecord
	if err := json.Unmarshal([]byte(out), &recs); err != nil {
		t.Fatalf("enforce --json: %v\n%s", err, out)
	}
	if len(recs) != 1 || recs[0].AgentPID != pid || recs[0].Reason != "untagged" || recs[0].Action != "stop" {
		t.Fatalf("want one stop record of the untagged agent (pid %d): %+v", pid, recs)
	}
	waitFor(t, "the untagged agent to be gone", func() bool { return !proc.Running(pid, start) })
}

func contains(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
