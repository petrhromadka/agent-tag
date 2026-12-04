package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// watchRecords returns the records 'agent-tag watch' wrote to e's launch
// log, skipping a line that is still being written.
func (e *env) watchRecords() []launchRecord {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		return nil
	}
	var out []launchRecord
	for _, line := range bytes.Split(data, []byte("\n")) {
		var r launchRecord
		if json.Unmarshal(line, &r) == nil && strings.HasPrefix(r.Event, "agent-") {
			out = append(out, r)
		}
	}
	return out
}

// waitRecord waits for a watch record of an agent process and returns it.
func (e *env) waitRecord(event string, pid int) launchRecord {
	e.t.Helper()
	var found launchRecord
	waitFor(e.t, event+" of pid "+itoa(pid), func() bool {
		for _, r := range e.watchRecords() {
			if r.Event == event && r.AgentPID == pid {
				found = r
				return true
			}
		}
		return false
	})
	return found
}

func (e *env) countRecords(event string, pid int) int {
	n := 0
	for _, r := range e.watchRecords() {
		if r.Event == event && r.AgentPID == pid {
			n++
		}
	}
	return n
}

// startWatch runs 'agent-tag watch' until the test ends or it is killed.
func (e *env) startWatch() *exec.Cmd {
	e.t.Helper()
	c := e.cmd("watch", "--interval", "1s")
	var errb bytes.Buffer
	c.Stdout, c.Stderr = &errb, &errb
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		if c.ProcessState == nil {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
		if e.t.Failed() {
			e.t.Logf("watch output:\n%s", errb.String())
		}
	})
	return c
}

func stopWatch(c *exec.Cmd) {
	_ = c.Process.Kill()
	_ = c.Wait()
}

// TestWatch follows an analyst who runs 'agent-tag watch' on a machine where
// an owner launches an agent under a tag the analyst cannot resolve yet.
// Watch appends agent-start with that verdict to the launch log, agent-change
// once the analyst pulls the owner's registry, and agent-stop when the agent
// exits. A restarted watch does not record running agents again, and
// records the stop of agents that exited while it was not running. A second
// watch on the same launch log is refused.
func TestWatch(t *testing.T) {
	bin := buildBinary(t)
	owner, analyst := newEnv(t, bin), newEnv(t, bin)
	kid := owner.keygen()
	id, _ := owner.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "run")
	reg := filepath.Join(t.TempDir(), "reg")
	owner.mustDo("publish", "--to", reg)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	claude := fakeAgent(t, "claude")
	fake := buildStub(t, "fake", "agent-tag")

	w := analyst.startWatch()
	first := newStubs(t)
	a := first.start("owner", owner.cmd("run", "--tag", id, "--", claude))
	if r := analyst.waitRecord("agent-start", a); r.Verdict != "claim-invalid" || r.Reason != "unknown-tag" || r.TagID != id {
		t.Errorf("agent-start before the registry was pulled: %+v", r)
	}
	analyst.mustDo("pull", reg)
	if r := analyst.waitRecord("agent-change", a); r.Verdict != "verified" || r.TagID != id || r.Launch != "run" {
		t.Errorf("agent-change after the pull: %+v", r)
	}
	first.stopAll()
	if r := analyst.waitRecord("agent-stop", a); r.Verdict != "verified" || r.TagID != id {
		t.Errorf("agent-stop: %+v", r)
	}

	second := newStubs(t)
	b := second.start("untagged", detached(fake, claude))
	if r := analyst.waitRecord("agent-start", b); r.Verdict != "untagged" || r.TagID != "" {
		t.Errorf("agent-start of the untagged agent: %+v", r)
	}
	if _, errs, code := analyst.do("watch", "--interval", "1s"); code != 1 || !strings.Contains(errs, "another 'agent-tag watch' already writes this launch log") {
		t.Errorf("a second watch: exit %d, %s", code, errs)
	}

	// Restarted, watch records a new agent but not the one it recorded.
	stopWatch(w)
	w = analyst.startWatch()
	third := newStubs(t)
	c := third.start("another", detached(fake, claude))
	analyst.waitRecord("agent-start", c)
	if n := analyst.countRecords("agent-start", b); n != 1 {
		t.Errorf("%d agent-start records of pid %d after a restart, want 1", n, b)
	}

	// Agents that exit while watch is not running are recorded as stopped
	// when it runs again.
	stopWatch(w)
	second.stopAll()
	third.stopAll()
	w = analyst.startWatch()
	analyst.waitRecord("agent-stop", b)
	analyst.waitRecord("agent-stop", c)
	stopWatch(w)
	if n := analyst.countRecords("agent-stop", b) + analyst.countRecords("agent-stop", c); n != 2 {
		t.Errorf("%d agent-stop records of the two agents, want 2", n)
	}
}
