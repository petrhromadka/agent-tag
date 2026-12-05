package e2e

import (
	"os"
	"strings"
	"testing"
)

// topScenario starts a genuine launch of a stub agent and an untagged one,
// and returns the tag id and the two process ids.
func topScenario(t *testing.T, e *env) (id string, genuine, untagged int) {
	t.Helper()
	e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ = e.issue("--kind", "claude-code", "--purpose", "top e2e", "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run")
	fake := buildStub(t, "fake", "agent-tag")
	s := newStubs(t)
	genuine = s.start("genuine", e.cmd("run", "--tag", id, "--", claude))
	untagged = s.start("untagged", detached(fake, claude))
	return id, genuine, untagged
}

// TestTopPlain runs 'agent-tag top' without a terminal, as in a pipe or in
// CI: it prints one plain table, with no escape sequences, and exits.
func TestTopPlain(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	id, genuine, untagged := topScenario(t, e)

	out := e.mustDo("top")
	if strings.Contains(out, "\x1b") {
		t.Errorf("the plain table has escape sequences:\n%q", out)
	}
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], " agents on ") || !strings.Contains(lines[0], " mine, ") {
		t.Errorf("the first line should count the agents: %q", lines[0])
	}
	find := func(pid int) string {
		for _, l := range lines {
			for _, f := range strings.Fields(l) {
				if f == itoa(pid) {
					return l
				}
			}
		}
		t.Fatalf("pid %d is not in the table:\n%s", pid, out)
		return ""
	}
	if l := find(genuine); !strings.Contains(l, "mine") || !strings.Contains(l, id[:13]) || !strings.Contains(l, "top e2e") {
		t.Errorf("the genuine launch should be mine, with its tag and purpose: %q", l)
	}
	if l := find(untagged); !strings.Contains(l, "untagged") {
		t.Errorf("the stray stub should be untagged: %q", l)
	}
	// --once is the same on a terminal; here it changes nothing.
	if again := e.mustDo("top", "--once"); !strings.Contains(again, " agents on ") {
		t.Errorf("--once prints the table too:\n%s", again)
	}
}

func TestTopUsageErrors(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	for _, args := range [][]string{
		{"top", "--interval", "100ms"},
		{"top", "--theme", "neon"},
		{"top", "--charset", "wide"},
		{"top", "extra"},
		{"top", "--gateway-log", "-"},
	} {
		if _, errs, code := e.do(args...); code != 2 || errs == "" {
			t.Errorf("agent-tag %v: exit %d, stderr %q; want exit 2 and a message", args, code, errs)
		}
	}
}

// TestTopReadsTheGatewayLog checks that --gateway-log is accepted and its
// problems are reported, not fatal.
func TestTopGatewayLogProblem(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	out, errs, code := e.do("top", "--once", "--gateway-log", "/nonexistent/gateway.jsonl")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if !strings.Contains(errs, "gateway log /nonexistent/gateway.jsonl") {
		t.Errorf("the unreadable gateway log should be a note: %q", errs)
	}
}
