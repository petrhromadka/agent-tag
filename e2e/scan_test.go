package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// buildStub builds the fake launcher of testdata/fakelauncher as the
// variant name, into a file called file.
func buildStub(t *testing.T, name, file string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	out := filepath.Join(t.TempDir(), file)
	c := exec.Command("go", "build", "-buildvcs=false", "-ldflags=-X main.build="+name, "-o", out, "./e2e/testdata/fakelauncher")
	c.Dir = ".."
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("go build fakelauncher: %v\n%s", err, b)
	}
	return out
}

// stubs runs stub agents until the test ends.
type stubs struct {
	t      *testing.T
	dir    string
	stop   string
	cmds   []*exec.Cmd
	agents []int
}

func newStubs(t *testing.T) *stubs {
	dir := t.TempDir()
	s := &stubs{t: t, dir: dir, stop: filepath.Join(dir, "stop")}
	t.Cleanup(s.stopAll)
	return s
}

// start starts c, which runs a stub agent directly or through a launcher,
// and returns the agent's process id once it runs.
func (s *stubs) start(name string, c *exec.Cmd) int {
	s.t.Helper()
	out := filepath.Join(s.dir, name+".json")
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = append(c.Env, helperEnv+"=1", "E2E_OUT="+out, "E2E_STOP="+s.stop)
	if err := c.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.cmds = append(s.cmds, c)
	var got struct {
		PID int `json:"pid"`
	}
	waitFor(s.t, "the "+name+" agent", func() bool {
		data, err := os.ReadFile(out)
		return err == nil && json.Unmarshal(data, &got) == nil && got.PID > 0
	})
	s.agents = append(s.agents, got.PID)
	return got.PID
}

// stopAll stops every agent and waits until they are gone, also the
// detached ones, whose files the test's temporary directories hold.
func (s *stubs) stopAll() {
	_ = os.WriteFile(s.stop, nil, 0o644)
	for _, c := range s.cmds {
		_ = c.Wait()
	}
	s.cmds = nil
	deadline := time.Now().Add(20 * time.Second)
	for _, pid := range s.agents {
		for proc.Alive(pid) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	s.agents = nil
}

// detached returns a command that starts the agent args through the stub
// launcher, which exits at once: the agent then runs outside the test's
// process tree, as an agent started from a terminal that has closed. The
// tests may themselves run inside an agent, whose verdict the stub would
// otherwise inherit.
func detached(stub string, args ...string) *exec.Cmd {
	return exec.Command(stub, append([]string{"detach", "--"}, args...)...)
}

// detachedRaw is detached with the arguments joined by spaces and handed over as the command line
// as written, quotes included, the way cmd.exe starts a program on Windows. Elsewhere they are
// split at spaces.
func detachedRaw(stub, program, args string) *exec.Cmd {
	return exec.Command(stub, "detach-raw", "--", program, args)
}

// scanReport is the part of 'agent-tag scan --json' the tests check.
type scanReport struct {
	Counts struct {
		Agents       int `json:"agents"`
		Verified     int `json:"verified"`
		Mine         int `json:"mine"`
		ClaimInvalid int `json:"claim_invalid"`
		Untagged     int `json:"untagged"`
		UnsafeMode   int `json:"unsafe_mode"`
	} `json:"counts"`
	Processes []struct {
		PID      int    `json:"pid"`
		Role     string `json:"role"`
		Verdict  string `json:"verdict"`
		Reason   string `json:"reason"`
		Detail   string `json:"detail"`
		TagID    string `json:"tag_id"`
		Mine     bool   `json:"mine"`
		Launch   string `json:"launch"`
		SHA256   string `json:"sha256"`
		Findings []struct {
			Finding string `json:"finding"`
			Mode    string `json:"mode"`
			Allowed bool   `json:"allowed"`
		} `json:"findings"`
	} `json:"processes"`
}

func (e *env) scan(args ...string) scanReport {
	e.t.Helper()
	var rep scanReport
	out := e.mustDo(append([]string{"scan", "--json"}, args...)...)
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		e.t.Fatalf("scan --json: %v\n%s", err, out)
	}
	return rep
}

// TestScan is the acceptance test of the local tracker (roadmap v7). Four
// stub agents run on this machine, and 'agent-tag scan' tells them apart
// from the operating system's process table alone, without an EDR:
//
//  1. a genuine 'agent-tag run' of the binary the tag is bound to: verified,
//     and mine;
//  2. the lab's fake launcher, a program named agent-tag that verifies
//     nothing, claiming the same tag: claim-invalid, launcher-not-genuine;
//  3. the stolen tag launched through an older genuine build that does not
//     enforce bindings (the owner still vouches for it, here with
//     --launcher), running the wrong binary: claim-invalid,
//     binding-mismatch:exe;
//  4. a stub named claude that nothing launched: untagged.
func TestScan(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run",
		"--spiffe-id", spiffeID, "--entra-agent-id", entraID)
	fake := buildStub(t, "fake", "agent-tag")
	old := buildStub(t, "old", "agent-tag")
	evil := buildStub(t, "evil", "evil")

	s := newStubs(t)
	genuine := s.start("genuine", e.cmd("run", "--tag", id, "--", claude))
	forged := s.start("forged", exec.Command(fake, "run", "--tag", id, "--", claude))
	stolen := s.start("stolen", exec.Command(old, "run", "--tag", id, "--", evil))
	untagged := s.start("untagged", detached(fake, claude))

	rep := e.scan("--launcher", old)
	type verdict struct{ role, verdict, reason string }
	got := map[int]verdict{}
	for _, p := range rep.Processes {
		got[p.PID] = verdict{p.Role, p.Verdict, p.Reason}
		if p.PID == genuine && (!p.Mine || p.TagID != id || p.Launch != "run" || p.SHA256 != sha256File(t, claude)) {
			t.Errorf("the genuine launch: %+v, want mine, the tag, launch run and the agent's hash", p)
		}
		if p.PID == stolen && !strings.Contains(p.Detail, "sha256:"+sha256File(t, evil)) {
			t.Errorf("the stolen-tag launch does not name the wrong binary's hash: %s", p.Detail)
		}
	}
	want := map[int]verdict{
		genuine:  {"agent", "verified", ""},
		forged:   {"agent", "claim-invalid", "launcher-not-genuine"},
		stolen:   {"agent", "claim-invalid", "binding-mismatch:exe"},
		untagged: {"agent", "untagged", ""},
	}
	for pid, w := range want {
		if got[pid] != w {
			t.Errorf("pid %d: got %+v, want %+v", pid, got[pid], w)
		}
	}

	// Without --launcher the old build is just another unknown launcher.
	for _, p := range e.scan().Processes {
		if p.PID == stolen && (p.Verdict != "claim-invalid" || p.Reason != "launcher-not-genuine") {
			t.Errorf("without --launcher the stolen-tag launch is %s %s, want claim-invalid launcher-not-genuine", p.Verdict, p.Reason)
		}
	}

	// --jsonl - prints one agent-verdict record per agent, the launch log format that log shippers read
	// (the Wazuh rules key on it), with the same verdicts.
	records := map[int]verdict{}
	for _, line := range strings.Split(strings.TrimSpace(e.mustDo("scan", "--launcher", old, "--jsonl", "-")), "\n") {
		var r struct {
			V        int    `json:"v"`
			Event    string `json:"event"`
			Source   string `json:"source"`
			Verdict  string `json:"verdict"`
			Reason   string `json:"reason"`
			AgentPID int    `json:"agent_pid"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("scan --jsonl - printed %q: %v", line, err)
		}
		if r.V != 1 || r.Event != "agent-verdict" || r.Source != "scan" {
			t.Errorf("scan --jsonl - record %q: want v 1, event agent-verdict, source scan", line)
		}
		records[r.AgentPID] = verdict{"agent", r.Verdict, r.Reason}
	}
	for pid, w := range want {
		if records[pid] != w {
			t.Errorf("scan --jsonl - pid %d: got %+v, want %+v", pid, records[pid], w)
		}
	}

	// The text form lists each agent under its verdict.
	text := e.mustDo("scan", "--launcher", old)
	for _, w := range []string{"\nMine\n", "\nClaim invalid\n", "\nUntagged\n", "launcher-not-genuine:", "binding-mismatch:exe:", id} {
		if !strings.Contains(text, w) {
			t.Errorf("scan output lacks %q:\n%s", w, text)
		}
	}
	// The ids the tag links show for the verified agent only: the other
	// three claim the same tag, and their claims do not hold.
	for _, w := range []string{"    spiffe " + spiffeID + " [claimed]\n", "    entra  " + entraID + " [claimed]\n"} {
		if n := strings.Count(text, w); n != 1 {
			t.Errorf("scan output has %d lines %q, want 1:\n%s", n, w, text)
		}
	}
}

// A running agent with a permission bypass flag is a finding of the scan: for the untagged one that
// nothing signed for, and for the launch whose tag allows the mode, where the finding says so.
func TestScanUnsafeMode(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	const flag = "--dangerously-skip-permissions"
	claude := fakeAgent(t, "claude")
	allowed, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--exe-file", claude, "--mode", "bypass")
	fake := buildStub(t, "fake", "agent-tag")

	s := newStubs(t)
	good := s.start("allowed", e.cmd("run", "--tag", allowed, "--", claude, flag))
	bad := s.start("untagged", detached(fake, claude, flag))
	quiet := s.start("quiet", detached(fake, fakeAgent(t, "claude")))

	rep := e.scan()
	if rep.Counts.UnsafeMode < 2 {
		t.Errorf("counts.unsafe_mode is %d, want at least 2", rep.Counts.UnsafeMode)
	}
	for _, p := range rep.Processes {
		var got []string
		for _, f := range p.Findings {
			if f.Finding == "unsafe-mode" {
				got = append(got, f.Mode)
			}
		}
		switch p.PID {
		case good:
			if p.Verdict != "verified" || len(got) != 1 || got[0] != "bypass" || !p.Findings[0].Allowed {
				t.Errorf("the allowed bypass launch: verdict %s, findings %+v, want verified with an allowed bypass finding", p.Verdict, p.Findings)
			}
		case bad:
			if p.Verdict != "untagged" || len(got) != 1 || got[0] != "bypass" || p.Findings[0].Allowed {
				t.Errorf("the untagged bypass agent: verdict %s, findings %+v, want untagged with a bypass finding", p.Verdict, p.Findings)
			}
		case quiet:
			if len(p.Findings) != 0 {
				t.Errorf("the agent without a flag has findings: %+v", p.Findings)
			}
		}
	}
	if text := e.mustDo("scan"); !strings.Contains(text, "finding unsafe-mode") || !strings.Contains(text, flag) {
		t.Errorf("scan output lacks the unsafe-mode finding:\n%s", text)
	}
}
