package e2e

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// The long-lived servers of docs/runners.md: a local model runner that listens
// on a socket, and a daemon that outlives the process that started it.

// serveAgent is the test binary as a server (helperEnv "serve"): it listens on
// $E2E_LISTEN (default 127.0.0.1:0), writes its process id and port to
// $E2E_OUT, and runs until $E2E_STOP exists.
func serveAgent() int {
	addr := os.Getenv("E2E_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return 3
	}
	defer l.Close()
	data, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "port": l.Addr().(*net.TCPAddr).Port})
	if out := os.Getenv("E2E_OUT"); out != "" {
		if os.WriteFile(out+".tmp", data, 0o644) != nil || os.Rename(out+".tmp", out) != nil {
			return 3
		}
	}
	waitForFile(os.Getenv("E2E_STOP"), 60*time.Second)
	return 0
}

// forkAgent is the test binary as an agent that leaves a daemon behind
// (helperEnv "fork"): it starts a server of its own binary that inherits its
// environment, the launch marker included, and exits at once. The daemon is
// then reparented to the service manager: what a double fork does.
func forkAgent() int {
	self, err := os.Executable()
	if err != nil {
		return 3
	}
	if exe := os.Getenv("E2E_DAEMON_EXE"); exe != "" {
		self = exe
	}
	c := exec.Command(self, strings.Fields(os.Getenv("E2E_DAEMON_ARGS"))...)
	c.Env = append(os.Environ(), helperEnv+"=serve", "E2E_OUT="+os.Getenv("E2E_DAEMON_OUT"))
	detachChild(c)
	if err := c.Start(); err != nil {
		return 3
	}
	_ = c.Process.Release()
	waitForFile(os.Getenv("E2E_DAEMON_OUT"), 20*time.Second)
	return 0
}

func waitForFile(path string, d time.Duration) {
	if path == "" {
		return
	}
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
}

// server is a running serveAgent: its process id and port.
type server struct {
	PID  int `json:"pid"`
	Port int `json:"port"`
}

// serverEnv returns the environment that makes the test binary a server.
func serverEnv(out, stop, addr string) []string {
	return []string{helperEnv + "=serve", "E2E_OUT=" + out, "E2E_STOP=" + stop, "E2E_LISTEN=" + addr}
}

// startServer starts c with the environment of a server that listens on addr
// and returns it once it runs, and stops it when the test ends.
func startServer(t *testing.T, c *exec.Cmd, name, addr string) server {
	t.Helper()
	dir := t.TempDir()
	out, stop := filepath.Join(dir, name+".json"), filepath.Join(dir, "stop")
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = append(c.Env, serverEnv(out, stop, addr)...)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	var srv server
	t.Cleanup(func() {
		_ = os.WriteFile(stop, nil, 0o644)
		_ = c.Wait()
		for deadline := time.Now().Add(20 * time.Second); srv.PID > 0 && proc.Alive(srv.PID) && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
		}
	})
	waitFor(t, "the "+name+" server", func() bool {
		data, err := os.ReadFile(out)
		return err == nil && json.Unmarshal(data, &srv) == nil && srv.PID > 0
	})
	return srv
}

// listenReport is the part of 'agent-tag scan --json' these tests check.
type listenReport struct {
	Counts struct {
		ExposedListener int `json:"exposed_listener"`
		RunnerUntagged  int `json:"runner_untagged"`
		DetachedAgent   int `json:"detached_agent"`
	} `json:"counts"`
	Processes []listenRow `json:"processes"`
}

type listenRow struct {
	PID      int    `json:"pid"`
	Role     string `json:"role"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail"`
	TagID    string `json:"tag_id"`
	LaunchID string `json:"launch_id"`
	Listens  []struct {
		Addr    string `json:"addr"`
		Port    int    `json:"port"`
		Exposed bool   `json:"exposed"`
	} `json:"listens"`
	Findings []struct {
		Finding string `json:"finding"`
		Allowed bool   `json:"allowed"`
		Detail  string `json:"detail"`
		Listens []struct {
			Addr string `json:"addr"`
			Port int    `json:"port"`
		} `json:"listens"`
	} `json:"findings"`
	Detached *struct {
		LaunchID string `json:"launch_id"`
		TagID    string `json:"tag_id"`
		Owner    string `json:"owner"`
		Launch   string `json:"launch"`
	} `json:"detached"`
}

func (r listenRow) has(finding string) bool {
	for _, f := range r.Findings {
		if f.Finding == finding {
			return true
		}
	}
	return false
}

func (e *env) scanListen(args ...string) (listenReport, string) {
	e.t.Helper()
	out := e.mustDo(append([]string{"scan", "--json"}, args...)...)
	var rep listenReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		e.t.Fatalf("scan --json: %v\n%s", err, out)
	}
	return rep, out
}

func (r listenReport) row(pid int) (listenRow, bool) {
	for _, p := range r.Processes {
		if p.PID == pid {
			return p, true
		}
	}
	return listenRow{}, false
}

// TestScanListenerExposed is the acceptance test of the exposed-listener
// finding: a test binary renamed like Ollama listens on 0.0.0.0 and the scan
// reports it with the bound address; the same binary on 127.0.0.1 is not
// exposed. Both are local model runners that nothing launched, so both are
// runner-untagged.
func TestScanListenerExposed(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	fake := buildStub(t, "fake", "agent-tag")

	exposed := startServer(t, detached(fake, fakeAgent(t, "ollama")), "exposed", "0.0.0.0:0")
	local := startServer(t, detached(fake, fakeAgent(t, "llama-server")), "local", "127.0.0.1:0")

	rep, raw := e.scanListen()
	row, ok := rep.row(exposed.PID)
	if !ok || row.Role != "agent" || row.Verdict != "untagged" {
		t.Fatalf("the exposed runner: %+v (found %v), want an untagged agent row\n%s", row, ok, raw)
	}
	if !row.has("exposed-listener") || !row.has("runner-untagged") {
		t.Errorf("the exposed runner has findings %+v, want exposed-listener and runner-untagged", row.Findings)
	}
	bound := false
	for _, f := range row.Findings {
		if f.Finding != "exposed-listener" {
			continue
		}
		for _, l := range f.Listens {
			bound = bound || ((l.Addr == "0.0.0.0" || l.Addr == "::") && l.Port == exposed.Port)
		}
		if f.Allowed || !strings.Contains(f.Detail, strconv.Itoa(exposed.Port)) {
			t.Errorf("the exposed-listener finding is %+v, want not allowed and naming the port %d", f, exposed.Port)
		}
	}
	if !bound {
		t.Errorf("the exposed-listener finding does not list the bound address 0.0.0.0:%d: %+v", exposed.Port, row.Findings)
	}
	if rep.Counts.ExposedListener < 1 || rep.Counts.RunnerUntagged < 2 {
		t.Errorf("counts: %+v, want at least 1 exposed listener and 2 untagged runners", rep.Counts)
	}

	lrow, ok := rep.row(local.PID)
	if !ok {
		t.Fatalf("the loopback runner is not in the scan:\n%s", raw)
	}
	if lrow.has("exposed-listener") {
		t.Errorf("the runner on 127.0.0.1 has an exposed-listener finding: %+v", lrow.Findings)
	}
	if !lrow.has("runner-untagged") {
		t.Errorf("the runner on 127.0.0.1 has findings %+v, want runner-untagged", lrow.Findings)
	}
	if len(lrow.Listens) == 0 || lrow.Listens[0].Exposed || lrow.Listens[0].Port != local.Port {
		t.Errorf("the runner on 127.0.0.1 lists %+v, want its loopback port %d, not exposed", lrow.Listens, local.Port)
	}

	text := e.mustDo("scan")
	for _, w := range []string{"finding exposed-listener", "finding runner-untagged", "listens"} {
		if !strings.Contains(text, w) {
			t.Errorf("scan output lacks %q:\n%s", w, text)
		}
	}
}

// The listen binding of a tag says how a runner may listen: a tag with
// listen: loopback makes a runner on 0.0.0.0 a claim that does not hold, a
// tag with listen: any makes the exposed listener an allowed one, and a
// runner on loopback holds under either.
func TestScanListenerBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	ollama := fakeAgent(t, "ollama")
	strict, _ := e.issue("--kind", "ollama", "--ttl", "1h", "--listen", "loopback")
	open, _ := e.issue("--kind", "ollama", "--ttl", "1h", "--listen", "any")
	if out := e.mustDo("verify", strict); !strings.Contains(out, "listen") || !strings.Contains(out, "loopback") {
		t.Errorf("verify does not print the listen binding:\n%s", out)
	}

	wide := startServer(t, e.cmd("run", "--tag", strict, "--", ollama), "strict-wide", "0.0.0.0:0")
	narrow := startServer(t, e.cmd("run", "--tag", strict, "--", fakeAgent(t, "ollama")), "strict-narrow", "127.0.0.1:0")
	allowed := startServer(t, e.cmd("run", "--tag", open, "--", fakeAgent(t, "ollama")), "open-wide", "0.0.0.0:0")

	rep, raw := e.scanListen()
	if r, ok := rep.row(wide.PID); !ok || r.Verdict != "claim-invalid" || r.Reason != "binding-mismatch:listen" || !r.has("exposed-listener") {
		t.Errorf("a runner on 0.0.0.0 under listen: loopback: %+v (found %v), want claim-invalid binding-mismatch:listen with the finding\n%s", r, ok, raw)
	}
	if r, ok := rep.row(narrow.PID); !ok || r.Verdict != "verified" || r.has("exposed-listener") || r.has("runner-untagged") {
		t.Errorf("a runner on 127.0.0.1 under listen: loopback: %+v (found %v), want verified without findings", r, ok)
	}
	r, ok := rep.row(allowed.PID)
	if !ok || r.Verdict != "verified" || !r.has("exposed-listener") {
		t.Fatalf("a runner on 0.0.0.0 under listen: any: %+v (found %v), want verified with the finding", r, ok)
	}
	for _, f := range r.Findings {
		if f.Finding == "exposed-listener" && !f.Allowed {
			t.Errorf("the finding under listen: any is not allowed: %+v", f)
		}
	}
	if r.has("runner-untagged") {
		t.Errorf("a tagged runner is reported untagged: %+v", r.Findings)
	}
}

// scanLaunchEnv is the variable the launcher puts the launch id in.
const scanLaunchEnv = "AGENT_TAG_LAUNCH_ID"

// TestScanDetachedDaemon: an agent started by 'agent-tag run' leaves a daemon
// behind and exits; the daemon is reparented to the service manager (on
// Windows its parent is simply gone), so its parent chain no longer reaches
// the launch. The scan still attributes it to its launch by the marker in its
// environment and its start time, and says that the launcher is gone, so the
// verdict stays untagged. The daemon is a program the catalog does not know,
// or one it does.
func TestScanDetachedDaemon(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user")
	dir := t.TempDir()

	// A process that carries a launch id no launch log record has is not joined
	// to anything: the marker alone proves nothing.
	bogus := exec.Command(fakeAgent(t, "bogus"))
	bogus.Env = append(os.Environ(), scanLaunchEnv+"=00000000-no-such-launch")
	stranger := startServer(t, bogus, "stranger", "127.0.0.1:0")

	for _, tc := range []struct{ name, daemon string }{
		{"unknown", "stubd"},
		{"catalogued", "claude"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			daemonOut := filepath.Join(dir, tc.name+"-daemon.json")
			stop := filepath.Join(dir, tc.name+"-stop")
			// The programs are made first: the cleanups run last to first, and the daemon must
			// have exited (a Windows image in use cannot be deleted) before their directory goes.
			agent, daemonExe := fakeAgent(t, "claude"), fakeAgent(t, tc.daemon)
			var daemon server
			t.Cleanup(func() {
				_ = os.WriteFile(stop, nil, 0o644)
				for deadline := time.Now().Add(20 * time.Second); daemon.PID > 0 && proc.Alive(daemon.PID) && time.Now().Before(deadline); {
					time.Sleep(20 * time.Millisecond)
				}
			})
			c := e.cmd("run", "--tag", id, "--", agent)
			c.Env = append(c.Env, helperEnv+"=fork", "E2E_DAEMON_OUT="+daemonOut, "E2E_STOP="+stop, "E2E_DAEMON_EXE="+daemonExe)
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("agent-tag run: %v\n%s", err, out)
			}
			waitFor(t, "the daemon", func() bool {
				data, err := os.ReadFile(daemonOut)
				return err == nil && json.Unmarshal(data, &daemon) == nil && daemon.PID > 0
			})
			var start launchRecord
			for _, r := range e.launchLog() {
				if r.Event == "start" && r.TagID == id && r.LauncherPID > 0 && r.ChildPID != daemon.PID {
					start = r // the newest one is this run's
				}
			}
			if start.LaunchID == "" {
				t.Fatalf("the launch log has no start record of %s", id)
			}
			waitFor(t, "the launcher to exit", func() bool { return !proc.Alive(start.LauncherPID) })

			rep, raw := e.scanListen()
			row, ok := rep.row(daemon.PID)
			if !ok {
				t.Fatalf("the daemon (pid %d) is not in the scan:\n%s", daemon.PID, raw)
			}
			if row.Role != "agent" || row.Verdict != "untagged" {
				t.Errorf("the daemon is %s %s, want an untagged agent row: the launcher is gone, so nothing verifies it", row.Role, row.Verdict)
			}
			if row.Detached == nil || row.Detached.LaunchID != start.LaunchID || row.Detached.TagID != id || row.Detached.Launch != "run" {
				t.Errorf("the daemon's detached facts are %+v, want launch %s of tag %s by run", row.Detached, start.LaunchID, id)
			}
			if row.LaunchID != start.LaunchID {
				t.Errorf("the daemon's launch_id is %q, want %q", row.LaunchID, start.LaunchID)
			}
			if !strings.Contains(row.Detail, "launcher has exited") {
				t.Errorf("the daemon's detail does not say that the launcher exited: %q", row.Detail)
			}
			if row.has("detached-agent") {
				t.Errorf("a daemon joined to its launch has a detached-agent finding: %+v", row.Findings)
			}
			if r, ok := rep.row(stranger.PID); ok && r.Detached != nil {
				t.Errorf("a process with an unknown launch id was joined to a launch: %+v", r.Detached)
			}
			if text := e.mustDo("scan"); !strings.Contains(text, "detached from launch "+start.LaunchID) {
				t.Errorf("scan output does not name the launch %s:\n%s", start.LaunchID, text)
			}
		})
	}
}

// A documented daemon of a catalogued agent (codex app-server) that runs
// below the service manager and has no launch behind it is the detached-agent
// finding. The same program without the daemon's arguments is not.
func TestScanDetachedAgentFinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	fake := buildStub(t, "fake", "agent-tag")
	codex := fakeAgent(t, "codex")

	daemon := startServer(t, detached(fake, codex, "app-server"), "app-server", "127.0.0.1:0")
	plain := startServer(t, detached(fake, fakeAgent(t, "codex")), "plain", "127.0.0.1:0")

	rep, raw := e.scanListen()
	row, ok := rep.row(daemon.PID)
	if !ok || !row.has("detached-agent") {
		t.Fatalf("codex app-server below the service manager: %+v (found %v), want the detached-agent finding\n%s", row.Findings, ok, raw)
	}
	if r, ok := rep.row(plain.PID); !ok || r.has("detached-agent") {
		t.Errorf("codex without app-server: %+v (found %v), want no detached-agent finding", r.Findings, ok)
	}
	if rep.Counts.DetachedAgent != 1 {
		t.Errorf("counts.detached_agent is %d, want 1", rep.Counts.DetachedAgent)
	}
	if text := e.mustDo("scan"); !strings.Contains(text, "finding detached-agent") {
		t.Errorf("scan output lacks the detached-agent finding:\n%s", text)
	}
}
