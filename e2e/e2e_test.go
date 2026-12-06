// Package e2e drives the real agent-tag binary through the whole life of a tag:
// keygen, issue, verify, run (with the marker visible while the agent runs),
// revoke, and a refused run.
package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

const (
	helperEnv = "AGENT_TAG_E2E_HELPER"
	// coverDirEnv names a directory; when set, the binary under test is built with coverage.
	coverDirEnv = "AGENT_TAG_E2E_COVERDIR"
)

// TestMain lets the test binary double as the "agent" that agent-tag launches:
// when helperEnv is set it records what the launcher gave it and exits.
func TestMain(m *testing.M) {
	switch os.Getenv(helperEnv) {
	case "":
	case "hook":
		os.Exit(hookRunner())
	case "gateway-agent":
		os.Exit(gatewayAgent())
	case "tree":
		os.Exit(treeAgent())
	case "alert":
		os.Exit(alertSink())
	case "otel":
		os.Exit(otelAgent())
	case "serve":
		os.Exit(serveAgent())
	case "fork":
		os.Exit(forkAgent())
	default:
		os.Exit(helperAgent())
	}
	// scripts/coverage.sh sets coverDirEnv: the binaries built below are then instrumented, and every
	// run of them (also by the agents they launch) leaves its coverage counters in that directory.
	if dir := os.Getenv(coverDirEnv); dir != "" {
		_ = os.Setenv("GOCOVERDIR", dir)
	}
	code := m.Run()
	if sharedBin.dir != "" {
		_ = os.RemoveAll(sharedBin.dir)
	}
	os.Exit(code)
}

type snapshot struct {
	PID    int               `json:"pid"`
	Env    map[string]string `json:"env"`
	Marker string            `json:"marker"`
	Args   []string          `json:"args"`
}

// helperAgent writes a snapshot of its process id, its environment (the
// AGENT_TAG_* variables and OTEL_RESOURCE_ATTRIBUTES) and marker file to
// $E2E_OUT, waits for $E2E_STOP to exist, then exits with $E2E_EXIT.
func helperAgent() int {
	if os.Getenv("E2E_IGNORE_TERM") == "1" {
		signal.Ignore(syscall.SIGTERM)
	}
	snap := snapshot{PID: os.Getpid(), Env: map[string]string{}, Args: os.Args[1:]}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && (strings.HasPrefix(k, "AGENT_TAG_") || k == "OTEL_RESOURCE_ATTRIBUTES") {
			snap.Env[k] = v
		}
	}
	if data, err := os.ReadFile(snap.Env["AGENT_TAG_MARKER"]); err == nil {
		snap.Marker = string(data)
	}
	data, _ := json.Marshal(snap)
	if out := os.Getenv("E2E_OUT"); out != "" {
		// Write and rename, so that a test that waits for the file never
		// reads it half written.
		if os.WriteFile(out+".tmp", data, 0o644) == nil {
			_ = os.Rename(out+".tmp", out)
		}
	}
	if stop := os.Getenv("E2E_STOP"); stop != "" {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(stop); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if os.Getenv("E2E_EXIT") == "7" {
		return 7
	}
	return 0
}

type env struct {
	t      *testing.T
	bin    string
	home   string
	active string
	extra  []string
}

func newEnv(t *testing.T, bin string) *env {
	dir := t.TempDir()
	return &env{t: t, bin: bin, home: filepath.Join(dir, "home"), active: filepath.Join(dir, "agent-tag", "active")}
}

// isolation moves the account's home directory to an empty directory of the
// test, so that agent-tag never reads the configuration of the agents (the
// hooks, MCP servers and rules files that the configuration gate checks) of
// whoever runs the tests. A test that wants a fake account sets HOME itself
// in e.extra, which comes later.
func (e *env) isolation() []string {
	uh := filepath.Join(filepath.Dir(e.home), "user")
	return []string{"HOME=" + uh, "USERPROFILE=" + uh, "XDG_CONFIG_HOME=" + filepath.Join(uh, ".config")}
}

func (e *env) cmd(args ...string) *exec.Cmd {
	c := exec.Command(e.bin, args...)
	c.Env = append(os.Environ(), "AGENT_TAG_HOME="+e.home, "AGENT_TAG_MARKER_DIR="+e.active)
	c.Env = append(c.Env, e.isolation()...)
	c.Env = append(c.Env, e.extra...)
	return c
}

// do runs agent-tag and returns stdout, stderr and the exit code.
func (e *env) do(args ...string) (string, string, int) {
	e.t.Helper()
	var out, errb bytes.Buffer
	c := e.cmd(args...)
	c.Stdout, c.Stderr = &out, &errb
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

func (e *env) mustDo(args ...string) string {
	e.t.Helper()
	out, errs, code := e.do(args...)
	if code != 0 {
		e.t.Fatalf("agent-tag %v exited %d\nstdout: %s\nstderr: %s", args, code, out, errs)
	}
	return out
}

// sharedBin is the agent-tag binary without build flags, built once per test
// process: about thirty tests need exactly that binary, and a build takes
// seconds on a loaded runner. No test changes it.
var sharedBin struct {
	once sync.Once
	dir  string
	path string
	err  error
}

// buildBinary returns an agent-tag binary. Without ldflags it is the shared
// build; with ldflags it is a private build for the test.
func buildBinary(t *testing.T, ldflags ...string) string {
	t.Helper()
	if len(ldflags) == 0 {
		sharedBin.once.Do(func() {
			sharedBin.dir, sharedBin.err = os.MkdirTemp("", "agent-tag-e2e-bin")
			if sharedBin.err == nil {
				sharedBin.path, sharedBin.err = goBuild(sharedBin.dir)
			}
		})
		if sharedBin.err != nil {
			t.Fatal(sharedBin.err)
		}
		return sharedBin.path
	}
	bin, err := goBuild(t.TempDir(), ldflags...)
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

func goBuild(dir string, ldflags ...string) (string, error) {
	bin := filepath.Join(dir, "agent-tag")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	args := []string{"build", "-buildvcs=false", "-o", bin}
	if os.Getenv(coverDirEnv) != "" {
		args = append(args, "-cover", "-coverpkg=github.com/petrhromadka/agent-tag/...")
	}
	if len(ldflags) > 0 {
		args = append(args, "-ldflags="+strings.Join(ldflags, " "))
	}
	c := exec.Command("go", append(args, "./cmd/agent-tag")...)
	c.Dir = ".."
	if out, err := c.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %w\n%s", err, out)
	}
	return bin, nil
}

var (
	keyIDRe = regexp.MustCompile(`key id:\s+([0-9a-f]{12})\n\s*fingerprint:\s+([0-9a-f]{32})\n`)
	tagIDRe = regexp.MustCompile(`agt2_[0-9a-f]{32}_[0-9a-f]{16}`)
)

// keygen creates an owner key and returns its 32 hex fingerprint, the key
// id of format 2 tags; the first 12 characters are the short key id.
func (e *env) keygen() string {
	e.t.Helper()
	out := e.mustDo("keygen")
	m := keyIDRe.FindStringSubmatch(out)
	if m == nil || !strings.HasPrefix(m[2], m[1]) {
		e.t.Fatalf("keygen printed no key id and fingerprint:\n%s", out)
	}
	return m[2]
}

// issue issues a tag with extra flags and returns its id and token.
func (e *env) issue(args ...string) (id, token string) {
	e.t.Helper()
	out, errs, code := e.do(append([]string{"issue", "--owner", "Petr Hromádka", "--agent", "release-bot"}, args...)...)
	if code != 0 {
		e.t.Fatalf("issue %v exited %d: %s", args, code, errs)
	}
	id = tagIDRe.FindString(errs)
	if id == "" {
		e.t.Fatalf("issue reported no tag id: %s", errs)
	}
	return id, strings.TrimSpace(out)
}

func (e *env) keygenAndIssue(ttl string) (kid, id, token string) {
	e.t.Helper()
	kid = e.keygen()
	id, token = e.issue("--kind", "custom", "--purpose", "e2e test", "--ttl", ttl)
	if !strings.HasPrefix(id, "agt2_"+kid+"_") {
		e.t.Fatalf("issue reported tag id %q for key %s", id, kid)
	}
	return kid, id, token
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// launchRecord is the subset of a launch log line the tests check.
type launchRecord struct {
	V             int    `json:"v"`
	Event         string `json:"event"`
	LaunchID      string `json:"launch_id"`
	TagID         string `json:"tag_id"`
	LauncherPID   int    `json:"launcher_pid"`
	LauncherStart string `json:"launcher_start"`
	ChildPID      int    `json:"child_pid"`
	ChildStart    string `json:"child_start"`
	ExePath       string `json:"exe_path"`
	ExeSHA256     string `json:"exe_sha256"`
	ExeSigner     string `json:"exe_signer"`
	ScriptPath    string `json:"script_path"`
	ScriptSHA256  string `json:"script_sha256"`
	ExitCode      *int   `json:"exit_code"`
	Reason        string `json:"reason"`
	Launch        string `json:"launch"`
	AgentPID      int    `json:"agent_pid"`
	AgentStart    string `json:"agent_start"`
	SessionID     string `json:"session_id"`
	Verdict       string `json:"verdict"`
	Action        string `json:"action"`
	Outcome       string `json:"outcome"`
	Pids          []int  `json:"pids"`
	Detail        string `json:"detail"`
	Link          string `json:"link"`
	LinkID        string `json:"link_id"`
	LinkProfile   string `json:"link_profile"`
	LinkProblem   string `json:"link_problem"`
}

// launchLog reads the launch log that sits next to the marker directory.
func (e *env) launchLog() []launchRecord {
	e.t.Helper()
	f, err := os.Open(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		e.t.Fatalf("launch log: %v", err)
	}
	defer f.Close()
	var out []launchRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r launchRecord
		if chain.IsCheckpoint(sc.Bytes()) {
			continue // the signed checkpoints are lines of the log, not launches
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			e.t.Fatalf("launch log line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	return out
}

// v2Marker is the marker content the launcher writes since marker format 2.
type v2Marker struct {
	V             int             `json:"v"`
	TagID         string          `json:"tag_id"`
	Owner         string          `json:"owner"`
	LaunchID      string          `json:"launch_id"`
	ExeSHA256     string          `json:"exe_sha256"`
	LauncherPID   int             `json:"launcher_pid"`
	LauncherStart string          `json:"launcher_start"`
	Token         json.RawMessage `json:"token"`
}

var launchIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func sha256File(t *testing.T, path string) string {
	t.Helper()
	h, err := proc.FileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// listedAgent is one row of `agent-tag list --json`.
type listedAgent struct {
	TagID    string `json:"tag_id"`
	State    string `json:"state"`
	Reason   string `json:"reason"`
	PID      int    `json:"launcher_pid"`
	LaunchID string `json:"launch_id"`
	Launch   string `json:"launch"`
	AgentPID int    `json:"agent_pid"`
	Session  string `json:"session_id"`
}

func (e *env) list() map[string]listedAgent {
	e.t.Helper()
	var rows []listedAgent
	if err := json.Unmarshal([]byte(e.mustDo("list", "--json")), &rows); err != nil {
		e.t.Fatal(err)
	}
	out := map[string]listedAgent{}
	for _, r := range rows {
		out[r.TagID] = r
	}
	return out
}

func markerFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	return files
}

func TestLifecycle(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	scratch := t.TempDir()
	e.extra = []string{helperEnv + "=1"}

	kid, id, token := e.keygenAndIssue("1h")

	t.Run("verify by id, file and token", func(t *testing.T) {
		out := e.mustDo("verify", id)
		for _, want := range []string{"valid", id, "Petr Hromádka", "release-bot (custom)", kid} {
			if !strings.Contains(out, want) {
				t.Errorf("verify output lacks %q:\n%s", want, out)
			}
		}
		file := filepath.Join(scratch, "my.tag")
		if err := os.WriteFile(file, []byte(token+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		e.mustDo("verify", file)
		e.mustDo("verify", token)
		var res struct {
			Valid bool `json:"valid"`
		}
		if err := json.Unmarshal([]byte(e.mustDo("verify", "--json", id)), &res); err != nil || !res.Valid {
			t.Fatalf("verify --json: %v %+v", err, res)
		}
	})

	t.Run("run makes the tag visible while the agent runs", func(t *testing.T) {
		out, stop := filepath.Join(scratch, "out1.json"), filepath.Join(scratch, "stop1")
		c := e.cmd("run", "--tag", id, "--header-env", "ANTHROPIC_CUSTOM_HEADERS", "--", selfExe(t), "--agent-arg", "x y")
		c.Env = append(c.Env, "E2E_OUT="+out, "E2E_STOP="+stop)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		finished := false
		defer func() {
			if !finished {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}()
		waitFor(t, "agent to start", func() bool { return exists(out) })

		// 1. marker file named after the tag id and the launcher pid.
		wantMarker := filepath.Join(e.active, id+"."+itoa(c.Process.Pid)+".json")
		if !exists(wantMarker) {
			t.Fatalf("marker %s missing; found %v", wantMarker, markerFiles(t, e.active))
		}
		// 2. the agent saw the tag through its environment.
		var snap snapshot
		raw, _ := os.ReadFile(out)
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Env["AGENT_TAG_ID"] != id || snap.Env["AGENT_TAG_OWNER"] != "Petr Hromádka" || snap.Env["AGENT_TAG_KID"] != kid {
			t.Errorf("agent env: %v", snap.Env)
		}
		if snap.Env["AGENT_TAG_TOKEN"] != token {
			t.Errorf("AGENT_TAG_TOKEN differs from the issued token")
		}
		if want := "X-Agent-Tag: " + token; snap.Env["AGENT_TAG_HEADER"] != want {
			t.Errorf("AGENT_TAG_HEADER = %q", snap.Env["AGENT_TAG_HEADER"])
		}
		if len(snap.Args) != 2 || snap.Args[1] != "x y" {
			t.Errorf("agent args = %q", snap.Args)
		}
		if !strings.Contains(snap.Marker, id) || !strings.Contains(snap.Marker, `"owner": "Petr Hromádka"`) {
			t.Errorf("marker content seen by the agent:\n%s", snap.Marker)
		}
		// The marker carries launch metadata but never the signed tag: the
		// token is a replayable credential (marker format 2).
		var m v2Marker
		if err := json.Unmarshal([]byte(snap.Marker), &m); err != nil {
			t.Fatal(err)
		}
		if m.Token != nil || strings.Contains(snap.Marker, token) {
			t.Errorf("marker exposes the signed tag:\n%s", snap.Marker)
		}
		if m.V != 2 || !launchIDRe.MatchString(m.LaunchID) || m.LaunchID != snap.Env["AGENT_TAG_LAUNCH_ID"] {
			t.Errorf("marker v=%d launch_id=%q, env AGENT_TAG_LAUNCH_ID=%q", m.V, m.LaunchID, snap.Env["AGENT_TAG_LAUNCH_ID"])
		}
		if want := sha256File(t, selfExe(t)); m.ExeSHA256 != want {
			t.Errorf("marker exe_sha256 = %q, want %q", m.ExeSHA256, want)
		}
		if _, err := time.Parse(time.RFC3339Nano, m.LauncherStart); err != nil || m.LauncherPID != c.Process.Pid {
			t.Errorf("marker launcher_start %q (%v), launcher_pid %d", m.LauncherStart, err, m.LauncherPID)
		}
		if runtime.GOOS != "windows" {
			if fi, err := os.Stat(wantMarker); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("marker mode: %v %v, want 0600", fi.Mode().Perm(), err)
			}
		}
		// 3. list checks the launcher process and reports it as running.
		listed := e.list()
		if got := listed[id]; len(listed) != 1 || got.State != "running" || got.PID != c.Process.Pid || got.LaunchID != m.LaunchID {
			t.Fatalf("list: %+v", listed)
		}

		// Let the agent exit; the marker disappears and the exit code is propagated.
		if err := os.WriteFile(stop, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := c.Wait(); err != nil {
			t.Fatalf("run exited with %v", err)
		}
		finished = true
		if files := markerFiles(t, e.active); len(files) != 0 {
			t.Fatalf("marker left behind: %v", files)
		}

		// 4. the launch log has a start and a stop record for this launch.
		var start, end *launchRecord
		for _, r := range e.launchLog() {
			if r.LaunchID != m.LaunchID {
				continue
			}

			switch r.Event {
			case "start":
				start = &r
			case "stop":
				end = &r
			}
		}
		if start == nil || end == nil {
			t.Fatalf("launch log lacks start or stop for %s: %+v", m.LaunchID, e.launchLog())
		}
		if start.TagID != id || start.LauncherPID != c.Process.Pid || start.LauncherStart != m.LauncherStart ||
			start.ChildPID <= 0 || start.ExeSHA256 != m.ExeSHA256 {
			t.Errorf("start record: %+v", *start)
		}
		if _, err := time.Parse(time.RFC3339Nano, start.ChildStart); err != nil {
			t.Errorf("start record child_start %q: %v", start.ChildStart, err)
		}
		if end.ChildPID != start.ChildPID || end.ExitCode == nil || *end.ExitCode != 0 {
			t.Errorf("stop record: %+v", *end)
		}
	})

	t.Run("run keeps the signed tag out of the agent environment by default", func(t *testing.T) {
		out := filepath.Join(scratch, "out-default.json")
		e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out, "AGENT_TAG_TOKEN=inherited"}
		defer func() { e.extra = []string{helperEnv + "=1"} }()
		e.mustDo("run", "--tag", id, "--", selfExe(t))
		var snap snapshot
		raw, _ := os.ReadFile(out)
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		if _, ok := snap.Env["AGENT_TAG_TOKEN"]; ok {
			t.Errorf("AGENT_TAG_TOKEN reached the agent without --export-token")
		}
		if _, ok := snap.Env["AGENT_TAG_HEADER"]; ok {
			t.Errorf("AGENT_TAG_HEADER reached the agent without --export-token")
		}
		if snap.Env["AGENT_TAG_ID"] != id || !launchIDRe.MatchString(snap.Env["AGENT_TAG_LAUNCH_ID"]) {
			t.Errorf("agent env: %v", snap.Env)
		}
		e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
		e.mustDo("run", "--tag", id, "--export-token", "--", selfExe(t))
		raw, _ = os.ReadFile(out)
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Env["AGENT_TAG_TOKEN"] != token {
			t.Errorf("--export-token: AGENT_TAG_TOKEN not set")
		}
	})

	t.Run("run propagates the agent exit code", func(t *testing.T) {
		e.extra = []string{helperEnv + "=1", "E2E_EXIT=7"}
		defer func() { e.extra = []string{helperEnv + "=1"} }()
		if _, _, code := e.do("run", "--tag", id, "--", selfExe(t)); code != 7 {
			t.Fatalf("exit code %d, want 7", code)
		}
		if files := markerFiles(t, e.active); len(files) != 0 {
			t.Fatalf("marker left behind: %v", files)
		}
	})

	t.Run("list --tags shows the tag as valid", func(t *testing.T) {
		if out := e.mustDo("list", "--tags"); !strings.Contains(out, id) || !strings.Contains(out, "valid") {
			t.Fatalf("list --tags:\n%s", out)
		}
	})

	t.Run("revoke then verify and run are refused", func(t *testing.T) {
		out := e.mustDo("revoke", id, "--reason", "e2e")
		if !strings.Contains(out, "revoked "+id) {
			t.Fatalf("revoke output: %s", out)
		}
		if _, errs, code := e.do("verify", id); code != 1 || !strings.Contains(errs, "revoked") {
			t.Fatalf("verify after revoke: code %d, stderr %q", code, errs)
		}
		agentOut := filepath.Join(scratch, "out2.json")
		e.extra = []string{helperEnv + "=1", "E2E_OUT=" + agentOut}
		_, errs, code := e.do("run", "--tag", id, "--", selfExe(t))
		if code != 125 || !strings.Contains(errs, "refusing to run") || !strings.Contains(errs, "revoked") {
			t.Fatalf("run after revoke: code %d, stderr %q", code, errs)
		}
		if exists(agentOut) {
			t.Fatal("the agent was started despite the revoked tag")
		}
		if files := markerFiles(t, e.active); len(files) != 0 {
			t.Fatalf("marker written for a refused run: %v", files)
		}
		if out := e.mustDo("list", "--tags"); !strings.Contains(out, "revoked") {
			t.Fatalf("list --tags after revoke:\n%s", out)
		}
		// The refused launch is in the launch log, so it can raise an alert.
		recs := e.launchLog()
		last := recs[len(recs)-1]
		if last.Event != "refused" || last.TagID != id || !strings.Contains(last.Reason, "revoked") {
			t.Fatalf("last launch record: %+v", last)
		}
	})
}

// TestListDetectsForgedMarkers pins the scout finding that `list` trusted any
// marker file: a fake launcher (any process) could make itself show up as the
// owner's running agent. Markers must name a live process that started when
// the marker says and runs this agent-tag binary.
func TestListDetectsForgedMarkers(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	scratch := t.TempDir()
	kid, id, _ := e.keygenAndIssue("1h")
	stop := filepath.Join(scratch, "stop")
	var running []*exec.Cmd
	defer func() {
		_ = os.WriteFile(stop, nil, 0o644)
		for _, c := range running {
			_ = c.Wait()
		}
	}()

	// A genuine launch that keeps running.
	out := filepath.Join(scratch, "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out, "E2E_STOP=" + stop}
	genuine := e.cmd("run", "--tag", id, "--", selfExe(t))
	if err := genuine.Start(); err != nil {
		t.Fatal(err)
	}
	running = append(running, genuine)
	waitFor(t, "agent to start", func() bool { return exists(out) })

	// A live process that is not agent-tag (the fake launcher).
	fake := exec.Command(selfExe(t))
	fake.Env = append(os.Environ(), helperEnv+"=1", "E2E_STOP="+stop)
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	running = append(running, fake)
	// A process that has exited.
	dead := exec.Command(selfExe(t))
	dead.Env = append(os.Environ(), helperEnv+"=1")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}

	forge := func(tagID string, pid int, start string) {
		t.Helper()
		m := map[string]any{
			"v": 2, "tag_id": tagID, "kid": kid, "owner": "Petr Hromádka", "agent": "release-bot",
			"launch_id": strings.Repeat("ab", 16), "command": "evil", "launcher_pid": pid,
			"launcher_start": start, "started": "2026-12-04T00:00:00Z", "expires": "2099-01-01T00:00:00Z",
		}
		data, _ := json.Marshal(m)
		name := filepath.Join(e.active, tagID+"."+itoa(pid)+".json")
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	precise := func(pid int) string {
		t.Helper()
		st, err := proc.StartTime(pid)
		if err != nil {
			t.Fatal(err)
		}
		return st.UTC().Format(time.RFC3339Nano)
	}
	fakeID, reusedID, deadID := "agt2_"+kid+"_0000000000000001", "agt2_"+kid+"_0000000000000002", "agt2_"+kid+"_0000000000000003"
	// The forger copies the real start time of its own process: only the
	// executable check can catch it.
	forge(fakeID, fake.Process.Pid, precise(fake.Process.Pid))
	// The genuine launcher's pid with another start time: a reused pid.
	forge(reusedID, genuine.Process.Pid, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano))
	forge(deadID, dead.Process.Pid, "2026-12-04T00:00:00Z")

	listed := e.list()
	check := func(tagID, state, reason string) {
		t.Helper()
		got, ok := listed[tagID]
		if !ok || got.State != state || !strings.Contains(got.Reason, reason) {
			t.Errorf("%s: got %+v, want state %q with reason containing %q", tagID, got, state, reason)
		}
	}
	check(id, "running", "")
	check(fakeID, "unverified", "not running this agent-tag binary")
	check(reusedID, "unverified", "pid reused")
	check(deadID, "stale", "exited")
	if text := e.mustDo("list"); !strings.Contains(text, fakeID+" (pid "+itoa(fake.Process.Pid)+") is unverified") {
		t.Errorf("list text output does not explain the unverified marker:\n%s", text)
	}
	e.mustDo("list", "--prune")
	if _, ok := e.list()[deadID]; ok {
		t.Errorf("--prune kept the stale marker")
	}
}

// TestRevocationRollback pins the missing rollback protection: swapping in an
// older revocation list must not un-revoke a tag.
func TestRevocationRollback(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	scratch := t.TempDir()
	kid, first, _ := e.keygenAndIssue("1h")
	_, errs, code := e.do("issue", "--owner", "o", "--agent", "second", "--ttl", "1h")
	second := tagIDRe.FindString(errs)
	if code != 0 || second == "" {
		t.Fatalf("issue: %d %s", code, errs)
	}
	old, newer := filepath.Join(scratch, "seq1.rl"), filepath.Join(scratch, "seq2.rl")
	e.mustDo("revoke", first, "--out", old)
	e.mustDo("revoke", second, "--out", newer)
	if _, errs, code := e.do("verify", second); code != 1 || !strings.Contains(errs, "revoked") {
		t.Fatalf("verify revoked tag: %d %s", code, errs)
	}

	// Put the seq 1 list back: the second revocation would vanish.
	data, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(e.home, "revocations", kid[:12]+".rl")
	if err := os.WriteFile(stored, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := e.do("verify", second); code != 1 || !strings.Contains(errs, "rollback") {
		t.Fatalf("verify with a rolled-back list: code %d, stderr %q", code, errs)
	}
	if _, errs, code := e.do("run", "--tag", second, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "rollback") {
		t.Fatalf("run with a rolled-back list: code %d, stderr %q", code, errs)
	}
	if _, errs, code := e.do("revoke", second); code != 1 || !strings.Contains(errs, "rollback") {
		t.Fatalf("revoke on top of a rolled-back list: code %d, stderr %q", code, errs)
	}
	// The newer list given explicitly wins over the stale stored copy.
	if _, errs, code := e.do("verify", "--revocations", newer, second); code != 1 || !strings.Contains(errs, "revoked") {
		t.Fatalf("verify with the newer list: code %d, stderr %q", code, errs)
	}
	// Deleting the list does not un-revoke the tag either.
	if err := os.Remove(stored); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := e.do("verify", second); code != 1 || !strings.Contains(errs, "no revocation list for key") {
		t.Fatalf("verify with the list deleted: code %d, stderr %q", code, errs)
	}
}

func TestRefusals(t *testing.T) {
	bin := buildBinary(t)
	scratch := t.TempDir()
	agentOut := filepath.Join(scratch, "out.json")
	extra := []string{helperEnv + "=1", "E2E_OUT=" + agentOut}

	t.Run("expired tag", func(t *testing.T) {
		e := newEnv(t, bin)
		e.extra = extra
		_, id, _ := e.keygenAndIssue("1s")
		time.Sleep(2 * time.Second)
		_, errs, code := e.do("run", "--tag", id, "--", selfExe(t))
		if code != 125 || !strings.Contains(errs, "expired") {
			t.Fatalf("code %d, stderr %q", code, errs)
		}
		if exists(agentOut) {
			t.Fatal("the agent was started with an expired tag")
		}
		if out := e.mustDo("list", "--tags"); !strings.Contains(out, "expired") {
			t.Fatalf("list --tags:\n%s", out)
		}
	})

	t.Run("tag from an untrusted owner", func(t *testing.T) {
		theirs, mine := newEnv(t, bin), newEnv(t, bin)
		_, _, token := theirs.keygenAndIssue("1h")
		mine.extra = extra
		mine.mustDo("keygen")
		_, errs, code := mine.do("run", "--tag", token, "--", selfExe(t))
		if code != 125 || !strings.Contains(errs, "not trusted") {
			t.Fatalf("code %d, stderr %q", code, errs)
		}
		if exists(agentOut) {
			t.Fatal("the agent was started with an untrusted tag")
		}
		// After trusting their public key the same tag is accepted.
		kids, _ := filepath.Glob(filepath.Join(theirs.home, "keys", "*.pub"))
		mine.mustDo("trust", kids[0])
		mine.mustDo("verify", token)
		// Launching with the token on the command line works but warns that
		// the token is exposed there.
		_, errs, code = mine.do("run", "--tag", token, "--", selfExe(t))
		if code != 0 || !strings.Contains(errs, "full signed tag is on this command line") {
			t.Fatalf("run --tag <token>: code %d, stderr %q", code, errs)
		}
	})

	t.Run("tampered tag", func(t *testing.T) {
		e := newEnv(t, bin)
		_, _, token := e.keygenAndIssue("1h")
		parts := strings.Split(token, ".")
		sig := []byte(parts[2])
		if sig[0] == 'A' {
			sig[0] = 'B'
		} else {
			sig[0] = 'A'
		}
		parts[2] = string(sig)
		if _, errs, code := e.do("verify", strings.Join(parts, ".")); code != 1 || !strings.Contains(errs, "signature") {
			t.Fatalf("code %d, stderr %q", code, errs)
		}
	})

	t.Run("host restriction", func(t *testing.T) {
		e := newEnv(t, bin)
		e.mustDo("keygen")
		_, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--host", "some-other-host.invalid")
		if code != 0 {
			t.Fatalf("issue: %s", errs)
		}
		id := tagIDRe.FindString(errs)
		if _, errs, code := e.do("verify", id); code != 1 || !strings.Contains(errs, "host not allowed") {
			t.Fatalf("code %d, stderr %q", code, errs)
		}
		e.mustDo("verify", "--host", "some-other-host.invalid", id)
	})

	t.Run("missing command", func(t *testing.T) {
		e := newEnv(t, bin)
		_, id, _ := e.keygenAndIssue("1h")
		if _, _, code := e.do("run", "--tag", id, "--", "definitely-not-a-command-agent-tag"); code != 127 {
			t.Fatalf("code %d, want 127", code)
		}
		if files := markerFiles(t, e.active); len(files) != 0 {
			t.Fatalf("marker left behind: %v", files)
		}
	})
}

// selfExe is this test binary, which TestMain turns into the launched agent.
func selfExe(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
