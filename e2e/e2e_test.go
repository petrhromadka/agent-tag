// Package e2e drives the real agent-tag binary through the whole life of a tag:
// keygen, issue, verify, run (with the marker visible while the agent runs),
// revoke, and a refused run.
package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const helperEnv = "AGENT_TAG_E2E_HELPER"

// TestMain lets the test binary double as the "agent" that agent-tag launches:
// when helperEnv is set it records what the launcher gave it and exits.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) != "" {
		os.Exit(helperAgent())
	}
	os.Exit(m.Run())
}

type snapshot struct {
	Env    map[string]string `json:"env"`
	Marker string            `json:"marker"`
	Args   []string          `json:"args"`
}

// helperAgent writes a snapshot of its environment and marker file to
// $E2E_OUT, waits for $E2E_STOP to exist, then exits with $E2E_EXIT.
func helperAgent() int {
	snap := snapshot{Env: map[string]string{}, Args: os.Args[1:]}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "AGENT_TAG_") {
			snap.Env[k] = v
		}
	}
	if data, err := os.ReadFile(snap.Env["AGENT_TAG_MARKER"]); err == nil {
		snap.Marker = string(data)
	}
	data, _ := json.Marshal(snap)
	if out := os.Getenv("E2E_OUT"); out != "" {
		_ = os.WriteFile(out, data, 0o644)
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

func (e *env) cmd(args ...string) *exec.Cmd {
	c := exec.Command(e.bin, args...)
	c.Env = append(os.Environ(), "AGENT_TAG_HOME="+e.home, "AGENT_TAG_MARKER_DIR="+e.active)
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

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agent-tag")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	c := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "./cmd/agent-tag")
	c.Dir = ".."
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

var (
	keyIDRe = regexp.MustCompile(`key id:\s+([0-9a-f]{12})`)
	tagIDRe = regexp.MustCompile(`agt_[0-9a-f]{12}_[0-9a-f]{12}`)
)

func (e *env) keygenAndIssue(ttl string) (kid, id, token string) {
	e.t.Helper()
	m := keyIDRe.FindStringSubmatch(e.mustDo("keygen"))
	if m == nil {
		e.t.Fatal("keygen printed no key id")
	}
	kid = m[1]
	out, errs, code := e.do("issue", "--owner", "Petr Hromádka", "--agent", "release-bot", "--kind", "custom",
		"--purpose", "e2e test", "--ttl", ttl)
	if code != 0 {
		e.t.Fatalf("issue exited %d: %s", code, errs)
	}
	token = strings.TrimSpace(out)
	id = tagIDRe.FindString(errs)
	if id == "" || !strings.HasPrefix(id, "agt_"+kid+"_") {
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
		// 3. list reports it as running.
		var listed []struct {
			TagID string `json:"tag_id"`
			State string `json:"state"`
			PID   int    `json:"launcher_pid"`
		}
		if err := json.Unmarshal([]byte(e.mustDo("list", "--json")), &listed); err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].TagID != id || listed[0].State != "running" || listed[0].PID != c.Process.Pid {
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
	})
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
