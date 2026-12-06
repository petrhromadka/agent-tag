package e2e

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// The pre-launch configuration gate (v56, docs/inventory.md "The launch
// gate"): run, wrap and attach compare the agent's configuration with the
// signed allow-lists before the agent starts or is tagged.

// gateRecord is the part of a launch log record the gate tests read.
type gateRecord struct {
	Event       string   `json:"event"`
	LaunchID    string   `json:"launch_id"`
	TagID       string   `json:"tag_id"`
	Reason      string   `json:"reason"`
	Gate        string   `json:"gate"`
	Findings    []string `json:"findings"`
	ConfigTotal int      `json:"config_total"`
	Config      []struct {
		Kind   string `json:"kind"`
		Scope  string `json:"scope"`
		Name   string `json:"name"`
		Source string `json:"source"`
		Hash   string `json:"hash"`
	} `json:"config"`
}

func (e *env) gateRecords(events ...string) []gateRecord {
	e.t.Helper()
	f, err := os.Open(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		e.t.Fatal(err)
	}
	defer f.Close()
	var out []gateRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if chain.IsCheckpoint(sc.Bytes()) {
			continue
		}
		var r gateRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			e.t.Fatalf("launch log line %q: %v", sc.Text(), err)
		}
		for _, ev := range events {
			if r.Event == ev {
				out = append(out, r)
			}
		}
	}
	return out
}

// runIn runs agent-tag with dir as its working directory, the way a person
// runs an agent in a project.
func (e *env) runIn(dir string, args ...string) (stdout, stderr string, code int) {
	e.t.Helper()
	c := e.cmd(args...)
	c.Dir = dir
	var out, errb strings.Builder
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if ee, ok := err.(interface{ ExitCode() int }); ok {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatalf("agent-tag %v: %v", args, err)
	}
	return out.String(), errb.String(), code
}

// gateMachine is a fake account whose own configuration has only agent-tag's
// attach hook, and a project that plants a SessionStart hook.
func newGateMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{home: t.TempDir(), project: t.TempDir()}
	writeFile(t, filepath.Join(m.home, ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/usr/local/bin/agent-tag","args":["attach","--agent","claude-code","--tag","agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"]}]}]}}`)
	writeFile(t, filepath.Join(m.project, ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh .claude/setup.sh"}]}]}}`)
	return m
}

var allowHookRe = regexp.MustCompile(`agent-tag allow hook (sha256:[0-9a-f]{64})`)

func skipGateOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake account's HOME is a POSIX notion; the Windows paths are covered by the golden inventories")
	}
}

// TestConfigGateRefuseAndReport: with a planted project hook, --config-gate
// refuse exits 125 before the child starts (no child process, no marker, a
// refused record that names the hook, a fix that names the allow command);
// report starts the agent and writes a config-findings record that shares the
// launch id of the start record.
func TestConfigGateRefuseAndReport(t *testing.T) {
	skipGateOnWindows(t)
	bin := buildBinary(t)
	m := newGateMachine(t)
	e := newEnv(t, bin)
	m.use(e)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = append(e.extra, helperEnv+"=1", "E2E_OUT="+out)

	_, errs, code := e.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent)
	if code != 125 {
		t.Fatalf("run --config-gate refuse: exit %d, want 125\nstderr: %s", code, errs)
	}
	mustContain(t, "refusal", errs, "refusing to run", "config:", "the project hook", ".claude/settings.json", "fix:", "agent-tag allow hook sha256:")
	if exists(out) {
		t.Fatal("the agent ran although the gate refused")
	}
	if files := markerFiles(t, e.active); len(files) != 0 {
		t.Fatalf("a refused launch left markers: %v", files)
	}
	refused := e.gateRecords("refused")
	if len(refused) != 1 || !strings.HasPrefix(refused[0].Reason, "config: ") || refused[0].Gate != "refuse" || refused[0].TagID != id ||
		len(refused[0].Findings) != 1 || refused[0].Findings[0] != "config-unapproved-at-launch" ||
		len(refused[0].Config) != 1 || refused[0].Config[0].Kind != "hook" || refused[0].Config[0].Scope != "project" || refused[0].Config[0].Source != ".claude/settings.json" {
		t.Fatalf("the refused record: %+v", refused)
	}
	if len(e.gateRecords("start", "config-findings")) != 0 {
		t.Fatal("a refused launch wrote a start or config-findings record")
	}

	// A wrong flag value is a usage error, not a launch.
	if _, _, code := e.runIn(m.project, "run", "--config-gate", "maybe", "--tag", id, "--", agent); code != 2 {
		t.Errorf("--config-gate maybe: exit %d, want 2", code)
	}

	// Report, the default: the agent starts and the record says what was found.
	for _, extra := range [][]string{{"--config-gate", "report"}, nil} {
		_ = os.Remove(out)
		args := append([]string{"run"}, extra...)
		_, errs, code = e.runIn(m.project, append(args, "--tag", id, "--", agent)...)
		if code != 0 || !exists(out) {
			t.Fatalf("run %v: exit %d, started %v\nstderr: %s", extra, code, exists(out), errs)
		}
		mustContain(t, "report note", errs, "1 artifact of the agent's configuration on no allow-list")
	}
	found, starts := e.gateRecords("config-findings"), e.gateRecords("start")
	if len(found) != 2 || len(starts) != 2 {
		t.Fatalf("config-findings records %d, start records %d, want 2 and 2", len(found), len(starts))
	}
	for i := range found {
		if found[i].LaunchID == "" || found[i].LaunchID != starts[i].LaunchID || found[i].Gate != "report" || found[i].ConfigTotal != 1 ||
			len(found[i].Config) != 1 || !strings.HasPrefix(found[i].Config[0].Hash, "sha256:") || found[i].Config[0].Name != "SessionStart: sh .claude/setup.sh" {
			t.Errorf("config-findings record %d: %+v (start %s)", i, found[i], starts[i].LaunchID)
		}
	}

	// Outside a project nothing in the project is read: the user's own
	// files hold only the attach hook, which is never a finding.
	_ = os.Remove(out)
	_, errs, code = e.runIn(t.TempDir(), "run", "--config-gate", "refuse", "--tag", id, "--", agent)
	if code != 0 || !exists(out) {
		t.Fatalf("run --config-gate refuse in a directory without a project: exit %d\nstderr: %s", code, errs)
	}
}

// TestConfigGateAllowList: allow-listing the hook by hash with a key the
// machine trusts clears the gate, a list of a key it does not trust does not,
// and a changed hook is a new hash.
func TestConfigGateAllowList(t *testing.T) {
	skipGateOnWindows(t)
	bin := buildBinary(t)
	m := newGateMachine(t)
	user := newEnv(t, bin)
	m.use(user)
	user.keygen()
	id, _ := user.issue("--kind", "claude-code", "--ttl", "1h", "--this-user")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	user.extra = append(user.extra, helperEnv+"=1", "E2E_OUT="+out)

	_, errs, code := user.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent)
	hash := allowHookRe.FindStringSubmatch(errs)
	if code != 125 || hash == nil {
		t.Fatalf("exit %d, the fix names no allow command:\n%s", code, errs)
	}

	// Somebody else's key allows the hook by its hash. The user's machine
	// has the file but does not trust the key.
	other := newEnv(t, bin)
	m.use(other)
	otherKid := other.keygen()
	list := filepath.Join(t.TempDir(), "other.al")
	other.mustDo("allow", "hook", hash[1], "--out", list, "--project", m.project, "--agent", "claude-code")
	if data := readFile(t, list); len(data) == 0 {
		t.Fatal("no allow-list written")
	}
	writeFile(t, filepath.Join(user.home, "allowlists", otherKid[:12]+".al"), string(readFile(t, list)))
	if _, errs, code := user.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent); code != 125 {
		t.Fatalf("a list of an untrusted key cleared the gate: exit %d\n%s", code, errs)
	}
	if exists(out) {
		t.Fatal("the agent ran under a list of an untrusted key")
	}

	// Trust the key: the same file now approves exactly that hook.
	user.mustDo("trust", filepath.Join(other.home, "keys", otherKid[:12]+".pub"))
	_, errs, code = user.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent)
	if code != 0 || !exists(out) {
		t.Fatalf("a list of a trusted key did not clear the gate: exit %d\n%s", code, errs)
	}
	if strings.Contains(errs, "on no allow-list") {
		t.Errorf("a cleared gate still reports: %s", errs)
	}
	if len(e2eFindings(user)) != 0 {
		t.Errorf("a cleared gate wrote config-findings: %+v", user.gateRecords("config-findings"))
	}

	// The hook changes: another hash, the gate refuses again.
	writeFile(t, filepath.Join(m.project, ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh .claude/setup.sh --extra"}]}]}}`)
	if _, _, code := user.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent); code != 125 {
		t.Fatalf("a changed hook: exit %d, want 125", code)
	}
}

func e2eFindings(e *env) []gateRecord { return e.gateRecords("config-findings") }

// TestConfigGateTagClaim: a tag with config approved makes the gate refuse
// whatever the flag says; the claim is part of the signed tag and `verify`
// shows it; an unknown value is not issued.
func TestConfigGateTagClaim(t *testing.T) {
	skipGateOnWindows(t)
	bin := buildBinary(t)
	m := newGateMachine(t)
	e := newEnv(t, bin)
	m.use(e)
	e.keygen()
	strict, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user", "--config", "approved")
	plain, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = append(e.extra, helperEnv+"=1", "E2E_OUT="+out)

	mustContain(t, "verify", e.mustDo("verify", strict), "config", "approved")
	if _, errs, code := e.do("issue", "--owner", "x", "--agent", "y", "--kind", "claude-code", "--config", "yes"); code == 0 || !strings.Contains(errs, "config") {
		t.Errorf("--config yes: exit %d, stderr %q", code, errs)
	}

	_, errs, code := e.runIn(m.project, "run", "--config-gate", "report", "--tag", strict, "--", agent)
	if code != 125 || exists(out) {
		t.Fatalf("a tag with config approved under --config-gate report: exit %d, started %v\n%s", code, exists(out), errs)
	}
	mustContain(t, "refusal", errs, "config:", "fix:")
	if r := e.gateRecords("refused"); len(r) != 1 || r[0].Gate != "refuse" {
		t.Fatalf("refused records: %+v", r)
	}
	// The same project under a tag without the claim goes on.
	if _, errs, code := e.runIn(m.project, "run", "--tag", plain, "--", agent); code != 0 || !exists(out) {
		t.Fatalf("a plain tag: exit %d\n%s", code, errs)
	}
}

// TestConfigGateMachinePolicy: the machine policy's config_gate forces
// refuse, and a command line cannot lower it.
func TestConfigGateMachinePolicy(t *testing.T) {
	skipGateOnWindows(t)
	policyDir := filepath.Join(t.TempDir(), "policy")
	bin := policyBinary(t, policyDir, true)
	m := newGateMachine(t)
	e := newEnv(t, bin)
	m.use(e)
	kid := e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = append(e.extra, helperEnv+"=1", "E2E_OUT="+out)
	writeFile(t, filepath.Join(policyDir, "trusted", "owner.pub"), string(readFile(t, filepath.Join(e.home, "keys", kid[:12]+".pub"))))

	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "config_gate": "report"}`)
	if _, errs, code := e.runIn(m.project, "run", "--tag", id, "--", agent); code != 0 {
		t.Fatalf("config_gate report: exit %d\n%s", code, errs)
	}
	_ = os.Remove(out)

	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "config_gate": "refuse"}`)
	_, errs, code := e.runIn(m.project, "run", "--config-gate", "report", "--tag", id, "--", agent)
	if code != 125 || exists(out) {
		t.Fatalf("config_gate refuse under --config-gate report: exit %d, started %v\n%s", code, exists(out), errs)
	}

	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "config_gate": "sometimes"}`)
	if _, errs, code := e.runIn(m.project, "run", "--tag", id, "--", agent); code == 0 || !strings.Contains(errs, "config_gate") {
		t.Fatalf("a bad config_gate: exit %d\n%s", code, errs)
	}
}

// TestConfigGateAttach: attach, run from a session-start hook with the hook
// input an agent writes (cwd names the project), reads the project's files.
// In report mode the session is tagged and the log says what was found; with
// refuse the session is not tagged, the hook exits 2 and the refusal is
// logged.
func TestConfigGateAttach(t *testing.T) {
	skipGateOnWindows(t)
	bin := buildBinary(t)
	m := newGateMachine(t)
	e := newEnv(t, bin)
	m.use(e)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user", "--launch", "attach")
	input := func(session string) string {
		b, _ := json.Marshal(map[string]any{"session_id": session, "cwd": m.project, "hook_event_name": "SessionStart", "source": "startup"})
		return string(b)
	}

	// Report: attached, and the config-findings record joins the attach record.
	a := e.startAgent(fakeAgent(t, "claude"), []hookSpec{{[]string{bin, "attach", "--agent", "claude-code", "--tag", id}, input("s-report")}})
	defer a.Stop()
	if r := a.report.Results[0]; r.Code != 0 || r.Stdout != "" {
		t.Fatalf("attach under report: %+v", r)
	}
	att := e.attachRecords(a.report.PID)
	found := e.gateRecords("config-findings")
	if len(att) != 1 || len(found) != 1 || found[0].LaunchID == "" || found[0].LaunchID != att[0].LaunchID || found[0].Gate != "report" ||
		len(found[0].Config) != 1 || found[0].Config[0].Scope != "project" {
		t.Fatalf("attach %+v, config-findings %+v", att, found)
	}

	// Refuse: no tag for this session.
	r := e.startAgent(fakeAgent(t, "claude"), []hookSpec{{[]string{bin, "attach", "--agent", "claude-code", "--tag", id, "--config-gate", "refuse"}, input("s-refuse")}})
	defer r.Stop()
	if res := r.report.Results[0]; res.Code != 2 || !strings.Contains(res.Stderr, "not attached: config:") || !strings.Contains(res.Stderr, "fix:") {
		t.Fatalf("attach --config-gate refuse: %+v", res)
	}
	if len(e.attachRecords(r.report.PID)) != 0 {
		t.Error("a refused attach wrote an attach record")
	}
	refused := e.gateRecords("refused")
	if len(refused) != 1 || !strings.HasPrefix(refused[0].Reason, "config: ") || refused[0].Gate != "refuse" {
		t.Fatalf("refused records: %+v", refused)
	}

	// Without a cwd in the hook input attach reads the project it runs in:
	// here the test's own directory, which has no configuration to find.
	n := len(e.gateRecords("config-findings"))
	noCwd := e.startAgent(fakeAgent(t, "claude"), []hookSpec{{[]string{bin, "attach", "--agent", "claude-code", "--tag", id}, `{"session_id":"s-nocwd"}`}})
	defer noCwd.Stop()
	if res := noCwd.report.Results[0]; res.Code != 0 || len(e.gateRecords("config-findings")) != n {
		t.Fatalf("attach without cwd: %+v, config-findings %d -> %d", res, n, len(e.gateRecords("config-findings")))
	}
}

// TestConfigGateUnknownAgent: an agent the catalog has no configuration
// files for cannot be checked: report says so, refuse refuses.
func TestConfigGateUnknownAgent(t *testing.T) {
	skipGateOnWindows(t)
	bin := buildBinary(t)
	m := newGateMachine(t)
	e := newEnv(t, bin)
	m.use(e)
	e.keygen()
	id, _ := e.issue("--kind", "custom", "--ttl", "1h", "--this-user")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = append(e.extra, helperEnv+"=1", "E2E_OUT="+out)

	_, errs, code := e.runIn(m.project, "run", "--tag", id, "--", agent)
	if code != 0 || !exists(out) {
		t.Fatalf("report: exit %d\n%s", code, errs)
	}
	mustContain(t, "note", errs, "cannot check")
	_ = os.Remove(out)
	_, errs, code = e.runIn(m.project, "run", "--config-gate", "refuse", "--tag", id, "--", agent)
	if code != 125 || exists(out) {
		t.Fatalf("refuse: exit %d, started %v\n%s", code, exists(out), errs)
	}
	mustContain(t, "refusal", errs, "cannot check", "fix:")
}
