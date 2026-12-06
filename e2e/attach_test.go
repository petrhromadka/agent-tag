package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// attachBudget is how long 'agent-tag attach' may take in a hook, process
// start included, before the test calls it a regression. attach targets 100
// ms (docs/attach.md), but a wall-clock assertion that tight failed on loaded
// runners and developer machines, so the test only guards against a hook that
// has become slow enough for a person to notice; the fastest of the three
// hooks is logged.
const attachBudget = time.Second

// hookSpec is one hook an agent runs: the command and the JSON it writes on
// the command's stdin.
type hookSpec struct {
	Args []string `json:"args"`
	// Input is the hook input; "@file:<path>" reads it from a file instead
	// (an environment variable cannot carry megabytes).
	Input string `json:"input"`
}

type hookResult struct {
	Code    int           `json:"code"`
	Stdout  string        `json:"stdout"`
	Stderr  string        `json:"stderr"`
	Elapsed time.Duration `json:"elapsed"`
}

type hookReport struct {
	PID     int          `json:"pid"`
	Results []hookResult `json:"results"`
}

// hookRunner stands for an agent that runs agent-tag from its hooks: it
// runs each hook of $E2E_HOOKS as its child with the hook input on stdin,
// the way an agent runs a session-start hook, writes what happened to
// $E2E_OUT, then keeps running until $E2E_STOP exists.
func hookRunner() int {
	var hooks []hookSpec
	if err := json.Unmarshal([]byte(os.Getenv("E2E_HOOKS")), &hooks); err != nil {
		fmt.Fprintln(os.Stderr, "E2E_HOOKS:", err)
		return 3
	}
	rep := hookReport{PID: os.Getpid()}
	for _, h := range hooks {
		var out, errb bytes.Buffer
		c := exec.Command(h.Args[0], h.Args[1:]...)
		c.Stdin = strings.NewReader(h.Input)
		if path, ok := strings.CutPrefix(h.Input, "@file:"); ok {
			f, err := os.Open(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, "E2E_HOOKS:", err)
				return 3
			}
			defer f.Close()
			c.Stdin = f
		}
		c.Stdout, c.Stderr = &out, &errb
		began := time.Now()
		err := c.Run()
		res := hookResult{Elapsed: time.Since(began), Stdout: out.String(), Stderr: errb.String()}
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			res.Code = ee.ExitCode()
		case err != nil:
			res.Code, res.Stderr = -1, res.Stderr+err.Error()
		}
		rep.Results = append(rep.Results, res)
	}
	data, _ := json.Marshal(rep)
	out := os.Getenv("E2E_OUT")
	if err := os.WriteFile(out+".tmp", data, 0o644); err != nil {
		return 3
	}
	if err := os.Rename(out+".tmp", out); err != nil {
		return 3
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) && !exists(os.Getenv("E2E_STOP")) {
		time.Sleep(20 * time.Millisecond)
	}
	return 0
}

// fakeAgent copies this test binary under an agent's process name (claude,
// codex, ...), so that the process it runs as is the agent to the catalog.
func fakeAgent(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(dst, readFile(t, selfExe(t)), 0o755); err != nil {
		t.Fatal(err)
	}
	return dst
}

type runningAgent struct {
	t      *testing.T
	cmd    *exec.Cmd
	stop   string
	report hookReport
}

// startAgent starts the fake agent at path, which runs the hooks as it
// starts and then keeps running until stopped.
func (e *env) startAgent(path string, hooks []hookSpec) *runningAgent {
	e.t.Helper()
	return e.startAgentArgs(path, nil, hooks)
}

// startAgentArgs is startAgent for an agent whose command line matters: one
// that runs under an interpreter, which the catalog finds by a marker in the
// arguments.
func (e *env) startAgentArgs(path string, argv []string, hooks []hookSpec) *runningAgent {
	e.t.Helper()
	dir := e.t.TempDir()
	out, stop := filepath.Join(dir, "hooks.json"), filepath.Join(dir, "stop")
	spec, err := json.Marshal(hooks)
	if err != nil {
		e.t.Fatal(err)
	}
	c := exec.Command(path, argv...)
	c.Env = append(os.Environ(), "AGENT_TAG_HOME="+e.home, "AGENT_TAG_MARKER_DIR="+e.active,
		helperEnv+"=hook", "E2E_HOOKS="+string(spec), "E2E_OUT="+out, "E2E_STOP="+stop)
	c.Env = append(c.Env, e.isolation()...)
	c.Env = append(c.Env, e.extra...)
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	a := &runningAgent{t: e.t, cmd: c, stop: stop}
	waitFor(e.t, "the agent's hooks", func() bool { return exists(out) })
	if err := json.Unmarshal(readFile(e.t, out), &a.report); err != nil {
		e.t.Fatal(err)
	}
	if a.report.PID != c.Process.Pid {
		e.t.Fatalf("the agent reports pid %d, started as %d", a.report.PID, c.Process.Pid)
	}
	return a
}

func (a *runningAgent) Stop() {
	if a.cmd.ProcessState != nil {
		return
	}
	if err := os.WriteFile(a.stop, nil, 0o644); err != nil {
		a.t.Fatal(err)
	}
	if err := a.cmd.Wait(); err != nil {
		a.t.Errorf("fake agent: %v", err)
	}
}

// listAll is every row of `agent-tag list --json`.
func (e *env) listAll() []listedAgent {
	e.t.Helper()
	var rows []listedAgent
	if err := json.Unmarshal([]byte(e.mustDo("list", "--json")), &rows); err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// attachRecords returns the attach records of the launch log for an agent
// process.
func (e *env) attachRecords(agentPID int) []launchRecord {
	e.t.Helper()
	var out []launchRecord
	for _, r := range e.launchLog() {
		if r.Event == "attach" && r.AgentPID == agentPID {
			out = append(out, r)
		}
	}
	return out
}

// ofSession keeps the records of one agent session. The records of an agent process id are not
// enough to tell a case's records from an earlier one's: Windows hands a process id out again within
// seconds, and the launch log keeps the records of every earlier case.
func ofSession(recs []launchRecord, session string) []launchRecord {
	var out []launchRecord
	for _, r := range recs {
		if r.SessionID == session {
			out = append(out, r)
		}
	}
	return out
}

// rowOf is the row of list for an agent process and session, or nil. list keeps the row of an
// earlier agent that had the same process id (as "stale"), in no order a test can rely on, so the
// process id alone picks whichever came last.
func rowOf(rows []listedAgent, pid int, session string) *listedAgent {
	for i := range rows {
		if rows[i].AgentPID == pid && rows[i].Session == session {
			return &rows[i]
		}
	}
	return nil
}

// TestAttachLookupsSurviveAReusedProcessID pins ofSession and rowOf: the amp case failed once on
// Windows because its process id was the one the codex case had used before it.
func TestAttachLookupsSurviveAReusedProcessID(t *testing.T) {
	const codex, amp = "019a5b1c-7c1e", "T-7c1d2e3f"
	recs := []launchRecord{{AgentPID: 4844, SessionID: codex}, {AgentPID: 4844, SessionID: amp}}
	if got := ofSession(recs, amp); len(got) != 1 || got[0].SessionID != amp {
		t.Errorf("records of the amp session: %+v", got)
	}
	for _, rows := range [][]listedAgent{
		{{AgentPID: 4844, Session: codex, State: "stale"}, {AgentPID: 4844, Session: amp, State: "attached"}},
		{{AgentPID: 4844, Session: amp, State: "attached"}, {AgentPID: 4844, Session: codex, State: "stale"}},
	} {
		if r := rowOf(rows, 4844, amp); r == nil || r.State != "attached" {
			t.Errorf("row of the amp session in %+v: %+v", rows, r)
		}
		if r := rowOf(rows, 4844, "no-such-session"); r != nil {
			t.Errorf("a row for a session nobody ran: %+v", r)
		}
	}
}

func sessionOf(t *testing.T, input string) string {
	t.Helper()
	var in map[string]any
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"session_id", "sessionId", "conversationId", "taskId"} {
		if s, ok := in[k].(string); ok {
			return s
		}
	}
	t.Fatalf("no session id in %s", input)
	return ""
}

func posixQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// TestAttachContract feeds each agent's documented session-start hook input
// to 'agent-tag attach', run the way that agent runs hooks (Claude Code's
// exec form and OpenCode's plugin start it directly; Codex, Gemini CLI,
// Copilot CLI and Cursor through a shell, here sh on Linux and macOS), below
// a process named like the agent. The hook must succeed silently: agents
// read hook stdout as context or JSON. Each agent runs the hook three times
// in one session (a start and later hooks); attach must record the session
// once, find the agent above the shell, and stay within its time budget.
func TestAttachContract(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user", "--launch", "attach")
	cases := []struct {
		agent, process string
		shell          bool
		argv           []string // arguments of the agent process, for an agent that runs under an interpreter
	}{
		{"claude-code", "claude", false, nil},
		{"codex", "codex", true, nil},
		{"gemini-cli", "gemini", true, nil},
		{"copilot-cli", "copilot", true, nil},
		{"cursor", "cursor-helper", true, nil}, // the editor's process: not in the catalog
		{"opencode", "opencode", false, nil},
		// version 24: the agents that were added with the catalog of version 23
		{"goose", "goose", true, nil},
		{"crush", "crush", false, nil}, // Crush runs hooks in its own embedded shell: no shell process
		{"kiro", "kiro-cli", true, nil},
		{"qwen-code", "node", true, []string{"/opt/node_modules/@qwen-code/qwen-code/scripts/cli-entry.js"}}, // no binary of its own: found by command line
		{"cline", "cline", true, nil},
		{"amp", "amp", false, nil}, // a plugin spawns attach from inside the amp process
		{"droid", "droid", true, nil},
		{"kimi-cli", "kimi", true, nil},
		{"mistral-vibe", "vibe-rs", true, nil},
		{"antigravity", "agy", true, nil},
		{"windsurf", "devin", true, nil},
	}
	for _, c := range cases {
		t.Run(c.agent, func(t *testing.T) {
			e.t = t
			input := string(readFile(t, filepath.Join("testdata", "hooks", c.agent+".json")))
			session := sessionOf(t, input)
			args := []string{bin, "attach", "--agent", c.agent, "--tag", id}
			if c.shell && runtime.GOOS != "windows" {
				args = []string{"/bin/sh", "-c", posixQuote(bin) + " attach --agent " + c.agent + " --tag " + id}
			}
			hooks := []hookSpec{{args, input}, {args, input}, {args, input}}
			a := e.startAgentArgs(fakeAgent(t, c.process), c.argv, hooks)
			defer a.Stop()
			fastest := time.Hour
			for i, r := range a.report.Results {
				if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
					t.Errorf("hook %d: exit %d, stdout %q, stderr %q", i, r.Code, r.Stdout, r.Stderr)
				}
				fastest = min(fastest, r.Elapsed)
			}
			t.Logf("attach took %v at best (target 100ms, limit %v)", fastest, attachBudget)
			if fastest > attachBudget {
				t.Errorf("attach took %v at best, over its %v budget", fastest, attachBudget)
			}
			// A process id can be reused by the next case's agent (Windows does it within
			// seconds), so records and list rows of an earlier case with the same id are not
			// this one's: the session tells them apart.
			recs := ofSession(e.attachRecords(a.report.PID), session)
			if len(recs) != 1 {
				t.Fatalf("%d attach records for the session, want 1: %+v", len(recs), recs)
			}
			r := recs[0]
			if r.TagID != id || r.Launch != "attach:"+c.agent || r.SessionID != session || r.AgentStart == "" ||
				r.LauncherPID == 0 || r.LauncherPID == a.report.PID || !launchIDRe.MatchString(r.LaunchID) {
				t.Errorf("attach record: %+v", r)
			}
			row := rowOf(e.listAll(), a.report.PID, session)
			if row == nil || row.TagID != id || row.State != "attached" || row.Launch != "attach:"+c.agent || row.Session != session {
				t.Errorf("list shows the attached agent as %+v", row)
			}
			a.Stop()
			for _, l := range e.listAll() {
				if l.AgentPID == a.report.PID && l.Session == session && l.State != "stale" {
					t.Errorf("after the agent exited, list shows %+v", l)
				}
			}
		})
	}
}

// TestAttachRefusals: attach to an agent the tag does not allow, or under a
// tag that does not verify, records the refusal and lets the session go on
// (exit 0) unless fail-closed is asked for (exit 2); without an agent above
// it, it attaches nothing.
func TestAttachRefusals(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	codexOnly, _ := e.issue("--ttl", "1h", "--launch", "attach:codex")
	input := string(readFile(t, filepath.Join("testdata", "hooks", "claude-code.json")))
	attach := func(tag string, extra ...string) []string {
		return append([]string{bin, "attach", "--agent", "claude-code", "--tag", tag}, extra...)
	}
	unknown := "agt2_" + strings.Repeat("ab", 16) + "_0123456789abcdef"
	a := e.startAgent(fakeAgent(t, "claude"), []hookSpec{
		{attach(codexOnly), input},
		{attach(codexOnly, "--fail-closed"), input},
		{attach(unknown, "--fail-closed"), input},
		{[]string{bin, "attach", "--agent", "codex", "--tag", codexOnly}, input}, // no codex above the hook
	})
	defer a.Stop()
	want := []struct {
		code   int
		stderr string
	}{
		{0, `note: not attached, the session goes on untagged: tag binding not satisfied: launch mode "attach:claude-code" is not allowed`},
		{2, `not attached: tag binding not satisfied: launch mode "attach:claude-code" is not allowed`},
		{2, "not attached: tag not found"},
		{0, "no Codex CLI process among the processes above this hook"},
	}
	for i, w := range want {
		r := a.report.Results[i]
		if r.Code != w.code || r.Stdout != "" || !strings.Contains(r.Stderr, w.stderr) {
			t.Errorf("hook %d: exit %d, stdout %q, stderr %q; want exit %d and %q", i, r.Code, r.Stdout, r.Stderr, w.code, w.stderr)
		}
	}
	refused := 0
	for _, r := range e.launchLog() {
		if r.Event == "attach" {
			t.Errorf("a refused attach was recorded as attached: %+v", r)
		}
		if r.Event == "refused" && r.TagID == codexOnly && r.Launch == "attach:claude-code" && r.AgentPID == a.report.PID {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d refused attach records for the codex-only tag, want 2", refused)
	}
	if rows := e.listAll(); len(rows) != 0 {
		t.Errorf("refused attaches left markers: %+v", rows)
	}
}

// TestAttachDefaultTags: under a machine policy, attach without --tag takes
// the default tag for the agent kind and the account, and attach_fail_closed
// makes a failure fail the hook.
func TestAttachDefaultTags(t *testing.T) {
	policyDir := filepath.Join(t.TempDir(), "policy")
	bin := policyBinary(t, policyDir, true)
	e := newEnv(t, bin)
	fp := e.keygen()
	id, _ := e.issue("--ttl", "1h", "--launch", "attach:claude-code")
	writeFile(t, filepath.Join(policyDir, "trusted", "owner.pub"), string(readFile(t, filepath.Join(e.home, "keys", fp[:12]+".pub"))))
	user := proc.CurrentUser()
	policy := func(failClosed bool) string {
		return fmt.Sprintf(`{"v": 1, "attach_fail_closed": %t, "default_tags": [
			{"kind": "codex", "tag": "agt2_%s_0000000000000000"},
			{"kind": "claude-code", "users": [%q], "tag": %q}]}`, failClosed, fp, "uid:"+user.ID, id)
	}
	if strings.HasPrefix(user.ID, "S-") {
		policy = func(failClosed bool) string {
			return fmt.Sprintf(`{"v": 1, "attach_fail_closed": %t, "default_tags": [
				{"kind": "codex", "tag": "agt2_%s_0000000000000000"},
				{"kind": "claude-code", "users": [%q], "tag": %q}]}`, failClosed, fp, "sid:"+user.ID, id)
		}
	}
	writeFile(t, filepath.Join(policyDir, "policy.json"), policy(false))
	input := string(readFile(t, filepath.Join("testdata", "hooks", "claude-code.json")))
	a := e.startAgent(fakeAgent(t, "claude"), []hookSpec{{[]string{bin, "attach", "--agent", "claude-code"}, input}})
	if r := a.report.Results[0]; r.Code != 0 || r.Stderr != "" {
		t.Errorf("attach with a default tag: exit %d, stderr %q", r.Code, r.Stderr)
	}
	if recs := e.attachRecords(a.report.PID); len(recs) != 1 || recs[0].TagID != id {
		t.Errorf("attach records: %+v", recs)
	}
	a.Stop()

	writeFile(t, filepath.Join(policyDir, "policy.json"), policy(true))
	a = e.startAgent(fakeAgent(t, "codex"), []hookSpec{{[]string{bin, "attach", "--agent", "codex"}, input}})
	defer a.Stop()
	if r := a.report.Results[0]; r.Code != 2 || !strings.Contains(r.Stderr, "not attached: tag not found") {
		t.Errorf("attach under attach_fail_closed with an unknown default tag: exit %d, stderr %q", r.Code, r.Stderr)
	}
}

// TestAttachReconcile follows an owner whose Claude Code attaches a tag from
// its SessionStart hook, and an analyst who reconciles the endpoint's
// launch log with an EDR export of the same processes. The attached agent
// and the MCP server it starts are verified; a second claude without the
// hook is untagged; a fake attach and an attach of a tag that allows only
// 'run' do not hold.
func TestAttachReconcile(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agentPath := fakeAgent(t, "claude")
	id, _ := owner.issue("--kind", "claude-code", "--ttl", "1h", "--this-user", "--exe-file", agentPath,
		"--host", host, "--launch", "attach:claude-code")
	runOnly, _ := owner.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "run")
	wrapOnly, _ := owner.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "wrap")
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()

	input := string(readFile(t, filepath.Join("testdata", "hooks", "claude-code.json")))
	a := owner.startAgent(agentPath, []hookSpec{{[]string{bin, "attach", "--agent", "claude-code", "--tag", id}, input}})
	if r := a.report.Results[0]; r.Code != 0 || r.Stderr != "" {
		t.Fatalf("attach: exit %d, stderr %q", r.Code, r.Stderr)
	}
	a.Stop()
	recs := owner.attachRecords(a.report.PID)
	if len(recs) != 1 || recs[0].ExeSHA256 != sha256File(t, agentPath) {
		t.Fatalf("attach records: %+v", recs)
	}
	rec := recs[0]

	user := proc.CurrentUser()
	acct := map[string]string{"id": user.ID, "name": user.Name}
	agentStart, err := time.Parse(time.RFC3339Nano, rec.AgentStart)
	if err != nil {
		t.Fatal(err)
	}
	later := func(d time.Duration) string { return agentStart.Add(d).UTC().Format(time.RFC3339Nano) }
	agentSHA, binSHA, fakeSHA := sha256File(t, agentPath), sha256File(t, bin), strings.Repeat("ab", 32)
	attachLine := func(tagID string) string { return bin + " attach --agent claude-code --tag " + tagID }
	events := []edrEvent{
		// What the EDR recorded about the real agent and its hook.
		{Source: "edr", Device: host, PID: a.report.PID, Start: rec.AgentStart, PPID: 1, Image: agentPath, SHA256: agentSHA, CommandLine: agentPath, Account: acct},
		{Source: "edr", Device: host, PID: rec.LauncherPID, Start: rec.LauncherStart, PPID: a.report.PID, ParentStart: rec.AgentStart,
			Image: bin, SHA256: binSHA, CommandLine: attachLine(id), Account: acct},
		// An MCP server the agent started.
		{Source: "edr", Device: host, PID: 900001, Start: later(time.Second), PPID: a.report.PID, ParentStart: rec.AgentStart,
			Image: "/usr/bin/node", SHA256: strings.Repeat("0d", 32), CommandLine: "node mcp-server.js", Account: acct},
		// Claude Code without the hook.
		{Source: "edr", Device: host, PID: 900002, Start: later(2 * time.Second), PPID: 1, Image: agentPath, SHA256: agentSHA, CommandLine: agentPath, Account: acct},
		// A fake attach: another binary that writes the attach command line.
		{Source: "edr", Device: host, PID: 900003, Start: later(3 * time.Second), PPID: 1, Image: agentPath, SHA256: agentSHA, CommandLine: agentPath, Account: acct},
		{Source: "edr", Device: host, PID: 900004, Start: later(4 * time.Second), PPID: 900003, ParentStart: later(3 * time.Second),
			Image: "/tmp/x/agent-tag", SHA256: fakeSHA, CommandLine: "agent-tag attach --agent claude-code --tag " + id, Account: acct},
		// The genuine attach of a tag that allows only 'run'.
		{Source: "edr", Device: host, PID: 900005, Start: later(5 * time.Second), PPID: 1, Image: agentPath, SHA256: agentSHA, CommandLine: agentPath, Account: acct},
		{Source: "edr", Device: host, PID: 900006, Start: later(6 * time.Second), PPID: 900005, ParentStart: later(5 * time.Second),
			Image: bin, SHA256: binSHA, CommandLine: attachLine(runOnly), Account: acct},
		// A wrap under a default tag (none on its command line) whose agent
		// has a --tag argument of its own: that is not the launcher's tag.
		{Source: "edr", Device: host, PID: 900007, Start: later(7 * time.Second), PPID: 1,
			Image: bin, SHA256: binSHA, CommandLine: bin + " wrap " + agentPath + " --tag " + wrapOnly, Account: acct},
		{Source: "edr", Device: host, PID: 900008, Start: later(7*time.Second + 100*time.Millisecond), PPID: 900007, ParentStart: later(7 * time.Second),
			Image: agentPath, SHA256: agentSHA, CommandLine: agentPath + " --tag " + wrapOnly, Account: acct},
		// A run whose agent has a fake attach below it: the run decides,
		// and the agent's row shows the fake.
		{Source: "edr", Device: host, PID: 900009, Start: later(8 * time.Second), PPID: 1,
			Image: bin, SHA256: binSHA, CommandLine: bin + " run --tag " + runOnly + " -- " + agentPath, Account: acct},
		{Source: "edr", Device: host, PID: 900010, Start: later(8*time.Second + 100*time.Millisecond), PPID: 900009, ParentStart: later(8 * time.Second),
			Image: agentPath, SHA256: agentSHA, CommandLine: agentPath, Account: acct},
		{Source: "edr", Device: host, PID: 900011, Start: later(9 * time.Second), PPID: 900010, ParentStart: later(8*time.Second + 100*time.Millisecond),
			Image: "/tmp/x/agent-tag", SHA256: fakeSHA, CommandLine: "agent-tag attach --agent claude-code --tag " + id, Account: acct},
	}
	edr := filepath.Join(t.TempDir(), "edr.ndjson")
	var lines []byte
	for _, e := range events {
		line, _ := json.Marshal(e)
		lines = append(append(lines, line...), '\n')
	}
	if err := os.WriteFile(edr, lines, 0o644); err != nil {
		t.Fatal(err)
	}
	launchLog := filepath.Join(filepath.Dir(owner.active), "launches.jsonl")

	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	stdout := analyst.mustDo("reconcile", "--registry", srv.URL+"/reg", "--me", kid,
		"--input", "launchlog:"+launchLog, "--input", "events:"+edr, "--format", "json")
	var rep struct {
		Counts struct {
			Agents       int `json:"agents"`
			Verified     int `json:"verified"`
			Mine         int `json:"mine"`
			ClaimInvalid int `json:"claim_invalid"`
			Untagged     int `json:"untagged"`
		} `json:"counts"`
		Processes []struct {
			PID     int      `json:"pid"`
			Role    string   `json:"role"`
			Verdict string   `json:"verdict"`
			Reason  string   `json:"reason"`
			Launch  string   `json:"launch"`
			TagID   string   `json:"tag_id"`
			Mine    bool     `json:"mine"`
			Sources []string `json:"sources"`
			Notes   []string `json:"notes"`
		} `json:"processes"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	type verdict struct{ role, verdict, reason, launch string }
	got := map[int]verdict{}
	for _, p := range rep.Processes {
		got[p.PID] = verdict{p.Role, p.Verdict, p.Reason, p.Launch}
		if p.PID == a.report.PID && (!p.Mine || p.TagID != id || strings.Join(p.Sources, ",") != "edr,launchlog") {
			t.Errorf("the attached agent: %+v, want mine, the tag and both sources", p)
		}
		if p.PID == 900008 && p.TagID != "" {
			t.Errorf("the wrap claims tag %s from its agent's arguments", p.TagID)
		}
		if p.PID == 900010 && !strings.Contains(strings.Join(p.Notes, "\n"), "an attach (pid 900011) below the agent claims tag "+id+": claim-invalid (launcher-not-genuine)") {
			t.Errorf("the run agent's notes do not show the fake attach below it: %q", p.Notes)
		}
	}
	want := map[int]verdict{
		a.report.PID:    {"agent", "verified", "", "attach:claude-code"},
		rec.LauncherPID: {"launcher", "verified", "", "attach:claude-code"},
		900001:          {"descendant", "verified", "", "attach:claude-code"},
		900002:          {"agent", "untagged", "", ""},
		900003:          {"agent", "claim-invalid", "launcher-not-genuine", "attach:claude-code"},
		900005:          {"agent", "claim-invalid", "binding-mismatch:launch", "attach:claude-code"},
		// No tag, so no key whose registry vouches for the launcher.
		900008: {"agent", "claim-invalid", "launcher-not-genuine", "wrap"},
		900010: {"agent", "verified", "", "run"},
		900011: {"launcher", "claim-invalid", "launcher-not-genuine", "attach:claude-code"},
	}
	for pid, w := range want {
		if got[pid] != w {
			t.Errorf("pid %d: got %+v, want %+v", pid, got[pid], w)
		}
	}
	if c := rep.Counts; c.Agents != 6 || c.Verified != 2 || c.Mine != 2 || c.ClaimInvalid != 3 || c.Untagged != 1 {
		t.Errorf("counts: %+v", c)
	}
}

// TestWrap: 'agent-tag wrap' starts the binary an IDE hands it with the
// arguments unchanged, under the tag, and adds the tag to the agent's
// OpenTelemetry resource attributes without losing the ones already set.
func TestWrap(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	kid := e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "wrap")
	agent := selfExe(t)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out,
		"OTEL_RESOURCE_ATTRIBUTES=service.name=ci,agent_tag.id=stale,gen_ai.agent.name=mine"}
	args := []string{"--output-format", "stream-json", "two words", "--", "--tag", "x"}
	e.mustDo(append([]string{"wrap", "--tag", id, agent}, args...)...)
	var snap snapshot
	if err := json.Unmarshal(readFile(t, out), &snap); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snap.Args, args) {
		t.Errorf("the agent got %q, want %q", snap.Args, args)
	}
	launchID := snap.Env["AGENT_TAG_LAUNCH_ID"]
	want := "service.name=ci,gen_ai.agent.name=mine,agent_tag.id=" + id + ",agent_tag.kid=" + kid + ",agent_tag.launch_id=" + launchID + ",gen_ai.agent.id=" + id
	if got := snap.Env["OTEL_RESOURCE_ATTRIBUTES"]; got != want || snap.Env["AGENT_TAG_ID"] != id {
		t.Errorf("OTEL_RESOURCE_ATTRIBUTES = %q, want %q", got, want)
	}
	if !strings.Contains(snap.Marker, `"launch": "wrap"`) {
		t.Errorf("marker: %s", snap.Marker)
	}
	starts := 0
	for _, r := range e.launchLog() {
		if r.Event == "start" && r.LaunchID == launchID && r.Launch == "wrap" && r.ExePath != "" {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("%d wrap start records for the launch, want 1", starts)
	}

	// Without an OTEL_RESOURCE_ATTRIBUTES of its own the agent gets just the
	// tag's; --no-otel leaves the variable alone.
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out, "OTEL_RESOURCE_ATTRIBUTES="}
	e.mustDo("wrap", "--tag", id, "--", agent)
	if err := json.Unmarshal(readFile(t, out), &snap); err != nil {
		t.Fatal(err)
	}
	if got := snap.Env["OTEL_RESOURCE_ATTRIBUTES"]; !strings.HasPrefix(got, "agent_tag.id="+id+",agent_tag.kid="+kid+",agent_tag.launch_id=") {
		t.Errorf("OTEL_RESOURCE_ATTRIBUTES = %q", got)
	}
	e.mustDo("wrap", "--no-otel", "--tag", id, agent)
	if err := json.Unmarshal(readFile(t, out), &snap); err != nil {
		t.Fatal(err)
	}
	if got := snap.Env["OTEL_RESOURCE_ATTRIBUTES"]; got != "" {
		t.Errorf("with --no-otel OTEL_RESOURCE_ATTRIBUTES = %q", got)
	}

	// The launch mode is a binding: a tag for 'run' only is refused by
	// wrap. Without --tag and without a machine policy there is no tag.
	runOnly, _ := e.issue("--ttl", "1h", "--launch", "run")
	if _, errs, code := e.do("wrap", "--tag", runOnly, agent); code != 125 || !strings.Contains(errs, `launch mode "wrap" is not allowed`) {
		t.Errorf("wrap with a run-only tag: exit %d, stderr %q", code, errs)
	}
	if _, errs, code := e.do("wrap", agent); code != 125 || !strings.Contains(errs, "no tag given") {
		t.Errorf("wrap without a tag: exit %d, stderr %q", code, errs)
	}
}
