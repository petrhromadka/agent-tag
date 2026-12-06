package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

// Tool hook inputs of Claude Code, as its documentation shows them
// (https://code.claude.com/docs/en/hooks).
const (
	toolPre  = `{"session_id":"sess-e2e","cwd":"/work","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"FOO=bar /usr/bin/git push origin main"},"tool_use_id":"toolu_1"}`
	toolPost = `{"session_id":"sess-e2e","cwd":"/work","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"FOO=bar /usr/bin/git push origin main"},"tool_response":{"stdout":"ok","stderr":"","interrupted":false},"tool_use_id":"toolu_1"}`
	toolFail = `{"session_id":"sess-e2e","cwd":"/work","hook_event_name":"PostToolUseFailure","tool_name":"mcp__memory__create_entities","tool_input":{"entities":[]},"tool_use_id":"toolu_2","error":"timeout"}`
)

// actionLog reads the action log that sits next to the marker directory.
func (e *env) actionLog() []audit.Record {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), audit.FileName))
	if err != nil {
		e.t.Fatal(err)
	}
	var out []audit.Record
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if chain.IsCheckpoint([]byte(line)) {
			continue
		}
		r, _, err := audit.Decode([]byte(line))
		if err != nil {
			e.t.Fatalf("action log line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

type reconciledActions struct {
	Actions *struct {
		Launches []struct {
			LaunchID string `json:"launch_id"`
			Verdict  string `json:"verdict"`
			TagID    string `json:"tag_id"`
			Owner    string `json:"owner"`
			Calls    int    `json:"calls"`
			Pre      int    `json:"pre"`
			Post     int    `json:"post"`
			Failed   int    `json:"failed"`
			Tools    []struct {
				Tool  string `json:"tool"`
				Count int    `json:"count"`
			} `json:"tools"`
			Classes    map[string]int `json:"classes"`
			MCPServers []string       `json:"mcp_servers"`
			Findings   []string       `json:"findings"`
		} `json:"launches"`
		Unattributed int `json:"unattributed"`
		Findings     []struct {
			Finding  string `json:"finding"`
			LaunchID string `json:"launch_id"`
		} `json:"findings"`
	} `json:"actions"`
}

// TestAuditRun runs a stub agent under 'agent-tag run' that calls the tool
// hook the way an agent does: a before-tool hook, an after-tool hook, and a
// failed MCP call. The records land in the action log next to the launch
// log, carry the tag and the launch id from the agent's environment, hold the
// arguments only as a digest, and join the launch in the output of
// 'reconcile --action-log': the launch is verified, its calls are counted and
// its tools are listed. A record that names a launch nobody knows, and one
// with another tag, are findings.
func TestAuditRun(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agent := selfExe(t)
	id, _ := owner.issue("--kind", "custom", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()

	hook := func(event, input string) hookSpec {
		return hookSpec{Args: []string{bin, "hook", event, "--agent", "claude-code"}, Input: input}
	}
	specs, err := json.Marshal([]hookSpec{hook("PreToolUse", toolPre), hook("PostToolUse", toolPost), hook("PostToolUseFailure", toolFail)})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, stop := filepath.Join(dir, "hooks.json"), filepath.Join(dir, "stop")
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	owner.extra = []string{helperEnv + "=hook", "E2E_HOOKS=" + string(specs), "E2E_OUT=" + out, "E2E_STOP=" + stop}
	owner.mustDo("run", "--tag", id, "--", agent)
	var report hookReport
	if err := json.Unmarshal(readFile(t, out), &report); err != nil {
		t.Fatal(err)
	}
	for i, r := range report.Results {
		if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
			t.Errorf("hook %d: exit %d, stdout %q, stderr %q", i, r.Code, r.Stdout, r.Stderr)
		}
	}

	var start *launchRecord
	for _, r := range owner.launchLog() {
		if r.Event == "start" {
			r := r
			start = &r
		}
	}
	if start == nil || start.ChildPID == 0 || !launchIDRe.MatchString(start.LaunchID) {
		t.Fatalf("the launch log has no complete start record: %+v", start)
	}

	recs := owner.actionLog()
	if len(recs) != 3 {
		t.Fatalf("%d action records, want 3: %+v", len(recs), recs)
	}
	for i, r := range recs {
		if r.LaunchID != start.LaunchID || r.TagID != id || r.SessionID != "sess-e2e" || r.Kind != "claude-code" || r.Decision != audit.Allow {
			t.Errorf("record %d does not join the launch %s of tag %s: %+v", i, start.LaunchID, id, r)
		}
		if r.Args != "" {
			t.Errorf("record %d holds the arguments in clear: %q", i, r.Args)
		}
	}
	if r := recs[0]; r.Phase != audit.Pre || r.Tool != "Bash" || r.Summary != "git" || r.CallID != "toolu_1" || len(r.ArgsSHA256) != 64 {
		t.Errorf("the before-tool record: %+v", r)
	}
	if r := recs[1]; r.Phase != audit.Post || r.Status != audit.StatusOK || r.ArgsSHA256 != recs[0].ArgsSHA256 {
		t.Errorf("the after-tool record: %+v (its arguments must have the digest of the before-tool record)", r)
	}
	if r := recs[2]; r.Phase != audit.Post || r.Status != audit.StatusError || r.Class != audit.ClassMCP || r.MCPServer != "memory" {
		t.Errorf("the failed MCP call: %+v", r)
	}
	if data := readFile(t, filepath.Join(filepath.Dir(owner.active), audit.FileName)); strings.Contains(string(data), "origin main") {
		t.Errorf("the action log holds the command's arguments:\n%s", data)
	}

	// A record of a launch nobody knows, as a process other than the launcher's
	// agent could write it, and one that claims another tag for the real launch.
	logPath := filepath.Join(filepath.Dir(owner.active), audit.FileName)
	forged := audit.Record{Time: time.Now().UTC().Format(time.RFC3339Nano), Phase: audit.Pre, Tool: "Bash", Decision: audit.Allow,
		LaunchID: strings.Repeat("ab", 16), TagID: id, Host: host}
	other := recs[0]
	other.TagID = "agt2_" + strings.Repeat("cd", 16) + "_0123456789abcdef"
	for _, r := range []audit.Record{forged, other} {
		if err := audit.Append(logPath, r); err != nil {
			t.Fatal(err)
		}
	}

	user := proc.CurrentUser()
	acct := map[string]string{"id": user.ID, "name": user.Name}
	events := []edrEvent{
		{Source: "edr", Device: host, PID: start.LauncherPID, Start: start.LauncherStart, Image: bin, SHA256: sha256File(t, bin),
			CommandLine: bin + " run --tag " + id + " -- " + agent, Account: acct},
		{Source: "edr", Device: host, PID: start.ChildPID, Start: start.ChildStart, PPID: start.LauncherPID, ParentStart: start.LauncherStart,
			Image: agent, SHA256: sha256File(t, agent), CommandLine: agent, Account: acct},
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
	args := []string{"reconcile", "--registry", srv.URL + "/reg", "--me", kid,
		"--input", "launchlog:" + launchLog, "--input", "events:" + edr, "--action-log", logPath}
	var rep reconciledActions
	if err := json.Unmarshal([]byte(analyst.mustDo(append(args, "--format", "json")...)), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Actions == nil || len(rep.Actions.Launches) != 1 {
		t.Fatalf("reconcile has no action section for the launch: %+v", rep.Actions)
	}
	l := rep.Actions.Launches[0]
	if l.LaunchID != start.LaunchID || l.Verdict != "verified" || l.TagID != id || l.Owner != "Petr Hromádka" {
		t.Errorf("the actions are of launch %s, verdict %s, tag %s, owner %s; want launch %s verified under %s", l.LaunchID, l.Verdict, l.TagID, l.Owner, start.LaunchID, id)
	}
	// The forged record that names this launch under another tag counts as a call of the launch too;
	// what matters is that it is a finding.
	if l.Pre != 2 || l.Post != 2 || l.Calls != 2 || l.Failed != 1 || len(l.Tools) == 0 || l.Tools[0].Tool != "Bash" || l.Tools[0].Count != 2 {
		t.Errorf("the launch's tool calls: %+v", l)
	}
	if len(l.MCPServers) != 1 || l.MCPServers[0] != "memory" || l.Classes["shell"] != 2 {
		t.Errorf("the launch's MCP servers and classes: %+v", l)
	}
	found := map[string]string{}
	for _, f := range rep.Actions.Findings {
		found[f.Finding] = f.LaunchID
	}
	if found["unknown-launch"] != forged.LaunchID || found["tag-mismatch"] != start.LaunchID {
		t.Errorf("findings %v, want an unknown launch %s and a tag mismatch on %s", found, forged.LaunchID, start.LaunchID)
	}
	md := analyst.mustDo(args...)
	for _, want := range []string{"## Agent actions (tool calls)", start.LaunchID[:8], "Bash 2", "memory", "### Action findings"} {
		if !strings.Contains(md, want) {
			t.Errorf("the Markdown report lacks %q:\n%s", want, md)
		}
	}
}

// TestAuditAttach: an agent that was not started through 'run' is joined to
// its launch by the attach marker of its session: the stub agent runs the
// session-start hook (attach) and then a tool hook with the same session id.
func TestAuditAttach(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--this-user", "--launch", "attach")
	session := sessionOf(t, string(readFile(t, filepath.Join("testdata", "hooks", "claude-code.json"))))
	attachInput := string(readFile(t, filepath.Join("testdata", "hooks", "claude-code.json")))
	pre := strings.Replace(toolPre, "sess-e2e", session, 1)
	post := strings.Replace(toolPost, "sess-e2e", session, 1)
	a := e.startAgent(fakeAgent(t, "claude"), []hookSpec{
		{[]string{bin, "attach", "--agent", "claude-code", "--tag", id}, attachInput},
		{[]string{bin, "hook", "PreToolUse", "--agent", "claude-code"}, pre},
		{[]string{bin, "hook", "PostToolUse", "--agent", "claude-code"}, post},
	})
	defer a.Stop()
	for i, r := range a.report.Results {
		if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
			t.Errorf("hook %d: exit %d, stdout %q, stderr %q", i, r.Code, r.Stdout, r.Stderr)
		}
	}
	attached := e.attachRecords(a.report.PID)
	if len(attached) != 1 {
		t.Fatalf("%d attach records, want 1", len(attached))
	}
	recs := e.actionLog()
	if len(recs) != 2 {
		t.Fatalf("%d action records, want 2: %+v", len(recs), recs)
	}
	for i, r := range recs {
		if r.LaunchID != attached[0].LaunchID || r.TagID != id || r.SessionID != session {
			t.Errorf("record %d: launch %q tag %q session %q; want the attach's launch %s under %s in session %s", i, r.LaunchID, r.TagID, r.SessionID, attached[0].LaunchID, id, session)
		}
	}
}

// hookBudget is how long 'agent-tag hook' may take before a tool call, process
// start included: it runs twice per tool call, and the attach budget is the
// bar. The target is the 100 ms of attach.
const hookBudget = attachBudget

// TestAuditOverhead: the hook stays within the attach time budget for a
// typical input and for a 1 MB input, the fastest of five runs each (a
// wall-clock assertion on a loaded runner is a guard against a regression, not
// a benchmark).
func TestAuditOverhead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Log("process start on Windows runners is slow and noisy; the budget is still checked")
	}
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	args := []string{bin, "hook", "PreToolUse", "--agent", "claude-code"}
	big := `{"session_id":"s","tool_name":"Write","tool_input":{"file_path":"/a","content":"` + strings.Repeat("x", 1<<20) + `"},"tool_use_id":"t"}`
	bigFile := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(bigFile, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]hookSpec{"typical": {Args: args, Input: toolPre}, "one megabyte": {Args: args, Input: "@file:" + bigFile}} {
		hooks := make([]hookSpec, 5)
		for i := range hooks {
			hooks[i] = spec
		}
		a := e.startAgent(fakeAgent(t, "claude"), hooks)
		fastest := time.Hour
		for i, r := range a.report.Results {
			if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
				t.Errorf("%s hook %d: exit %d, stdout %q, stderr %q", name, i, r.Code, r.Stdout, r.Stderr)
			}
			fastest = min(fastest, r.Elapsed)
		}
		a.Stop()
		t.Logf("%s: the hook took %v at best (target 100ms, limit %v)", name, fastest, hookBudget)
		if fastest > hookBudget {
			t.Errorf("%s: the hook took %v at best, over its %v budget", name, fastest, hookBudget)
		}
	}
	if n := len(e.actionLog()); n != 10 {
		t.Errorf("%d action records, want 10", n)
	}
}
