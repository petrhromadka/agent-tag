package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/marker"
)

// contractCase is one vendor-documented tool hook input and the record it
// must make.
type contractCase struct {
	Agent  string          `json:"agent"`
	Event  string          `json:"event"`
	Source string          `json:"source"`
	Input  json.RawMessage `json:"input"`
	Want   struct {
		Phase     string `json:"phase"`
		Tool      string `json:"tool"`
		Class     string `json:"class"`
		Summary   string `json:"summary"`
		MCPServer string `json:"mcp_server"`
		MCPTool   string `json:"mcp_tool"`
		SessionID string `json:"session_id"`
		CallID    string `json:"call_id"`
		Status    string `json:"status"`
		ExitCode  *int   `json:"exit_code"`
		Args      string `json:"args"`
	} `json:"want"`
}

func loadContract(t *testing.T) []contractCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "hook-contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []contractCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// hookEnv points the hook at a temporary log and marker directory and clears
// the launch variables of the test's own environment.
type hookEnv struct {
	t   *testing.T
	log string
	dir string
}

func newHookEnv(t *testing.T) *hookEnv {
	t.Helper()
	dir := t.TempDir()
	e := &hookEnv{t: t, dir: filepath.Join(dir, "active"), log: filepath.Join(dir, "actions.jsonl")}
	t.Setenv(marker.EnvDir, e.dir)
	t.Setenv(audit.EnvPath, e.log)
	t.Setenv("AGENT_TAG_ID", "")
	t.Setenv("AGENT_TAG_LAUNCH_ID", "")
	return e
}

// run runs 'agent-tag hook' with the args and the input on stdin.
func (e *hookEnv) run(input string, args ...string) (code int, stdout, stderr string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	app := &App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &errb, Version: "test"}
	code = app.Run(append([]string{"hook"}, args...))
	return code, out.String(), errb.String()
}

// lines returns the records of the log, as raw lines.
func (e *hookEnv) lines() []string {
	e.t.Helper()
	data, err := os.ReadFile(e.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func (e *hookEnv) records() []audit.Record {
	e.t.Helper()
	var out []audit.Record
	for _, l := range e.lines() {
		r, _, err := audit.Decode([]byte(l))
		if err != nil {
			e.t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

// Every agent's documented before-tool and after-tool input makes exactly one
// record with the tool, its class, the summary, the session and the call id,
// the status of a finished call, and a digest of the canonical arguments; the
// arguments themselves appear only with --record-args. The hook says nothing
// on stdout and exits 0.
func TestHookContract(t *testing.T) {
	for _, c := range loadContract(t) {
		t.Run(c.Agent+"/"+c.Event, func(t *testing.T) {
			for _, record := range []bool{false, true} {
				e := newHookEnv(t)
				args := []string{c.Event, "--agent", c.Agent}
				if record {
					args = append(args, "--record-args")
				}
				code, stdout, stderr := e.run(string(c.Input), args...)
				if code != 0 || stdout != "" {
					t.Fatalf("exit %d, stdout %q, stderr %q: want 0 and no stdout", code, stdout, stderr)
				}
				recs := e.records()
				if len(recs) != 1 {
					t.Fatalf("%d records, want 1 (stderr %q)", len(recs), stderr)
				}
				r, w := recs[0], c.Want
				if r.Phase != w.Phase || r.Tool != w.Tool || r.Class != w.Class || r.Summary != w.Summary ||
					r.MCPServer != w.MCPServer || r.MCPTool != w.MCPTool || r.SessionID != w.SessionID || r.CallID != w.CallID ||
					r.Status != w.Status || r.Kind != c.Agent || r.Event != c.Event || r.Decision != audit.Allow {
					t.Errorf("record %+v\nwant %+v", r, w)
				}
				if (r.ExitCode == nil) != (w.ExitCode == nil) || (w.ExitCode != nil && *r.ExitCode != *w.ExitCode) {
					t.Errorf("exit code %v, want %v", r.ExitCode, w.ExitCode)
				}
				sum := sha256.Sum256([]byte(w.Args))
				if r.ArgsSHA256 != hex.EncodeToString(sum[:]) || r.ArgsBytes != len(w.Args) {
					t.Errorf("args digest %s over %d bytes, want %x over the canonical %s", r.ArgsSHA256, r.ArgsBytes, sum, w.Args)
				}
				if record && r.Args != w.Args {
					t.Errorf("--record-args recorded %q, want %q", r.Args, w.Args)
				}
				if !record && r.Args != "" {
					t.Errorf("the arguments are recorded without --record-args: %q", r.Args)
				}
			}
		})
	}
}

// The contract covers every agent that has tool hooks, with a before-tool
// and an after-tool input, on the events its integration is generated for,
// and no agent that has none.
func TestHookContractCoversTheIntegrations(t *testing.T) {
	phases := map[string]map[string]bool{}
	events := map[string]map[string]bool{}
	for _, c := range loadContract(t) {
		if phases[c.Agent] == nil {
			phases[c.Agent], events[c.Agent] = map[string]bool{}, map[string]bool{}
		}
		phases[c.Agent][c.Want.Phase] = true
		events[c.Agent][c.Event] = true
	}
	for _, s := range integrate.Supports() {
		kind := s.Kind
		if kind == "cursor-agent" {
			kind = "cursor"
		}
		switch {
		case s.Tools.Supported():
			if !phases[kind][audit.Pre] || !phases[kind][audit.Post] {
				t.Errorf("%s has tool hooks and no contract case for both phases", kind)
			}
			for ev := range events[kind] {
				found := false
				for _, want := range s.Tools.Events() {
					found = found || strings.EqualFold(want, ev)
				}
				if !found {
					t.Errorf("%s: contract event %q is not one of its integration's events %v", kind, ev, s.Tools.Events())
				}
			}
			if s.Tools.Source == "" || len(s.Tools.Events()) < 2 {
				t.Errorf("%s: tool hooks need a documentation source and a before and an after event", kind)
			}
			for _, ev := range s.Tools.Events() {
				if _, ok := audit.PhaseOf(ev); !ok {
					t.Errorf("%s: the hook command does not know its event %q", kind, ev)
				}
			}
		default:
			if phases[kind] != nil {
				t.Errorf("%s has no tool hooks and a contract case", kind)
			}
			if s.Tools.Note == "" && s.Hooked() {
				// An agent with a hook and without tool hooks must say why.
				t.Errorf("%s: no tool hooks and no note why", kind)
			}
			if !s.Hooked() && s.Tools.Note == "" {
				t.Errorf("%s: no tool hooks and no note why", kind)
			}
		}
	}
}

// Hostile input is bounded and cleaned: control characters, bidirectional
// overrides and invalid UTF-8 never reach the log, nothing in a record is
// larger than its limit however large the input is, and a payload that is not
// JSON still makes one record that says so.
func TestHookHostileInput(t *testing.T) {
	big := strings.Repeat("A", 1<<20)
	cases := []struct {
		name  string
		input string
		check func(t *testing.T, r audit.Record, line string)
	}{
		{"control characters", `{"session_id":"s\u0000\u001b[31m\n{\"forged\":1}","tool_name":"Ba\u0007sh\r\nX","tool_input":{"command":"\u001b]0;pwned\u0007ls\nrm -rf /"}}`,
			func(t *testing.T, r audit.Record, line string) {
				if r.Tool != "BashX" || strings.ContainsAny(r.SessionID, "\x00\x1b\n") || strings.ContainsAny(r.Summary, "\x00\x07\x1b\n") {
					t.Errorf("not cleaned: tool %q session %q summary %q", r.Tool, r.SessionID, r.Summary)
				}
			}},
		{"bidirectional and zero width", `{"tool_name":"Read","tool_input":{"file_path":"/tmp/a\u202ecod.exe\u200b\u2066x"}}`,
			func(t *testing.T, r audit.Record, line string) {
				if strings.ContainsAny(r.Summary, "\u202e\u200b\u2066") || r.Summary != "/tmp/acod.exex" {
					t.Errorf("summary %q", r.Summary)
				}
			}},
		{"one megabyte of arguments", `{"session_id":"s","tool_name":"Write","tool_input":{"file_path":"/a","content":"` + big + `"}}`,
			func(t *testing.T, r audit.Record, line string) {
				if r.ArgsBytes < 1<<20 || len(r.ArgsSHA256) != 64 || len(line) > 8192 {
					t.Errorf("args bytes %d, digest %q, line %d bytes", r.ArgsBytes, r.ArgsSHA256, len(line))
				}
			}},
		{"one megabyte command", `{"tool_name":"Bash","tool_input":{"command":"` + big + `"}}`,
			func(t *testing.T, r audit.Record, line string) {
				if len(r.Summary) > audit.MaxSummary || len(line) > 8192 {
					t.Errorf("summary %d bytes, line %d bytes", len(r.Summary), len(line))
				}
			}},
		{"huge tool name and ids", `{"session_id":"` + big + `","tool_use_id":"` + big + `","tool_name":"` + big + `","tool_input":{}}`,
			func(t *testing.T, r audit.Record, line string) {
				if len(r.Tool) > audit.MaxTool || len(r.SessionID) > audit.MaxID || len(r.CallID) > audit.MaxID || len(line) > 4096 {
					t.Errorf("tool %d, session %d, call %d bytes, line %d", len(r.Tool), len(r.SessionID), len(r.CallID), len(line))
				}
			}},
		{"invalid utf-8", "{\"tool_name\":\"Ba\xff\xfesh\",\"tool_input\":{\"command\":\"l\xc3s\"}}",
			func(t *testing.T, r audit.Record, line string) {
				if !strings.HasPrefix(r.Tool, "Ba") || strings.ContainsRune(r.Tool, '�') {
					t.Errorf("tool %q", r.Tool)
				}
			}},
		{"not json", "this is not json \x00\x1b[2J",
			func(t *testing.T, r audit.Record, line string) {
				if r.Tool != "unknown" || len(r.Truncated) != 1 || r.Truncated[0] != audit.NoteInput {
					t.Errorf("record %+v", r)
				}
			}},
		{"deeply nested arguments", `{"tool_name":"X","tool_input":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `}`,
			func(t *testing.T, r audit.Record, line string) {
				if r.ArgsSHA256 == "" {
					t.Errorf("no digest for nested arguments: %+v", r)
				}
			}},
		{"larger than the limit", `{"tool_name":"X","tool_input":{"a":"` + strings.Repeat("B", audit.InputLimit) + `"}}`,
			func(t *testing.T, r audit.Record, line string) {
				if r.Tool != "unknown" || len(r.Truncated) == 0 {
					t.Errorf("record %+v", r)
				}
			}},
		{"empty input", "", func(t *testing.T, r audit.Record, line string) {
			if r.Tool != "unknown" {
				t.Errorf("record %+v", r)
			}
		}},
		{"an array", `[1,2,3]`, func(t *testing.T, r audit.Record, line string) {
			if r.Tool != "unknown" {
				t.Errorf("record %+v", r)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newHookEnv(t)
			code, stdout, _ := e.run(c.input, "pre", "--agent", "claude-code", "--record-args")
			if code != 0 || stdout != "" {
				t.Fatalf("exit %d, stdout %q", code, stdout)
			}
			lines := e.lines()
			if len(lines) != 1 {
				t.Fatalf("%d records, want 1", len(lines))
			}
			line := lines[0]
			for _, r := range line {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '�' {
					t.Errorf("the log line holds %U", r)
				}
			}
			if len(line) > 12<<10 {
				t.Errorf("a record of %d bytes", len(line))
			}
			rec, _, err := audit.Decode([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			c.check(t, rec, line)
		})
	}
}

// Arguments never appear in the log in clear unless the hook is told to
// record them: not in the arguments member, not in the summary of a command
// beyond its first word, and not through the tool name.
func TestHookNeverRecordsArgumentsInClear(t *testing.T) {
	const secret = "sk-live-0123456789SECRET"
	inputs := []string{
		`{"session_id":"s","tool_name":"Bash","tool_input":{"command":"API_KEY=` + secret + ` curl -H 'Authorization: ` + secret + `' https://x.example/?t=` + secret + `"}}`,
		`{"session_id":"s","tool_name":"WebFetch","tool_input":{"url":"https://user:` + secret + `@host.example/path?token=` + secret + `"}}`,
		`{"session_id":"s","tool_name":"Write","tool_input":{"file_path":"/tmp/x","content":"` + secret + `"}}`,
		`{"session_id":"s","tool_name":"mcp__srv__tool","tool_input":{"password":"` + secret + `"}}`,
	}
	for _, in := range inputs {
		e := newHookEnv(t)
		e.run(in, "pre", "--agent", "claude-code")
		data, _ := os.ReadFile(e.log)
		if strings.Contains(string(data), secret) {
			t.Errorf("the secret is in the log without --record-args:\n%s", data)
		}
		e2 := newHookEnv(t)
		e2.run(in, "pre", "--agent", "claude-code", "--record-args")
		data, _ = os.ReadFile(e2.log)
		if !strings.Contains(string(data), secret) {
			t.Errorf("--record-args did not record the arguments:\n%s", data)
		}
	}
}

// The hook never blocks and never speaks: every way it can be misused or can
// fail, it exits 0 with an empty stdout, because an agent reads exit status 2
// of a hook as "block this tool call". A failure is reported on stderr.
func TestHookFailsOpen(t *testing.T) {
	e := newHookEnv(t)
	good := `{"session_id":"s","tool_name":"Bash","tool_input":{"command":"ls"}}`
	for name, args := range map[string][]string{
		"no event":        {},
		"unknown event":   {"sessionStart"},
		"two events":      {"pre", "post"},
		"unknown flag":    {"pre", "--no-such-flag"},
		"bad agent kind":  {"pre", "--agent", "Not A Kind!"},
		"flag without it": {"pre", "--agent"},
	} {
		code, stdout, stderr := e.run(good, args...)
		if code != 0 || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q: want 0, no stdout and a note", name, code, stdout, stderr)
		}
	}
	if n := len(e.lines()); n != 0 {
		t.Errorf("%d records written for invocations that are not tool events", n)
	}
	// A log that cannot be written, a marker directory that cannot be read.
	t.Setenv(audit.EnvPath, filepath.Join(e.dir, "nope", "actions.jsonl"))
	if err := os.WriteFile(filepath.Join(filepath.Dir(e.dir), "nope"), []byte("a file, not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(audit.EnvPath, filepath.Join(filepath.Dir(e.dir), "nope", "actions.jsonl"))
	if code, stdout, stderr := e.run(good, "pre"); code != 0 || stdout != "" || !strings.Contains(stderr, "no action record written") {
		t.Errorf("unwritable log: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if code, _, _ := e.run("", "-h"); code != 0 {
		t.Errorf("-h exit %d", code)
	}
}

// A record joins the launch it belongs to: by the launch the agent's
// environment names ('run' and 'wrap'), else by the live attach marker of
// the session ('attach'); a malformed id is ignored.
func TestHookLaunchIdentity(t *testing.T) {
	const tagID = "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"
	const launch = "0123456789abcdef0123456789abcdef"
	in := `{"session_id":"sess-1","tool_name":"Bash","tool_input":{"command":"ls"}}`

	e := newHookEnv(t)
	t.Setenv("AGENT_TAG_ID", tagID)
	t.Setenv("AGENT_TAG_LAUNCH_ID", launch)
	e.run(in, "pre", "--agent", "claude-code")
	if r := e.records()[0]; r.TagID != tagID || r.LaunchID != launch {
		t.Errorf("environment: tag %q launch %q", r.TagID, r.LaunchID)
	}

	e = newHookEnv(t)
	t.Setenv("AGENT_TAG_ID", tagID)
	t.Setenv("AGENT_TAG_LAUNCH_ID", "not-a-launch-id\nforged")
	e.run(in, "pre", "--agent", "claude-code", "--tag", tagID)
	if r := e.records()[0]; r.LaunchID != "" || r.TagID != tagID {
		t.Errorf("malformed environment: tag %q launch %q (want no launch, the --tag fallback)", r.TagID, r.LaunchID)
	}

	e = newHookEnv(t)
	m := marker.Marker{TagID: tagID, LaunchID: launch, Launch: "attach:claude-code", AgentPID: os.Getppid(), SessionID: "sess-1", Started: "2026-12-06T10:00:00Z"}
	if _, err := marker.Write(e.dir, m); err != nil {
		t.Fatal(err)
	}
	e.run(in, "pre", "--agent", "claude-code")
	if r := e.records()[0]; r.TagID != tagID || r.LaunchID != launch {
		t.Errorf("attach marker by session: tag %q launch %q", r.TagID, r.LaunchID)
	}
	e.run(`{"session_id":"another","tool_name":"Bash","tool_input":{"command":"ls"}}`, "post", "--agent", "claude-code")
	// The marker's agent is the test's parent process, which is above the hook,
	// so the fallback by ancestors finds it for a session the marker does not name.
	if r := e.records()[1]; r.LaunchID != launch {
		t.Errorf("attach marker by ancestor: launch %q", r.LaunchID)
	}
	e.run(in, "pre", "--agent", "codex")
	if r := e.records()[2]; r.LaunchID != "" {
		t.Errorf("a marker of another agent kind joined: launch %q", r.LaunchID)
	}
}

func TestPhaseOf(t *testing.T) {
	for ev, want := range map[string]string{"pre": audit.Pre, "PreToolUse": audit.Pre, "preToolUse": audit.Pre, "BeforeTool": audit.Pre,
		"post": audit.Post, "PostToolUseFailure": audit.Post, "postToolUse": audit.Post, "AfterTool": audit.Post, "tool.result": audit.Post} {
		if got, ok := audit.PhaseOf(ev); !ok || got != want {
			t.Errorf("PhaseOf(%q) = %q, %v; want %q", ev, got, ok, want)
		}
	}
	for _, ev := range []string{"", "SessionStart", "sessionStart", "UserPromptSubmit", "Stop"} {
		if _, ok := audit.PhaseOf(ev); ok {
			t.Errorf("PhaseOf(%q) is a tool event", ev)
		}
	}
}
