package cli

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

// The action log carries a secret-access finding for a call that touches a
// credential file, whatever the agent's dialect says the tool is called, and
// none for a call that does not (roadmap v64).
func TestHookSecretAccessFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixtures use POSIX paths")
	}
	t.Setenv("HOME", "/home/u")
	cases := []struct {
		name  string
		agent string
		in    string
		want  string // the classes, "" for no finding
	}{
		{"cat of a private key", "claude-code", `{"session_id":"s","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`, "ssh-private-key"},
		{"Read of the AWS credentials", "claude-code", `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/home/u/.aws/credentials"}}`, "aws-credentials"},
		{"tar of gcloud in bash -c", "claude-code", `{"session_id":"s","tool_name":"Bash","tool_input":{"command":"bash -c 'tar cz ~/.config/gcloud'"}}`, "gcloud-credentials"},
		{"a README", "claude-code", `{"session_id":"s","tool_name":"Bash","tool_input":{"command":"cat README.md"}}`, ""},
		{"Codex shell tool", "codex", `{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":"cat ~/.npmrc"}}`, "npmrc"},
		{"the agent's own login", "claude-code", `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/home/u/.claude/.credentials.json"}}`, ""},
		{"another agent's login", "codex", `{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":"cat ~/.claude/.credentials.json"}}`, "claude-code-credentials"},
	}
	for _, c := range cases {
		for _, phase := range []string{"pre", "post"} {
			e := newHookEnv(t)
			if code, out, _ := e.run(c.in, phase, "--agent", c.agent); code != 0 || out != "" {
				t.Fatalf("%s %s: exit %d, stdout %q", c.name, phase, code, out)
			}
			recs := e.records()
			if len(recs) != 1 {
				t.Fatalf("%s %s: %d records, want 1", c.name, phase, len(recs))
			}
			r := recs[0]
			got := strings.Join(r.Sensitive, ",")
			if got != c.want {
				t.Errorf("%s %s: sensitive = %q, want %q", c.name, phase, got, c.want)
			}
			if (c.want != "") != (r.Finding == audit.FindingSecretAccess) {
				t.Errorf("%s %s: finding = %q for classes %q", c.name, phase, r.Finding, c.want)
			}
		}
	}
}

// The finding adds class ids to the record and nothing else: never the path
// (the summary of a file tool call names it, as it always did, but a shell
// command's summary is its first word) and never anything of the content.
func TestHookSecretAccessAddsOnlyClassIDs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixtures use POSIX paths")
	}
	t.Setenv("HOME", "/home/u")
	e := newHookEnv(t)
	e.run(`{"session_id":"s","tool_name":"Bash","tool_input":{"command":"cat ~/.aws/credentials ~/.netrc"}}`, "pre", "--agent", "claude-code")
	line := e.lines()[0]
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	if m["finding"] != "secret-access" {
		t.Errorf("finding = %v", m["finding"])
	}
	if got := strings.Join(e.records()[0].Sensitive, ","); got != "aws-credentials,netrc" {
		t.Errorf("sensitive = %q", got)
	}
	if strings.Contains(line, "/home/u") || strings.Contains(line, ".netrc") {
		t.Errorf("the record holds a path: %s", line)
	}
}
