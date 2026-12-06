package approval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
)

func callOf(t *testing.T, tool string, input string, cwd string) audit.Call {
	t.Helper()
	doc := `{"tool_name":` + jsonString(tool) + `,"tool_input":` + input
	if cwd != "" {
		doc += `,"cwd":` + jsonString(cwd)
	}
	doc += `}`
	return audit.Parse(audit.Options{Kind: "claude-code", Phase: audit.Pre}, []byte(doc), true)
}

func bash(t *testing.T, cmd string) audit.Call {
	return callOf(t, "Bash", `{"command":`+jsonString(cmd)+`}`, "")
}

func mustPolicy(t *testing.T, doc string) *HookPolicy {
	t.Helper()
	p, err := ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParsePolicyRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not JSON":                      `{`,
		"more than one value":           `{"v":1,"require_approval":[]} {}`,
		"an unknown member":             `{"v":1,"require_approval":[],"extra":1}`,
		"a wrong version":               `{"v":2,"require_approval":[]}`,
		"a wrong mode":                  `{"v":1,"mode":"block","require_approval":[]}`,
		"a relative workspace":          `{"v":1,"workspace":"proj","require_approval":[]}`,
		"a rule without an id":          `{"v":1,"require_approval":[{"commands":["git push"]}]}`,
		"a bad id":                      `{"v":1,"require_approval":[{"id":"has space","commands":["git push"]}]}`,
		"a repeated id":                 `{"v":1,"require_approval":[{"id":"a","commands":["x"]},{"id":"a","commands":["y"]}]}`,
		"a rule without a matcher":      `{"v":1,"require_approval":[{"id":"a"}]}`,
		"an empty entry":                `{"v":1,"require_approval":[{"id":"a","commands":[" "]}]}`,
		"an unknown class":              `{"v":1,"require_approval":[{"id":"a","classes":["network"]}]}`,
		"a relative path":               `{"v":1,"require_approval":[{"id":"a","paths":["etc/*"]}]}`,
		"a message that is too long":    `{"v":1,"require_approval":[{"id":"a","commands":["x"],"message":"` + strings.Repeat("m", 600) + `"}]}`,
		"an unknown member of a rule":   `{"v":1,"require_approval":[{"id":"a","commands":["x"],"regex":"."}]}`,
		"a control character in a glob": "{\"v\":1,\"require_approval\":[{\"id\":\"a\",\"tools\":[\"Ba\\nsh\"]}]}",
	} {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if p := mustPolicy(t, `{"v":1,"require_approval":[{"id":"a","commands":["x"]}]}`); p.Mode != ModeReport || p.Enforced() {
		t.Errorf("the default mode must be report, got %q", p.Mode)
	}
	if p := mustPolicy(t, `{"v":1,"mode":"enforce","require_approval":[]}`); !p.Enforced() {
		t.Error("enforce mode is not enforced")
	}
	var nilPolicy *HookPolicy
	if nilPolicy.Enforced() || nilPolicy.Match(bash(t, "git push"), "") != nil {
		t.Error("a nil policy gates something")
	}
}

func TestCommandRules(t *testing.T) {
	p := mustPolicy(t, `{"v":1,"mode":"enforce","require_approval":[
		{"id":"push","commands":["git push"]},
		{"id":"tf","commands":["terraform apply","kubectl delete"]},
		{"id":"rm","commands":["rm -rf"]}]}`)
	cases := []struct {
		cmd  string
		rule string
	}{
		{"git push", "push"},
		{"git push origin main", "push"},
		{"cd /repo && git push origin main", "push"},
		{"git status; git push", "push"},
		{"git status | cat && (git push)", "push"},
		{"FOO=bar /usr/bin/git push", "push"},
		{"sudo git push", "push"},
		{"sudo -u root env GIT_SSH=x git push", "push"},
		{"git   push", "push"},
		{`git "push" origin`, "push"},
		{`bash -c "git push origin main"`, "push"},
		{`sh -lc 'cd x && git push'`, "push"},
		{`bash -c "bash -c 'git push'"`, "push"},
		{"echo hi\ngit push", "push"},
		{"terraform apply -auto-approve", "tf"},
		{"kubectl delete pod x", "tf"},
		{"rm -rf /tmp/x", "rm"},
		{"git pushx", ""},
		{"git status", ""},
		{"echo git push", ""},
		{`echo "git push"`, ""},
		{"git", ""},
		{"", ""},
		{"terraform plan", ""},
	}
	for _, c := range cases {
		r := p.Match(bash(t, c.cmd), "")
		got := ""
		if r != nil {
			got = r.ID
		}
		if got != c.rule {
			t.Errorf("%q: rule %q, want %q", c.cmd, got, c.rule)
		}
	}
}

func TestToolClassMCPAndHostRules(t *testing.T) {
	p := mustPolicy(t, `{"v":1,"require_approval":[
		{"id":"shell-anything","tools":["BASH"],"commands":["curl"]},
		{"id":"prod-mcp","mcp_servers":["prod-*"]},
		{"id":"danger-tool","mcp_tools":["delete_*"]},
		{"id":"web","classes":["web"],"hosts":["*.internal.example.com"]}]}`)
	mcp := func(server, tool string) audit.Call {
		return callOf(t, "mcp__"+server+"__"+tool, `{}`, "")
	}
	for name, c := range map[string]struct {
		call audit.Call
		rule string
	}{
		"a tool name matches without regard to case": {bash(t, "curl https://x"), "shell-anything"},
		"the tool matches and the command does not":  {bash(t, "ls"), ""},
		"an MCP server by glob":                      {mcp("prod-db", "query"), "prod-mcp"},
		"another MCP server":                         {mcp("staging-db", "query"), ""},
		"an MCP tool by glob":                        {mcp("staging-db", "delete_row"), "danger-tool"},
		"a web host by glob":                         {callOf(t, "WebFetch", `{"url":"https://wiki.internal.example.com/x?y=1"}`, ""), "web"},
		"a web host that is not listed":              {callOf(t, "WebFetch", `{"url":"https://example.com/"}`, ""), ""},
		"a web host with user info":                  {callOf(t, "WebFetch", `{"url":"https://a:b@wiki.internal.example.com:8443/"}`, ""), "web"},
	} {
		got := ""
		if r := p.Match(c.call, ""); r != nil {
			got = r.ID
		}
		if got != c.rule {
			t.Errorf("%s: rule %q, want %q", name, got, c.rule)
		}
	}
}

func TestWorkspaceRules(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A link inside the workspace that points out of it.
	if err := os.Symlink(outside, filepath.Join(ws, "escape")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	p := mustPolicy(t, `{"v":1,"require_approval":[{"id":"outside","outside_workspace":true},{"id":"env","paths":["*/.env","*/.ssh/*"]}]}`)
	write := func(path string) audit.Call {
		return callOf(t, "Write", `{"file_path":`+jsonString(path)+`}`, ws)
	}
	for name, c := range map[string]struct {
		path string
		rule string
	}{
		"a file in the workspace":      {filepath.Join(ws, "src", "a.go"), ""},
		"a relative path in it":        {"src/a.go", ""},
		"a new file in it":             {filepath.Join(ws, "new", "deep", "x.txt"), ""},
		"a file outside":               {filepath.Join(outside, "x"), "outside"},
		"a parent of the workspace":    {"../x", "outside"},
		"a dot dot out and back in":    {"src/../src/a.go", ""},
		"a link that leads out":        {filepath.Join(ws, "escape", "x"), "outside"},
		"an env file inside":           {filepath.Join(ws, ".env"), "env"},
		"a key file inside":            {filepath.Join(ws, ".ssh", "id_ed25519"), "env"},
		"the workspace itself":         {ws, ""},
		"a sibling with the same stem": {ws + "-other/x", "outside"},
	} {
		got := ""
		if r := p.Match(write(c.path), WorkspaceOf(write(c.path))); r != nil {
			got = r.ID
		}
		if got != c.rule {
			t.Errorf("%s (%s): rule %q, want %q", name, c.path, got, c.rule)
		}
	}
	// A shell command is gated by the paths it touches (version 57); one that touches none is not,
	// and a policy workspace overrides the hook input's.
	if r := p.Match(bash(t, "ls /etc"), ws); r == nil || r.ID != "outside" {
		t.Errorf("a shell command that lists /etc was not gated by the outside rule: %v", r)
	}
	if r := p.Match(bash(t, "ls src"), ws); r != nil {
		t.Errorf("a shell command inside the workspace was gated by a path rule: %s", r.ID)
	}
	if r := p.Match(bash(t, "echo hello"), ws); r != nil {
		t.Errorf("a shell command without a path was gated by a path rule: %s", r.ID)
	}
	pw := mustPolicy(t, `{"v":1,"workspace":`+jsonString(outside)+`,"require_approval":[{"id":"outside","outside_workspace":true}]}`)
	if r := pw.Match(write(filepath.Join(outside, "x")), ws); r != nil {
		t.Errorf("the policy's workspace did not win: %s", r.ID)
	}
}

func TestLoadPolicyMergesAndNeverRelaxes(t *testing.T) {
	dir := t.TempDir()
	machine := filepath.Join(dir, "machine.json")
	user := filepath.Join(dir, "user.json")
	missing := filepath.Join(dir, "missing.json")
	write := func(p, doc string) {
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(machine, `{"v":1,"mode":"enforce","require_approval":[{"id":"m","commands":["git push"]}]}`)
	write(user, `{"v":1,"mode":"report","require_approval":[{"id":"u","commands":["npm publish"]}]}`)
	var checked []string
	check := func(p string) error { checked = append(checked, filepath.Base(p)); return nil }
	pol, err := LoadPolicy(Source{Path: machine, Check: check}, Source{Path: user}, Source{Path: missing, Check: check})
	if err != nil {
		t.Fatal(err)
	}
	if !pol.Enforced() || len(pol.Rules) != 2 || len(pol.Sources) != 2 {
		t.Errorf("merged: %+v", pol)
	}
	if strings.Join(checked, ",") != "machine.json" {
		t.Errorf("the ownership check ran for %v: only existing files are checked", checked)
	}
	// The user's report mode cannot relax the machine's enforce mode, in either order.
	pol, err = LoadPolicy(Source{Path: user}, Source{Path: machine})
	if err != nil || !pol.Enforced() {
		t.Errorf("order: %+v %v", pol, err)
	}
	write(user, `{"v":1,"require_approval":[{"id":"m","commands":["npm publish"]}]}`)
	if _, err := LoadPolicy(Source{Path: machine}, Source{Path: user}); err == nil || !strings.Contains(err.Error(), "used") && !strings.Contains(err.Error(), "is in") {
		t.Errorf("the same rule id in two files: %v", err)
	}
	if pol, err := LoadPolicy(Source{Path: missing}); pol != nil || err != nil {
		t.Errorf("no file: %v %v", pol, err)
	}
	write(user, `{"v":1,"mode":"enforce","require_approval":[{"id":"u","commands":[`)
	if _, err := LoadPolicy(Source{Path: user}); err == nil {
		t.Error("a broken file was accepted")
	}
	failing := func(string) error { return os.ErrPermission }
	if _, err := LoadPolicy(Source{Path: machine, Check: failing}); err == nil {
		t.Error("a file that fails the ownership check was read")
	}
}

func TestAuthZENPolicyMember(t *testing.T) {
	p := mustPolicy(t, `{"v":1,"authzen":{"url":"https://pdp.example.com","cache_ttl":"30s","launch":true}}`)
	if p.AuthZEN == nil || p.AuthZEN.OnError != "deny" || p.AuthZEN.Timeout == 0 || !p.AuthZEN.Launch || p.AuthZEN.CacheTTL != authzen.Duration(30*time.Second) {
		t.Errorf("authzen: %+v", p.AuthZEN)
	}
	for _, doc := range []string{
		`{"v":1,"authzen":{"url":"http://pdp.example.com"}}`,
		`{"v":1,"authzen":{}}`,
		`{"v":1,"authzen":{"url":"https://pdp.example.com","on_error":"shrug"}}`,
		`{"v":1,"authzen":{"url":"https://pdp.example.com","extra":1}}`,
	} {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s was accepted", doc)
		}
	}
	// One policy decision point: the user's file cannot add a second one beside the machine's, or replace it.
	dir := t.TempDir()
	write := func(name, doc string) Source {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return Source{Path: path}
	}
	machine := write("machine.json", `{"v":1,"authzen":{"url":"https://pdp.example.com"}}`)
	user := write("user.json", `{"v":1,"authzen":{"url":"https://other.example.com"}}`)
	if _, err := LoadPolicy(machine, user); err == nil || !strings.Contains(err.Error(), "authzen is set in") {
		t.Errorf("two authzen members: %v", err)
	}
	plain := write("plain.json", `{"v":1,"deny":[{"id":"x","tools":["Bash"]}]}`)
	pol, err := LoadPolicy(machine, plain)
	if err != nil || pol.AuthZEN == nil || pol.AuthZEN.URL != "https://pdp.example.com" {
		t.Errorf("the machine's authzen with a user file that sets none: %+v %v", pol, err)
	}
}
