package catalog

import (
	"fmt"
	"strings"
	"testing"
)

func TestEmbeddedCatalogParses(t *testing.T) {
	c := Default()
	if len(c.Agents) < 20 {
		t.Fatalf("the embedded catalog lists %d agents, want at least 20", len(c.Agents))
	}
	for _, kind := range []string{"aider", "goose", "cline", "continue", "windsurf", "amp", "kiro", "qwen-code", "crush", "opencode", "copilot-cli"} {
		if c.Kind(kind) == nil {
			t.Errorf("the catalog has no %s", kind)
		}
	}
}

// Every agent states where its facts come from and, when it has a process of
// its own, where it lives; an agent that runs inside an editor has no process
// names, on purpose.
func TestEveryAgentIsSourced(t *testing.T) {
	for _, a := range Default().Agents {
		if len(a.Sources) == 0 {
			t.Errorf("%s: no sources", a.Kind)
		}
		for _, s := range a.Sources {
			if !strings.Contains(s, "http") && !strings.Contains(s, "MEASURED") {
				t.Errorf("%s: source %q names no URL", a.Kind, s)
			}
		}
		switch a.ClassOf() {
		case ClassExtension, ClassEditor:
			if len(a.ProcessNames) > 0 {
				t.Errorf("%s: class %s must not list process names (they would flag every editor session)", a.Kind, a.Class)
			}
		case ClassCloud:
			// A cloud agent has no process on an endpoint: it is recognized by
			// its identity, which says so even when it has none (TestCloudIdentity).
			if len(a.ProcessNames) > 0 || len(a.CmdlineMarkers) > 0 {
				t.Errorf("%s: class cloud must not list process names or markers", a.Kind)
			}
		default:
			if len(a.ProcessNames) == 0 && len(a.CmdlineMarkers) == 0 {
				t.Errorf("%s: no process name and no command line marker: nothing can recognize it", a.Kind)
			}
		}
		// An editor is not an agent's program: it has no process names and its
		// entry exists for the configuration files of its agent mode.
		if len(a.Executables) == 0 && a.ClassOf() != ClassEditor && a.ClassOf() != ClassCloud {
			t.Errorf("%s: no documented install location (executables)", a.Kind)
		}
		for _, x := range a.Executables {
			if x.Source == "" {
				t.Errorf("%s: executable %s %s has no source", a.Kind, x.OS, x.Path)
			}
		}
	}
}

// The agents' own names and markers must not collide with the editors and
// browsers the egress rules leave out, or an agent would be hidden by them.
func TestAgentNamesDoNotHideBehindEditors(t *testing.T) {
	c := Default()
	skip := map[string]bool{}
	for _, n := range append(append([]string{}, c.Editors...), c.Browsers...) {
		skip[strings.ToLower(n)] = true
	}
	for _, a := range c.Agents {
		for _, n := range a.ProcessNames {
			if skip[strings.ToLower(n)] {
				t.Errorf("%s: process name %s is also an editor or browser name, so the egress rules would leave the agent out", a.Kind, n)
			}
		}
	}
}

func TestMatch(t *testing.T) {
	c := Default()
	cases := []struct {
		name, orig, cmd, kind, via string
	}{
		{"claude", "", "", "claude-code", ViaName},
		{"Goose.EXE", "", "", "goose", ViaName},
		{"node", "", "node /usr/lib/node_modules/@qwen-code/qwen-code/scripts/cli-entry.js -p hi", "qwen-code", ViaCommandLine},
		{"python3", "", "/home/u/.local/share/uv/tools/aider-chat/bin/python /home/u/.local/bin/aider --no-git", "aider", ViaCommandLine},
		{"python3", "", "python3 -m aider", "aider", ViaCommandLine},
		{"cmd.exe", "", `cmd.exe /c "C:\Users\u\AppData\Roaming\npm\qwen.cmd" -p hi`, "qwen-code", ViaShim},
		{"renamed.exe", "kimi.exe", "", "kimi-cli", ViaOriginalName},
	}
	for _, tc := range cases {
		a, via := c.Match(tc.name, tc.orig, tc.cmd)
		if a == nil || a.Kind != tc.kind || via != tc.via {
			t.Errorf("Match(%q, %q, %q) = %v, %q; want %s via %s", tc.name, tc.orig, tc.cmd, a, via, tc.kind, tc.via)
		}
	}
	for _, n := range []string{"bash", "node", "python3", "chrome", "code", "grep"} {
		if a, via := c.Match(n, "", n+" --version"); a != nil {
			t.Errorf("Match(%q) = %s via %s: an ordinary process is not an agent", n, a.Kind, via)
		}
	}
}

func TestSearch(t *testing.T) {
	c := Default()
	kinds := func(as []*Agent) string {
		var k []string
		for _, a := range as {
			k = append(k, a.Kind)
		}
		return strings.Join(k, ",")
	}
	if got := kinds(c.Search()); strings.Count(got, ",") != len(c.Agents)-1 {
		t.Errorf("no terms must return every agent, got %s", got)
	}
	if got := kinds(c.Search("anthropic")); got != "claude-code" {
		t.Errorf("search anthropic = %s", got)
	}
	if got := kinds(c.Search("  QWEN ", "node")); got != "qwen-code" {
		t.Errorf("terms are case-insensitive, trimmed and all must match: search qwen node = %s", got)
	}
	if got := kinds(c.Search("kiro", "anthropic")); got != "" {
		t.Errorf("search kiro anthropic = %q, want none", got)
	}
	if got := kinds(c.Search("extension")); !strings.Contains(got, "roo-code") {
		t.Errorf("search extension must find the class: %s", got)
	}
}

func TestParseRejects(t *testing.T) {
	base := `{"v":2,"agents":[%s],"launchers":[],"interpreters":[],"script_hosts":[],"llm_api_domains":[],"browsers":[],"editors":[]}`
	agent := func(extra string) string {
		return `{"kind":"x","name":"X","process_names":[],"cmdline_markers":[],"shims":[],"signers":[],"llm_domains":[]` + extra + `}`
	}
	for name, extra := range map[string]string{
		"class":      `,"class":"toaster"`,
		"exe os":     `,"executables":[{"os":"beos","path":"/x"}]`,
		"exe path":   `,"executables":[{"os":"linux","path":""}]`,
		"unknown":    `,"colour":"red"`,
		"bad domain": `,"llm_domains":["API.Example.com"]`,
	} {
		doc := strings.Replace(base, "%s", agent(extra), 1)
		if name == "bad domain" {
			doc = strings.Replace(base, "%s", strings.Replace(agent(""), `"llm_domains":[]`, `"llm_domains":["API.Example.com"]`, 1), 1)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse accepted %s", name, doc)
		}
	}
	if _, err := Parse([]byte(strings.Replace(base, "%s", agent(`,"class":"extension","executables":[{"os":"linux","path":"~/x"}]`), 1))); err != nil {
		t.Errorf("a valid extension entry was rejected: %v", err)
	}
}

// Every cloud agent states how it shows up on its platform, or says that its
// vendor documents none, and every shape it names has a source.
func TestCloudIdentity(t *testing.T) {
	c := Default()
	cloud := c.CloudAgents()
	if len(cloud) < 5 {
		t.Fatalf("the catalog lists %d cloud agents, want at least 5", len(cloud))
	}
	documented, undocumented := 0, 0
	for _, a := range cloud {
		id := a.Identity
		if id == nil {
			t.Fatalf("%s: a cloud agent without an identity", a.Kind)
		}
		if id.Documented {
			documented++
		} else {
			undocumented++
			if !strings.HasPrefix(id.Note, NoIdentityDocumented) {
				t.Errorf("%s: the note of an agent with no identity starts %q, not %q", a.Kind, id.Note[:min(len(id.Note), 30)], NoIdentityDocumented)
			}
		}
	}
	if documented == 0 || undocumented == 0 {
		t.Errorf("the catalog has %d documented and %d undocumented cloud agents: both kinds are expected", documented, undocumented)
	}
	if id := c.Kind("copilot-cloud-agent").Identity; id == nil || len(id.Actors) != 1 || id.Actors[0] != "Copilot" {
		t.Errorf("the Copilot cloud agent's actor is Copilot: %+v", id)
	}
}

func TestMatchEmail(t *testing.T) {
	for _, tc := range []struct {
		pattern, email string
		want           bool
	}{
		{"*+Copilot@users.noreply.github.com", "198982749+Copilot@users.noreply.github.com", true},
		{"*+Copilot@users.noreply.github.com", "198982749+copilot@USERS.noreply.github.com", true},
		{"*+Copilot@users.noreply.github.com", "+Copilot@users.noreply.github.com", false},
		{"*+Copilot@users.noreply.github.com", "alice@example.com", false},
		{"cursoragent@cursor.com", "CursorAgent@cursor.com", true},
		{"cursoragent@cursor.com", "x-cursoragent@cursor.com", false},
	} {
		if got := MatchEmail(tc.pattern, tc.email); got != tc.want {
			t.Errorf("MatchEmail(%q, %q) = %v, want %v", tc.pattern, tc.email, got, tc.want)
		}
	}
}

func TestIdentityRejects(t *testing.T) {
	base := `{"v":2,"agents":[{"kind":"x","name":"X","class":"cloud","process_names":[],"cmdline_markers":[],"shims":[],"signers":[],"llm_domains":[]%s}],"launchers":[],"interpreters":[],"script_hosts":[],"llm_api_domains":[],"browsers":[],"editors":[]}`
	src := `"sources":["https://example.com/doc"]`
	for name, extra := range map[string]string{
		"no identity":           ``,
		"documented, no shape":  `,"identity":{"documented":true,` + src + `}`,
		"undocumented, shape":   `,"identity":{"documented":false,"note":"no identity documented","actors":["X"],` + src + `}`,
		"undocumented, no note": `,"identity":{"documented":false,` + src + `}`,
		"no source":             `,"identity":{"documented":true,"actors":["X"]}`,
		"source without url":    `,"identity":{"documented":true,"actors":["X"],"sources":["the docs"]}`,
		"bot without suffix":    `,"identity":{"documented":true,"bots":["x"],` + src + `}`,
		"bare star author":      `,"identity":{"documented":true,"authors":[{"email":"*@example.com"}],` + src + `}`,
		"star in the domain":    `,"identity":{"documented":true,"authors":[{"email":"a@*.example.com"}],` + src + `}`,
		"two stars":             `,"identity":{"documented":true,"authors":[{"email":"*+*@example.com"}],` + src + `}`,
		"trailer kind":          `,"identity":{"documented":true,"trailers":[{"key":"X","kind":"other"}],` + src + `}`,
		"co-author no email":    `,"identity":{"documented":true,"trailers":[{"key":"X","kind":"co-author"}],` + src + `}`,
		"process names":         `,"process_names":["x"],"identity":{"documented":true,"actors":["X"],` + src + `}`,
	} {
		doc := fmt.Sprintf(base, extra)
		if name == "process names" {
			doc = strings.Replace(doc, `"process_names":[],`, "", 1)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse accepted %s", name, doc)
		}
	}
	ok := fmt.Sprintf(base, `,"identity":{"documented":true,"actors":["X"],"authors":[{"email":"*+X@users.noreply.github.com"}],`+src+`}`)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("a valid cloud entry was rejected: %v", err)
	}
}
