package rules_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
)

// unsafeRuleFiles are the rules written from the unsafe_modes of the catalog.
var unsafeRuleFiles = []string{
	"sigma/unsafe-permission-bypass-windows.yml",
	"sigma/unsafe-permission-bypass-linux.yml",
	"sigma/unsafe-permission-bypass-macos.yml",
	"kql/unsafe-permission-bypass.kql",
	"kql/verdicts/unsafe-mode.externaldata.kql",
	"kql/verdicts/unsafe-mode.watchlist.kql",
	"elastic/unsafe-permission-bypass.ndjson",
	"osquery/agent-tag.conf",
}

// escapeFor returns how a rule file writes a flag: a Sigma list item is a single-quoted YAML string
// (a quote is doubled), a KQL string has its double quotes escaped with a backslash, and inside
// the regular expression of the short flags with a doubled quote; the Elastic and osquery files are
// JSON, where a backslash or a quote is escaped (twice in an Elastic query, whose strings escape them
// too), and osquery's SQL strings double a single quote.
func escapeFor(file, s string, word bool) string {
	switch {
	case strings.HasSuffix(file, ".yml"):
		return strings.ReplaceAll(s, "'", "''")
	case strings.HasSuffix(file, ".kql") && word:
		return strings.ReplaceAll(s, `"`, `""`)
	case strings.HasSuffix(file, ".kql"):
		return strings.ReplaceAll(s, `"`, `\"`)
	case strings.HasSuffix(file, ".conf"):
		b, _ := json.Marshal(strings.ReplaceAll(s, "'", "''"))
		return string(b[1 : len(b)-1])
	case strings.HasSuffix(file, ".ndjson"):
		// the query strings of EQL and ES|QL escape a quote and a backslash, and the file is JSON
		b, _ := json.Marshal(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s))
		return string(b[1 : len(b)-1])
	}
	return s
}

// Every unsafe flag of the catalog is in every rule that detects them, in the form the rule's
// language matches (the rules are generated, so this fails when a rule file was edited by hand or
// is out of date; TestRulesAreGenerated says what fixes it). Flags that the rules match as whole
// words are checked with their padding, and the Sigma rules by operating system: an agent whose
// every process name is for another OS is not in the rule of this one.
func TestUnsafeFlagsAreInEveryRule(t *testing.T) {
	cat := loadCatalog(t)
	agents := cat.UnsafeAgents()
	if len(agents) < 15 {
		t.Fatalf("the catalog lists unsafe modes for %d agents, want at least 15", len(agents))
	}
	for _, file := range unsafeRuleFiles {
		text := strings.ToLower(read(t, file))
		for _, a := range agents {
			if len(a.ProcessNames) == 0 && len(a.CmdlineMarkers) == 0 {
				continue
			}
			for _, u := range a.UnsafeModes {
				for _, p := range u.Patterns() {
					want := p.Text
					if p.Word && !strings.HasSuffix(file, ".kql") { // KQL matches them with a regular expression
						want = " " + p.Text
					}
					if !strings.Contains(text, strings.ToLower(escapeFor(file, want, p.Word))) {
						t.Errorf("%s: lacks the flag %q of %s (go run ./cmd/rulegen writes it from catalog/agents.json)", file, want, a.Name)
					}
				}
			}
		}
	}
}

// Every unsafe mode of the catalog names the document it comes from, and every agent with a
// process of its own has an unsafe mode, an unsafe setting, or is an editor: a new agent is
// researched for its permission flags before it is added.
func TestEveryAgentHasUnsafeModesOrSettings(t *testing.T) {
	cat := loadCatalog(t)
	for _, a := range cat.Agents {
		if a.IsRunner() {
			continue // a local model runner has its own rules (runner.go in rulegen) and no permission prompts
		}
		if a.ClassOf() == catalog.ClassEditor || a.ClassOf() == catalog.ClassCloud {
			continue // an editor or a cloud agent has no command line of its own on an endpoint
		}
		if len(a.UnsafeModes) == 0 && len(a.UnsafeSettings) == 0 {
			t.Errorf("%s: no unsafe_modes and no unsafe_settings: add the flags and settings of the agent that skip or lower its permission prompts, with the vendor document each comes from (or the editor class when the agent has none)", a.Kind)
		}
		for _, u := range a.UnsafeModes {
			if !strings.HasPrefix(u.Source, "http") {
				t.Errorf("%s: unsafe mode %s has no source URL", a.Kind, u.Spelling())
			}
		}
	}
}

// The rules leave out launches an agent-tag launcher makes with a tag claim, and say so.
func TestUnsafeRulesNameTheLauncherFilter(t *testing.T) {
	for _, f := range []string{
		"sigma/unsafe-permission-bypass-windows.yml", "sigma/unsafe-permission-bypass-linux.yml", "sigma/unsafe-permission-bypass-macos.yml",
	} {
		text := read(t, f)
		if !strings.Contains(text, "filter_agent_tag_launcher:") || !strings.Contains(text, "not 1 of filter_*") {
			t.Errorf("%s: lacks the launcher filter", f)
		}
	}
	for _, f := range []string{"kql/unsafe-permission-bypass.kql"} {
		if !strings.Contains(read(t, f), "ClaimShape") {
			t.Errorf("%s: lacks the launch claim filter", f)
		}
	}
}

// flagTexts returns the flag texts a rule file tests with a substring match on the command line,
// as the rule's language reads them (so that a quote the file escapes comes back as the quote):
// the items of a Sigma list, the strings of KQL's contains, the like patterns of the Elastic
// queries and the instr arguments of the osquery pack. All are compared in lower case.
func flagTexts(t *testing.T, file string) []string {
	t.Helper()
	text := read(t, file)
	var out []string
	add := func(re *regexp.Regexp, from string, unescape *strings.Replacer) {
		for _, m := range re.FindAllStringSubmatch(from, -1) {
			out = append(out, strings.ToLower(unescape.Replace(m[1])))
		}
	}
	switch {
	case strings.HasSuffix(file, ".yml"):
		add(regexp.MustCompile(`(?m)^\s*- '((?:[^']|'')*)'$`), text, strings.NewReplacer("''", "'"))
	case strings.HasSuffix(file, ".kql"):
		add(regexp.MustCompile(`contains "((?:[^"\\]|\\.)*)"`), text, strings.NewReplacer(`\"`, `"`))
	case strings.HasSuffix(file, ".ndjson"):
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			var rule struct {
				Query string `json:"query"`
			}
			if err := json.Unmarshal([]byte(line), &rule); err != nil {
				t.Fatal(err)
			}
			add(regexp.MustCompile(`"\*((?:[^"\\]|\\.)*)\*"`), rule.Query, strings.NewReplacer(`\"`, `"`))
		}
	case strings.HasSuffix(file, ".conf"):
		var pack struct {
			Queries map[string]struct {
				Query string `json:"query"`
			} `json:"queries"`
		}
		if err := json.Unmarshal([]byte(text), &pack); err != nil {
			t.Fatal(err)
		}
		add(regexp.MustCompile(`instr\(lower\(p\.cmdline\), '((?:[^']|'')*)'\)`), pack.Queries["agent_tag_unsafe_mode"].Query, strings.NewReplacer("''", "'"))
	default:
		t.Fatalf("%s: no reader", file)
	}
	if len(out) < 50 {
		t.Fatalf("%s: read only %d flag texts", file, len(out))
	}
	return out
}

// The rules match a flag whether its value is bare, quoted with " or ' (cmd.exe and sh -c leave the
// quotes on the command line) and whether it follows a space or an equals sign, and they do not
// match another value of the same flag. This reads the flag texts back out of every generated rule
// and applies them to command lines the way each language's contains does.
func TestUnsafeQuotedCommandLines(t *testing.T) {
	match := []string{
		`claude --permission-mode bypassPermissions`,
		`claude --permission-mode=bypassPermissions`,
		`claude --permission-mode "bypassPermissions"`,
		`claude --permission-mode="bypassPermissions"`,
		`claude --permission-mode 'bypassPermissions'`,
		`claude --permission-mode='bypassPermissions'`,
		`C:\Users\a\claude.exe --permission-mode "bypassPermissions" -p hello`,
		`codex --sandbox "danger-full-access"`,
		`codex exec --config="sandbox_mode=danger-full-access" fix it`,
		`gemini --approval-mode 'yolo'`,
	}
	clean := []string{
		`claude --permission-mode default`,
		`claude --permission-mode "plan"`,
		`claude --permission-mode "bypassing"`,
		`claude --permission-mode=""`,
		`claude --print "bypassPermissions"`,
		`codex --sandbox "workspace-write"`,
		`gemini --approval-mode "default"`,
	}
	for _, file := range unsafeRuleFiles {
		texts := flagTexts(t, file)
		hit := func(cmd string) bool {
			cmd = strings.ToLower(cmd)
			for _, f := range texts {
				if strings.Contains(cmd, f) {
					return true
				}
			}
			return false
		}
		for _, cmd := range match {
			if !hit(cmd) {
				t.Errorf("%s: no flag text matches %s", file, cmd)
			}
		}
		for _, cmd := range clean {
			if hit(cmd) {
				t.Errorf("%s: a flag text matches %s", file, cmd)
			}
		}
	}
}
