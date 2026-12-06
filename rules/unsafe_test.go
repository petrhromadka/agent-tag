package rules_test

import (
	"encoding/json"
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

// escapeFor returns how a rule file writes a flag: the Elastic and osquery files are JSON, where
// a backslash or a quote is escaped.
func escapeFor(file, s string) string {
	if strings.HasSuffix(file, ".ndjson") || strings.HasSuffix(file, ".conf") {
		b, _ := json.Marshal(s)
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
					if !strings.Contains(text, strings.ToLower(escapeFor(file, want))) {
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
