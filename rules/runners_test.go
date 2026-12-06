package rules_test

import (
	"strconv"
	"strings"
	"testing"
)

// Every local model runner of the catalog is in the three rules that look for an exposed runner,
// in the form each language matches: the image names, the bind variable and the bind flag with a
// wildcard address, the command line markers and the default ports. The rules are generated, so
// this fails when a rule file was edited by hand or the generator misses a member of the catalog
// (TestRulesAreGenerated says what fixes a stale file).
func TestRunnersAreInTheirRules(t *testing.T) {
	cat := loadCatalog(t)
	runners := cat.Runners()
	if len(runners) < 6 {
		t.Fatalf("the catalog has %d runners, want at least Ollama, LM Studio, llama-server, vLLM, Jan and GPT4All", len(runners))
	}
	sigma, kql, osq := read(t, "sigma/ai-runner-exposed-bind.yml"), read(t, "kql/ai-runner-listening.kql"), read(t, "osquery/agent-tag.conf")
	for _, a := range runners {
		for _, n := range a.ProcessNames {
			if !strings.Contains(kql, `"`+n+`"`) {
				t.Errorf("kql/ai-runner-listening.kql: missing the image %s of %s", n, a.Name)
			}
			if !strings.Contains(osq, "'"+strings.ToLower(n)+"'") {
				t.Errorf("osquery/agent-tag.conf: agent_tag_runner_listeners lacks the name %s of %s", n, a.Name)
			}
			form := "'/" + n + "'"
			if strings.HasSuffix(strings.ToLower(n), ".exe") {
				form = `'\` + n + "'"
			}
			if !strings.Contains(sigma, form) {
				t.Errorf("sigma/ai-runner-exposed-bind.yml: missing the image %s of %s", form, a.Name)
			}
		}
		for _, m := range a.CmdlineMarkers {
			if !strings.Contains(kql, `"`+m+`"`) || !strings.Contains(sigma, "'"+m+"'") {
				t.Errorf("%s: the marker %s is missing from the KQL or the Sigma rule", a.Name, m)
			}
		}
		for _, p := range a.Runner.Ports {
			if !strings.Contains(kql, strconv.Itoa(p)) || !strings.Contains(osq, strconv.Itoa(p)) {
				t.Errorf("%s: the port %d is missing from the KQL rule or the osquery query", a.Name, p)
			}
		}
		for _, e := range a.Runner.BindEnv {
			for _, w := range []string{"0.0.0.0", "[::]"} {
				if !strings.Contains(sigma, "'"+e+"="+w+"'") {
					t.Errorf("sigma/ai-runner-exposed-bind.yml: missing %s=%s of %s", e, w, a.Name)
				}
			}
		}
		for _, f := range a.Runner.BindFlags {
			for _, w := range []string{"0.0.0.0", "[::]"} {
				if !strings.Contains(sigma, "'"+f+" "+w+"'") || !strings.Contains(sigma, "'"+f+"="+w+"'") {
					t.Errorf("sigma/ai-runner-exposed-bind.yml: missing %s %s of %s", f, w, a.Name)
				}
			}
		}
	}
	// The untagged-agent rules do not list the runners: a runner start is not an agent start.
	for _, f := range []string{"kql/untagged-agent.kql", "sigma/untagged-ai-agent-linux.yml"} {
		if text := read(t, f); strings.Contains(text, "ollama") {
			t.Errorf("%s lists Ollama: the runner rules cover runners", f)
		}
	}
}
