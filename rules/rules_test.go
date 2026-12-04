// Package rules only holds a consistency test: every agent in the agent
// catalog (catalog/agents.json) must appear in each detection rule, so the
// three formats never drift apart from the catalog or from each other.
package rules

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type agentList struct {
	Agents []struct {
		Name           string   `json:"name"`
		ProcessNames   []string `json:"process_names"`
		CmdlineMarkers []string `json:"cmdline_markers"`
	} `json:"agents"`
	Launchers []string `json:"launchers"`
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRulesListEveryAgent(t *testing.T) {
	var list agentList
	if err := json.Unmarshal([]byte(read(t, "../catalog/agents.json")), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Agents) < 7 {
		t.Fatalf("catalog/agents.json lists %d agents, want at least 7", len(list.Agents))
	}

	kql := read(t, "kql/untagged-agent.kql")
	export := read(t, "kql/reconcile-export.kql")
	sigma := read(t, "sigma/untagged-ai-agent.yml")
	falcon := read(t, "crowdstrike/untagged-agent.txt")

	check := func(file, text, want, agent string) {
		if !strings.Contains(text, want) {
			t.Errorf("%s: missing %s for %s (add it, or remove the agent from catalog/agents.json)", file, want, agent)
		}
	}
	for _, a := range list.Agents {
		for _, name := range a.ProcessNames {
			check("kql/untagged-agent.kql", kql, `"`+name+`"`, a.Name)
			check("kql/reconcile-export.kql", export, `"`+name+`"`, a.Name)
			check("crowdstrike/untagged-agent.txt", falcon, `"`+name+`"`, a.Name)
			sep := "/"
			base := name
			if strings.HasSuffix(name, ".exe") {
				sep = `\`
			}
			check("sigma/untagged-ai-agent.yml", sigma, "'"+sep+base+"'", a.Name)
		}
		for _, m := range a.CmdlineMarkers {
			check("kql/untagged-agent.kql", kql, `"`+m+`"`, a.Name)
			check("kql/reconcile-export.kql", export, `"`+m+`"`, a.Name)
			check("crowdstrike/untagged-agent.txt", falcon, "*"+m+"*", a.Name)
			check("sigma/untagged-ai-agent.yml", sigma, "'"+m+"'", a.Name)
		}
	}
	for _, l := range list.Launchers {
		check("kql/untagged-agent.kql", kql, `"`+l+`"`, "launcher")
		check("crowdstrike/untagged-agent.txt", falcon, `"`+l+`"`, "launcher")
	}
}

// Every rule must say it is untested against a live tenant.
func TestRulesAreHonest(t *testing.T) {
	files := []string{
		"kql/untagged-agent.kql", "kql/foreign-tag.kql", "kql/inventory.kql", "kql/reconcile-export.kql",
		"sigma/untagged-ai-agent.yml", "sigma/foreign-agent-tag.yml", "sigma/agent-tag-inventory.yml", "sigma/agent-tag-marker.yml",
		"crowdstrike/untagged-agent.txt", "crowdstrike/foreign-tag.txt", "crowdstrike/inventory.txt", "crowdstrike/reconcile-export.txt",
	}
	for _, f := range files {
		text := read(t, f)
		if !strings.Contains(strings.ToLower(text), "not tested") {
			t.Errorf("%s does not state that it is untested against a live tenant", f)
		}
	}
}
