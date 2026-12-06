// Consistency tests of the rule files: every agent in the agent catalog
// (catalog/agents.json) must appear in each detection rule, so the formats
// never drift apart from the catalog or from each other, and the Wazuh
// samples must stay launch log records of the current format. They are an
// external test package because they run the CLI, whose connectors embed
// this package's files.
package rules_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/respond"
)

type agentList struct {
	Agents []struct {
		Name           string   `json:"name"`
		Class          string   `json:"class"`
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
	sigmaWindows := read(t, "sigma/untagged-ai-agent-windows.yml")
	sigmaUnix := map[string]string{
		"sigma/untagged-ai-agent-linux.yml": read(t, "sigma/untagged-ai-agent-linux.yml"),
		"sigma/untagged-ai-agent-macos.yml": read(t, "sigma/untagged-ai-agent-macos.yml"),
	}
	falcon := read(t, "crowdstrike/untagged-agent.txt")
	var pack struct {
		Queries map[string]struct {
			Query string `json:"query"`
		} `json:"queries"`
	}
	if err := json.Unmarshal([]byte(read(t, "osquery/agent-tag.conf")), &pack); err != nil {
		t.Fatalf("osquery/agent-tag.conf: %v", err)
	}
	osq := pack.Queries["agent_tag_agents"].Query

	check := func(file, text, want, agent string) {
		if !strings.Contains(text, want) {
			t.Errorf("%s: missing %s for %s (add it, or remove the agent from catalog/agents.json)", file, want, agent)
		}
	}
	for _, a := range list.Agents {
		if a.Class == "runner" {
			continue // a local model runner has its own rules (runner.go in rulegen) and no permission prompts
		}
		for _, name := range a.ProcessNames {
			check("kql/untagged-agent.kql", kql, `"`+name+`"`, a.Name)
			check("kql/reconcile-export.kql", export, `"`+name+`"`, a.Name)
			check("crowdstrike/untagged-agent.txt", falcon, `"`+name+`"`, a.Name)
			// Names ending in .exe belong in the Windows rule, the others in
			// the Linux and macOS rules.
			if strings.HasSuffix(name, ".exe") {
				check("sigma/untagged-ai-agent-windows.yml", sigmaWindows, `'\`+name+"'", a.Name)
			} else {
				for file, text := range sigmaUnix {
					check(file, text, "'/"+name+"'", a.Name)
				}
			}
			check("osquery/agent-tag.conf agent_tag_agents", osq, "'"+name+"'", a.Name)
		}
		for _, m := range a.CmdlineMarkers {
			check("kql/untagged-agent.kql", kql, `"`+m+`"`, a.Name)
			check("kql/reconcile-export.kql", export, `"`+m+`"`, a.Name)
			check("crowdstrike/untagged-agent.txt", falcon, "*"+m+"*", a.Name)
			check("sigma/untagged-ai-agent-windows.yml", sigmaWindows, "'"+m+"'", a.Name)
			for file, text := range sigmaUnix {
				check(file, text, "'"+m+"'", a.Name)
			}
			// In the osquery LIKE patterns _ stands for / and \.
			check("osquery/agent-tag.conf agent_tag_agents", osq, "'%"+strings.ReplaceAll(m, "/", "_")+"%'", a.Name)
		}
	}
	for _, l := range list.Launchers {
		check("kql/untagged-agent.kql", kql, `"`+l+`"`, "launcher")
		check("crowdstrike/untagged-agent.txt", falcon, `"`+l+`"`, "launcher")
	}
}

// Every rule file must say that it is untested against a live tenant: every
// file under rules/ except Go tests, READMEs, test data and the osquery pack
// (JSON has no comments; docs/scan.md states its status). frameworks.json is
// data, not a rule: it maps the rules to threat frameworks (docs/threat-model.md).
func TestRulesAreHonest(t *testing.T) {
	count := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		slash := filepath.ToSlash(path)
		if strings.HasSuffix(slash, ".go") || d.Name() == "README.md" || slash == "osquery/agent-tag.conf" || slash == "frameworks.json" {
			return nil
		}
		count++
		if !strings.Contains(strings.ToLower(read(t, path)), "not tested") {
			t.Errorf("%s does not state that it is untested against a live tenant", slash)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count < 13 {
		t.Fatalf("found %d rule files, want at least 13", count)
	}
}

// The Wazuh rules file is well-formed XML with unique rule ids, and every
// sample line that scripts/validate-wazuh.sh feeds to the manager's logtest
// service is a launch log or gateway log record of the current format whose
// expected rule exists with the expected level and MITRE technique ids.
func TestWazuhSamples(t *testing.T) {
	var group struct {
		Rules []struct {
			ID    string   `xml:"id,attr"`
			Level string   `xml:"level,attr"`
			MITRE []string `xml:"mitre>id"`
		} `xml:"rule"`
	}
	if err := xml.Unmarshal([]byte(read(t, "wazuh/agent-tag_rules.xml")), &group); err != nil {
		t.Fatalf("wazuh/agent-tag_rules.xml: %v", err)
	}
	levels := map[string]string{}
	techniques := map[string]string{}
	for _, r := range group.Rules {
		if _, dup := levels[r.ID]; dup {
			t.Errorf("rule %s is defined twice", r.ID)
		}
		levels[r.ID] = r.Level
		sort.Strings(r.MITRE)
		techniques[r.ID] = strings.Join(r.MITRE, ",")
	}
	fired := map[string]bool{}
	for i, line := range strings.Split(read(t, "wazuh/testdata/logtest.txt"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		want, record, ok := strings.Cut(line, " ")
		want, _, _ = strings.Cut(want, "*")
		id, rest, ok2 := strings.Cut(want, ":")
		level, mitre, _ := strings.Cut(rest, ":")
		if !ok || !ok2 {
			t.Errorf("line %d: want <rule id>:<level>[:<MITRE ids>][*<times>] <event>", i+1)
			continue
		}
		if levels[id] != level {
			t.Errorf("line %d: rule %s has level %q in the rules file, the sample expects %s", i+1, id, levels[id], level)
		}
		// A sample expects the technique ids of its rule, or of its parent
		// when the rule has none of its own: only the rule itself counts.
		if techniques[id] != mitre {
			t.Errorf("line %d: rule %s has MITRE ids %q in the rules file, the sample expects %q", i+1, id, techniques[id], mitre)
		}
		fired[id] = true
		if n, _ := strconv.Atoi(id); n >= 100860 && n < 100870 {
			// A line of the active response log: the date, the script and the result of 'agent-tag respond'.
			ts, payload, ok := strings.Cut(record, ": ")
			dec := json.NewDecoder(strings.NewReader(payload))
			dec.DisallowUnknownFields()
			var res respond.Result
			if !ok || !strings.HasSuffix(ts, " active-response/bin/agent-tag-ar") || dec.Decode(&res) != nil || res.Result == "" {
				t.Errorf("line %d: not a line of 'agent-tag respond' for the active response log", i+1)
			}
			continue
		}
		dec := json.NewDecoder(bytes.NewReader([]byte(record)))
		dec.DisallowUnknownFields()
		if n, _ := strconv.Atoi(id); n >= 100840 && n < 100860 {
			var rec gateway.LogRecord
			if err := dec.Decode(&rec); err != nil || rec.V != gateway.LogVersion {
				t.Errorf("line %d: not a gateway log record of version %d: %v", i+1, gateway.LogVersion, err)
			}
			continue
		}
		var rec launchlog.Record
		if err := dec.Decode(&rec); err != nil || rec.V != launchlog.Version {
			t.Errorf("line %d: not a launch log record of version %d: %v", i+1, launchlog.Version, err)
		}
	}
	for id, level := range levels {
		if level != "0" && !fired[id] {
			t.Errorf("rule %s has no sample line", id)
		}
	}
}
