package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
)

// llmEgressFiles are the generated rules that list the model API hosts.
var llmEgressFiles = []string{
	"kql/verdicts/llm-egress.watchlist.kql",
	"kql/verdicts/llm-egress.externaldata.kql",
	"sigma/llm-egress-unknown-process.yml",
	"sysmon/agent-tag-sysmon.xml",
	"crowdstrike/llm-egress.txt",
	"elastic/llm-egress.ndjson",
}

// TestEndpointsGeneratedRules is the golden check of the generated LLM-egress
// rules against the endpoint catalog: every rule file still lists every host of
// the lists it had before the endpoint catalog (catalog/testdata/llm-domains-v62.txt),
// and lists every host the endpoint catalog sends to the rules. The diff of the
// generated files in the pull request is the former plus the latter, minus
// nothing.
func TestEndpointsGeneratedRules(t *testing.T) {
	before, err := os.ReadFile(filepath.Join("..", "catalog", "testdata", "llm-domains-v62.txt"))
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Fields(string(before))
	now := catalog.DefaultEndpoints().RuleHosts()
	if len(now) <= len(old) {
		t.Fatalf("the endpoint catalog sends %d hosts to the rules, the old lists had %d", len(now), len(old))
	}
	for _, f := range llmEgressFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, h := range append(append([]string{}, old...), now...) {
			if !containsHost(text, f, h) {
				t.Errorf("%s does not list %s (run: go run ./cmd/rulegen)", f, h)
			}
		}
	}
}

// containsHost looks for a host in a rule file in the form the file writes it:
// a host with one "*" is split in a prefix and a suffix by the rules that have
// no wildcard form (the KQL and Sigma ones), and Sysmon's filter can only test
// the prefix of such a host.
func containsHost(text, file, host string) bool {
	if !strings.Contains(host, "*") || !strings.HasSuffix(file, ".kql") && !strings.HasSuffix(file, ".yml") && !strings.HasSuffix(file, ".xml") {
		return strings.Contains(text, host)
	}
	pre, post, _ := strings.Cut(host, "*")
	switch {
	case pre == "":
		return strings.Contains(text, post)
	case strings.HasSuffix(file, ".xml"):
		return strings.Contains(text, pre)
	default:
		return strings.Contains(text, pre) && strings.Contains(text, post)
	}
}
