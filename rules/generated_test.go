package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/rulegen"
)

// TestRulesAreGenerated: the agent lists of every rule file are what
// cmd/rulegen writes from the catalog. A rule edited by hand, or a catalog
// entry that nobody propagated, fails here with the command that fixes it.
func TestRulesAreGenerated(t *testing.T) {
	cat, err := catalog.Load("../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	changed, err := rulegen.Sync("..", cat, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) > 0 {
		t.Errorf("out of date with catalog/agents.json: %s\nrun: go run ./cmd/rulegen", strings.Join(changed, ", "))
	}
}

// TestRulegenCoversEveryAgentList: each block id a rule file uses is known
// to the generator, and every generated rule file keeps its markers in
// pairs (Render reports an unknown id or a missing END).
func TestRulegenCoversEveryAgentList(t *testing.T) {
	cat, err := catalog.Load("../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, rel := range rulegen.Files {
		data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(rel, ".conf") || strings.HasSuffix(rel, ".ndjson") {
			continue // JSON: rewritten at fixed places, no markers
		}
		if _, err := rulegen.Render(string(data), cat); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if _, rest, ok := strings.Cut(line, "GENERATED BEGIN "); ok {
				id, _, _ := strings.Cut(rest, ":")
				id, _, _ = strings.Cut(id, " ")
				seen[id] = true
			}
		}
	}
	for _, id := range rulegen.BlockIDs() {
		if !seen[id] {
			t.Errorf("block %q is generated but no rule file uses it", id)
		}
	}
}
