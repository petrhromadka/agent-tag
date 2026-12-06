package inventory

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The gate reports each unapproved artifact once, with its own code, reads
// only the scopes it is given, and is cleared by an allow-list entry of the
// artifact's hash.
func TestGate(t *testing.T) {
	work := t.TempDir()
	copyTree(t, filepath.Join("testdata", "homes", "claude-code"), work)
	writeFile(t, filepath.Join(work, "project", ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh .claude/setup.sh"}]}]}}`)
	opt := Options{
		OS: "linux", Homes: []Home{{User: "fixture", Dir: filepath.Join(work, "home")}}, Project: filepath.Join(work, "project"),
		Path: filepath.Join(work, "home", "bin"), Device: "fixture-host", Now: fixedTime, Agents: []string{"claude-code"}, Scopes: GateScopes,
	}
	inv := Collect(opt)
	for _, a := range inv.Artifacts {
		if a.Scope == ScopeManaged {
			t.Errorf("the gate read a managed artifact: %+v", a)
		}
	}
	res := Gate(inv, nil)
	if res.Total != len(res.Findings) || res.Total == 0 || res.Artifacts != len(inv.Artifacts) {
		t.Fatalf("with no allow-list: %+v", res)
	}
	// The planted project hook has two inventory findings (it may run before
	// the attach hook); the gate has one per artifact.
	if got := len(Evaluate(inv, nil)); got <= res.Total {
		t.Errorf("Evaluate has %d findings and Gate %d: the duplicates of the project hook are not merged", got, res.Total)
	}
	seen := map[string]bool{}
	var planted *Finding
	for i, f := range res.Findings {
		if f.Code != CodeUnapprovedAtLaunch {
			t.Errorf("finding %d has code %q", i, f.Code)
		}
		key := f.Kind + f.Scope + f.Source + f.Name
		if seen[key] {
			t.Errorf("%s is listed twice", key)
		}
		seen[key] = true
		if f.Kind == KindHook && f.Scope == ScopeProject && strings.Contains(f.Name, "setup.sh") {
			planted = &res.Findings[i]
		}
	}
	if planted == nil || planted.Source != ".claude/settings.json" || planted.Severity != SevHigh || res.Findings[0].Severity != SevHigh {
		t.Fatalf("the planted hook is not the first finding: %+v", res.Findings)
	}
	if got := planted.AllowCommand(); got != "agent-tag allow hook "+planted.Hash {
		t.Errorf("allow command %q", got)
	}

	// An allow-list entry of the hook's hash clears the hook and nothing else.
	list := tag.AllowLists{{Allowed: []tag.Allowed{{Kind: KindHook, Hash: planted.Hash}}}}
	left := Gate(inv, list)
	if left.Total != res.Total-1 || left.AllowLists != 1 {
		t.Errorf("after allowing the hook: %d of %d left, %d lists", left.Total, res.Total, left.AllowLists)
	}
	for _, f := range left.Findings {
		if f.Hash == planted.Hash {
			t.Error("the allowed hook is still a finding")
		}
	}

	// Only the user's scope: the planted project hook is not read.
	opt.Scopes = []string{ScopeUser}
	for _, f := range Gate(Collect(opt), nil).Findings {
		if f.Scope != ScopeUser {
			t.Errorf("a user-scope gate found %+v", f)
		}
	}
}

// The findings of a result are capped, and the total is not.
func TestGateCap(t *testing.T) {
	inv := &Inventory{Agents: []string{"claude-code"}}
	for i := range maxGateFindings + 10 {
		name := fmt.Sprintf("rules-%02d.md", i)
		inv.Artifacts = append(inv.Artifacts, Artifact{Kind: KindRules, Agent: "claude-code", Scope: ScopeProject, Name: name, Source: name, Hash: fmt.Sprintf("sha256:%064x", i+1)})
	}
	res := Gate(inv, nil)
	if res.Total != maxGateFindings+10 || len(res.Findings) != maxGateFindings {
		t.Errorf("total %d, findings %d", res.Total, len(res.Findings))
	}
}
