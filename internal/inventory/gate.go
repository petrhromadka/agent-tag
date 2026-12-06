package inventory

import (
	"fmt"
	"sort"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// CodeUnapprovedAtLaunch is the finding of the pre-launch configuration gate
// (docs/inventory.md, "The launch gate"): an artifact of the agent's
// configuration that no trusted allow-list approves, found when the agent was
// about to start or be tagged. It names the same artifacts the inventory's
// findings do, one finding for each artifact whatever the inventory says
// about it (a project hook that may run before the attach hook is one
// finding here, not two).
const CodeUnapprovedAtLaunch = "config-unapproved-at-launch"

// GateScopes are the scopes the gate reads: the user's files and the
// project's. A managed file belongs to the machine's administrator, who is
// the one who would approve it.
var GateScopes = []string{ScopeUser, ScopeProject}

// maxGateFindings caps the findings a gate result carries (and the launch log
// records); Total says how many there were.
const maxGateFindings = 32

// GateResult is what the gate found for one agent kind and one project.
type GateResult struct {
	// Agent is the catalog kind whose configuration was read, Project the
	// project directory ("" for none).
	Agent   string `json:"agent"`
	Project string `json:"project,omitempty"`
	// Findings are the unapproved artifacts, worst first, at most
	// maxGateFindings; Total counts all of them.
	Findings []Finding `json:"findings"`
	Total    int       `json:"total"`
	// Artifacts is how many artifacts were read, and AllowLists how many
	// trusted allow-lists were applied.
	Artifacts  int `json:"artifacts"`
	AllowLists int `json:"allow_lists"`
	// Problems are files that could not be read or understood.
	Problems []string `json:"problems,omitempty"`
}

// Gate returns the artifacts of inv that the trusted allow-lists do not
// approve, as findings with the code CodeUnapprovedAtLaunch.
func Gate(inv *Inventory, lists tag.AllowLists) *GateResult {
	res := &GateResult{Project: inv.Project, Findings: []Finding{}, Artifacts: len(inv.Artifacts), AllowLists: len(lists), Problems: inv.Problems}
	if len(inv.Agents) == 1 {
		res.Agent = inv.Agents[0]
	}
	seen := map[string]bool{}
	var all []Finding
	for _, f := range Evaluate(inv, lists) {
		key := f.Kind + "\x00" + f.Agent + "\x00" + f.Scope + "\x00" + f.User + "\x00" + f.Source + "\x00" + f.Name + "\x00" + f.Hash
		if seen[key] {
			continue
		}
		seen[key] = true
		f.Code = CodeUnapprovedAtLaunch
		f.Detail = fmt.Sprintf("the %s %s %q is on no allow-list of a trusted owner", f.Scope, kindWord(f.Kind), shorten(f.Name))
		all = append(all, f)
	}
	// Evaluate orders by severity; within one severity the gate keeps the
	// order of the inventory (kind, agent, scope, source, name).
	sort.SliceStable(all, func(i, j int) bool { return sevRank(all[i].Severity) < sevRank(all[j].Severity) })
	res.Total = len(all)
	res.Findings = all[:min(len(all), maxGateFindings)]
	return res
}

// AllowCommand is the command that approves a finding's artifact by its hash.
func (f *Finding) AllowCommand() string {
	return fmt.Sprintf("agent-tag allow %s %s", f.Kind, f.Hash)
}
