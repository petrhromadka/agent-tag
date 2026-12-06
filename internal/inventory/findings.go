package inventory

import (
	"fmt"
	"sort"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Finding codes.
const (
	// CodeUnlisted: the artifact is on no allow-list of a trusted owner.
	CodeUnlisted = "not-allow-listed"
	// CodeProjectHook: a hook defined in a project directory, which a
	// repository can plant, and no trusted owner has allowed.
	CodeProjectHook = "project-hook"
	// CodeBeforeAttach: a project hook of an event that also runs
	// agent-tag's attach hook may run before it (or at the same time), so a
	// planted hook can act before the agent is tagged.
	CodeBeforeAttach = "project-hook-before-attach"
)

// Severities.
const (
	SevHigh   = "high"
	SevMedium = "medium"
	SevLow    = "low"
)

// Finding is something about an artifact that a person should look at.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	Agent    string `json:"agent"`
	Scope    string `json:"scope"`
	User     string `json:"user,omitempty"`
	Name     string `json:"name"`
	Source   string `json:"source"`
	Hash     string `json:"hash"`
	Detail   string `json:"detail"`
}

// Summary is what scan and report carry of an inventory: counts, the
// findings and what the allow-lists said.
type Summary struct {
	Project string `json:"project,omitempty"`
	Agents  int    `json:"agents"`
	Counts  Counts `json:"counts"`
	// Allow-list state: trusted lists applied, and lists whose key is not
	// trusted (they allow nothing).
	AllowLists          int `json:"allow_lists"`
	AllowListsUntrusted int `json:"allow_lists_untrusted,omitempty"`
	AllowedEntries      int `json:"allowed_entries"`
	// NotAllowListed counts the artifacts no trusted allow-list approves.
	NotAllowListed int       `json:"not_allow_listed"`
	Findings       []Finding `json:"findings"`
	Problems       []string  `json:"problems,omitempty"`
	// Models are the model directories of the local model runners found.
	Models []ModelStore `json:"models,omitempty"`
}

// Evaluate checks an inventory against the allow-lists of the trusted owners
// and returns the findings, worst first. An artifact on no list is
// "not-allow-listed"; a project hook on no list gets its own finding
// instead, with a second one when it may run before agent-tag's attach hook.
// With no list at all every artifact is unlisted: nothing has been approved.
func Evaluate(inv *Inventory, lists tag.AllowLists) []Finding {
	var out []Finding
	for i := range inv.Artifacts {
		a := &inv.Artifacts[i]
		if a.AttachHook || lists.Allows(a.Kind, a.Name, a.Hash) {
			continue
		}
		f := Finding{Kind: a.Kind, Agent: a.Agent, Scope: a.Scope, User: a.User, Name: a.Name, Source: a.Source, Hash: a.Hash}
		switch {
		case a.Kind == KindHook && a.Scope == ScopeProject:
			f.Code, f.Severity = CodeProjectHook, SevHigh
			f.Detail = fmt.Sprintf("the project's %s defines the hook %q; a repository can plant a hook, and no trusted allow-list approves this one", a.Source, shorten(a.Name))
			out = append(out, f)
			if a.BeforeAttach == BeforeYes || a.BeforeAttach == BeforeConcurrent || a.BeforeAttach == BeforeUnknown {
				b := f
				b.Code = CodeBeforeAttach
				switch a.BeforeAttach {
				case BeforeYes:
					b.Detail = a.Agent + " runs this project hook before agent-tag's attach hook of the same event"
				case BeforeConcurrent:
					b.Detail = a.Agent + " runs the hooks of an event at the same time, so this project hook can act before agent-tag's attach hook finishes"
				default:
					b.Detail = fmt.Sprintf("the order in which %s runs this project hook and agent-tag's attach hook is not documented", a.Agent)
				}
				out = append(out, b)
			}
			continue
		case a.Kind == KindHook || a.Kind == KindMCP:
			f.Severity = SevMedium
		default:
			f.Severity = SevLow
		}
		f.Code = CodeUnlisted
		f.Detail = fmt.Sprintf("this %s is on no allow-list of a trusted owner (agent-tag allow %s %s)", kindWord(a.Kind), a.Kind, a.Hash)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return sevRank(out[i].Severity) < sevRank(out[j].Severity) })
	return out
}

func sevRank(s string) int {
	switch s {
	case SevHigh:
		return 0
	case SevMedium:
		return 1
	}
	return 2
}

func kindWord(kind string) string {
	switch kind {
	case KindMCP:
		return "MCP server"
	case KindSkill:
		return "skill"
	case KindHook:
		return "hook"
	}
	return "rules file"
}

func shorten(s string) string {
	if r := []rune(s); len(r) > 120 {
		return string(r[:119]) + "…"
	}
	return s
}

// Summarize builds the Summary of an inventory and its findings.
func Summarize(inv *Inventory, findings []Finding, lists tag.AllowLists, untrusted int) *Summary {
	s := &Summary{Project: inv.Project, Agents: len(inv.Agents), Counts: inv.Counts(), AllowLists: len(lists), AllowListsUntrusted: untrusted,
		Findings: findings, Problems: inv.Problems, Models: inv.Models}
	if s.Findings == nil {
		s.Findings = []Finding{}
	}
	for _, l := range lists {
		s.AllowedEntries += len(l.Allowed)
	}
	for _, f := range findings {
		if f.Code == CodeUnlisted || f.Code == CodeProjectHook {
			s.NotAllowListed++
		}
	}
	return s
}
