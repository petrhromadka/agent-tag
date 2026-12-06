package bom

import (
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/inventory"
)

// File changes of a skill.
const (
	FileAdded   = "added"
	FileChanged = "changed"
	FileRemoved = "removed"
)

// FileChange is one file of a skill that differs.
type FileChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

// Change is one component of the BOM that the machine's configuration no
// longer matches.
type Change struct {
	// Change is "new" (the machine has it, the BOM does not), "changed" or
	// "removed" (the BOM has it, the machine does not).
	Change string `json:"change"`
	// Kind is the artifact kind: mcp, skill, hook or rules.
	Kind   string `json:"kind"`
	Scope  string `json:"scope"`
	Name   string `json:"name"`
	Source string `json:"source"`
	// What says what differs of a changed component.
	What []string `json:"what,omitempty"`
	// Files names the files of a changed skill that differ.
	Files []FileChange `json:"files,omitempty"`
	// Hash is the component's hash on the machine now ("" for a removed
	// one), OldHash the BOM's ("" for a new one).
	Hash    string `json:"hash,omitempty"`
	OldHash string `json:"old_hash,omitempty"`
}

// Label names the component in a message: "skill pdf-reports (user, ~/.claude/skills)".
func (c Change) Label() string {
	return fmt.Sprintf("%s %s (%s, %s)", kindWords[c.Kind], shorten(c.Name), c.Scope, c.Source)
}

// Describe says what is different, in a sentence fragment.
func (c Change) Describe() string {
	switch c.Change {
	case inventory.ChangeNew:
		return "is on this machine and not in the BOM"
	case inventory.ChangeRemoved:
		return "is in the BOM and no longer on this machine"
	}
	var parts []string
	if len(c.Files) > 0 {
		var fs []string
		for i, f := range c.Files {
			if i == 5 {
				fs = append(fs, fmt.Sprintf("%d more", len(c.Files)-5))
				break
			}
			fs = append(fs, f.Change+" "+f.Path)
		}
		parts = append(parts, "files: "+strings.Join(fs, ", "))
	} else if len(c.What) > 0 {
		parts = append(parts, strings.Join(c.What, ", "))
	}
	return "differs from the BOM" + suffix(parts)
}

func suffix(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

func shorten(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:79]) + "…"
	}
	return s
}

// Drift is how a machine's configuration differs from a BOM.
type Drift struct {
	Changes []Change `json:"changes"`
	// Skipped says what could not be compared.
	Skipped []string `json:"skipped,omitempty"`
}

// Empty reports whether nothing differs.
func (d *Drift) Empty() bool { return len(d.Changes) == 0 }

// Compare lists what is new, changed or removed in the machine's current
// inventory against the BOM. Only the agent the BOM is for counts. A BOM
// taken for another project says nothing about this project's files, so
// project-scope components are skipped then, and said to be.
func (d *Document) Compare(cur *inventory.Inventory) *Drift {
	base := d.Inventory()
	kind := d.Harness().Property(PropKind)
	filtered := *cur
	filtered.Artifacts = nil
	for _, a := range cur.Artifacts {
		if kind == "" || a.Agent == kind {
			filtered.Artifacts = append(filtered.Artifacts, a)
		}
	}
	diff := inventory.Compare(base, &filtered)

	curParts := map[string][]inventory.Part{}
	for i := range filtered.Artifacts {
		curParts[filtered.Artifacts[i].Key()] = filtered.Artifacts[i].Parts
	}
	baseParts := map[string][]inventory.Part{}
	for i := range base.Artifacts {
		baseParts[base.Artifacts[i].Key()] = base.Artifacts[i].Parts
	}
	out := &Drift{Changes: []Change{}, Skipped: diff.Skipped}
	for _, c := range diff.Changes {
		a := c.Artifact
		ch := Change{Change: c.Change, Kind: a.Kind, Scope: a.Scope, Name: a.Name, Source: a.Source, What: c.What, OldHash: c.OldHash}
		if c.Change != inventory.ChangeRemoved {
			ch.Hash = a.Hash
		} else {
			ch.OldHash = a.Hash
		}
		if c.Change == inventory.ChangeChanged && a.Kind == inventory.KindSkill {
			ch.Files = diffParts(baseParts[a.Key()], curParts[a.Key()])
			if len(ch.Files) > 0 {
				ch.What = nil
			}
		}
		out.Changes = append(out.Changes, ch)
	}
	return out
}

// diffParts names the files of a skill that were added, changed or removed.
// A skill listed without its files (too many) gives none.
func diffParts(old, cur []inventory.Part) []FileChange {
	if len(old) == 0 || len(cur) == 0 {
		return nil
	}
	same := func(a, b inventory.Part) bool {
		return a.Kind == b.Kind && a.SHA256 == b.SHA256 && a.Target == b.Target
	}
	om := map[string]inventory.Part{}
	for _, p := range old {
		om[p.Path] = p
	}
	seen := map[string]bool{}
	var out []FileChange
	for _, p := range cur {
		seen[p.Path] = true
		o, ok := om[p.Path]
		switch {
		case !ok:
			out = append(out, FileChange{p.Path, FileAdded})
		case !same(o, p):
			out = append(out, FileChange{p.Path, FileChanged})
		}
	}
	for _, p := range old {
		if !seen[p.Path] {
			out = append(out, FileChange{p.Path, FileRemoved})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
