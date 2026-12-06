package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Change kinds of a Diff.
const (
	ChangeNew     = "new"
	ChangeChanged = "changed"
	ChangeRemoved = "removed"
)

// Change is one artifact that differs from the baseline.
type Change struct {
	Change string `json:"change"`
	// Artifact is the current artifact, or the baseline's for a removed one.
	Artifact Artifact `json:"artifact"`
	// What says what differs for a changed artifact ("the executable",
	// "the arguments").
	What []string `json:"what,omitempty"`
	// OldHash is the baseline's hash of a changed artifact.
	OldHash string `json:"old_hash,omitempty"`
}

// Diff is how an inventory differs from a baseline.
type Diff struct {
	V int `json:"v"`
	// Baseline is when the baseline was taken.
	BaselineTime string   `json:"baseline_time"`
	Changes      []Change `json:"changes"`
	// Skipped says which part of the baseline could not be compared (its
	// project is not the one read now).
	Skipped []string `json:"skipped,omitempty"`
}

// Counts returns the number of new, changed and removed artifacts.
func (d *Diff) Counts() (added, changed, removed int) {
	for _, c := range d.Changes {
		switch c.Change {
		case ChangeNew:
			added++
		case ChangeChanged:
			changed++
		case ChangeRemoved:
			removed++
		}
	}
	return
}

// Compare lists what is new, changed or removed in cur against base. The
// project-scope artifacts of the baseline are compared only when both were
// read for the same project directory: a baseline of another project says
// nothing about this one.
func Compare(base, cur *Inventory) *Diff {
	d := &Diff{V: SchemaVersion, BaselineTime: base.Time.Format("2006-01-02T15:04:05Z07:00"), Changes: []Change{}}
	sameProject := base.Project == cur.Project
	if !sameProject {
		d.Skipped = append(d.Skipped, fmt.Sprintf("the project-scope artifacts: the baseline was taken for %s, this inventory is for %s", projectName(base.Project), projectName(cur.Project)))
	}
	inScope := func(a *Artifact) bool { return sameProject || a.Scope != ScopeProject }
	old := map[string]*Artifact{}
	for i := range base.Artifacts {
		if a := &base.Artifacts[i]; inScope(a) {
			old[a.Key()] = a
		}
	}
	seen := map[string]bool{}
	for i := range cur.Artifacts {
		a := &cur.Artifacts[i]
		if !inScope(a) {
			continue
		}
		k := a.Key()
		seen[k] = true
		o := old[k]
		switch {
		case o == nil:
			d.Changes = append(d.Changes, Change{Change: ChangeNew, Artifact: *a})
		case o.Hash != a.Hash || o.Disabled != a.Disabled:
			d.Changes = append(d.Changes, Change{Change: ChangeChanged, Artifact: *a, OldHash: o.Hash, What: what(o, a)})
		}
	}
	for k, o := range old {
		if !seen[k] {
			d.Changes = append(d.Changes, Change{Change: ChangeRemoved, Artifact: *o})
		}
	}
	order := map[string]int{ChangeNew: 0, ChangeChanged: 1, ChangeRemoved: 2}
	sort.SliceStable(d.Changes, func(i, j int) bool {
		a, b := d.Changes[i], d.Changes[j]
		if a.Change != b.Change {
			return order[a.Change] < order[b.Change]
		}
		return artifactLess(&a.Artifact, &b.Artifact)
	})
	return d
}

func projectName(p string) string {
	if p == "" {
		return "no project"
	}
	return p
}

// what names the parts of an MCP server (or other artifact) that differ.
func what(o, n *Artifact) []string {
	var w []string
	if o.Disabled != n.Disabled {
		w = append(w, "enabled state")
	}
	switch n.Kind {
	case KindMCP:
		if o.ExeSHA256 != n.ExeSHA256 {
			w = append(w, "the executable's content")
		}
		if o.ScriptSHA256 != n.ScriptSHA256 {
			w = append(w, "the script's content")
		}
		if o.Command != n.Command {
			w = append(w, "the command")
		}
		if strings.Join(o.Args, "\x00") != strings.Join(n.Args, "\x00") || (o.Hash != n.Hash && len(w) == 0) {
			w = append(w, "the arguments or URL")
		}
		if o.URL != n.URL {
			w = append(w, "the URL")
		}
		if o.Transport != n.Transport {
			w = append(w, "the transport")
		}
	case KindSkill:
		if o.Files != n.Files {
			w = append(w, fmt.Sprintf("the number of files (%d to %d)", o.Files, n.Files))
		}
		w = append(w, "the skill's files")
	case KindRules:
		w = append(w, "the file's content")
	default:
		w = append(w, "the hook")
	}
	return dedupeStrings(w)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ParseInventory decodes an inventory file (a baseline), refusing one of
// another schema version.
func ParseInventory(data []byte) (*Inventory, error) {
	var inv Inventory
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("not an inventory: %w", err)
	}
	if inv.V != SchemaVersion {
		return nil, fmt.Errorf("not an inventory of this version (v is %d, want %d)", inv.V, SchemaVersion)
	}
	return &inv, nil
}
