package reconcile

import (
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Findings an agent row can carry besides its verdict. A finding says
// something about how the process was started that the verdict does not.
const (
	// FindingUnsafeMode: the agent's command line asks for a permission mode
	// that skips or lowers its prompts (--dangerously-skip-permissions,
	// --yolo, ...). With a valid tag the verdict stays verified when the
	// tag's modes binding allows the mode (Allowed is set); when it does not
	// the claim is invalid with the reason binding-mismatch:mode. An agent
	// with no tag gets the finding next to its untagged verdict.
	FindingUnsafeMode = "unsafe-mode"
	// FindingLifecycleAncestor: an untagged agent started below a package
	// manager that was running the install scripts of packages (the
	// s1ngularity and Shai-Hulud pattern: npm install, postinstall script, AI
	// CLI with a bypass flag).
	FindingLifecycleAncestor = "lifecycle-ancestor"
)

// lifecycleDepth bounds how far above an agent the search for a package
// manager looks.
const lifecycleDepth = 16

// RowFinding is one finding of an agent row.
type RowFinding struct {
	Finding string `json:"finding"`
	// Mode, for an unsafe-mode finding, is the loosest mode the command
	// line asks for: "auto-approve" or "bypass".
	Mode string `json:"mode,omitempty"`
	// Flags are the flags that ask for it, as the catalog writes them.
	Flags []string `json:"flags,omitempty"`
	// Allowed is set when the agent's valid tag allows the mode.
	Allowed bool   `json:"allowed,omitempty"`
	Detail  string `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// unsafeHits returns the unsafe flags on the command line of an agent
// process: by the catalog agent its image or command line matches, else the
// agent the tag is for.
func (r *Reconciler) unsafeHits(C *node, t *tag.Tag) []catalog.UnsafeHit {
	if C == nil {
		return nil
	}
	im := C.img
	if !C.observed {
		im = C.selfImg
	}
	if im.cmdline == "" {
		return nil
	}
	a, _ := r.cat.Match(im.name, im.original, im.cmdline)
	if a == nil && t != nil {
		a = r.cat.Kind(t.Kind)
	}
	if a == nil {
		return nil
	}
	return a.UnsafeOnCommandLine(im.cmdline)
}

// findings returns the findings of an agent row.
func (r *Reconciler) findings(n *node) []RowFinding {
	g := n.group
	v := g.verdict
	var out []RowFinding
	if hits := r.unsafeHits(n, v.tag); len(hits) > 0 {
		mode, why := binding.ModeFacts(hits)
		f := RowFinding{Finding: FindingUnsafeMode, Mode: mode}
		for _, h := range hits {
			if h.Mode == mode {
				f.Flags = append(f.Flags, h.Spelling)
			}
		}
		name := n.name()
		switch {
		case valid(v):
			f.Allowed = true
			f.Detail = sprintf("%s was started in %s mode (%s); the tag allows it", name, mode, why)
		case v.tag != nil:
			f.Detail = sprintf("%s was started in %s mode (%s); the tag allows %s", name, mode, why, modesOf(v.tag))
		default:
			f.Detail = sprintf("%s was started in %s mode (%s) and no valid tag allows it", name, mode, why)
		}
		out = append(out, f)
	}
	if v.verdict == Untagged {
		if why := r.lifecycleAncestor(n); why != "" {
			out = append(out, RowFinding{Finding: FindingLifecycleAncestor, Detail: why})
		}
	}
	return out
}

func modesOf(t *tag.Tag) string {
	if len(t.Modes) == 0 {
		return "interactive (the tag has no modes binding)"
	}
	return strings.Join(t.Modes, "; ")
}

// lifecycleAncestor says why an agent counts as started by a package
// manager's install scripts, or returns "": walking up the recorded parents
// it finds a package manager whose command is one that runs the lifecycle
// scripts of packages, with at least one process (a shell or a script
// runner) between it and the agent, or the agent directly below it.
func (r *Reconciler) lifecycleAncestor(n *node) string {
	if r.cat.Lifecycle == nil {
		return ""
	}
	var path []*node // the processes between the agent and the package manager, nearest first
	for m, depth := n.parent, 0; m != nil && m != n && depth < lifecycleDepth; m, depth = m.parent, depth+1 {
		if !m.observed {
			path = append(path, m)
			continue
		}
		pm := r.cat.PackageManager(m.img.name, m.img.cmdline)
		if pm == "" {
			path = append(path, m)
			continue
		}
		runs, verb := r.cat.RunsLifecycle(m.img.cmdline)
		if !runs {
			return "" // npm exec, dlx, a user script: a person started that program on purpose
		}
		// image names only: the report holds no command lines, which can hold secrets
		var via strings.Builder
		for i := len(path) - 1; i >= 0; i-- {
			via.WriteString(" -> " + path[i].name())
		}
		what := pm
		if verb != "" {
			what += " " + verb
		}
		return sprintf("%s was started below %s (pid %d), which runs the install scripts of packages%s", n.name(), what, m.pid, via.String())
	}
	return ""
}
