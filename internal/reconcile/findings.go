package reconcile

import (
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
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
	// FindingConfigUnapproved: the launcher's pre-launch configuration gate
	// found artifacts (hooks, MCP servers, skills, rules files) of the
	// agent's configuration that no trusted allow-list approved when it
	// started or tagged the agent, and went on (the report mode of the
	// gate; with refuse there is no agent). Self-reported by the launcher:
	// the verdict does not depend on it.
	FindingConfigUnapproved = "config-unapproved-at-launch"
	// FindingExposedListener: an agent, a local model runner or a daemon
	// listens on a non-loopback address, so other machines can reach it (a
	// scan read the socket from the operating system). With a valid tag whose
	// listen binding is "any" the owner allowed it (Allowed is set); a listen
	// binding of "loopback" makes the claim invalid (binding-mismatch:listen).
	FindingExposedListener = "exposed-listener"
	// FindingRunnerUntagged: a local model runner (Ollama, LM Studio,
	// llama-server, vLLM, Jan, GPT4All) runs with no agent-tag launch behind
	// it.
	FindingRunnerUntagged = "runner-untagged"
	// FindingDetachedAgent: a documented daemon of a catalogued agent (codex
	// app-server, the Cline hub, vibe-app-server) runs below the service
	// manager, and no launch's marker joins it to a launch: it outlived
	// whatever started it, or nothing of agent-tag did.
	FindingDetachedAgent = "detached-agent"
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
	Allowed bool `json:"allowed,omitempty"`
	// Config, for a config-unapproved-at-launch finding, is what the
	// launcher's gate reported.
	Config *telemetry.ConfigGate `json:"config,omitempty"`
	// Listens, for an exposed-listener finding, are the non-loopback sockets.
	Listens []RowListen `json:"listens,omitempty"`
	Detail  string      `json:"detail"`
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
	if g.launcher != nil && g.launcher.config != nil && g.launcher.config.Total > 0 {
		c := g.launcher.config
		first := c.Artifacts
		f := RowFinding{Finding: FindingConfigUnapproved, Config: c}
		f.Detail = sprintf("At launch, %d artifacts of the agent's configuration were on no trusted allow-list", c.Total)
		if c.Total == 1 {
			f.Detail = "At launch, 1 artifact of the agent's configuration was on no trusted allow-list"
		}
		if len(first) > 0 {
			f.Detail += sprintf(": the %s %s %q in %s", first[0].Scope, first[0].Kind, first[0].Name, first[0].Source)
		}
		f.Detail += " (reported by the launcher)"
		out = append(out, f)
	}
	if v.verdict == Untagged {
		if why := r.lifecycleAncestor(n); why != "" {
			out = append(out, RowFinding{Finding: FindingLifecycleAncestor, Detail: why})
		}
	}
	out = append(out, r.serverFindings(n)...)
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
	lc := r.lifecycleOf(n)
	if lc == nil {
		return ""
	}
	return sprintf("%s was started below %s (pid %d), which runs the install scripts of packages%s", n.name(), lc.label, lc.manager.pid, lc.via)
}

// lifecycle is a package manager that runs install scripts above a process.
type lifecycle struct {
	manager *node
	// label is the package manager and its verb: "npm install".
	label string
	// via lists the images between the package manager and the process, as
	// " -> dash -> node" (image names only: the report holds no command
	// lines, which can hold secrets).
	via string
}

// lifecycleOf finds the package manager that runs the install scripts of
// packages above n, or nil.
func (r *Reconciler) lifecycleOf(n *node) *lifecycle {
	if r.cat.Lifecycle == nil {
		return nil
	}
	var path []*node // the processes between n and the package manager, nearest first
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
			return nil // npm exec, dlx, a user script: a person started that program on purpose
		}
		var via strings.Builder
		for i := len(path) - 1; i >= 0; i-- {
			via.WriteString(" -> " + path[i].name())
		}
		what := pm
		if verb != "" {
			what += " " + verb
		}
		return &lifecycle{manager: m, label: what, via: via.String()}
	}
	return nil
}
