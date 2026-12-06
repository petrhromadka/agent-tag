package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The pre-launch configuration gate (docs/inventory.md, "The launch gate").
// Before 'run' and 'wrap' start an agent, and when 'attach' tags one from its
// session-start hook, the gate reads the inventory of the agent's kind for the
// user's files and the project directory, and compares it with the signed
// allow-lists. In report mode it records what no list approves and goes on; in
// refuse mode it does not start or tag the agent. The gate never reads other
// agents' files, managed files or any other project.

// gateFlagHelp is the usage of --config-gate.
const gateFlagHelp = "what to do when the agent's configuration (hooks, MCP servers, skills, rules files of the user and of the project) has artifacts that no trusted allow-list approves: report (default: record them in the launch log and go on) or refuse (do not start the agent; exit 125). The machine policy's config_gate and a tag with config approved can make it refuse; the strictest of the three wins"

// addGateFlag adds --config-gate to fs.
func addGateFlag(fs *flag.FlagSet) *string {
	return fs.String("config-gate", launchlog.GateReport, gateFlagHelp)
}

// checkGateFlag validates a --config-gate value.
func checkGateFlag(v string) error {
	switch v {
	case launchlog.GateReport, launchlog.GateRefuse:
		return nil
	}
	return fmt.Errorf("--config-gate %q is not report or refuse", v)
}

// gateRefusalError is the error of a launch the gate refused.
type gateRefusalError struct {
	// msg is the problem and fix the next step.
	msg, fix string
	// res are the findings the refusal carries into the launch log (nil when
	// the gate could not run).
	res *inventory.GateResult
}

func (e *gateRefusalError) Error() string { return e.msg }

// gateRun is the result of running the gate for one launch.
type gateRun struct {
	mode string
	// by says what made the gate refuse: "", "--config-gate", the machine
	// policy or the tag.
	by  string
	res *inventory.GateResult
	// note is something to print when the gate was skipped or failed in
	// report mode.
	note string
}

// effectiveGate returns the mode the gate applies and what asked for refuse:
// the strictest of the flag, the machine policy's config_gate and the tag's
// config claim.
func effectiveGate(flagValue string, t *tag.Tag) (mode, by string) {
	mode = launchlog.GateReport
	if flagValue == launchlog.GateRefuse {
		mode, by = launchlog.GateRefuse, "--config-gate refuse"
	}
	if pol, err := policy.Load(); err == nil && pol != nil && pol.ConfigGate == launchlog.GateRefuse {
		mode, by = launchlog.GateRefuse, "the machine policy (config_gate)"
	}
	if t != nil && t.Config == tag.ConfigApproved {
		mode, by = launchlog.GateRefuse, "the tag (config: approved)"
	}
	return mode, by
}

// gateKind returns the catalog agent whose configuration the gate reads: the
// agent the command or the hook's process is, else the agent the tag is for.
func gateKind(cat *catalog.Catalog, candidates []string, tagKind string) *catalog.Agent {
	for _, k := range candidates {
		if ag := cat.Kind(k); ag != nil && len(ag.Config) > 0 {
			return ag
		}
	}
	if ag := cat.Kind(tagKind); ag != nil && len(ag.Config) > 0 {
		return ag
	}
	return nil
}

// gateProject returns the project directory whose files the gate reads: dir
// when it is an existing directory that is not the account's home directory
// (those files are the user's, not a project's), else "".
func gateProject(dir string) string {
	if dir == "" || !filepath.IsAbs(dir) {
		var err error
		if dir, err = os.Getwd(); err != nil {
			return ""
		}
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil && sameDir(home, dir) {
		return ""
	}
	return dir
}

// runGate runs the gate for a launch of the agent kind ag. dir is the working
// directory of the agent ("" for the one of this process). It returns nil when
// there is nothing to check or report. A gate that was asked to refuse and
// cannot check is a refusal: it fails closed.
func (a *App) runGate(s *store.Store, t *tag.Tag, flagValue string, cat *catalog.Catalog, ag *catalog.Agent, agentName, dir string) (*gateRun, error) {
	mode, by := effectiveGate(flagValue, t)
	g := &gateRun{mode: mode, by: by}
	if ag == nil {
		what := "the agent"
		if agentName != "" {
			what = agentName
		}
		msg := fmt.Sprintf("the configuration gate cannot check %s: the agent catalog has no configuration files for its kind (%s)", what, tagKindOf(t))
		if mode == launchlog.GateRefuse {
			return nil, &gateRefusalError{msg: msg, fix: "launch an agent the catalog lists ('agent-tag catalog'), or drop " + by}
		}
		g.note = msg
		return g, nil
	}
	homes, err := userHomes(inventory.HostOS(), false)
	var lists *store.AllowListResult
	var inv *inventory.Inventory
	if err == nil {
		now := time.Now()
		lists, err = a.allowLists(s, nil, now)
		if err == nil {
			inv = inventory.Collect(inventory.Options{
				Catalog: cat, OS: inventory.HostOS(), Homes: homes, Project: gateProject(dir),
				Path: os.Getenv("PATH"), Now: now, Agents: []string{ag.Kind}, Scopes: inventory.GateScopes,
			})
		}
	}
	if err != nil {
		msg := fmt.Sprintf("the configuration gate could not read %s's configuration or the allow-lists: %v", ag.Name, err)
		if mode == launchlog.GateRefuse {
			return nil, &gateRefusalError{msg: msg, fix: "run 'agent-tag inventory --agent " + ag.Kind + "' to see the error, or drop " + by}
		}
		g.note = msg
		return g, nil
	}
	g.res = inventory.Gate(inv, lists.Lists)
	g.res.Agent = ag.Kind
	if g.res.Total == 0 {
		return g, nil
	}
	if mode == launchlog.GateRefuse {
		return g, g.refusal(ag)
	}
	return g, nil
}

func tagKindOf(t *tag.Tag) string {
	if t == nil || t.Kind == "" {
		return "no kind"
	}
	return "kind " + t.Kind
}

// refusal builds the refusal of a gate run with findings.
func (g *gateRun) refusal(ag *catalog.Agent) *gateRefusalError {
	r := g.res
	f := r.Findings[0]
	what := fmt.Sprintf("the %s %s %q (%s)", f.Scope, kindName(f.Kind), shortText(f.Name, 80), f.Source)
	msg := fmt.Sprintf("%s: %s is on no allow-list of a trusted owner", launchlog.ReasonConfig, what)
	if r.Total > 1 {
		msg = fmt.Sprintf("%s: %d artifacts of %s's configuration are on no allow-list of a trusted owner, the first %s", launchlog.ReasonConfig, r.Total, ag.Name, what)
	}
	fix := f.AllowCommand()
	if r.Total > 1 {
		fix += fmt.Sprintf(" (and %d more; 'agent-tag inventory --agent %s' lists them, 'agent-tag allow --current' approves what is there now)", r.Total-1, ag.Kind)
	}
	return &gateRefusalError{msg: msg, fix: "if you trust it, approve it with a key this machine trusts: " + fix, res: r}
}

func kindName(k string) string {
	switch k {
	case inventory.KindMCP:
		return "MCP server"
	case inventory.KindSkill:
		return "skill"
	case inventory.KindHook:
		return "hook"
	}
	return "rules file"
}

func countOf(n int, one, many string) string { return fmt.Sprintf("%d %s", n, pluralOf(n, one, many)) }

func shortText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// configRecord turns a gate result into the fields of a launch log record.
func configRecord(rec *launchlog.Record, mode string, res *inventory.GateResult) {
	rec.Gate = mode
	if res == nil {
		return
	}
	rec.Findings = []string{launchlog.ConfigFinding}
	rec.ConfigTotal = res.Total
	for _, f := range res.Findings {
		rec.Config = append(rec.Config, launchlog.ConfigArtifact{
			Kind: f.Kind, Agent: f.Agent, Scope: f.Scope, Name: shortText(f.Name, 200), Source: f.Source, Hash: f.Hash,
		})
	}
}

// logGateRefusal appends the refused record of a launch the gate refused.
func (a *App) logGateRefusal(rec launchlog.Record, ref string, t *tag.Tag, gr *gateRefusalError) {
	configRecord(&rec, launchlog.GateRefuse, gr.res)
	a.logRefusal(rec, ref, t, errors.New(gr.msg))
}

// logGateFindings appends the config-findings record of a launch that goes
// ahead with unapproved artifacts. rec holds the launch's facts (the tag, the
// launch id, the launcher); it is the launch's start or attach record without
// its event.
func (a *App) logGateFindings(logPath string, rec launchlog.Record, g *gateRun) {
	if g == nil || g.res == nil || g.res.Total == 0 {
		return
	}
	rec.Event, rec.Time = launchlog.ConfigFindings, marker.Precise(time.Now())
	rec.Reason = fmt.Sprintf("%s: %s on no allow-list of a trusted owner", launchlog.ReasonConfig, countOf(g.res.Total, "artifact", "artifacts"))
	configRecord(&rec, g.mode, g.res)
	a.appendLog(logPath, rec)
}

// noteGate prints what a gate run found when the launch goes on.
func (a *App) noteGate(g *gateRun) {
	switch {
	case g == nil:
	case g.note != "":
		a.errorf("note: %s", g.note)
	case g.res != nil && g.res.Total > 0:
		a.errorf("note: %s of the agent's configuration on no allow-list of a trusted owner (--config-gate report); 'agent-tag inventory --agent %s' lists them, --config-gate refuse stops the launch",
			countOf(g.res.Total, "artifact", "artifacts"), g.res.Agent)
	}
}
