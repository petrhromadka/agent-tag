package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/integrate"
)

const catalogUsage = `Usage: agent-tag catalog [list|search <term>...|show <kind>] [flags]

  agent-tag catalog [list] [--class <class>] [--attach] [--json] [--catalog <file>]
  agent-tag catalog search <term>... [--json]   agents whose name, process, package, host or path has every term
  agent-tag catalog show <kind> [--json]        everything the catalog knows about one agent

The catalog is the list of AI agents agent-tag recognizes in process telemetry and that the
detection rules look for (catalog/README.md). 'attach' says how the agent can be tagged without
'agent-tag run': hook, plugin or none, and whether an administrator can enforce it.

Flags:
`

// catalogAgent is an agent as 'catalog --json' prints it: the catalog entry
// and how agent-tag attaches to it.
type catalogAgent struct {
	*catalog.Agent
	Class  string         `json:"class"`
	Attach *catalogAttach `json:"attach"`
	// ToolHooks says whether the agent's own tool hooks can run 'agent-tag
	// hook' (integrate --audit), and why not when they cannot.
	ToolHooks *catalogTools `json:"tool_hooks"`
}

// catalogTools is the tool hook support of one agent in JSON.
type catalogTools struct {
	Supported bool     `json:"supported"`
	Events    []string `json:"events,omitempty"`
	Source    string   `json:"source,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// catalogAttach is the attach support of one agent in JSON.
type catalogAttach struct {
	Mechanism   string   `json:"mechanism"`
	Integrate   string   `json:"integrate,omitempty"`
	Event       string   `json:"event,omitempty"`
	Enforcement string   `json:"enforcement"`
	Machine     bool     `json:"machine_wide"`
	FailClosed  bool     `json:"fail_closed"`
	Wrapper     string   `json:"wrapper,omitempty"`
	Note        string   `json:"note,omitempty"`
	Bypass      []string `json:"bypass,omitempty"`
	// Cloud marks an agent that runs on a vendor's servers: nothing to attach to.
	Cloud bool `json:"cloud,omitempty"`
}

func describe(ag *catalog.Agent) catalogAgent {
	out := catalogAgent{Agent: ag, Class: ag.ClassOf()}
	s, ok := integrate.SupportOf(ag.Kind)
	if !ok {
		s = integrate.Support{Kind: ag.Kind, Mechanism: integrate.MechNone, Enforcement: integrate.NotApplicable}
	}
	out.Attach = &catalogAttach{
		Mechanism: s.Mechanism, Integrate: s.Integrate, Event: s.Event, Enforcement: s.Enforcement, Machine: s.Machine,
		FailClosed: s.FailClosed, Wrapper: s.Wrapper, Note: s.Note, Bypass: s.Bypass, Cloud: s.Cloud,
	}
	out.ToolHooks = &catalogTools{Supported: s.Tools.Supported(), Events: s.Tools.Events(), Source: s.Tools.Source, Note: s.Tools.Note}
	return out
}

// catalogCmd lists, searches and shows the agent catalog.
func (a *App) catalogCmd(args []string) int {
	fs, _ := a.flags("catalog")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), catalogUsage)
		a.endUsage(fs)
	}
	asJSON := fs.Bool("json", false, "print JSON instead of a table")
	file := fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	class := fs.String("class", "", "list only agents of this class: cli, desktop, editor, extension or cloud")
	attachOnly := fs.Bool("attach", false, "list only agents that 'agent-tag integrate' can generate a hook or plugin for")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	cat := catalog.Default()
	if *file != "" {
		var err error
		if cat, err = catalog.Load(*file); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	verb := "list"
	if len(pos) > 0 && (pos[0] == "list" || pos[0] == "search" || pos[0] == "show") {
		verb, pos = pos[0], pos[1:]
	} else if len(pos) > 0 {
		a.errorf("catalog: unknown subcommand %q (list, search or show)", pos[0])
		fs.Usage()
		return exitUsage
	}
	switch verb {
	case "show":
		if len(pos) != 1 {
			fs.Usage()
			return exitUsage
		}
		return a.catalogShow(cat, pos[0], *asJSON)
	case "search":
		if len(pos) == 0 {
			fs.Usage()
			return exitUsage
		}
	default:
		if len(pos) != 0 {
			fs.Usage()
			return exitUsage
		}
	}
	switch *class {
	case "", catalog.ClassCLI, catalog.ClassDesktop, catalog.ClassEditor, catalog.ClassExtension, catalog.ClassCloud:
	default:
		a.errorf("--class must be cli, desktop, editor, extension or cloud, not %q", *class)
		return exitUsage
	}
	var rows []catalogAgent
	for _, ag := range cat.Search(pos...) {
		d := describe(ag)
		if (*class != "" && d.Class != *class) || (*attachOnly && !isHooked(ag.Kind)) {
			continue
		}
		rows = append(rows, d)
	}
	if *asJSON {
		if rows == nil {
			rows = []catalogAgent{}
		}
		if code := a.printJSON(rows); code != exitOK {
			return code
		}
		if len(rows) == 0 {
			return exitInvalid
		}
		return exitOK
	}
	if len(rows) == 0 {
		a.errorf("no agent in the catalog matches (agent-tag catalog lists them all)")
		return exitInvalid
	}
	printCatalogTable(a.Stdout, rows)
	fmt.Fprintf(a.Stdout, "\n%d %s. 'agent-tag catalog show <kind>' has the install paths, hosts and sources; --json is for scripts.\n",
		len(rows), pickForm(len(rows), "agent", "agents"))
	return exitOK
}

func isHooked(kind string) bool {
	s, ok := integrate.SupportOf(kind)
	return ok && s.Hooked()
}

func pickForm(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// printCatalogTable writes one line per agent: what it is, the process names
// it shows up under, and how it can be attached.
func printCatalogTable(w io.Writer, rows []catalogAgent) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tAGENT\tCLASS\tPROCESS\tATTACH")
	for _, r := range rows {
		proc := displayNames(r.ProcessNames)
		if proc == "" {
			proc = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Kind, r.Name, r.Class, proc, attachSummary(r.Attach))
	}
	_ = tw.Flush()
}

func attachSummary(at *catalogAttach) string {
	if at.Cloud {
		return "none (cloud agent)"
	}
	if at.Integrate == "" {
		return "none (run, wrap)"
	}
	return at.Mechanism + ", " + at.Enforcement
}

// displayNames joins process names, folding "x" and "x.exe" into "x" so that
// the table shows each program once.
func displayNames(names []string) string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		base := strings.TrimSuffix(n, ".exe")
		if !seen[strings.ToLower(base)] {
			seen[strings.ToLower(base)] = true
			out = append(out, base)
		}
	}
	return strings.Join(out, ", ")
}

// catalogShow prints everything the catalog knows about one agent.
func (a *App) catalogShow(cat *catalog.Catalog, kind string, asJSON bool) int {
	ag := cat.Kind(kind)
	if ag == nil {
		for _, m := range cat.Search(kind) {
			if strings.EqualFold(m.Name, kind) {
				ag = m
			}
		}
	}
	if ag == nil {
		a.errorf("no agent with kind %q (agent-tag catalog search %s)", kind, kind)
		return exitNotFound
	}
	d := describe(ag)
	if asJSON {
		return a.printJSON(d)
	}
	w := a.Stdout
	fmt.Fprintf(w, "%s (%s)\n", ag.Name, ag.Kind)
	row := func(label string, values ...string) {
		for i, v := range values {
			if i == 0 {
				fmt.Fprintf(w, "  %-10s %s\n", label, v)
			} else {
				fmt.Fprintf(w, "  %-10s %s\n", "", v)
			}
		}
	}
	row("class", d.Class+classNote(d.Class))
	row("processes", orNone(strings.Join(ag.ProcessNames, ", "), "none: no process of its own to match"))
	if len(ag.CmdlineMarkers) > 0 {
		row("markers", strings.Join(ag.CmdlineMarkers, ", "))
	}
	if len(ag.Shims) > 0 {
		row("shims", strings.Join(ag.Shims, ", "))
	}
	row("hosts", orNone(strings.Join(ag.LLMDomains, ", "), "none of its own: it calls the model provider that is configured"))
	if len(ag.Executables) > 0 {
		var lines []string
		for _, x := range ag.Executables {
			line := fmt.Sprintf("%-7s %s", x.OS, x.Path)
			if x.Via != "" {
				line += "  (" + x.Via + ")"
			}
			lines = append(lines, line)
		}
		row("install", lines...)
	}
	if len(ag.Config) > 0 {
		var lines []string
		for _, c := range ag.Config {
			where := c.OS
			if where == "" {
				where = "all"
			}
			lines = append(lines, fmt.Sprintf("%-7s %-8s %-7s %s", c.Kind, c.Scope, where, c.Path))
		}
		row("config", lines...)
		if ag.HookOrder != "" {
			row("hook order", ag.HookOrder+" (handlers of one event from several scopes)")
		}
	}
	if len(ag.Signers) > 0 {
		var lines []string
		for _, s := range ag.Signers {
			line := fmt.Sprintf("%-7s %s", s.OS, s.Publisher)
			if s.TeamID != "" {
				line += " (team " + s.TeamID + ")"
			}
			lines = append(lines, line)
		}
		row("signers", lines...)
	}
	if ag.DefenderName != "" {
		row("defender", ag.DefenderName+" in AgentsInfo")
	}
	if id := ag.Identity; id != nil {
		if !id.Documented {
			row("identity", id.Note)
		} else {
			var lines []string
			for _, x := range id.Actors {
				lines = append(lines, "audit log actor (actor_is_agent): "+x)
			}
			for _, x := range id.Bots {
				lines = append(lines, "bot: "+x)
			}
			for _, x := range id.Authors {
				lines = append(lines, "commit author: "+strings.TrimSpace(x.Name+" <"+x.Email+">"))
			}
			for _, x := range id.Trailers {
				line := x.Key + " trailer (" + x.Kind + ")"
				if x.Email != "" {
					line += " naming <" + x.Email + ">"
				}
				lines = append(lines, line)
			}
			row("identity", lines...)
		}
	}
	at := d.Attach
	if at.Integrate == "" && ag.ClassOf() == catalog.ClassCloud {
		row("attach", "none: it runs on a vendor's servers, so there is nothing to launch, wrap or hook; 'agent-tag reconcile --input github-audit:<file>' and 'git:<repo>' judge its work (docs/cloud-agents.md)")
	} else if at.Integrate == "" {
		vals := []string{"none: tag it with 'agent-tag run' or 'agent-tag wrap'"}
		if at.Note != "" {
			vals = append(vals, at.Note)
		}
		row("attach", vals...)
	} else {
		row("attach", fmt.Sprintf("%s on %s, %s (agent-tag integrate %s)", at.Mechanism, at.Event, enforcementPhrase(at.Enforcement), at.Integrate))
		scope := "per-user file only: --managed is refused"
		if at.Machine {
			scope = "machine-wide file: --managed"
		}
		fc := "fail-closed: no"
		if at.FailClosed {
			fc = "fail-closed: yes (--fail-closed)"
		}
		row("", scope+"; "+fc)
	}
	if t := d.ToolHooks; t.Supported {
		row("tool hooks", fmt.Sprintf("%s (agent-tag integrate %s --audit)", strings.Join(t.Events, ", "), at.Integrate), "limit: "+t.Note, "docs: "+t.Source)
	} else {
		row("tool hooks", "none: "+t.Note)
	}
	if at.Wrapper != "" {
		row("wrapper", at.Wrapper)
	}
	if len(at.Bypass) > 0 {
		row("bypass", prefixed("- ", at.Bypass)...)
	}
	if len(ag.UnsafeModes) > 0 {
		lines := []string{"flags that skip or lower the permission prompts; 'agent-tag issue --mode' lets a tag allow them:"}
		for _, u := range ag.UnsafeModes {
			line := fmt.Sprintf("%-12s %s", u.Mode, u.Spelling())
			if u.Short != "" {
				line += " (" + u.Short + ")"
			}
			if u.Note != "" {
				line += ": " + u.Note
			}
			lines = append(lines, line)
		}
		row("modes", lines...)
	}
	if len(ag.UnsafeSettings) > 0 {
		var lines []string
		for _, u := range ag.UnsafeSettings {
			where := u.Env
			if where == "" {
				where = u.Path + " " + u.Key
			}
			lines = append(lines, fmt.Sprintf("%-12s %s = %s", u.Mode, where, u.Value))
		}
		row("mode keys", lines...)
	}
	if len(ag.Sources) > 0 {
		row("sources", prefixed("- ", ag.Sources)...)
	}
	return exitOK
}

func prefixed(p string, items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = p + it
	}
	return out
}

func orNone(s, none string) string {
	if s == "" {
		return none
	}
	return s
}

func classNote(class string) string {
	switch class {
	case catalog.ClassEditor:
		return " (an editor: its process name would flag every editor session, so none is listed)"
	case catalog.ClassExtension:
		return " (runs inside an editor's extension host: it has no process of its own)"
	case catalog.ClassDesktop:
		return " (desktop app)"
	case catalog.ClassCloud:
		return " (runs on the vendor's servers: no process on an endpoint, only the platform's records)"
	}
	return ""
}

func enforcementPhrase(e string) string {
	switch e {
	case integrate.EnforcedManaged:
		return "enforced by managed configuration (per vendor docs, not live-tested)"
	case integrate.Unverified:
		return "enforcement unverified"
	case integrate.Bypassable:
		return "bypassable: an attach is a claim, not a gate"
	}
	return e
}
