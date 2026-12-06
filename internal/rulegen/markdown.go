package rulegen

import (
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/integrate"
)

// codeList writes items as a comma separated list of code spans, "-" for none.
func codeList(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = "`" + it + "`"
	}
	return strings.Join(out, ", ")
}

// mdAgentsTable writes the table of catalog/README.md: what each agent is and
// how the rules and 'agent-tag reconcile' recognize it.
func mdAgentsTable(c *catalog.Catalog) []string {
	out := []string{
		"| Kind | Agent | Class | Process names | Command-line markers | Model hosts of its own | Attach |",
		"| --- | --- | --- | --- | --- | --- | --- |",
	}
	for _, a := range c.Agents {
		attach := "none (run, wrap)"
		if s, ok := integrate.SupportOf(a.Kind); ok {
			attach = s.Summary()
		}
		out = append(out, "| `"+a.Kind+"` | "+a.Name+" | "+a.ClassOf()+" | "+codeList(a.ProcessNames)+" | "+
			codeList(a.CmdlineMarkers)+" | "+codeList(a.LLMDomains)+" | "+attach+" |")
	}
	return out
}

// mdAttachTable writes the overview table of docs/attach.md: for every
// catalog agent, whether it has a hook or plugin that agent-tag can generate,
// and how far the vendor enforces it.
func mdAttachTable(c *catalog.Catalog) []string {
	out := []string{
		"| Agent | Hook or plugin | Event | `integrate` | `--managed` | Enforced | Fail-closed |",
		"| --- | --- | --- | --- | --- | --- | --- |",
	}
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	for _, a := range c.Agents {
		if a.ClassOf() == catalog.ClassCloud {
			continue // runs on a vendor's servers: there is no process to attach to
		}
		s, ok := integrate.SupportOf(a.Kind)
		if !ok || !s.Hooked() {
			out = append(out, "| "+a.Name+" | none | - | - | - | - | - |")
			continue
		}
		enforced := s.Enforcement
		switch enforced {
		case integrate.EnforcedManaged:
			enforced = "yes, per vendor docs"
		case integrate.Bypassable:
			enforced = "**no**"
		}
		out = append(out, "| "+a.Name+" | "+s.Mechanism+" | `"+s.Event+"` | `"+s.Integrate+"` | "+yes(s.Machine)+" | "+enforced+" | "+yes(s.FailClosed)+" |")
	}
	return out
}
