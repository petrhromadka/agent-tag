package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/inventory"
)

// writeInventory prints an inventory run as text: what was read, a table per
// kind of artifact, then the findings.
func (a *App) writeInventory(run *inventoryRun) {
	w, st, inv := a.Stdout, a.outStyle(), run.inv
	c := inv.Counts()
	writeHeading(w, st, fmt.Sprintf("Inventory of %s (%s) at %s", inv.Device, inv.OS, inv.Time.Format("2006-01-02T15:04:05Z")))
	writeFields(w, st, "  ", []field{
		{"accounts", strings.Join(inv.Users, ", ")},
		{"project", orNone(inv.Project, "none")},
		{"agents", orNone(strings.Join(inv.Agents, ", "), "none found")},
		{"artifacts", fmt.Sprintf("%d: %d MCP servers, %d skills, %d hooks, %d rules files", c.Total(), c.MCP, c.Skills, c.Hooks, c.Rules)},
		{"allow-lists", allowText(run)},
	})
	by := map[string][]inventory.Artifact{}
	for _, art := range inv.Artifacts {
		by[art.Kind] = append(by[art.Kind], art)
	}
	multi := len(inv.Users) > 1
	scope := func(art inventory.Artifact) string {
		if art.User != "" && multi {
			return art.Scope + ":" + art.User
		}
		return art.Scope
	}
	if arts := by[inventory.KindMCP]; len(arts) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("MCP servers (%d)", len(arts))))
		rows := make([][]string, 0, len(arts))
		for _, art := range arts {
			rows = append(rows, []string{art.Agent, scope(art), oneLine(art.Name), art.Transport, mcpTarget(art), exeText(art), shortHash(art.Hash), allowMark(run, art)})
		}
		writeTable(w, st, []column{{Title: "AGENT"}, {Title: "SCOPE"}, {Title: "NAME"}, {Title: "TRANSPORT"}, {Title: "COMMAND OR URL"}, {Title: "EXECUTABLE"}, {Title: "HASH"}, {Title: "ALLOWED"}}, rows)
	}
	if arts := by[inventory.KindSkill]; len(arts) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Skills (%d)", len(arts))))
		rows := make([][]string, 0, len(arts))
		for _, art := range arts {
			rows = append(rows, []string{art.Agent, scope(art), oneLine(art.Name), art.Source, strconv.Itoa(art.Files), shortHash(art.Hash), allowMark(run, art)})
		}
		writeTable(w, st, []column{{Title: "AGENT"}, {Title: "SCOPE"}, {Title: "NAME"}, {Title: "DIRECTORY"}, {Title: "FILES", Right: true}, {Title: "HASH"}, {Title: "ALLOWED"}}, rows)
	}
	if arts := by[inventory.KindHook]; len(arts) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Hooks (%d)", len(arts))))
		rows := make([][]string, 0, len(arts))
		for _, art := range arts {
			rows = append(rows, []string{art.Agent, scope(art), art.Source, oneLine(art.Name), hookNote(st, art), shortHash(art.Hash), allowMark(run, art)})
		}
		writeTable(w, st, []column{{Title: "AGENT"}, {Title: "SCOPE"}, {Title: "FILE"}, {Title: "EVENT AND COMMAND"}, {Title: "ATTACH"}, {Title: "HASH"}, {Title: "ALLOWED"}}, rows)
	}
	if arts := by[inventory.KindRules]; len(arts) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Rules files (%d)", len(arts))))
		rows := make([][]string, 0, len(arts))
		for _, art := range arts {
			rows = append(rows, []string{art.Agent, scope(art), art.Source, strconv.FormatInt(art.Size, 10), shortHash(art.Hash), allowMark(run, art)})
		}
		writeTable(w, st, []column{{Title: "AGENT"}, {Title: "SCOPE"}, {Title: "FILE"}, {Title: "BYTES", Right: true}, {Title: "HASH"}, {Title: "ALLOWED"}}, rows)
	}
	if len(inv.Models) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Model directories (%d)", len(inv.Models))))
		writeModelStores(w, st, inv.Models, "")
	}
	if c.Total() == 0 && len(inv.Models) == 0 {
		fmt.Fprintf(w, "\nno MCP server, skill, hook or rules file found for the %d agents the catalog covers\n", countConfigAgents())
	}
	if len(run.findings) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Findings (%d)", len(run.findings))))
		for _, f := range run.findings {
			sev := f.Severity
			switch sev {
			case inventory.SevHigh:
				sev = st.red(sev)
			case inventory.SevMedium:
				sev = st.yellow(sev)
			}
			fmt.Fprintf(w, "  %s  %s  %s %s  %s\n", sev, f.Code, f.Agent, f.Kind, oneLine(f.Name))
			fmt.Fprintf(w, "      %s\n", f.Detail)
		}
	}
	for _, p := range inv.Problems {
		a.errorf("note: %s", p)
	}
}

// writeModelStores prints the model directories of the local model runners.
func writeModelStores(w io.Writer, st style, models []inventory.ModelStore, indent string) {
	rows := make([][]string, 0, len(models))
	for _, m := range models {
		size := byteSize(m.Bytes)
		if m.Truncated {
			size = ">" + size
		}
		who := m.User
		rows = append(rows, []string{m.Agent, who, oneLine(m.Path), strconv.Itoa(m.Models), strconv.Itoa(m.Files), size})
	}
	cols := []column{{Title: "RUNNER"}, {Title: "ACCOUNT"}, {Title: "DIRECTORY"}, {Title: "MODELS", Right: true}, {Title: "FILES", Right: true}, {Title: "SIZE", Right: true}}
	if indent == "" {
		writeTable(w, st, cols, rows)
		return
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%s%s  %s: %s models, %s files, %s\n", indent, r[0], r[2], r[3], r[4], r[5])
	}
}

func countConfigAgents() int {
	n := 0
	cat := catalog.Default()
	for _, ag := range cat.Agents {
		if len(ag.Config) > 0 {
			n++
		}
	}
	return n
}

func allowText(run *inventoryRun) string {
	var parts []string
	switch n := len(run.allow.Lists); n {
	case 0:
		parts = append(parts, "none from a trusted key (every artifact counts as not allow-listed)")
	default:
		total := 0
		for _, l := range run.allow.Lists {
			total += len(l.Allowed)
		}
		parts = append(parts, fmt.Sprintf("%s, %s", plural(n, "list"), entryCount(total)))
	}
	if n := len(run.allow.Untrusted); n > 0 {
		parts = append(parts, fmt.Sprintf("%d ignored: signed by a key this machine does not trust", n))
	}
	return strings.Join(parts, "; ")
}

// allowMark says whether an artifact is on a trusted allow-list.
func allowMark(run *inventoryRun, art inventory.Artifact) string {
	if art.AttachHook {
		return "agent-tag"
	}
	if run.allow.Lists.Allows(art.Kind, art.Name, art.Hash) {
		return "yes"
	}
	return "no"
}

func mcpTarget(art inventory.Artifact) string {
	if art.URL != "" {
		return art.URL
	}
	return oneLine(strings.TrimSpace(art.Command + " " + strings.Join(art.Args, " ")))
}

func exeText(art inventory.Artifact) string {
	if art.ExeSHA256 == "" {
		if art.Command == "" {
			return "-"
		}
		return "not found"
	}
	text := shortHash("sha256:"+art.ExeSHA256) + " " + art.Exe
	if art.ScriptSHA256 != "" {
		text += " + " + shortHash("sha256:"+art.ScriptSHA256) + " " + art.Script
	}
	return text
}

// hookNote is the ATTACH column of a hook: whether it is agent-tag's own
// attach hook, or whether a project hook runs before it.
func hookNote(st style, art inventory.Artifact) string {
	switch {
	case art.AttachHook:
		return "attach hook"
	case art.BeforeAttach == inventory.BeforeYes:
		return st.red("runs before attach")
	case art.BeforeAttach == inventory.BeforeConcurrent:
		return st.yellow("runs with attach")
	case art.BeforeAttach == inventory.BeforeUnknown:
		return st.yellow("order unknown")
	case art.BeforeAttach == inventory.BeforeNo:
		return "after attach"
	}
	return "-"
}

// writeDiff prints what changed since the baseline.
func (a *App) writeDiff(d *inventory.Diff, findings []inventory.Finding, problems []string, path string) {
	w, st := a.Stdout, a.outStyle()
	added, changed, removed := d.Counts()
	writeHeading(w, st, fmt.Sprintf("Since the baseline of %s (%s)", d.BaselineTime, path))
	if len(d.Changes) == 0 {
		fmt.Fprintln(w, "  nothing is new, changed or removed")
	}
	for _, c := range d.Changes {
		art := c.Artifact
		label := map[string]string{inventory.ChangeNew: st.green("new    "), inventory.ChangeChanged: st.yellow("changed"), inventory.ChangeRemoved: st.red("removed")}[c.Change]
		fmt.Fprintf(w, "  %s  %s %s  %s  %s\n", label, art.Agent, art.Kind, art.Scope, oneLine(art.Name))
		fmt.Fprintf(w, "           %s\n", art.Source)
		if c.Change == inventory.ChangeChanged {
			fmt.Fprintf(w, "           %s -> %s: %s\n", shortHash(c.OldHash), shortHash(art.Hash), strings.Join(c.What, ", "))
		}
	}
	if len(d.Changes) > 0 {
		fmt.Fprintf(w, "\n%d new, %d changed, %d removed\n", added, changed, removed)
	}
	for _, s := range d.Skipped {
		fmt.Fprintf(w, "not compared: %s\n", s)
	}
	if len(findings) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Findings about what is new or changed (%d)", len(findings))))
		for _, f := range findings {
			fmt.Fprintf(w, "  %s  %s  %s %s  %s\n", f.Severity, f.Code, f.Agent, f.Kind, oneLine(f.Name))
			fmt.Fprintf(w, "      %s\n", f.Detail)
		}
	}
	for _, p := range problems {
		a.errorf("note: %s", p)
	}
}

// writeScanInventory prints the configuration section of 'scan --inventory'.
func writeScanInventory(w io.Writer, st style, sum *inventory.Summary) {
	c := sum.Counts
	fmt.Fprintf(w, "\n%s\n", st.bold("Configuration"))
	fmt.Fprintf(w, "  %d agents configured here: %d MCP servers, %d skills, %d hooks, %d rules files; %d not allow-listed\n",
		sum.Agents, c.MCP, c.Skills, c.Hooks, c.Rules, sum.NotAllowListed)
	if len(sum.Models) > 0 {
		fmt.Fprintf(w, "  model directories of local runners:\n")
		writeModelStores(w, st, sum.Models, "    ")
	}
	if sum.AllowLists == 0 {
		fmt.Fprintln(w, "  no allow-list from a trusted key: every artifact counts as not allow-listed ('agent-tag allow --current' signs one)")
	}
	if sum.AllowListsUntrusted > 0 {
		fmt.Fprintf(w, "  %d allow-lists are signed by a key this machine does not trust and approve nothing\n", sum.AllowListsUntrusted)
	}
	for i, f := range sum.Findings {
		if i == 20 {
			fmt.Fprintf(w, "  ... and %d more findings ('agent-tag inventory' lists them all)\n", len(sum.Findings)-i)
			break
		}
		sev := f.Severity
		switch sev {
		case inventory.SevHigh:
			sev = st.red(sev)
		case inventory.SevMedium:
			sev = st.yellow(sev)
		}
		fmt.Fprintf(w, "  %s  %s  %s %s  %s\n", sev, f.Code, f.Agent, f.Kind, oneLine(f.Name))
		fmt.Fprintf(w, "      %s\n", f.Detail)
	}
}

// writeScanBOM prints the agent BOM section of 'scan --inventory': the BOMs of this machine that
// drifted or cannot be trusted, and how many are fine.
func writeScanBOM(w io.Writer, st style, sum *bom.Summary) {
	fmt.Fprintf(w, "\n%s\n", st.bold("Agent BOMs"))
	ok := 0
	for _, e := range sum.Entries {
		if e.Status == bom.StatusOK {
			ok++
		}
	}
	fmt.Fprintf(w, "  %d BOM%s: %d unchanged, %d drifted, %d not trusted\n", len(sum.Entries), pluralS(len(sum.Entries)), ok, sum.Drifted, sum.Invalid)
	for _, e := range sum.Entries {
		if e.Status == bom.StatusOK {
			continue
		}
		state := e.Status
		switch e.Status {
		case bom.StatusInvalid, bom.StatusDrifted:
			state = st.red(state)
		}
		fmt.Fprintf(w, "  %s  %s (%s)  %s\n", state, oneLine(e.Agent), e.Kind, e.Detail)
		for i, c := range e.Changes {
			if i == 10 {
				fmt.Fprintf(w, "      ... and %d more ('agent-tag bom verify %s' lists them all)\n", len(e.Changes)-i, e.TagID)
				break
			}
			fmt.Fprintf(w, "      %s %s\n", c.Label(), c.Describe())
		}
	}
}
