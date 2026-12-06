package reconcile

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/identity"
)

// CSVHeader is the header of the lookup table. Its columns are fixed for
// schema version 1, so EDR lookups and watchlists can rely on them.
var CSVHeader = []string{"device", "pid", "start", "verdict", "reason", "tag_id", "owner", "agent", "purpose", "mine"}

// CSVHeaderFrameworks is the header of the lookup table with the frameworks
// column (reconcile --frameworks): CSVHeader and one more column.
var CSVHeaderFrameworks = append(append([]string{}, CSVHeader...), "frameworks")

// WriteJSON writes the full report.
func (rep *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}

// WriteCSV writes the lookup table: one row per process that belongs to a
// launch or an untagged agent, for joining with EDR process events on
// device, process id and start time.
func (rep *Report) WriteCSV(w io.Writer) error { return rep.WriteCSVWith(w, false) }

// WriteCSVWith writes the lookup table, with the frameworks column when
// frameworks is set: the ids of the row (its Frameworks), space separated. The
// ten columns of schema version 1 stay as they are, so a join that names them
// keeps working; the extra column is opt-in because a reader that checks the
// number of columns would otherwise break.
func (rep *Report) WriteCSVWith(w io.Writer, frameworks bool) error {
	cw := csv.NewWriter(w)
	header := CSVHeader
	if frameworks {
		header = CSVHeaderFrameworks
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range rep.Processes {
		rec := []string{r.Device, strconv.Itoa(r.PID), r.Start, r.Verdict, r.Reason, r.TagID, r.Owner, r.Agent, r.Purpose, strconv.FormatBool(r.Mine)}
		if frameworks {
			ids := ""
			if r.Frameworks != nil {
				ids = r.Frameworks.String()
			}
			rec = append(rec, ids)
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteMarkdown writes a summary for people: the counts, then every agent
// grouped by verdict, worst first.
func (rep *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	c := rep.Counts
	b.WriteString("# agent-tag reconcile\n\n")
	if len(rep.Inputs) > 0 {
		b.WriteString("| Input | Format | Events |\n| --- | --- | --- |\n")
		for _, in := range rep.Inputs {
			fmt.Fprintf(&b, "| %s | %s | %d |\n", cell(in.File), in.Format, in.Events)
		}
		b.WriteString("\n")
	}
	processes := c.Events > 0 || rep.Cloud == nil
	if processes {
		fmt.Fprintf(&b, "%d events, %d processes on %d devices. **%d agents**: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged.\n\n",
			c.Events, c.Processes, c.Devices, c.Agents, c.Verified, c.Mine, c.OtherOwner, c.ClaimInvalid, c.Untagged)
		b.WriteString("Verified means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the telemetry recorded. For an attach (launch `attach:<kind>`) the launcher is the attach process the agent's own hook started below the agent, and validity is checked as of the attach. It cannot tell a process from code that runs as the same account on the same device.\n")
	}

	section := func(title string, verdicts ...string) {
		var rows []*Row
		for _, r := range rep.agents {
			for _, v := range verdicts {
				if r.Verdict == v {
					rows = append(rows, r)
				}
			}
		}
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n\n", title)
		switch verdicts[0] {
		case ClaimInvalid:
			b.WriteString("| Device | PID | Started | Process | Launch | Reason | Frameworks | Tag | Owner of the tag | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for _, r := range rows {
				fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), r.Launch, r.Reason, frameworksCell(r.Frameworks), tagCell(r), cell(r.Owner), cell(r.Detail))
			}
		case Untagged:
			b.WriteString("| Device | PID | Started | Process | Agent | Account | Frameworks | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for _, r := range rows {
				fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), cell(r.CatalogAgent), cell(accountCell(r)), frameworksCell(r.Frameworks), cell(r.Detail))
			}
		default:
			b.WriteString("| Device | PID | Started | Process | Launch | Verdict | Tag | Owner | Agent | Purpose |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for _, r := range rows {
				verdict := r.Verdict
				if r.Mine {
					verdict += " (mine)"
				}
				fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), r.Launch, verdict, tagCell(r), cell(r.Owner), cell(r.Agent), cell(r.Purpose))
			}
		}
	}
	section("Claims that do not hold", ClaimInvalid)
	section("Untagged agents", Untagged)
	section("Verified agents", Verified, OtherOwner)

	var found []*Row
	for _, r := range rep.agents {
		if len(r.Findings) > 0 {
			found = append(found, r)
		}
	}
	if len(found) > 0 {
		b.WriteString("\n## Findings\n\nA finding says how an agent was started; it does not change its verdict. `unsafe-mode`: the command line asks for a mode that skips or lowers the agent's permission prompts (with a valid tag it is allowed by the tag's modes binding; one that is not allowed is a claim that does not hold, reason `binding-mismatch:mode`). `lifecycle-ancestor`: an untagged agent that a package manager's install script started.\n\n")
		b.WriteString("| Device | PID | Started | Process | Verdict | Finding | Frameworks | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range found {
			for _, f := range r.Findings {
				kind := f.Finding
				if f.Mode != "" {
					kind += " (" + f.Mode + ")"
				}
				verdict := r.Verdict
				if r.Reason != "" {
					verdict += ": " + r.Reason
				}
				fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), cell(verdict), kind, frameworksCell(f.Frameworks), cell(f.Detail))
			}
		}
	}

	var linked []*Row
	for _, r := range rep.agents {
		if len(r.Identities()) > 0 {
			linked = append(linked, r)
		}
	}
	if len(linked) > 0 {
		b.WriteString("\n## Linked identities\n\nThe tag's owner linked these verified agents to ids in other identity systems. A link is claimed until the launch log says the launcher verified an identity token against it offline (verified; the launcher's own word, not something the reconciler checked) or found that the token says something else (mismatch). Nothing asked SPIRE or Microsoft Entra.\n\n")
		b.WriteString("| Device | PID | Started | Process | Tag | SPIFFE ID | Entra Agent ID |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range linked {
			var spiffe, entra string
			for _, l := range r.Identities() {
				if l.Kind == identity.KindSPIFFE {
					spiffe = l.Text()
				} else {
					entra = l.Text()
				}
			}
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), tagCell(r), cell(spiffe), cell(entra))
		}
	}

	if len(rep.launchers) > 0 {
		b.WriteString("\n## Launchers without a recorded agent process\n\n")
		b.WriteString("| Device | PID | Started | Process | Verdict | Tag | Detail |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range rep.launchers {
			verdict := r.Verdict
			if r.Reason != "" {
				verdict += ": " + r.Reason
			}
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s |\n", cell(r.Device), r.PID, r.Start, cell(r.Name), verdict, tagCell(r), cell(r.Detail))
		}
	}
	if rep.LLM != nil {
		rep.LLM.writeMarkdown(&b)
	}
	if rep.Actions != nil {
		rep.Actions.writeMarkdown(&b)
	}
	if rep.Inventory != nil {
		rep.Inventory.writeMarkdown(&b)
	}
	if rep.Cloud != nil {
		rep.Cloud.writeMarkdown(&b)
	}
	if rep.Files != nil {
		rep.Files.writeMarkdown(&b)
	}
	if rep.Egress != nil {
		rep.Egress.writeMarkdown(&b)
	}
	var notes []string
	for _, r := range rep.agents {
		for _, n := range r.Notes {
			notes = append(notes, fmt.Sprintf("%s pid %d: %s", r.Device, r.PID, n))
		}
	}
	if len(notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", oneLine(n))
		}
	}
	if len(rep.Problems) > 0 {
		b.WriteString("\n## Input problems\n\n")
		for _, p := range rep.Problems {
			fmt.Fprintf(&b, "- %s\n", oneLine(p))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func tagCell(r *Row) string {
	if r.TagID == "" {
		return ""
	}
	return "`" + r.TagID + "`"
}

func accountCell(r *Row) string {
	if r.Account == nil {
		return ""
	}
	return describeAccount(r.Account)
}

// cell makes text safe for a Markdown table cell.
func cell(s string) string {
	s = oneLine(s)
	return strings.ReplaceAll(s, "|", `\|`)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// frameworksCell writes framework ids for a table cell.
func frameworksCell(r *framework.Refs) string {
	if r == nil {
		return ""
	}
	return r.String()
}
