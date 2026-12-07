package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

// compare fills r.Diff with what changed from the earlier reports of c to the
// reports r was built from. A host that a device id tells is the same in both
// is the same host, whatever it was called.
func (r *Report) compare(c *Comparison, reports []*reconcile.Report, names []string) {
	var old, nw []*fleet.Obs
	for _, rep := range c.Old {
		old = append(old, fleet.Observe(rep, c.OldAt, "old")...)
	}
	for _, rep := range reports {
		nw = append(nw, fleet.Observe(rep, c.NewAt, "new")...)
	}
	d, err := fleet.CompareObs(old, nw)
	if err != nil {
		r.Problems = append(r.Problems, "cannot compare with the earlier report: "+err.Error())
		return
	}
	r.Diff = d
	r.Compared = append([]string(nil), c.OldNames...)
}

// diffSection is one list of the "what changed" section, in a form both
// renderers write.
type diffSection struct {
	ID    string
	Title string
	Sub   string
	// Tone is the colour class of the title: bad, warn, info or good.
	Tone string
	Cols []string
	Rows [][]string
	// More is the number of entries cut from the list.
	More int
}

func changeRows(list []fleet.Change, cols ...func(fleet.Change) string) [][]string {
	var rows [][]string
	for _, c := range list {
		row := make([]string, len(cols))
		for i, f := range cols {
			row[i] = f(c)
		}
		rows = append(rows, row)
	}
	return rows
}

// reasonCell is the words for the reason of a change; the JSON of the diff keeps the code.
func reasonCell(code string) string {
	if code == "" {
		return "-"
	}
	return ui.ReasonTitle(code)
}

func hostCell(c fleet.Change) string {
	if c.OnNewHost {
		return c.Host + " (new host)"
	}
	return c.Host
}

func agentCell(c fleet.Change) string {
	if c.Count > 1 {
		return fmt.Sprintf("%s (%d processes)", c.Agent, c.Count)
	}
	return c.Agent
}

func tagCell(c fleet.Change) string { return nz(c.TagID, "-") }

func sinceCell(c fleet.Change) string {
	if c.Before == "" {
		return "was not there"
	}
	return "was " + strings.ReplaceAll(c.Before, "-", " ")
}

func hostRows(list []fleet.HostChange) [][]string {
	var rows [][]string
	for _, h := range list {
		rows = append(rows, []string{h.Name, h.LastSeen.UTC().Format("2006-01-02 15:04 UTC"), strconv.Itoa(h.Total), strconv.Itoa(h.Attention)})
	}
	return rows
}

// diffSections lists the non-empty lists of a diff, worst news first.
func diffSections(d *fleet.Diff) []diffSection {
	var out []diffSection
	add := func(s diffSection, n int) {
		if n > 0 {
			out = append(out, s)
		}
	}
	add(diffSection{ID: "failing", Title: "Tags that started failing", Tone: "bad", Sub: "A claim that holds in the earlier report and fails now, or a new claim that fails.",
		Cols: []string{"Host", "Agent", "Tag", "Reason", "Before"}, More: d.More["now_failing"],
		Rows: changeRows(d.NowFailing, hostCell, agentCell, tagCell, func(c fleet.Change) string { return reasonCell(c.Reason) }, sinceCell)}, len(d.NowFailing))
	add(diffSection{ID: "untagged", Title: "New untagged agents", Tone: "warn", Sub: "Known agents that run with no tag and were not in the earlier report.",
		Cols: []string{"Host", "Agent", "Process", "Before"}, More: d.More["new_untagged"],
		Rows: changeRows(d.NewUntagged, hostCell, agentCell, func(c fleet.Change) string { return nz(c.Process, "-") }, sinceCell)}, len(d.NewUntagged))
	add(diffSection{ID: "foreign", Title: "New foreign tags", Tone: "info", Sub: "Valid tags of another owner that the host did not show before.",
		Cols: []string{"Host", "Agent", "Owner", "Tag"}, More: d.More["new_foreign"],
		Rows: changeRows(d.NewForeign, hostCell, agentCell, func(c fleet.Change) string {
			if c.NewOwner {
				return c.Owner + " (new owner)"
			}
			return nz(c.Owner, "-")
		}, tagCell)}, len(d.NewForeign))
	add(diffSection{ID: "silent", Title: "Hosts that went silent", Tone: "bad", Sub: "Hosts in the earlier report that the new one does not have.",
		Cols: []string{"Host", "Last seen", "Agents", "Needing attention"}, Rows: hostRows(d.WentSilent), More: d.More["went_silent"]}, len(d.WentSilent))
	add(diffSection{ID: "added", Title: "New hosts", Tone: "info", Sub: "Hosts that the earlier report did not have.",
		Cols: []string{"Host", "Last seen", "Agents", "Needing attention"}, Rows: hostRows(d.AddedHosts), More: d.More["added_hosts"]}, len(d.AddedHosts))
	add(diffSection{ID: "returned", Title: "Hosts that came back", Tone: "info", Sub: "Hosts that had gone silent and report again.",
		Cols: []string{"Host", "Last seen", "Agents", "Needing attention"}, Rows: hostRows(d.Returned), More: d.More["returned"]}, len(d.Returned))
	add(diffSection{ID: "fixed", Title: "Untagged agents that are gone or tagged now", Tone: "good", Sub: "Untagged in the earlier report, and not untagged any more.",
		Cols: []string{"Host", "Agent", "Now"}, More: d.More["resolved_untagged"],
		Rows: changeRows(d.ResolvedUntagged, hostCell, agentCell, func(c fleet.Change) string {
			if c.Before == "" {
				return "not running"
			}
			return strings.ReplaceAll(c.Before, "-", " ")
		})}, len(d.ResolvedUntagged))
	add(diffSection{ID: "stopped", Title: "Tags that stopped failing", Tone: "good", Sub: "Claims that failed in the earlier report and hold, or are gone, now.",
		Cols: []string{"Host", "Agent", "Tag", "Reason"}, More: d.More["stopped_failing"],
		Rows: changeRows(d.StoppedFailing, hostCell, agentCell, tagCell, func(c fleet.Change) string { return reasonCell(c.Reason) })}, len(d.StoppedFailing))
	return out
}

// diffSummary is the one-line account of a diff.
func diffSummary(d *fleet.Diff) string {
	var parts []string
	n := func(count int, what string) {
		if count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count, what))
		}
	}
	n(fleet.Processes(d.NowFailing), "tag"+plural(fleet.Processes(d.NowFailing), "", "s")+" started failing")
	n(fleet.Processes(d.NewUntagged), "new untagged agent"+plural(fleet.Processes(d.NewUntagged), "", "s"))
	n(fleet.Processes(d.NewForeign), "new foreign tag"+plural(fleet.Processes(d.NewForeign), "", "s"))
	n(len(d.WentSilent), "host"+plural(len(d.WentSilent), "", "s")+" went silent")
	n(len(d.AddedHosts), "new host"+plural(len(d.AddedHosts), "", "s"))
	n(fleet.Processes(d.ResolvedUntagged), "untagged agent"+plural(fleet.Processes(d.ResolvedUntagged), "", "s")+" resolved")
	note := ""
	if r := fleet.Processes(d.RestartedUntagged); r > 0 {
		note = fmt.Sprintf(" %d untagged agent%s restarted (same host, product and account), not counted as new or resolved.", r, plural(r, "", "s"))
	}
	if len(parts) == 0 {
		return "Nothing changed." + note
	}
	return strings.Join(parts, ", ") + "." + note
}

func diffHeading(r *Report) string {
	d := r.Diff
	what := "the earlier report"
	if len(r.Compared) > 0 {
		what = strings.Join(comparedNames(r.Compared), ", ")
	}
	if len(what) > 120 {
		what = what[:120] + "..."
	}
	return fmt.Sprintf("Compared with %s (%s): %d to %d agents on %d to %d hosts.", what, stamp(d.From), d.Old.Total, d.New.Total, d.OldHosts, d.NewHosts)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "time unknown"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func (r *Report) htmlDiff(b *strings.Builder) {
	if r.Diff == nil {
		return
	}
	d := r.Diff
	b.WriteString("<section id=\"changes\" aria-labelledby=\"h-changes\">\n<h2 id=\"h-changes\">What changed</h2>\n")
	fmt.Fprintf(b, "<p class=\"sub\">%s</p>\n<p class=\"lead\">%s</p>\n", esc(diffHeading(r)), esc(diffSummary(d)))
	for _, s := range diffSections(d) {
		fmt.Fprintf(b, "<h3 id=\"c-%s\" class=\"chg-%s\">%s <span class=\"chg-n\">%d</span></h3>\n<p class=\"sub\">%s</p>\n", s.ID, s.Tone, esc(s.Title), len(s.Rows)+s.More, esc(s.Sub))
		b.WriteString("<div class=\"scroll\"><table class=\"compact chg\"><thead><tr>")
		for _, c := range s.Cols {
			fmt.Fprintf(b, "<th scope=\"col\">%s</th>", esc(c))
		}
		b.WriteString("</tr></thead><tbody>\n")
		for i, row := range s.Rows {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"%d\" class=\"more\">and %d more</td></tr>\n", len(s.Cols), len(s.Rows)-maxListed+s.More)
				break
			}
			b.WriteString("<tr>")
			for j, cell := range row {
				if j == 0 {
					fmt.Fprintf(b, "<th scope=\"row\">%s</th>", esc(cell))
				} else {
					fmt.Fprintf(b, "<td>%s</td>", esc(cell))
				}
			}
			b.WriteString("</tr>\n")
		}
		b.WriteString("</tbody></table></div>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) mdDiff(b *strings.Builder) {
	if r.Diff == nil {
		return
	}
	d := r.Diff
	b.WriteString("## What changed\n\n")
	fmt.Fprintf(b, "%s\n\n**%s**\n\n", mdText(diffHeading(r)), mdText(diffSummary(d)))
	for _, s := range diffSections(d) {
		fmt.Fprintf(b, "### %s (%d)\n\n%s\n\n", mdText(s.Title), len(s.Rows)+s.More, mdText(s.Sub))
		b.WriteString("| " + strings.Join(s.Cols, " | ") + " |\n|")
		for range s.Cols {
			b.WriteString(" --- |")
		}
		b.WriteString("\n")
		for i, row := range s.Rows {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more.\n", len(s.Rows)-maxListed+s.More)
				break
			}
			cells := make([]string, len(row))
			for j, c := range row {
				cells[j] = mdText(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		b.WriteString("\n")
	}
}
