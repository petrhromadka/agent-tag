package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// WriteMarkdown writes the report as Markdown with the sections of the HTML
// page, for a ticket, a pull request or a chat message.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	t := r.Totals
	fmt.Fprintf(&b, "# %s\n\n", mdText(r.Title))
	fmt.Fprintf(&b, "Generated %s.", r.Generated.Format("2006-01-02 15:04 UTC"))
	if !r.Timeline.First.IsZero() {
		fmt.Fprintf(&b, " Launches from %s to %s.", r.Timeline.First.Format("2006-01-02 15:04"), r.Timeline.Last.Format("2006-01-02 15:04 UTC"))
	}
	b.WriteString("\n\n")
	switch {
	case r.GatewayOnly:
		b.WriteString("**Gateway logs only:** no process verdicts were given, so there is no per-agent view.\n\n")
	case t.Total == 0:
		b.WriteString("**No agents were found in the inputs.**\n\n")
	case t.Attention() == 0:
		fmt.Fprintf(&b, "**All %d agent%s on %d host%s run under a valid tag.**\n\n", t.Total, plural(t.Total, "", "s"), r.Devices, plural(r.Devices, "", "s"))
	default:
		fmt.Fprintf(&b, "**%d of %d agent%s on %d host%s need%s a look:** %s.\n\n", t.Attention(), t.Total, plural(t.Total, "", "s"), r.Devices, plural(r.Devices, "", "s"), plural(t.Attention(), "s", ""), leadMix(t))
	}

	if !r.GatewayOnly {
		b.WriteString("| Verdict | Agents | Meaning |\n| --- | ---: | --- |\n")
		for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
			fmt.Fprintf(&b, "| %s | %d | %s |\n", g.Name(), t.Count(g), tileNote(g, r))
		}
		fmt.Fprintf(&b, "| **Total** | **%d** | on %d host%s |\n\n", t.Total, r.Devices, plural(r.Devices, "", "s"))

		b.WriteString("## Needs attention\n\n")
		if as := r.Attention(); len(as) == 0 {
			b.WriteString("Nothing here: no untagged, foreign or invalid agents in these inputs.\n\n")
		} else {
			b.WriteString("| Verdict | Agent | Host | Started | Process | Owner of the tag | Frameworks | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
			for i, a := range as {
				if i == maxListed {
					fmt.Fprintf(&b, "\nand %d more: see the JSON the report was built from.\n", len(as)-maxListed)
					break
				}
				row := &a.Row
				detail := mdText(cardDetail(&a))
				if row.TagID != "" {
					detail = strings.TrimSpace(detail + " Tag `" + mdCode(row.TagID) + "`.")
				}
				for _, f := range row.Findings {
					detail = strings.TrimSpace(detail + " **" + mdText(findingLabel(f)) + ":** " + mdText(oneLine(f.Detail)) + ".")
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s (pid %d) | %s | %s | %s |\n",
					badgeMD(&a), mdText(AgentLabel(row)), mdText(deviceOr(row.Device)), timeText(row.Start), mdText(nz(row.Name, "unknown")), row.PID, mdText(row.Owner), mdFrameworks(row.Frameworks), detail)
			}
			b.WriteString("\n")
		}

	}
	r.mdDiff(&b)
	b.WriteString("## What to do\n\n")
	for i, a := range r.Actions {
		// The title ends with a full stop inside the bold text, so that the title and its detail read as two sentences.
		fmt.Fprintf(&b, "%d. **%s**", i+1, mdText(strings.TrimRight(a.Title, ".")+"."))
		if a.Detail != "" {
			fmt.Fprintf(&b, " %s", mdText(a.Detail))
		}
		if a.Command != "" {
			fmt.Fprintf(&b, " Run: `%s`", mdCode(a.Command))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	r.mdFrameworks(&b)

	if r.GatewayOnly {
		r.mdTraffic(&b)
		r.mdToolCalls(&b)
		r.mdConfigs(&b)
	} else {
		r.mdEntities(&b, "By owner", "Owner", r.Owners)
		r.mdEntities(&b, "By host", "Host", r.Hosts)
		r.mdCloud(&b)
		r.mdEgress(&b)
		r.mdFiles(&b)
		r.mdTimeline(&b)
		r.mdTraffic(&b)
		r.mdToolCalls(&b)
		r.mdTimelines(&b)
		r.mdConfigs(&b)
		r.mdBOMs(&b)
		ok := r.OK()
		fmt.Fprintf(&b, "## Verified agents (%d)\n\n", len(ok))
		if len(ok) == 0 {
			b.WriteString("No agent verified.\n\n")
		} else {
			b.WriteString("| Started | Agent | Host | Owner | Launch | Purpose |\n| --- | --- | --- | --- | --- | --- |\n")
			for i, a := range ok {
				if i == maxListed {
					fmt.Fprintf(&b, "\nand %d more.\n", len(ok)-maxListed)
					break
				}
				owner := mdText(OwnerLabel(&a.Row))
				if a.Row.Mine {
					owner += " (mine)"
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", timeText(a.Row.Start), mdText(AgentLabel(&a.Row)), mdText(deviceOr(a.Host)), owner, mdText(a.Row.Launch), mdText(a.Row.Purpose))
			}
			b.WriteString("\n")
		}

	}
	b.WriteString("## Inputs\n\n| File | Kind | Agents | Events |\n| --- | --- | ---: | ---: |\n")
	for _, s := range r.Sources {
		agents := strconv.Itoa(s.Agents)
		if s.Kind == "gateway-log" {
			agents = ""
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %d |\n", mdCode(baseName(s.Name)), s.Kind, agents, s.Events)
	}
	b.WriteString("\n")
	if len(r.Problems) > 0 {
		b.WriteString("### Input problems\n\n")
		for i, p := range r.Problems {
			if i == 50 {
				fmt.Fprintf(&b, "- and %d more\n", len(r.Problems)-50)
				break
			}
			fmt.Fprintf(&b, "- %s\n", mdText(r.shown(p)))
		}
		b.WriteString("\n")
	}
	b.WriteString("---\n\n*Verified* means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the operating system or the EDR recorded. It cannot tell a process from other code that runs as the same account on the same device.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func (r *Report) mdEntities(b *strings.Builder, title, first string, es []Entity) {
	fmt.Fprintf(b, "## %s\n\n", title)
	if len(es) == 0 {
		b.WriteString("No agents.\n\n")
		return
	}
	llm := false
	for _, e := range es {
		llm = llm || e.HasLLM
	}
	head := "| " + first + " | Agents | Claim invalid | Untagged | Other owner | Verified |"
	sep := "| --- | ---: | ---: | ---: | ---: | ---: |"
	if llm {
		head += " Requests | Rejected |"
		sep += " ---: | ---: |"
	}
	b.WriteString(head + "\n" + sep + "\n")
	for i, e := range es {
		if i == maxListed {
			fmt.Fprintf(b, "\nand %d more.\n", len(es)-maxListed)
			break
		}
		fmt.Fprintf(b, "| %s | %d | %s | %s | %s | %s |", mdText(e.Name), e.Total, dash(e.Invalid), dash(e.Untagged), dash(e.Other), dash(e.Verified))
		if llm {
			if e.HasLLM {
				fmt.Fprintf(b, " %d | %d |", e.Requests, e.Rejected)
			} else {
				b.WriteString(" - | - |")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func dash(n int) string {
	if n == 0 {
		return "-"
	}
	return strconv.Itoa(n)
}

func (r *Report) mdTimeline(b *strings.Builder) {
	tl := r.Timeline
	b.WriteString("## Timeline of launches\n\n")
	if len(tl.Buckets) == 0 {
		b.WriteString("No launches with a start time in these inputs.\n\n")
		return
	}
	maxN := 0
	for _, bk := range tl.Buckets {
		if bk.Total > maxN {
			maxN = bk.Total
		}
	}
	fmt.Fprintf(b, "Agents started per %s (UTC), by verdict.\n\n| %s | Launches | Chart | Invalid | Untagged | Other | Verified |\n| --- | ---: | --- | ---: | ---: | ---: | ---: |\n", bucketName(tl.Bucket), strings.ToUpper(bucketName(tl.Bucket)[:1])+bucketName(tl.Bucket)[1:])
	for _, bk := range tl.Buckets {
		if bk.Total == 0 {
			continue
		}
		bar := strings.Repeat("#", (bk.Total*24+maxN-1)/maxN)
		fmt.Fprintf(b, "| %s | %d | `%s` | %s | %s | %s | %s |\n", bucketLabel(tl, bk), bk.Total, bar, dash(bk.Invalid), dash(bk.Untagged), dash(bk.Other), dash(bk.Verified))
	}
	b.WriteString("\n")
}

func bucketLabel(tl Timeline, bk Bucket) string {
	if tl.Bucket >= 24*time.Hour {
		return bk.Start.Format("2006-01-02")
	}
	return bk.Start.Format("2006-01-02 15:04")
}

func (r *Report) mdTraffic(b *strings.Builder) {
	t := r.Traffic
	if t == nil {
		return
	}
	b.WriteString("## Model API traffic\n\n")
	fmt.Fprintf(b, "%d request%s (%d forwarded, %d rejected, %d without a launch id), %s transferred.", t.Requests, plural(t.Requests, "", "s"), t.Forwarded, t.Rejected, t.Untagged, byteText(t.Bytes))
	if len(t.Verdicts) > 0 {
		var parts []string
		for _, k := range sortedKeysInt(t.Verdicts) {
			parts = append(parts, fmt.Sprintf("%d %s", t.Verdicts[k], mdText(verdictWord(k))))
		}
		fmt.Fprintf(b, " Gateway verdicts: %s.", strings.Join(parts, ", "))
	}
	b.WriteString("\n\n")
	if len(t.Owners) > 0 {
		b.WriteString("| Owner | Requests | Rejected |\n| --- | ---: | ---: |\n")
		for i, o := range t.Owners {
			if i == maxListed {
				break
			}
			fmt.Fprintf(b, "| %s | %d | %d |\n", mdText(o.Owner), o.Requests, o.Rejected)
		}
		b.WriteString("\n")
	}
	if len(t.Findings) > 0 {
		b.WriteString("Findings:\n\n")
		for _, f := range t.Findings {
			fmt.Fprintf(b, "- **%s** `%s`: %s\n", findingMD(f.Finding), mdCode(shortID(f.LaunchID)), mdText(sentence(f.Detail)))
		}
		b.WriteString("\n")
	}
}

func (r *Report) mdToolCalls(b *strings.Builder) {
	t := r.ToolCalls
	if t == nil {
		return
	}
	b.WriteString("## Tool calls\n\n")
	fmt.Fprintf(b, "%d tool call%s by %d launch%s as the agents' own hooks and OpenTelemetry export recorded them (%d failed, %d record%s without a launch id). The arguments are not shown.", t.Calls, plural(t.Calls, "", "s"),
		len(t.Launches), plural(len(t.Launches), "", "es"), t.Failed, t.Unattributed, plural(t.Unattributed, "", "s"))
	if len(t.MCPServers) > 0 {
		fmt.Fprintf(b, " MCP servers called: %s.", mdText(strings.Join(t.MCPServers, ", ")))
	}
	b.WriteString("\n\n")
	if len(t.Tools) > 0 {
		var parts []string
		for _, tc := range t.Tools {
			parts = append(parts, fmt.Sprintf("%s %d", mdText(tc.Tool), tc.Count))
		}
		fmt.Fprintf(b, "Most called: %s.\n\n", strings.Join(parts, ", "))
	}
	if len(t.Launches) > 0 {
		b.WriteString("| Agent | Host | Owner | Verdict | Source | Calls | Failed | Tools | MCP servers | Last call |\n| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- |\n")
		for i, l := range t.Launches {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more launches: see the JSON the report was built from.\n", len(t.Launches)-maxListed)
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n", mdText(nz(l.Agent, shortID(l.LaunchID))), mdText(deviceOr(l.Device)), mdText(nz(l.Owner, "-")),
				mdText(verdictWord(l.Verdict)), mdText(nz(strings.Join(l.Sources, ", "), "-")), l.Calls, dash(l.Failed), mdText(toolList(l.Tools, 5)), mdText(strings.Join(l.MCPServers, ", ")), timeText(l.Last))
		}
		b.WriteString("\n")
	}
	if len(t.Findings) > 0 {
		b.WriteString("Findings:\n\n")
		for _, f := range t.Findings {
			fmt.Fprintf(b, "- **%s** `%s`: %s\n", findingMD(f.Finding), mdCode(shortID(f.LaunchID)), mdText(sentence(f.Detail)))
		}
		b.WriteString("\n")
	}
}

func (r *Report) mdConfigs(b *strings.Builder) {
	if len(r.Configs) == 0 {
		return
	}
	b.WriteString("## Agent configuration\n\n")
	for _, c := range r.Configs {
		if len(r.Configs) > 1 {
			fmt.Fprintf(b, "### %s\n\n", mdText(baseName(c.Name)))
		}
		n := c.Counts
		fmt.Fprintf(b, "%d agent%s configured: %d MCP server%s, %d skill%s, %d hook%s, %d rules file%s; **%d not allow-listed**.",
			c.Agents, plural(c.Agents, "", "s"), n.MCP, plural(n.MCP, "", "s"), n.Skills, plural(n.Skills, "", "s"), n.Hooks, plural(n.Hooks, "", "s"), n.Rules, plural(n.Rules, "", "s"), c.NotAllowListed)
		if c.AllowLists == 0 {
			b.WriteString(" No allow-list from a trusted key was applied.")
		} else {
			fmt.Fprintf(b, " %d allow-list%s applied (%d entries).", c.AllowLists, plural(c.AllowLists, "", "s"), c.AllowedEntries)
		}
		if c.AllowListsUntrusted > 0 {
			fmt.Fprintf(b, " %d signed by a key this machine does not trust, so approving nothing.", c.AllowListsUntrusted)
		}
		b.WriteString("\n\n")
		if len(c.Findings) == 0 {
			b.WriteString("No findings.\n\n")
			continue
		}
		b.WriteString("| Severity | Finding | Agent | Kind | Name | Where | Detail |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for i, f := range c.Findings {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more: see the JSON the report was built from.\n", len(c.Findings)-maxListed)
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n", mdText(f.Severity), mdText(f.Code), mdText(f.Agent), mdText(f.Kind), mdText(f.Name), mdText(f.Scope+" "+f.Source), mdText(f.Detail))
		}
		b.WriteString("\n")
	}
}

// toolList lists the tools with their counts, the n most called.
func toolList(tools []reconcile.ToolCount, n int) string {
	parts := make([]string, 0, n+1)
	for i, tc := range tools {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(tools)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", tc.Tool, tc.Count))
	}
	return strings.Join(parts, ", ")
}

// mdText escapes text for a Markdown table cell or paragraph. Telemetry is
// attacker-influenced (process names, command line details), so it must not
// be able to open a link, an image, an HTML tag or a new table row.
func mdText(s string) string {
	s = strings.Join(strings.Fields(strip(s)), " ")
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '[', ']', '|', '<', '>', '!', '#', '~', '&':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// mdCode makes text safe inside a one-backtick code span within a table.
func mdCode(s string) string {
	s = strings.Join(strings.Fields(strip(s)), " ")
	s = strings.ReplaceAll(s, "`", "'")
	return strings.ReplaceAll(s, "|", "\\|")
}

// mdFrameworks writes framework ids for a table cell: the ids, space
// separated.
func mdFrameworks(r *framework.Refs) string {
	if r == nil {
		return ""
	}
	return r.String()
}

// mdFrameworks writes the section of the framework ids of the report.
func (r *Report) mdFrameworks(b *strings.Builder) {
	if len(r.Frameworks) == 0 {
		return
	}
	b.WriteString("## Threat frameworks\n\nThe MITRE ATLAS and OWASP ids of what this report found, for audits and tickets. An id says what a result is evidence of, not that agent-tag covers the item: `docs/threat-model.md` has the coverage.\n\n")
	b.WriteString("| Framework | Id | Name | Agents | Findings |\n| --- | --- | --- | ---: | ---: |\n")
	for _, u := range r.Frameworks {
		fmt.Fprintf(b, "| %s | `%s` | %s | %d | %d |\n", u.Framework, u.ID, mdText(u.Name), u.Agents, u.Findings)
	}
	b.WriteString("\n")
}
