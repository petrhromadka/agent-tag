package report

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// buildFiles merges the files sections of the reconcile reports: the secret
// access and the agent configuration writes that file telemetry shows.
func (r *Report) buildFiles(reports []*reconcile.Report) {
	var all []*reconcile.Files
	for _, rep := range reports {
		if rep.Files != nil {
			all = append(all, rep.Files)
		}
	}
	r.Files = reconcile.MergeFiles(all...)
	if r.Files == nil {
		return
	}
	d := framework.Default()
	for i := range r.Files.Findings {
		if f := &r.Files.Findings[i]; f.Frameworks == nil {
			f.Frameworks = refsOf(d.Finding(f.Finding))
		}
	}
}

// filesAttention is the number of file findings, which all need a look.
func (r *Report) filesAttention() int {
	if r.Files == nil {
		return 0
	}
	return len(r.Files.Findings)
}

// filesFrameworks counts the framework ids of the file findings the way
// buildFrameworks counts those of the other findings.
func (r *Report) filesFrameworks(findings map[string]int) {
	if r.Files == nil {
		return
	}
	for _, f := range r.Files.Findings {
		if f.Frameworks != nil {
			for _, id := range f.Frameworks.IDs() {
				findings[id]++
			}
		}
	}
}

// filesActions adds the entries of the "what to do" list that the file
// findings call for.
func (r *Report) filesActions(add func(sev, count int, title, detail, command string)) {
	f := r.Files
	if f == nil {
		return
	}
	var cfg, life, secret int
	for _, x := range f.Findings {
		switch {
		case x.Finding == reconcile.FindingConfigWritten && x.Reason == reconcile.FileReasonLifecycle:
			life++
		case x.Finding == reconcile.FindingConfigWritten:
			cfg++
		default:
			secret++
		}
	}
	if life > 0 {
		add(1, life, fmt.Sprintf("%d agent configuration write%s below a package manager's install script", life, plural(life, "", "s")),
			"A hooks, MCP, skills or rules file of an agent was written by a process that descends from npm, pnpm, yarn or bun: the shape of the Tensorlake worm, which plants a hook in .claude/settings.json so that the next agent session runs its command. Read the file, find the package that ran, and rotate the credentials the machine could reach.",
			"agent-tag inventory")
	}
	if cfg > 0 {
		add(3, cfg, fmt.Sprintf("%d agent configuration write%s by a process that is not the agent", cfg, plural(cfg, "", "s")),
			"The writer's image name is not the agent's, an editor's or git's. It may be a script or a tool you run on purpose; check the file against what the agent should load.",
			"agent-tag inventory")
	}
	if secret > 0 {
		add(2, secret, fmt.Sprintf("%d credential file%s opened by an agent, something below one, or an install script", secret, plural(secret, "", "s")),
			"An SSH key, cloud credentials, a registry token or another AI tool's login was opened by a process that is an agent, below an agent or below a package manager's install script. The telemetry says which process opened which file, not what it did with it. Rotate what the process could read if you did not expect this.",
			"")
	}
}

func fileFindingClass(finding string) string {
	if finding == reconcile.FindingConfigWritten {
		return "g-invalid"
	}
	return "g-untagged"
}

func fileProc(f reconcile.FileFinding) string {
	s := nz(f.Process, nz(f.Image, "-"))
	if f.PID > 0 {
		s += " (" + strconv.Itoa(f.PID) + ")"
	}
	return s
}

func (r *Report) htmlFiles(b *strings.Builder) {
	f := r.Files
	if f == nil {
		return
	}
	c := f.Counts
	b.WriteString("<section id=\"files\" aria-labelledby=\"h-files\">\n<h2 id=\"h-files\">Secret access and agent configuration</h2>\n")
	b.WriteString("<p class=\"sub\">File events from EDR telemetry (Sysmon, Defender, osquery, eslogger) joined with the process tree and the sensitive path list. A credential file opened by an agent, by a process below one or below a package manager's install script is <code>secret-access</code>; a hooks, MCP, skills or rules file written by a process that is not the agent is <code>agent-config-written</code>. The telemetry shows which process touched which file, not what it did with it. <code>docs/reconcile.md</code> says what the join can and cannot tell.</p>\n")
	fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">file events</span></li><li><span class=\"n\">%d</span><span class=\"l\">on a sensitive path</span></li><li><span class=\"n\">%d</span><span class=\"l\">secret access</span></li><li><span class=\"n\">%d</span><span class=\"l\">config written</span></li><li><span class=\"n\">%d</span><span class=\"l\">left alone</span></li></ul>\n",
		c.Events, c.Sensitive, c.SecretAccess, c.ConfigWritten, c.Ignored)
	if len(f.Findings) == 0 {
		b.WriteString("<p class=\"empty-note\">No credential read or agent configuration write that needs a look.</p>\n</section>\n")
		return
	}
	b.WriteString("<div class=\"scroll\"><table class=\"compact tcalls files\">\n<thead><tr><th scope=\"col\">Finding</th><th scope=\"col\">Reason</th><th scope=\"col\">Device</th><th scope=\"col\">Process</th><th scope=\"col\" class=\"num\">Events</th><th scope=\"col\">Last seen</th></tr></thead>\n<tbody>\n")
	for i, x := range f.Findings {
		if i == maxListed {
			fmt.Fprintf(b, "<tr><td colspan=\"6\" class=\"more\">and %d more</td></tr>\n", len(f.Findings)-maxListed)
			break
		}
		fmt.Fprintf(b, "<tr><td class=\"t-verdict\">%s</td><td class=\"t-tools\">%s</td><td class=\"t-host\">%s</td><td class=\"t-agent\">%s</td><td class=\"num t-n\" data-label=\"events\">%d</td><td class=\"t-time nowrap\">%s</td></tr>\n",
			fileFindingBadge(x.Finding), reasonHTML(x.Reason), esc(nz(x.Device, "-")), esc(fileProc(x)), x.Events, esc(nz(x.Last, "-")))
		fmt.Fprintf(b, "<tr class=\"t-detail\"><td colspan=\"6\">%s%s</td></tr>\n", esc(sentence(x.Detail)), fwInline(x.Frameworks))
	}
	b.WriteString("</tbody></table></div>\n</section>\n")
}

func (r *Report) mdFiles(b *strings.Builder) {
	f := r.Files
	if f == nil {
		return
	}
	c := f.Counts
	b.WriteString("## Secret access and agent configuration\n\n")
	fmt.Fprintf(b, "%d file events, %d on a sensitive path (%d the agent's own or a trusted writer's, left alone). **%d secret-access, %d agent-config-written.** The telemetry shows which process touched which file, not what it did with it (`docs/reconcile.md`).\n\n",
		c.Events, c.Sensitive, c.Ignored, c.SecretAccess, c.ConfigWritten)
	if len(f.Findings) == 0 {
		return
	}
	b.WriteString("| Finding | Reason | Device | Process | File | Events | Last seen | Frameworks |\n| --- | --- | --- | --- | --- | ---: | --- | --- |\n")
	for i, x := range f.Findings {
		if i == maxListed {
			fmt.Fprintf(b, "\nand %d more findings: see the JSON the report was built from.\n", len(f.Findings)-maxListed)
			break
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | `%s` | %d | %s | %s |\n", findingMD(x.Finding), reasonMD(x.Reason), mdText(nz(x.Device, "-")), mdText(fileProc(x)), mdCode(x.Path), x.Events, mdText(nz(x.Last, "-")), mdFrameworks(x.Frameworks))
	}
	b.WriteString("\n")
}

// fileFindingBadge is the badge of a file finding: its words, its code as the tooltip.
func fileFindingBadge(finding string) string { return findingBadge(fileFindingClass(finding), finding) }
