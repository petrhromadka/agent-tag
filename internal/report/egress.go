package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// buildEgress merges the egress sections of the reconcile reports: the AI
// traffic that network telemetry shows, and what the verdicts make of it.
func (r *Report) buildEgress(reports []*reconcile.Report) {
	var all []*reconcile.Egress
	for _, rep := range reports {
		if rep.Egress != nil {
			all = append(all, rep.Egress)
		}
	}
	r.Egress = reconcile.MergeEgress(all...)
	if r.Egress == nil {
		return
	}
	d := framework.Default()
	for i := range r.Egress.Findings {
		if f := &r.Egress.Findings[i]; f.Frameworks == nil {
			f.Frameworks = refsOf(d.Finding(f.Finding))
		}
	}
}

// egressAttention is the number of egress findings, which all need a look.
func (r *Report) egressAttention() int {
	if r.Egress == nil {
		return 0
	}
	return len(r.Egress.Findings)
}

// egressFrameworks counts the framework ids of the egress findings the way
// buildFrameworks counts those of the other findings.
func (r *Report) egressFrameworks(findings map[string]int) {
	if r.Egress == nil {
		return
	}
	for _, f := range r.Egress.Findings {
		if f.Frameworks != nil {
			for _, id := range f.Frameworks.IDs() {
				findings[id]++
			}
		}
	}
}

// egressActions adds the entries of the "what to do" list that the AI egress
// findings call for.
func (r *Report) egressActions(add func(sev, count int, title, detail, command string)) {
	e := r.Egress
	if e == nil {
		return
	}
	by := map[string][]reconcile.EgressFinding{}
	for _, f := range e.Findings {
		by[f.Finding] = append(by[f.Finding], f)
	}
	if fs := by[reconcile.FindingEgressOutsideScope]; len(fs) > 0 {
		add(2, len(fs), fmt.Sprintf("%s with a valid tag reached AI hosts its tag does not allow%s", processCount(len(fs)), egressHosts(fs)),
			"The tag's hosts scope names where the agent may go, and the network telemetry shows it somewhere else: a changed configuration, a base URL pointed elsewhere, or an agent that does more than its owner signed. Check how it started, then widen the scope or stop the agent.",
			"agent-tag issue --agent <name> --scope scope.json")
	}
	if fs := by[reconcile.FindingEgressUnattributed]; len(fs) > 0 {
		add(3, len(fs), fmt.Sprintf("%s talked to AI endpoints and no valid tag stands behind them%s", subjectCount(len(fs)), egressHosts(fs)),
			"Traffic to a model API from something that is no verified agent: a script with an SDK, an agent that was not started through agent-tag, or a tool somebody installed. Find the owner and tag the agent, or stop it. A network log without processes (Zeek, a proxy) can only say which device or account it was.",
			"agent-tag run --tag <tag id> -- <command>")
	}
	if fs := by[reconcile.FindingRelayCandidate]; len(fs) > 0 {
		add(4, len(fs), fmt.Sprintf("%s pointed at hosts that are in no AI endpoint catalog%s", processCount(len(fs)), egressHosts(fs)),
			"A base-URL variable or a model API path leads to a host the catalog does not know: a relay between the agent and its provider (sees every prompt and every key), or a provider the catalog lacks. Check that it is yours; if it is a provider, add it to the endpoint catalog.",
			"agent-tag reconcile --endpoints endpoints.json")
	}
}

func processCount(n int) string {
	if n == 1 {
		return "1 agent process"
	}
	return fmt.Sprintf("%d agent processes", n)
}

func subjectCount(n int) string {
	if n == 1 {
		return "1 process or device"
	}
	return fmt.Sprintf("%d processes or devices", n)
}

// egressHosts names the hosts reached: " (api.openai.com, api.x.ai and 2 more)".
func egressHosts(fs []reconcile.EgressFinding) string {
	set := map[string]bool{}
	for _, f := range fs {
		set[f.Host] = true
	}
	hosts := sortedKeys(set)
	switch {
	case len(hosts) == 0:
		return ""
	case len(hosts) > 3:
		return fmt.Sprintf(" (%s and %d more hosts)", strings.Join(hosts[:3], ", "), len(hosts)-3)
	}
	return " (" + strings.Join(hosts, ", ") + ")"
}

// egressByHost groups the findings by the host reached, hosts with the most
// events first.
func egressByHost(e *reconcile.Egress) ([]string, map[string][]reconcile.EgressFinding) {
	by := map[string][]reconcile.EgressFinding{}
	events := map[string]int{}
	for _, f := range e.Findings {
		by[f.Host] = append(by[f.Host], f)
		events[f.Host] += f.Events
	}
	hosts := make([]string, 0, len(by))
	for h := range by {
		hosts = append(hosts, h)
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		if events[hosts[i]] != events[hosts[j]] {
			return events[hosts[i]] > events[hosts[j]]
		}
		return hosts[i] < hosts[j]
	})
	return hosts, by
}

func egressWho(f reconcile.EgressFinding) string {
	switch f.Via {
	case reconcile.ViaProcess:
		who := nz(f.Process, "a process")
		if f.PID > 0 {
			who += fmt.Sprintf(" (pid %d)", f.PID)
		}
		return who
	case reconcile.ViaAccount:
		return "account " + f.Account
	case reconcile.ViaDevice:
		return "any process of the device"
	}
	return "client " + nz(f.Client, "unknown")
}

func egressClass(finding string) string {
	switch finding {
	case reconcile.FindingEgressOutsideScope:
		return "g-invalid"
	case reconcile.FindingEgressUnattributed:
		return "g-untagged"
	}
	return "g-other"
}

func (r *Report) htmlEgress(b *strings.Builder) {
	e := r.Egress
	if e == nil {
		return
	}
	c := e.Counts
	b.WriteString("<section id=\"egress\" aria-labelledby=\"h-egress\">\n<h2 id=\"h-egress\">Unattributed AI egress</h2>\n")
	b.WriteString("<p class=\"sub\">Connections and DNS queries from network telemetry, matched with the AI endpoint catalog by name, by the DNS answers the same client got shortly before, or by a documented address range, and joined with the verdicts by device, process id and start time. Shared hosts (a website that is also an API) make no finding. <code>docs/reconcile.md</code> says what the join can and cannot tell.</p>\n")
	fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">network events</span></li><li><span class=\"n\">%d</span><span class=\"l\">to AI endpoints</span></li><li><span class=\"n\">%d</span><span class=\"l\">attributed</span></li><li><span class=\"n\">%d</span><span class=\"l\">unattributed</span></li><li><span class=\"n\">%d</span><span class=\"l\">outside scope</span></li><li><span class=\"n\">%d</span><span class=\"l\">relay candidates</span></li></ul>\n",
		c.Events, c.Matched, c.Attributed, c.Unattributed, c.OutsideScope, c.Relay)
	hosts, by := egressByHost(e)
	if len(hosts) == 0 {
		b.WriteString("<p class=\"empty-note\">No AI traffic without an accepted verdict behind it.</p>\n")
	}
	for i, h := range hosts {
		if i == maxListed {
			fmt.Fprintf(b, "<p class=\"more\">and %d more hosts</p>\n", len(hosts)-maxListed)
			break
		}
		fs := by[h]
		provider := ""
		for _, ep := range e.Hosts {
			if ep.Host == h {
				provider = ep.Provider
			}
		}
		fmt.Fprintf(b, "<h3>%s", esc(h))
		if provider != "" {
			fmt.Fprintf(b, " <span class=\"sub\">%s</span>", esc(provider))
		}
		b.WriteString("</h3>\n<div class=\"scroll\"><table class=\"compact tcalls egress\">\n<thead><tr><th scope=\"col\">Finding</th><th scope=\"col\">Device</th><th scope=\"col\">Who</th><th scope=\"col\">Verdict</th><th scope=\"col\" class=\"num\">Events</th><th scope=\"col\">Last seen</th></tr></thead>\n<tbody>\n")
		for _, f := range fs {
			verdict := "<span class=\"empty-note\">none</span>"
			if f.Verdict != "" {
				verdict = "<span class=\"badge " + verdictClass(f.Verdict) + "\">" + esc(f.Verdict) + "</span>"
			}
			fmt.Fprintf(b, "<tr><td class=\"t-verdict\"><span class=\"badge %s\">%s</span></td><td class=\"t-host\">%s</td><td class=\"t-agent\">%s</td><td class=\"t-verdict\">%s</td><td class=\"num t-n\" data-label=\"events\">%d</td><td class=\"t-time nowrap\">%s</td></tr>\n",
				egressClass(f.Finding), esc(f.Finding), esc(nz(f.Device, nz(f.Client, "-"))), esc(egressWho(f)), verdict, f.Events, esc(nz(f.Last, "-")))
			fmt.Fprintf(b, "<tr class=\"t-detail\"><td colspan=\"6\">%s%s</td></tr>\n", esc(sentence(f.Detail)), fwInline(f.Frameworks))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(e.Hosts) > 0 {
		b.WriteString("<h3>AI endpoints reached</h3>\n<div class=\"scroll\"><table class=\"compact tcalls egress-hosts\">\n<thead><tr><th scope=\"col\">Host</th><th scope=\"col\">Provider</th><th scope=\"col\">Confidence</th><th scope=\"col\" class=\"num\">Events</th><th scope=\"col\" class=\"num\">Attributed</th><th scope=\"col\" class=\"num\">Unattributed</th><th scope=\"col\" class=\"num\">Outside scope</th></tr></thead>\n<tbody>\n")
		for i, h := range e.Hosts {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"7\" class=\"more\">and %d more</td></tr>\n", len(e.Hosts)-maxListed)
				break
			}
			name := esc(h.Host)
			if h.Shared {
				name += " <span class=\"badge g-other\">shared</span>"
			}
			fmt.Fprintf(b, "<tr><td class=\"t-host\">%s</td><td class=\"t-tools\">%s</td><td class=\"t-ev nowrap\">%s</td><td class=\"num t-n\" data-label=\"events\">%d</td><td class=\"num t-n\" data-label=\"attributed\">%s</td><td class=\"num t-n g-untagged-c\" data-label=\"unattributed\">%s</td><td class=\"num t-n g-invalid-c\" data-label=\"outside scope\">%s</td></tr>\n",
				name, esc(h.Provider), esc(h.Confidence), h.Events, esc(dash(h.Attributed)), esc(dash(h.Unattributed)), esc(dash(h.OutsideScope)))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) mdEgress(b *strings.Builder) {
	e := r.Egress
	if e == nil {
		return
	}
	c := e.Counts
	b.WriteString("## Unattributed AI egress\n\n")
	fmt.Fprintf(b, "%d network events, %d to AI endpoints of the catalog, %d attributed to a valid verdict. **%d egress-unattributed, %d egress-outside-scope, %d relay-candidate.** Shared hosts make no finding (`docs/reconcile.md`).\n\n",
		c.Events, c.Matched, c.Attributed, c.Unattributed, c.OutsideScope, c.Relay)
	hosts, by := egressByHost(e)
	for i, h := range hosts {
		if i == maxListed {
			fmt.Fprintf(b, "and %d more hosts.\n\n", len(hosts)-maxListed)
			break
		}
		fmt.Fprintf(b, "### %s\n\n| Finding | Device | Who | Verdict | Events | Last seen | Frameworks |\n| --- | --- | --- | --- | ---: | --- | --- |\n", mdText(h))
		for _, f := range by[h] {
			fmt.Fprintf(b, "| %s | %s | %s | %s | %d | %s | %s |\n", mdText(f.Finding), mdText(nz(f.Device, nz(f.Client, "-"))), mdText(egressWho(f)), mdText(nz(f.Verdict, "none")), f.Events, mdText(nz(f.Last, "-")), mdFrameworks(f.Frameworks))
		}
		b.WriteString("\n")
	}
	if len(e.Hosts) > 0 {
		b.WriteString("| Host | Provider | Confidence | Events | Attributed | Unattributed | Outside scope |\n| --- | --- | --- | ---: | ---: | ---: | ---: |\n")
		for i, h := range e.Hosts {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more hosts.\n", len(e.Hosts)-maxListed)
				break
			}
			name := h.Host
			if h.Shared {
				name += " (shared)"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %d | %d | %d | %d |\n", mdText(name), mdText(h.Provider), h.Confidence, h.Events, h.Attributed, h.Unattributed, h.OutsideScope)
		}
		b.WriteString("\n")
	}
}
