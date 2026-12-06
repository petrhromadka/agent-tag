package reconcile

import (
	"fmt"
	"strconv"
	"strings"
)

// writeMarkdown writes the "AI egress" section of the reconcile summary: the
// counts, the AI endpoints reached with what was attributed, and the findings.
func (e *Egress) writeMarkdown(b *strings.Builder) {
	c := e.Counts
	b.WriteString("\n## AI egress\n\n")
	fmt.Fprintf(b, "%d network events, %d of them to an AI endpoint of the catalog (%d to shared hosts, which make no finding, and %d of browsers and editors, which are left alone). %d events had an accepted verdict behind them and stayed inside the tag's scope. **%d egress-unattributed, %d egress-outside-scope, %d relay-candidate.**\n\n",
		c.Events, c.Matched, c.Shared, c.Excluded, c.Attributed, c.Unattributed, c.OutsideScope, c.Relay)
	b.WriteString("An AI endpoint is a host of `catalog/endpoints.json`, matched by the name the telemetry gives, by the DNS answers the same client got in the minutes before, or by a documented address range. `egress-unattributed`: no verdict that is valid (verified or of another trusted owner) stands behind the process, or, for a log that names no process, the device or account. `egress-outside-scope`: a process with a valid verdict reached a host the hosts scope of its tag does not allow. `relay-candidate`: an agent is pointed at a host that is in no catalog.\n\n")
	if len(e.Hosts) > 0 {
		b.WriteString("| Host | Provider | Category | Confidence | Events | Attributed | Unattributed | Outside scope |\n| --- | --- | --- | --- | ---: | ---: | ---: | ---: |\n")
		for _, h := range e.Hosts {
			host := h.Host
			if h.Shared {
				host += " (shared)"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %d | %d | %d | %d |\n", cell(host), cell(h.Provider), h.Category, h.Confidence, h.Events, h.Attributed, h.Unattributed, h.OutsideScope)
		}
		b.WriteString("\n")
	}
	if len(e.Findings) > 0 {
		b.WriteString("| Finding | Device | PID | Started | Process | Verdict | Host | Via | Events | Frameworks | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |\n")
		for _, f := range e.Findings {
			dev := f.Device
			if dev == "" {
				dev = f.Client
			}
			pid := ""
			if f.PID > 0 {
				pid = strconv.Itoa(f.PID)
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s |\n", f.Finding, cell(dev), pid, f.Start, cell(f.Process), cell(f.Verdict), cell(f.Host), f.Via, f.Events, frameworksCell(f.Frameworks), cell(f.Detail))
		}
	}
}
