package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// maxTimelines is how many agents get a timeline in the report: the ones that
// need a look first, then the rest, newest first. The dashboard has the same
// timeline, event by event, for every launch ('agent-tag dashboard').
const maxTimelines = 6

// AgentTimeline is the activity of one launch laid along one time axis: when
// it started, the span of its tool calls and the span of its gateway
// requests. The report only has the per-launch totals the reconciler joined,
// so a span is a bar with a count, not a list of events.
type AgentTimeline struct {
	Agent    Agent
	LaunchID string
	// Start is when the agent process started, the zero time when the row has
	// none that parses.
	Start time.Time
	Calls *reconcile.ActionLaunch
	LLM   *reconcile.LLMLaunch
	// First and Last bound the axis: the earliest and the latest of the three.
	First, Last time.Time
}

// buildTimelines picks the agents that get a timeline and joins them to
// their tool calls and gateway requests by launch id (and device).
func (r *Report) buildTimelines() {
	if r.GatewayOnly || (r.ToolCalls == nil && r.Traffic == nil) {
		return
	}
	calls := map[string]*reconcile.ActionLaunch{}
	if r.ToolCalls != nil {
		for i := range r.ToolCalls.Launches {
			l := &r.ToolCalls.Launches[i]
			calls[l.LaunchID+"\x00"+l.Device] = l
		}
	}
	llm := map[string]*reconcile.LLMLaunch{}
	if r.Traffic != nil {
		for i := range r.Traffic.Launches {
			l := &r.Traffic.Launches[i]
			llm[l.LaunchID+"\x00"+l.Device] = l
		}
	}
	seen := map[string]bool{}
	for _, a := range r.Agents {
		if len(r.Timelines) == maxTimelines {
			break
		}
		id := a.Row.LaunchID
		if id == "" || seen[id+"\x00"+a.Row.Device] {
			continue
		}
		key := id + "\x00" + a.Row.Device
		c, g := calls[key], llm[key]
		if c == nil && g == nil {
			continue
		}
		seen[key] = true
		t := AgentTimeline{Agent: a, LaunchID: id, Calls: c, LLM: g}
		t.Start, _ = ParseTime(a.Row.Start)
		t.span()
		r.Timelines = append(r.Timelines, t)
	}
}

// span sets the axis from the times the timeline has.
func (t *AgentTimeline) span() {
	var times []time.Time
	if !t.Start.IsZero() {
		times = append(times, t.Start)
	}
	if t.Calls != nil {
		for _, s := range []string{t.Calls.First, t.Calls.Last} {
			if at, ok := ParseTime(s); ok {
				times = append(times, at)
			}
		}
	}
	if t.LLM != nil {
		for _, s := range []string{t.LLM.First, t.LLM.Last} {
			if at, ok := ParseTime(s); ok {
				times = append(times, at)
			}
		}
	}
	for _, at := range times {
		if t.First.IsZero() || at.Before(t.First) {
			t.First = at
		}
		if at.After(t.Last) {
			t.Last = at
		}
	}
}

// facts is the timeline as sentences: what the SVG shows, for a reader who
// cannot see it and for the Markdown report.
func (t *AgentTimeline) facts() []string {
	var out []string
	if !t.Start.IsZero() {
		out = append(out, "Started "+t.Start.Format("2006-01-02 15:04:05")+" UTC.")
	}
	if c := t.Calls; c != nil {
		s := fmt.Sprintf("%d tool call%s", c.Calls, plural(c.Calls, "", "s"))
		if c.Failed > 0 {
			s += fmt.Sprintf(", %d failed", c.Failed)
		}
		if c.Denied > 0 {
			s += fmt.Sprintf(", %d refused", c.Denied)
		}
		out = append(out, s+" from "+clockOf(c.First)+" to "+clockOf(c.Last)+" UTC.")
	}
	if g := t.LLM; g != nil {
		s := fmt.Sprintf("%d gateway request%s", g.Requests, plural(g.Requests, "", "s"))
		if g.Rejected > 0 {
			s += fmt.Sprintf(", %d refused", g.Rejected)
		}
		out = append(out, s+" from "+clockOf(g.First)+" to "+clockOf(g.Last)+" UTC.")
	}
	return out
}

func clockOf(s string) string {
	if t, ok := ParseTime(s); ok {
		return t.Format("15:04:05")
	}
	return "?"
}

// timelineSVG draws one timeline: a lane each for the launch, the tool calls
// and the gateway, on a shared axis. A lane without data says it is not
// recorded and what records it. It is static: no script, no hover needed, and
// the same facts follow it as text.
func timelineSVG(t *AgentTimeline) string {
	const w, left, right = 720, 96, 14
	const laneH, top = 30, 6
	lanes := 3
	height := top + lanes*laneH + 26
	first, last := t.First, t.Last
	if first.IsZero() {
		return ""
	}
	if !last.After(first) {
		first, last = first.Add(-30*time.Second), last.Add(30*time.Second)
	}
	plotW := float64(w - left - right)
	x := func(at time.Time) float64 {
		return float64(left) + plotW*float64(at.Sub(first))/float64(last.Sub(first))
	}
	var b strings.Builder
	label := "Timeline of " + AgentLabel(&t.Agent.Row) + ": " + strings.Join(t.facts(), " ")
	fmt.Fprintf(&b, `<svg class="agent-tl" viewBox="0 0 %d %d" role="img" aria-label="%s">`, w, height, esc(label))
	lane := func(i int, name string) float64 {
		y := float64(top + i*laneH)
		fmt.Fprintf(&b, `<text class="axis" x="0" y="%.1f">%s</text><line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>`, y+laneH/2+4, esc(name), left, w-right, y+laneH-3, y+laneH-3)
		return y
	}
	span := func(y float64, from, to time.Time, class string) {
		x0, x1 := x(from), x(to)
		if x1-x0 < 4 {
			x1 = x0 + 4
		}
		fmt.Fprintf(&b, `<rect class="%s" x="%.1f" y="%.1f" width="%.1f" height="%d" rx="3"/>`, class, x0, y+5, x1-x0, laneH-14)
	}
	note := func(y float64, text string) {
		fmt.Fprintf(&b, `<text class="axis dim" x="%d" y="%.1f">%s</text>`, left, y+laneH/2+4, esc(text))
	}

	y := lane(0, "Launch")
	if t.Start.IsZero() {
		note(y, "start time not in the input")
	} else {
		cx := x(t.Start)
		fmt.Fprintf(&b, `<path class="tl-launch" d="M%.1f %.1f l6 6 -6 6 -6 -6z"><title>Started %s UTC</title></path>`, cx, y+4, esc(t.Start.Format("2006-01-02 15:04:05")))
		anchor, tx := "start", cx+12
		if cx > float64(w-right)-150 {
			anchor, tx = "end", cx-12
		}
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="%s">started %s</text>`, tx, y+laneH/2+4, anchor, t.Start.Format("15:04:05"))
	}

	y = lane(1, "Tool calls")
	if t.Calls == nil {
		note(y, "not recorded: reconcile --action-log actions.jsonl")
	} else if f, ok1 := ParseTime(t.Calls.First); ok1 {
		l, _ := ParseTime(t.Calls.Last)
		if l.Before(f) {
			l = f
		}
		span(y, f, l, "tl-calls")
		bad := t.Calls.Failed + t.Calls.Denied
		if bad > 0 {
			// A refused or failed call is not placed in time (the report has totals, not events): it is a hatched
			// block at the end of the bar, with its count written next to it.
			fmt.Fprintf(&b, `<rect class="tl-bad" x="%.1f" y="%.1f" width="10" height="%d" rx="2"/>`, x(l)-10+4, y+5, laneH-14)
		}
		barLabel(&b, x(f), x(l), y+laneH/2+4, w-right, callsLabel(t.Calls))
	}

	y = lane(2, "Gateway")
	if t.LLM == nil {
		note(y, "not recorded: reconcile --gateway-log gateway.jsonl")
	} else if f, ok1 := ParseTime(t.LLM.First); ok1 {
		l, _ := ParseTime(t.LLM.Last)
		if l.Before(f) {
			l = f
		}
		span(y, f, l, "tl-gw")
		if t.LLM.Rejected > 0 {
			fmt.Fprintf(&b, `<rect class="tl-bad" x="%.1f" y="%.1f" width="10" height="%d" rx="2"/>`, x(l)-10+4, y+5, laneH-14)
		}
		barLabel(&b, x(f), x(l), y+laneH/2+4, w-right, gatewayLabel(t.LLM))
	}

	ay := top + lanes*laneH + 16
	for _, p := range []struct {
		f      float64
		anchor string
	}{{0, "start"}, {0.5, "middle"}, {1, "end"}} {
		at := first.Add(time.Duration(float64(last.Sub(first)) * p.f))
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%d" text-anchor="%s">%s</text>`, float64(left)+plotW*p.f, ay, p.anchor, at.Format("15:04:05")+" UTC")
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// barLabel writes a lane's label inside the bar when it is long enough to hold it, and beside it otherwise: to
// its right, or to its left when it ends near the edge of the plot.
func barLabel(b *strings.Builder, x0, x1, y float64, edge int, text string) {
	width := float64(len(text))*7 + 16
	switch {
	case x1-x0 >= width:
		fmt.Fprintf(b, `<text class="axis on" x="%.1f" y="%.1f">%s</text>`, x0+8, y, esc(text))
	case x1+8+width <= float64(edge):
		fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f">%s</text>`, x1+8, y, esc(text))
	default:
		fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="end">%s</text>`, x0-8, y, esc(text))
	}
}

func callsLabel(c *reconcile.ActionLaunch) string {
	s := fmt.Sprintf("%d call%s", c.Calls, plural(c.Calls, "", "s"))
	if c.Denied > 0 {
		s += fmt.Sprintf(", %d refused", c.Denied)
	}
	if c.Failed > 0 {
		s += fmt.Sprintf(", %d failed", c.Failed)
	}
	return s
}

func gatewayLabel(g *reconcile.LLMLaunch) string {
	s := fmt.Sprintf("%d request%s", g.Requests, plural(g.Requests, "", "s"))
	if g.Rejected > 0 {
		s += fmt.Sprintf(", %d refused", g.Rejected)
	}
	return s
}

func (r *Report) htmlTimelines(b *strings.Builder) {
	if len(r.Timelines) == 0 {
		return
	}
	b.WriteString("<section id=\"timelines\" aria-labelledby=\"h-timelines\">\n<h2 id=\"h-timelines\">Agent timelines</h2>\n")
	fmt.Fprintf(b, "<p class=\"sub\">When each launch started, and the span of its tool calls and gateway requests, for the %d agent%s that need a look first. The dashboard shows every event of a launch, one by one (<code>agent-tag dashboard</code>, page Agent timeline).</p>\n",
		len(r.Timelines), plural(len(r.Timelines), "", "s"))
	b.WriteString("<ul class=\"cards tl-cards\">\n")
	for i := range r.Timelines {
		t := &r.Timelines[i]
		a := &t.Agent
		fmt.Fprintf(b, "<li class=\"card tl-card %s\"><div class=\"tl-head\"><strong>%s</strong> <span class=\"badge %s\">%s</span> <span class=\"tl-meta\">%s &middot; launch <code>%s</code></span></div>\n",
			groupClass(a.Group), esc(AgentLabel(&a.Row)), verdictClass(a.Row.Verdict), esc(a.Group.Name()), esc(deviceOr(a.Host)), esc(shortID(t.LaunchID)))
		b.WriteString(timelineSVG(t))
		b.WriteString("\n<p class=\"tl-facts\">" + esc(strings.Join(t.facts(), " ")) + "</p></li>\n")
	}
	b.WriteString("</ul>\n</section>\n")
}

func (r *Report) mdTimelines(b *strings.Builder) {
	if len(r.Timelines) == 0 {
		return
	}
	b.WriteString("\n## Agent timelines\n\n")
	for i := range r.Timelines {
		t := &r.Timelines[i]
		fmt.Fprintf(b, "- **%s** (%s, launch `%s`, %s): %s\n", mdText(AgentLabel(&t.Agent.Row)), t.Agent.Group.Name(), mdCode(shortID(t.LaunchID)), mdText(deviceOr(t.Agent.Host)), mdText(strings.Join(t.facts(), " ")))
	}
}

type jsonTimeline struct {
	LaunchID string `json:"launch_id"`
	Device   string `json:"device"`
	Agent    string `json:"agent"`
	Group    string `json:"group"`
	Start    string `json:"start,omitempty"`
	// ToolCalls and Gateway are the span and the counts of the launch's tool calls and gateway requests, absent
	// when the input has none.
	ToolCalls *jsonSpan `json:"tool_calls,omitempty"`
	Gateway   *jsonSpan `json:"gateway,omitempty"`
}

type jsonSpan struct {
	Count   int    `json:"count"`
	Failed  int    `json:"failed,omitempty"`
	Refused int    `json:"refused,omitempty"`
	First   string `json:"first"`
	Last    string `json:"last"`
}

func (r *Report) jsonTimelines() []jsonTimeline {
	var out []jsonTimeline
	for i := range r.Timelines {
		t := &r.Timelines[i]
		j := jsonTimeline{LaunchID: t.LaunchID, Device: t.Agent.Row.Device, Agent: strip(AgentLabel(&t.Agent.Row)), Group: t.Agent.Group.Name()}
		if !t.Start.IsZero() {
			j.Start = t.Start.Format(time.RFC3339)
		}
		if c := t.Calls; c != nil {
			j.ToolCalls = &jsonSpan{Count: c.Calls, Failed: c.Failed, Refused: c.Denied, First: c.First, Last: c.Last}
		}
		if g := t.LLM; g != nil {
			j.Gateway = &jsonSpan{Count: g.Requests, Refused: g.Rejected, First: g.First, Last: g.Last}
		}
		out = append(out, j)
	}
	return out
}
