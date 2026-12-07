package report

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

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

// labelWidth estimates the width of a 12 px label in user units, a little more than the real one, so a label
// that is placed as fitting does fit.
func labelWidth(text string) float64 { return float64(utf8.RuneCountInString(text)) * 7 }

// timelineSVG draws one timeline twice: the wide drawing (720 units across) and the narrow one (250 units
// across) for phones. The style sheet shows one of them, so the text is drawn at about 12 px on both: one
// drawing scaled down to a phone would shrink its text to 7 px. Each has a lane for the launch, the tool calls
// and the gateway on a shared axis. A lane without data says it is not recorded and what records it. They are
// static: no script, no hover needed, and the same facts follow them as text.
func timelineSVG(t *AgentTimeline) string {
	first, last := t.First, t.Last
	if first.IsZero() {
		return ""
	}
	if !last.After(first) {
		first, last = first.Add(-30*time.Second), last.Add(30*time.Second)
	}
	return timelineDraw(t, first, last, false) + timelineDraw(t, first, last, true)
}

// timelineDraw draws one of the two drawings of timelineSVG.
func timelineDraw(t *AgentTimeline, first, last time.Time, narrow bool) string {
	// The wide drawing has the lane names to the left of the plot, and the label of a bar in or beside it. The
	// narrow one has no room for that: a lane is its name, then its bar, then its label below the bar.
	w, left, right, laneH := 720, 96, 14, 30
	class := "agent-tl wide"
	if narrow {
		w, left, right, laneH = 250, 8, 8, 58 // the margin holds half the diamond of a launch at the start of the axis
		class = "agent-tl narrow"
	}
	const top = 6
	lanes := 3
	launchH := laneH
	if narrow {
		launchH = 40
	}
	axisH := 26
	height := top + launchH + (lanes-1)*laneH + axisH
	plotW := float64(w - left - right)
	x := func(at time.Time) float64 {
		return float64(left) + plotW*float64(at.Sub(first))/float64(last.Sub(first))
	}
	var b strings.Builder
	label := "Timeline of " + AgentLabel(&t.Agent.Row) + ": " + strings.Join(t.facts(), " ")
	// The narrow drawing is hidden from the page where the wide one shows (and the other way round), so a screen
	// reader reads one of them.
	fmt.Fprintf(&b, `<svg class="%s" viewBox="0 0 %d %d" role="img" aria-label="%s">`, class, w, height, esc(label))
	laneTop := func(i int) float64 {
		if i == 0 {
			return top
		}
		return float64(top + launchH + (i-1)*laneH)
	}
	// text baseline of the bar row of lane i
	barY := func(y float64) float64 {
		if narrow {
			return y + 31
		}
		return y + float64(laneH)/2 + 4
	}
	lane := func(i int, name string) float64 {
		y := laneTop(i)
		h := float64(laneH)
		if i == 0 {
			h = float64(launchH)
		}
		if narrow {
			fmt.Fprintf(&b, `<text class="axis" x="0" y="%.1f">%s</text>`, y+12, esc(name))
		} else {
			fmt.Fprintf(&b, `<text class="axis" x="0" y="%.1f">%s</text>`, y+h/2+4, esc(name))
		}
		fmt.Fprintf(&b, `<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>`, left, w-right, y+h-3, y+h-3)
		return y
	}
	barTop, barH := 5.0, float64(laneH-14)
	if narrow {
		barTop, barH = 19, 14
	}
	span := func(y float64, from, to time.Time, class string) {
		x0, x1 := x(from), x(to)
		if x1-x0 < 4 {
			x1 = x0 + 4
		}
		fmt.Fprintf(&b, `<rect class="%s" x="%.1f" y="%.1f" width="%.1f" height="%.0f" rx="3"/>`, class, x0, y+barTop, x1-x0, barH)
	}
	bad := func(y, x1 float64) {
		fmt.Fprintf(&b, `<rect class="tl-bad" x="%.1f" y="%.1f" width="10" height="%.0f" rx="2"/>`, x1-10+4, y+barTop, barH)
	}
	// A lane without data says so, and what records it; the narrow drawing has two lines for that.
	note := func(y float64, text, hint string) {
		switch {
		case hint == "" && narrow:
			fmt.Fprintf(&b, `<text class="axis dim" x="0" y="%.1f">%s</text>`, barY(y), esc(text))
		case hint == "":
			fmt.Fprintf(&b, `<text class="axis dim" x="%d" y="%.1f">%s</text>`, left, barY(y), esc(text))
		case narrow:
			fmt.Fprintf(&b, `<text class="axis dim" x="0" y="%.1f">%s</text><text class="axis dim" x="0" y="%.1f">%s</text>`, y+31, esc(text), y+48, esc(hint))
		default:
			fmt.Fprintf(&b, `<text class="axis dim" x="%d" y="%.1f">%s</text>`, left, barY(y), esc(text+": "+hint))
		}
	}

	y := lane(0, "Launch")
	if t.Start.IsZero() {
		note(y, "start time not in the input", "")
	} else {
		cx := x(t.Start)
		fmt.Fprintf(&b, `<path class="tl-launch" d="M%.1f %.1f l6 6 -6 6 -6 -6z"><title>Started %s UTC</title></path>`, cx, y+4+launchOff(narrow), esc(t.Start.Format("2006-01-02 15:04:05")))
		anchor, tx := "start", cx+12
		if cx > float64(w-right)-150 {
			anchor, tx = "end", cx-12
		}
		if narrow && cx > float64(w)-130 {
			anchor = "end"
		}
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="%s">started %s</text>`, tx, barY(y), anchor, t.Start.Format("15:04:05"))
	}

	// The lanes of the tool calls and the gateway are the same drawing: a bar from the first to the last record, a
	// label, and the hatched block when something was refused or failed.
	type row struct {
		name, class, recordedBy string
		first, last             string
		full, short             string
		hasBad                  bool
		// ink is the class of the label inside the bar, when the white of the light scheme is too faint on its fill.
		ink string
	}
	rows := []row{{name: "Tool calls", class: "tl-calls", recordedBy: "reconcile --action-log actions.jsonl"},
		{name: "Gateway", class: "tl-gw", recordedBy: "reconcile --gateway-log gateway.jsonl", ink: " dk"}}
	if c := t.Calls; c != nil {
		rows[0].first, rows[0].last, rows[0].full, rows[0].short, rows[0].hasBad = c.First, c.Last, callsLabel(c), callsShort(c), c.Failed+c.Denied > 0
	}
	if g := t.LLM; g != nil {
		rows[1].first, rows[1].last, rows[1].full, rows[1].short, rows[1].hasBad = g.First, g.Last, gatewayLabel(g), gatewayShort(g), g.Rejected > 0
	}
	for i, rw := range rows {
		y := lane(i+1, rw.name)
		f, ok := ParseTime(rw.first)
		if rw.full == "" {
			note(y, "not recorded", rw.recordedBy)
			continue
		}
		if !ok {
			continue
		}
		l, _ := ParseTime(rw.last)
		if l.Before(f) {
			l = f
		}
		span(y, f, l, rw.class)
		if rw.hasBad {
			// A refused or failed call is not placed in time (the report has totals, not events): it is a hatched
			// block at the end of the bar, with its count written next to it.
			bad(y, x(l))
		}
		if narrow {
			narrowLabel(&b, x(f), y+48, float64(w), rw.full, rw.short)
		} else {
			barLabel(&b, x(f), x(l), barY(y), float64(left), float64(w-right), rw.full, rw.short, rw.ink)
		}
	}

	ay := top + launchH + (lanes-1)*laneH + 16
	for _, p := range []struct {
		f      float64
		anchor string
	}{{0, "start"}, {0.5, "middle"}, {1, "end"}} {
		at := first.Add(time.Duration(float64(last.Sub(first)) * p.f))
		text := at.Format("15:04:05")
		if !narrow || p.f == 1 {
			text += " UTC" // the narrow drawing names the zone once, at its end
		}
		tx := float64(left) + plotW*p.f
		if narrow {
			tx = float64(w) * p.f // the ticks run from the edge to the edge, as the lane names do
		}
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%d" text-anchor="%s">%s</text>`, tx, ay, p.anchor, text)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// launchOff moves the diamond of the launch lane to the row of its text.
func launchOff(narrow bool) float64 {
	if narrow {
		return 14
	}
	return 0
}

// barLabel writes a lane's label inside the bar when it is long enough to hold it, and beside it otherwise: to
// its right, or to its left when it ends near the edge of the plot. A label that fits nowhere gives way to the
// short one (the count alone: the refused and the failed are the hatched block and the sentence below), which
// carries the whole text as its tooltip.
func barLabel(b *strings.Builder, x0, x1, y, minX, maxX float64, full, short, ink string) {
	for _, text := range []string{full, short} {
		width := labelWidth(text)
		switch {
		case x1-x0 >= width+16:
			fmt.Fprintf(b, `<text class="axis on%s" x="%.1f" y="%.1f">%s%s</text>`, ink, x0+8, y, esc(text), labelTitle(text, full))
			return
		case x1+8+width <= maxX:
			fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f">%s%s</text>`, x1+8, y, esc(text), labelTitle(text, full))
			return
		case x0-8-width >= minX:
			fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="end">%s%s</text>`, x0-8, y, esc(text), labelTitle(text, full))
			return
		}
	}
	// Not even the short label fits in a free stretch of the plot: draw it ending at the plot's edge.
	fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="end">%s%s</text>`, maxX, y, esc(short), labelTitle(short, full))
}

// narrowLabel writes the label of a lane of the narrow drawing under its bar, from the bar's start, moved left as
// far as it needs to stay in the drawing.
func narrowLabel(b *strings.Builder, x0, y, w float64, full, short string) {
	text := full
	if labelWidth(text) > w {
		text = short
	}
	x := x0
	if over := x + labelWidth(text) - w; over > 0 {
		x -= over
	}
	if x < 0 {
		x = 0
	}
	fmt.Fprintf(b, `<text class="axis" x="%.1f" y="%.1f">%s%s</text>`, x, y, esc(text), labelTitle(text, full))
}

// labelTitle is the tooltip of a label that was shortened: the whole label.
func labelTitle(shown, full string) string {
	if shown == full {
		return ""
	}
	return "<title>" + esc(full) + "</title>"
}

func callsShort(c *reconcile.ActionLaunch) string {
	return fmt.Sprintf("%d call%s", c.Calls, plural(c.Calls, "", "s"))
}

func gatewayShort(g *reconcile.LLMLaunch) string {
	return fmt.Sprintf("%d request%s", g.Requests, plural(g.Requests, "", "s"))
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
	b.WriteString("## Agent timelines\n\n")
	for i := range r.Timelines {
		t := &r.Timelines[i]
		fmt.Fprintf(b, "- **%s** (%s, launch `%s`, %s): %s\n", mdText(AgentLabel(&t.Agent.Row)), t.Agent.Group.Name(), mdCode(shortID(t.LaunchID)), mdText(deviceOr(t.Agent.Host)), mdText(strings.Join(t.facts(), " ")))
	}
	b.WriteString("\n")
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
