package tui

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

// labelW is the width of the label column of the detail pane.
const labelW = 9

// dline is one entry of the detail pane: a label and a value that wraps.
type dline struct {
	label string
	value string
	st    Style // the value's style
	// badge, when set, is drawn in front of the value.
	badge   string
	badgeSt Style
	// tree marks a line of the process tree, which is not wrapped.
	tree bool
}

func (p *painter) join(parts ...string) string {
	var out []string
	for _, s := range parts {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, p.sep())
}

func (p *painter) ts(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.In(p.now.Location()).Format("2006-01-02 15:04:05")
}

// agentDetail lists what is known about an agent, most telling first.
func (p *painter) agentDetail(a *Agent) []dline {
	var out []dline
	n := p.th.Normal
	meaning := a.Class.Meaning()
	if a.Lapse != "" && a.Class != ClassInvalid {
		meaning = "the claim held when the agent started, and its tag no longer holds"
	}
	out = append(out, dline{label: "verdict", badge: a.Class.Symbol(p.ascii) + " " + a.Class.Label(), badgeSt: p.th.Badge[a.Class],
		value: meaning + " " + verdictWord(a), st: n})
	if why := p.join(reasonWords(a.Reason), a.Detail); why != "" {
		st := n
		if a.Class == ClassInvalid {
			st = p.th.Class[ClassInvalid]
		}
		out = append(out, dline{label: "why", value: strings.Replace(why, p.sep(), ": ", 1), st: st})
	}
	out = append(out, p.frameworkLines(a)...)
	out = append(out, p.enforceLines(a)...)
	if a.TagID != "" {
		v := Sanitize(a.TagID)
		if a.ClaimsMyKey && a.Class != ClassMine {
			v += "  [claims your key]"
		}
		out = append(out, dline{label: "tag", value: v, st: n})
	}
	if v := p.join(Sanitize(a.Owner), labeled("agent", a.Agent), labeled("for", a.Purpose)); v != "" {
		out = append(out, dline{label: "owner", value: v, st: n})
	}
	for i, l := range a.ToolScope {
		label := ""
		if i == 0 {
			label = "scope"
		}
		out = append(out, dline{label: label, value: Sanitize(l), st: n})
	}
	for _, id := range a.Identities {
		st := n
		switch id.State {
		case "mismatch":
			st = p.th.Err
		case "claimed":
			st = p.th.Dim
		}
		out = append(out, dline{label: "identity", value: "linked " + Sanitize(id.Label) + " " + Sanitize(id.Value) + "  [" + Sanitize(id.State) + "]", st: st})
	}
	if a.Class == ClassUntagged && a.CatalogAgent != "" {
		out = append(out, dline{label: "product", value: Sanitize(a.CatalogAgent) + " (recognized by its process name)", st: n})
	}
	started := p.ts(a.Start)
	if !a.Start.IsZero() {
		started += " (" + Uptime(p.now.Sub(a.Start)) + " ago)"
	}
	out = append(out, dline{label: "process", value: p.join(Sanitize(a.Name)+" pid "+strconv.Itoa(a.PID), "started "+started, labeled("account", a.Account)), st: n})
	if v := p.join(a.Launch, labeled("by", a.Launcher), labeled("key", a.KID), labeled("tag from", a.TagSource)); v != "" && (a.Launch != "" || a.Launcher != "") {
		out = append(out, dline{label: "launch", value: v, st: n})
	}
	if len(a.Listens) > 0 {
		var parts []string
		warn := false
		for _, l := range a.Listens {
			s := Sanitize(l.Addr) + ":" + strconv.Itoa(l.Port)
			if strings.Contains(l.Addr, ":") {
				s = "[" + Sanitize(l.Addr) + "]:" + strconv.Itoa(l.Port)
			}
			if l.Exposed {
				s += " (exposed)"
				warn = true
			}
			parts = append(parts, s)
		}
		st := p.th.Normal
		if warn {
			st = p.th.Warn
		}
		out = append(out, dline{label: "listens", value: strings.Join(parts, ", "), st: st})
	}
	if a.Detached != "" {
		out = append(out, dline{label: "detached", value: Sanitize(a.Detached), st: p.th.Warn})
	}
	for _, f := range a.Findings {
		out = append(out, dline{label: "finding", value: Sanitize(f), st: p.th.Warn})
	}
	if a.Image != "" {
		out = append(out, dline{label: "image", value: Sanitize(a.Image), st: n})
	}
	if a.SHA256 != "" {
		out = append(out, dline{label: "sha256", value: Sanitize(a.SHA256) + signer(a.Signer), st: p.th.Dim})
	}
	for _, note := range a.Notes {
		out = append(out, dline{label: "note", value: Sanitize(note), st: p.th.Warn})
	}
	if len(a.Tree) > 0 {
		branch, last := "├─ ", "└─ "
		if p.ascii {
			branch, last = "|- ", "`- "
		}
		for i, t := range a.Tree {
			label := ""
			if i == 0 {
				label = "started"
			}
			prefix := strings.Repeat("   ", max(0, t.Depth))
			if t.Depth > 0 || i > 0 {
				mark := branch
				if i == len(a.Tree)-1 || a.Tree[i+1].Depth < t.Depth {
					mark = last
				}
				prefix += mark
			}
			out = append(out, dline{label: label, value: prefix + Sanitize(t.Name) + " " + strconv.Itoa(t.PID), st: n, tree: true})
		}
	} else {
		out = append(out, dline{label: "started", value: "no other process", st: p.th.Dim})
	}
	return out
}

// frameworkLines list the MITRE ATLAS and OWASP ids of the verdict reason and
// the findings, each with its name, in three lines: ATLAS techniques, ATLAS
// mitigations and the three OWASP lists. They say what the result is evidence
// of; docs/threat-model.md says what agent-tag covers.
func (p *painter) frameworkLines(a *Agent) []dline {
	d := framework.Default()
	var out []dline
	add := func(label string, ids ...[]string) {
		var labels []string
		for _, l := range ids {
			labels = append(labels, d.Labels(framework.Refs{ATLAS: l})...)
		}
		if len(labels) > 0 {
			out = append(out, dline{label: label, value: strings.Join(labels, "; "), st: p.th.Normal})
		}
	}
	f := a.Frameworks
	add("atlas", f.ATLAS)
	add("mitigate", f.Mitigations)
	add("owasp", f.Agentic, f.LLM, f.NHI)
	return out
}

// enforceLines say what enforcement did, or would do, about an agent whose
// tag no longer holds.
func (p *painter) enforceLines(a *Agent) []dline {
	switch e := a.Enforce; {
	case e != nil:
		st := p.th.Warn
		if e.failed() {
			st = p.th.Err
		}
		out := []dline{{label: "enforce", value: e.Outcome + " (" + e.Action + " mode) " + p.ts(e.Time), st: st}}
		if strings.HasPrefix(e.Reason, "ssf:") && e.Detail != "" {
			// A received Shared Signals event: the detail already says "SSF: session-revoked from <issuer>".
			out = append(out, dline{label: "because", value: Sanitize(e.Detail), st: p.th.Normal})
		} else if v := p.join(Sanitize(enforceReasonWords(e.Reason)), Sanitize(e.Detail)); v != "" {
			out = append(out, dline{label: "because", value: strings.Replace(v, p.sep(), ": ", 1), st: p.th.Normal})
		}
		return out
	case a.Lapse != "" && a.Class != ClassInvalid:
		return []dline{{label: "enforce", value: Sanitize(a.Lapse) + ": no 'agent-tag watch --enforce' has acted on this agent", st: p.th.Warn}}
	}
	return nil
}

func signer(s string) string {
	if s == "" {
		return ""
	}
	return "  signed by " + Sanitize(s)
}

func verdictWord(a *Agent) string {
	if a.Verdict == "" {
		return ""
	}
	return "(" + Sanitize(a.Verdict) + ")"
}

func labeled(label, v string) string {
	if v = Sanitize(v); v == "" {
		return ""
	}
	return label + " " + v
}

func (p *painter) eventDetail(e *Event) []dline {
	n := p.th.Normal
	out := []dline{{label: "event", value: e.Kind + "  " + p.ts(e.Time), st: n}}
	if e.Verdict != "" {
		out = append(out, dline{label: "verdict", badge: e.Class.Symbol(p.ascii) + " " + e.Class.Label(), badgeSt: p.th.Badge[e.Class], value: e.Class.Meaning() + " " + verdictWord(&Agent{Verdict: e.Verdict}), st: n})
	}
	if e.Kind == "refused" {
		out = append(out, dline{label: "why", value: p.join(reasonWords(e.Reason), e.Detail), st: p.th.Class[ClassInvalid]})
	} else if why := p.join(reasonWords(e.Reason), e.Detail); why != "" {
		out = append(out, dline{label: "why", value: strings.Replace(why, p.sep(), ": ", 1), st: n})
	}
	if e.Kind == "enforced" {
		st := p.th.Warn
		if e.failed() {
			st = p.th.Err
		}
		out = append(out, dline{label: "enforce", value: e.Outcome + " (" + e.Action + " mode)", st: st})
	}
	if e.TagID != "" {
		out = append(out, dline{label: "tag", value: Sanitize(e.TagID), st: n})
	}
	if v := p.join(Sanitize(e.Owner), labeled("agent", e.Name)); v != "" {
		out = append(out, dline{label: "owner", value: v, st: n})
	}
	if v := p.join(labeled("pid", itoaPos(e.PID)), labeled("host", e.Host), labeled("account", e.User)); v != "" {
		out = append(out, dline{label: "process", value: v, st: n})
	}
	if e.Launch != "" {
		out = append(out, dline{label: "launch", value: Sanitize(e.Launch), st: n})
	}
	if e.HasExit {
		out = append(out, dline{label: "exit", value: strconv.Itoa(e.Exit), st: n})
	}
	if e.Exe != "" {
		out = append(out, dline{label: "image", value: Sanitize(e.Exe), st: n})
	}
	if e.LaunchID != "" {
		out = append(out, dline{label: "launch id", value: Sanitize(e.LaunchID), st: p.th.Dim})
	}
	return out
}

func itoaPos(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func (p *painter) gatewayDetail(r gwRow) []dline {
	if r.quota != nil || r.denial != nil {
		return p.useDetail(r)
	}
	n := p.th.Normal
	if f := r.finding; f != nil {
		out := []dline{
			{label: "finding", value: Sanitize(f.Finding), st: p.th.Warn},
			{label: "why", value: Sanitize(f.Detail), st: n},
			{label: "launch id", value: Sanitize(f.LaunchID), st: n},
		}
		if f.Device != "" {
			out = append(out, dline{label: "device", value: Sanitize(f.Device), st: n})
		}
		if f.Requests > 0 {
			out = append(out, dline{label: "requests", value: strconv.Itoa(f.Requests), st: n})
		}
		return out
	}
	l := r.launch
	var out []dline
	if l.HasClass {
		out = append(out, dline{label: "verdict", badge: l.Class.Symbol(p.ascii) + " " + l.Class.Label(), badgeSt: p.th.Badge[l.Class], value: p.join(l.Class.Meaning(), ui.ReasonTitle(l.Reason)), st: n})
	} else {
		out = append(out, dline{label: "verdict", value: "the launch is not in the telemetry or the launch log", st: p.th.Warn})
	}
	if v := p.join(Sanitize(l.Owner), labeled("agent", l.Agent), labeled("device", l.Device)); v != "" {
		out = append(out, dline{label: "owner", value: v, st: n})
	}
	if l.TagID != "" {
		out = append(out, dline{label: "tag", value: Sanitize(l.TagID), st: n})
	}
	out = append(out,
		dline{label: "requests", value: strconv.Itoa(l.Requests) + " total, " + strconv.Itoa(l.Forwarded) + " forwarded, " + strconv.Itoa(l.Rejected) + " rejected, " + strconv.Itoa(l.Errors) + " errors", st: n},
		dline{label: "between", value: p.ts(l.First) + " and " + p.ts(l.Last), st: n},
		dline{label: "bytes", value: strconv.FormatInt(l.Bytes[0], 10) + " sent, " + strconv.FormatInt(l.Bytes[1], 10) + " received", st: p.th.Dim})
	if len(l.Hosts) > 0 {
		out = append(out, dline{label: "hosts", value: Sanitize(strings.Join(l.Hosts, ", ")), st: n})
	}
	for _, f := range l.Findings {
		out = append(out, dline{label: "finding", value: Sanitize(f), st: p.th.Warn})
	}
	out = append(out, dline{label: "launch id", value: Sanitize(l.LaunchID), st: p.th.Dim})
	return out
}

// detailLines returns the lines for the selected row, or the reason there
// is none.
func (p *painter) detailLines() []dline {
	m := p.m
	switch m.list() {
	case listAgents:
		if a := m.selectedAgent(); a != nil {
			return p.agentDetail(a)
		}
	case listLog:
		rows := m.logRows()
		if ls := m.lists[listLog]; ls.cur >= 0 && ls.cur < len(rows) {
			return p.eventDetail(rows[ls.cur])
		}
	case listActivity:
		rows := m.actRows()
		if ls := m.lists[listActivity]; ls.cur >= 0 && ls.cur < len(rows) {
			return p.activityDetail(rows[ls.cur])
		}
	case listPending:
		rows := m.pendingRows()
		if ls := m.lists[listPending]; ls.cur >= 0 && ls.cur < len(rows) {
			return p.pendingDetail(rows[ls.cur])
		}
	default:
		rows := m.gwRows()
		if ls := m.lists[listGateway]; ls.cur >= 0 && ls.cur < len(rows) {
			return p.gatewayDetail(rows[ls.cur])
		}
	}
	return nil
}

// detail draws the detail pane of the selected row in rows y..y+h.
func (p *painter) detail(y, h int) {
	m := p.m
	lines := p.detailLines()
	pos := ""
	if i := m.list(); len(m.keys(i)) > 0 {
		pos = strconv.Itoa(m.lists[i].cur+1) + "/" + strconv.Itoa(len(m.keys(i)))
	}
	title := "detail"
	if m.zoom {
		title = "detail (Enter or Esc goes back)"
	}
	p.rule(y, title, pos)
	body := h - 1
	if body <= 0 {
		return
	}
	if len(lines) == 0 {
		p.put(2, y+1, "nothing selected", p.th.Dim)
		return
	}
	vw := max(10, p.w-3-labelW-1)
	var rows []detailRow
	for _, l := range lines {
		rows = append(rows, p.wrapLine(l, vw)...)
	}
	start := 0
	if m.zoom {
		start = max(0, min(m.dscroll, len(rows)-body))
		m.dscroll = start
	}
	more := len(rows) - (start + body)
	for i := 0; i < body && start+i < len(rows); i++ {
		r := rows[start+i]
		yy := y + 1 + i
		if i == body-1 && more > 0 && !m.zoom {
			hint := "... " + strconv.Itoa(more+1) + " more lines: Enter shows all"
			if !p.ascii {
				hint = "… " + strconv.Itoa(more+1) + " more lines: Enter shows all"
			}
			p.put(2+labelW+1, yy, hint, p.th.Dim)
			break
		}
		if r.label != "" {
			p.put(2, yy, Pad(r.label, labelW, false, p.ascii), p.th.Dim)
		}
		x := 2 + labelW + 1
		if r.badge != "" {
			x = p.put(x, yy, r.badge, r.badgeSt) + 2
		}
		p.put(x, yy, r.text, r.st)
	}
}

type detailRow struct {
	label, text, badge string
	badgeSt, st        Style
}

// wrapLine breaks a detail entry into screen rows.
func (p *painter) wrapLine(l dline, vw int) []detailRow {
	w := vw
	if l.badge != "" {
		w = max(10, vw-Width(l.badge)-2)
	}
	var texts []string
	if l.tree {
		texts = []string{Truncate(l.value, vw, p.ascii)}
	} else {
		texts = Wrap(l.value, w)
	}
	rows := make([]detailRow, len(texts))
	for i, t := range texts {
		rows[i] = detailRow{text: t, st: l.st}
	}
	if len(rows) > 0 {
		rows[0].label, rows[0].badge, rows[0].badgeSt = l.label, l.badge, l.badgeSt
	}
	return rows
}

// segsWidth is the cells the runs of text take.
func segsWidth(ss []seg) int {
	n := 0
	for _, s := range ss {
		n += Width(s.s)
	}
	return n
}

// statusRight is the right side of the status line: the notes of the last scan, the
// state of the refresh. A higher tier leaves out more words of it.
func (p *painter) statusRight(tier int) []seg {
	m := p.m
	var right []seg
	scanned := func(rest string) {
		right = append(right, seg{"scanned " + m.fetched.Format("15:04:05") + rest, p.th.Dim})
	}
	switch {
	case !m.loaded:
	case m.err != "":
		// The error needs the room.
		right = append(right, seg{"last scan " + m.fetched.Format("15:04:05"), p.th.Dim})
	case m.paused:
		right = append(right, seg{"paused", p.th.Warn.bold()}, seg{p.sep() + "last scan " + m.fetched.Format("15:04:05"), p.th.Dim})
	case m.fetching:
		right = append(right, seg{"scanning", p.th.Dim})
	case tier == 0:
		scanned(p.sep() + "every " + m.opt.Interval.String())
	case tier == 1:
		scanned("")
	}
	if notes := len(m.data.Notes); notes > 0 && m.err == "" {
		word := " notes"
		if notes == 1 {
			word = " note"
		}
		lead := []seg{{"n: " + strconv.Itoa(notes) + word, p.th.Warn}}
		if len(right) > 0 {
			lead = append(lead, seg{p.sep(), p.th.Dim})
		}
		right = append(lead, right...)
	}
	return right
}

// status draws the line above the help bar: the search being typed, an
// error, the last key's message and the state of the refresh.
func (p *painter) status() {
	m := p.m
	y := p.h - 2
	ls := &m.lists[m.list()]
	// The right side first, so the left side gives way to it. On a narrow screen it loses its
	// words one by one: the refresh interval, then the time of the scan; the notes stay.
	right := p.statusRight(0)
	for tier := 1; tier <= 2 && segsWidth(right) > p.w-2; tier++ {
		right = p.statusRight(tier)
	}
	rw := segsWidth(right)
	if rw > 0 {
		p.right(y, right...)
	}
	room := max(0, p.w-3-rw)
	switch {
	case m.searching:
		cursor := "▌"
		if p.ascii {
			cursor = "_"
		}
		x := p.segs(1, y, seg{"/", p.th.Key}, seg{Truncate(Sanitize(ls.query), max(0, room-3), p.ascii), p.th.Normal}, seg{cursor, p.th.Normal})
		_ = x
	case m.err != "":
		p.put(1, y, Truncate("refresh failed, showing the last scan: "+m.err, room, p.ascii), p.th.Err)
	case m.notice != "":
		p.put(1, y, Truncate(m.notice, room, p.ascii), p.th.Normal)
	}
}

// hint is a key of the help bar and the words next to it. A lower pri stays on a narrow
// screen longer; the hints that do not fit are left out, the others keep their order.
type hint struct {
	key, text string
	pri       int
}

// helpBar draws the keys that work now. On a narrow screen the hints with the highest pri
// go first (moving, then Enter, search, filter and sort stay longest); ? and q stay to the
// end: they are the way to the full list and out.
func (p *painter) helpBar() {
	m := p.m
	y := p.h - 1
	arrows := "↑↓"
	enter := "Enter"
	if p.ascii {
		arrows = "j/k"
	}
	var items []hint
	switch {
	case m.searching:
		items = []hint{{enter, "apply", 1}, {"Esc", "clear", 2}, {arrows, "move", 3}}
	case m.zoom:
		items = []hint{{arrows, "scroll", 1}, {"[ ]", "prev/next", 3}, {enter, "back", 2}, {"t", "theme", 5}, {"n", "notes", 4}}
	case m.tab == tabAgents:
		items = []hint{{arrows, "select", 1}, {enter, "detail", 2}, {"s", "sort", 5}, {"f", "filter", 4}, {"/", "search", 3}, {"Tab", "log", 6}, {"p", "pause", 8}, {"r", "refresh", 7}, {"t", "theme", 9}}
	case m.tab == tabActivity:
		items = []hint{{arrows, "select", 1}, {enter, "detail", 2}, {"f", "filter", 4}, {"/", "search", 3}, {"Tab", "pending", 5}, {"p", "pause", 7}, {"r", "refresh", 6}, {"t", "theme", 8}}
	case m.tab == tabPending:
		items = []hint{{arrows, "select", 1}, {enter, "detail", 2}, {"f", "filter", 4}, {"/", "search", 3}, {"Tab", "agents", 5}, {"p", "pause", 7}, {"r", "refresh", 6}, {"t", "theme", 8}}
	default:
		items = []hint{{arrows, "select", 1}, {enter, "detail", 2}, {"f", "filter", 4}, {"/", "search", 3}, {"Tab", "activity", 5}, {"p", "pause", 8}, {"r", "refresh", 7}, {"t", "theme", 9}}
		if m.opt.Gateway {
			items = append(items[:4:4], append([]hint{{"g", "gateway", 3}}, items[4:]...)...)
			if m.gwView {
				items = append(items[:5:5], append([]hint{{"u", "use", 4}}, items[5:]...)...)
			}
		}
	}
	tail := []hint{{"?", "help", 0}, {"q", "quit", 0}}
	reserved := 0
	for _, t := range tail {
		reserved += Width(t.key) + 1 + Width(t.text) + 2
	}
	// The hints that fit, most important first.
	order := make([]int, len(items))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return items[order[a]].pri < items[order[b]].pri })
	shown := make([]bool, len(items))
	used := 1
	for _, i := range order {
		wi := Width(items[i].key) + 1 + Width(items[i].text) + 2
		if used+wi+reserved > p.w {
			break // a hint never shows while one that matters more does not
		}
		shown[i] = true
		used += wi
	}
	x := 1
	for i, it := range items {
		if shown[i] {
			x = p.segs(x, y, seg{it.key, p.th.Key}, seg{" " + it.text, p.th.Hint}) + 2
		}
	}
	x = max(x, p.w-reserved)
	for _, t := range tail {
		x = p.segs(x, y, seg{t.key, p.th.Key}, seg{" " + t.text, p.th.Hint}) + 2
	}
}

// seg2 is one line of a box: a key (or a plain text) and the words after it.
type seg2 struct {
	key, text     string
	keySt, textSt Style
	col           int    // the text's column in the box, 0: right after the key
	alt           string // a shorter text for a narrow box
	pri           int    // help: 0 stays on the shortest screen, a higher number goes sooner
	grp           int    // help: lines with the same non-zero grp stay or go together
	head          bool   // help: the heading of a section
}

// width is the cells the line takes.
func (l seg2) width() int {
	w := Width(l.key)
	if l.text != "" {
		w = max(w+1, l.col) + Width(l.text)
	}
	return w
}

// fitWidth is the width of a box around the lines: the widest of them (or of the title
// and the foot) and the frame with a cell of margin on each side, no wider than the screen.
func (p *painter) fitWidth(title, foot string, lines ...[]seg2) int {
	inner := max(Width(title)+2, Width(foot))
	for _, ls := range lines {
		for _, l := range ls {
			inner = max(inner, l.width())
		}
	}
	return min(inner+4, p.w-2)
}

// box draws a framed text box centered on the screen, as wide as its lines.
func (p *painter) box(title string, lines []seg2, more string) {
	p.boxCols(title, lines, nil, p.fitWidth(title, "", lines), "", more)
}

// boxCols draws a framed box in the middle of the screen: one column of lines,
// or two side by side when right is given, and a footer line under them. When
// more is not empty, the lines did not all fit: it is written on the bottom
// edge ("… 964 more"), where it does not take a line of its own.
func (p *painter) boxCols(title string, left, right []seg2, width int, foot, more string) {
	width = min(width, p.w-2)
	rows := max(len(left), len(right))
	extra := 2
	if foot != "" {
		extra = 4
	}
	height := min(rows+extra, p.h-2)
	x0, y0 := (p.w-width)/2, (p.h-height)/2
	p.c.Fill(x0, y0, width, height, p.th.Overlay)
	h, v, tl, tr, bl, br, lt, rt := "─", "│", "┌", "┐", "└", "┘", "├", "┤"
	if p.ascii {
		h, v, tl, tr, bl, br, lt, rt = "-", "|", "+", "+", "+", "+", "+", "+"
	}
	for x := x0 + 1; x < x0+width-1; x++ {
		p.put(x, y0, h, p.th.Rule)
		p.put(x, y0+height-1, h, p.th.Rule)
	}
	for y := y0 + 1; y < y0+height-1; y++ {
		p.put(x0, y, v, p.th.Rule)
		p.put(x0+width-1, y, v, p.th.Rule)
	}
	p.put(x0, y0, tl, p.th.Rule)
	p.put(x0+width-1, y0, tr, p.th.Rule)
	p.put(x0, y0+height-1, bl, p.th.Rule)
	p.put(x0+width-1, y0+height-1, br, p.th.Rule)
	p.put(x0+2, y0, Truncate(" "+title+" ", width-4, p.ascii), p.th.Title)
	if more != "" {
		p.put(x0+2, y0+height-1, Truncate(" "+more+" ", width-4, p.ascii), p.th.Warn)
	}
	body := height - extra
	colW := width - 4
	if right != nil {
		colW = (width - 7) / 2
	}
	draw := func(lines []seg2, cx int) {
		for i := range min(body, len(lines)) {
			l := lines[i]
			x := p.put(cx, y0+1+i, Truncate(l.key, colW, p.ascii), l.keySt)
			if l.text != "" {
				tx := max(x+1, cx+l.col)
				text := l.text
				if l.alt != "" && tx+Width(text) > cx+colW {
					text = l.alt
				}
				p.put(tx, y0+1+i, Truncate(text, max(0, cx+colW-tx), p.ascii), l.textSt)
			}
		}
	}
	draw(left, x0+2)
	if right != nil {
		draw(right, x0+2+colW+3)
	}
	if foot != "" {
		y := y0 + height - 3
		p.put(x0, y, lt, p.th.Rule)
		p.put(x0+width-1, y, rt, p.th.Rule)
		for x := x0 + 1; x < x0+width-1; x++ {
			p.put(x, y, h, p.th.Rule)
		}
		p.put(x0+2, y+1, Truncate(foot, width-4, p.ascii), p.th.Dim)
	}
}

// ellipsis is the sign of text that goes on.
func (p *painter) ellipsis() string {
	if p.ascii {
		return "..."
	}
	return "…"
}

// pickHelp chooses the lines of the help that fit in body rows. A screen with room for all
// of them shows all, in their order. A shorter one keeps the lines by pri (q quit last of
// all to go), with the legend of the verdicts first: it is the one thing the screen does not
// say. It returns the lines to draw and how many were left out.
func pickHelp(sections [][]seg2, body int) ([]seg2, int) {
	total := 0
	for _, s := range sections {
		total += len(s)
	}
	if total <= body {
		var all []seg2
		for _, s := range sections {
			all = append(all, s...)
		}
		return all, 0
	}
	// The legend goes first.
	order := make([][]seg2, 0, len(sections))
	for _, s := range sections {
		if len(s) > 1 && s[1].grp != 0 {
			order = append([][]seg2{s}, order...)
		} else {
			order = append(order, s)
		}
	}
	type unit struct {
		sec   int
		lines []int
		pri   int
	}
	var units []unit
	for si, s := range order {
		for i := 1; i < len(s); i++ {
			if g := s[i].grp; g != 0 && len(units) > 0 && units[len(units)-1].sec == si && s[units[len(units)-1].lines[0]].grp == g {
				u := &units[len(units)-1]
				u.lines = append(u.lines, i)
				continue
			}
			units = append(units, unit{si, []int{i}, s[i].pri})
		}
	}
	sort.SliceStable(units, func(a, b int) bool { return units[a].pri < units[b].pri })
	// Headings help to read a long list; on a short one they only cost lines.
	headings := body >= 12
	keep := make([]map[int]bool, len(order))
	used := 0
	for _, u := range units {
		cost := len(u.lines)
		if headings && keep[u.sec] == nil {
			cost++
		}
		if used+cost > body {
			continue
		}
		if keep[u.sec] == nil {
			keep[u.sec] = map[int]bool{}
		}
		for _, i := range u.lines {
			keep[u.sec][i] = true
		}
		used += cost
	}
	var out []seg2
	left := 0
	for si, s := range order {
		if keep[si] == nil {
			left += len(s) - 1
			continue
		}
		if headings {
			out = append(out, s[0])
		}
		for i := 1; i < len(s); i++ {
			if keep[si][i] {
				out = append(out, s[i])
			} else {
				left++
			}
		}
	}
	return out, left
}

func (p *painter) helpBox() {
	th := p.th
	k := func(pri int, key, text, alt string) seg2 {
		return seg2{key: key, text: text, alt: alt, keySt: th.Key, textSt: th.Normal, col: 14, pri: pri}
	}
	head := func(s string) seg2 { return seg2{key: s, keySt: th.Dim.bold(), head: true} }
	arrows := "↑ ↓  j k"
	if p.ascii {
		arrows = "j k"
	}
	move := []seg2{
		head("Move"),
		k(1, arrows, "select a row; PgUp PgDn page, Home End jump", "select a row; PgUp PgDn page"),
		k(2, "Tab  1 2 3 4", "Agents, Launch log, Activity timeline and Approvals tabs", "switch tabs"),
		k(1, "Enter  d", "full detail of the selected row; [ ] step through rows", "full detail of the row"),
	}
	find := []seg2{
		head("Find"),
		k(2, "s  S", "sort the agents by the next column; reverse it", "sort by the next column"),
		k(1, "f", "filter by verdict, kind, tool class or state", "filter the rows"),
		k(1, "/", "search; Esc clears the search and the filter", "search; Esc clears it"),
		k(3, "g  u", "Log tab: gateway view; u: quota use and refusals", "gateway view; u: quota use"),
	}
	screen := []seg2{
		head("Screen"),
		k(2, "p  r", "pause the refresh; refresh now", ""),
		k(3, "+  -", "refresh faster or slower", ""),
		k(3, "t", "next color theme (NO_COLOR picks mono)", "next color theme"),
		k(2, "n", "notes of the last scan; Ctrl-L redraws", "notes of the last scan"),
		k(0, "q", "quit", ""),
	}
	legend := []seg2{head("Verdicts")}
	for c := Class(0); c < numClasses; c++ {
		l := seg2{key: c.Symbol(p.ascii) + " " + c.Label(), text: c.Meaning(), keySt: th.Badge[c], textSt: th.Normal, col: 14, pri: 2, grp: 1}
		legend = append(legend, l)
	}
	foot := "any key closes, q quits" + p.sep() + "line 2 draws the fleet, worst first"
	// Two columns side by side when the screen is wide enough for them, else one.
	if p.w >= 120 && p.h >= len(legend)+len(screen)+6 {
		moveFind := append(append([]seg2(nil), move...), find...)
		right := append(append([]seg2(nil), screen...), legend...)
		// As wide as the wider column needs: two of them, the frame and the cells between.
		width := 2*max(p.fitWidth("", "", moveFind)-4, p.fitWidth("", "", right)-4) + 7
		p.boxCols("agent-tag top: keys", moveFind, right, max(width, p.fitWidth("agent-tag top: keys", foot)), foot, "")
		return
	}
	// The foot goes on a screen with no room to spare, and then the title carries the word for q.
	extra := 4
	if p.h < 14 {
		extra = 2
		foot = ""
	}
	body := p.h - 2 - extra
	lines, left := pickHelp([][]seg2{move, find, screen, legend}, body)
	more := ""
	if left > 0 {
		more = p.ellipsis() + " " + strconv.Itoa(left) + " more keys on a taller screen"
		if p.w < 50 {
			more = p.ellipsis() + " " + strconv.Itoa(left) + " more"
		}
	}
	if Width(foot)+4 > p.w-2 {
		foot = "any key closes, q quits"
	}
	width := p.fitWidth("agent-tag top: keys", foot, lines)
	p.boxCols("agent-tag top: keys", lines, nil, width, foot, more)
}

// notesBox lists the notes of the last scan, as many as the screen holds; the bottom edge
// counts the rest ("… 964 more").
func (p *painter) notesBox() {
	m := p.m
	var lines []seg2
	notes := 0 // whole notes in lines
	add := func(st Style, s string) bool {
		var ls []seg2
		for i, l := range Wrap(Sanitize(s), min(76, p.w-2)-6) {
			if i > 0 {
				l = "  " + l
			}
			ls = append(ls, seg2{key: l, keySt: st})
		}
		body := p.h - 4
		if len(lines)+len(ls) > body && len(lines) > 0 {
			return false
		}
		lines = append(lines, ls...)
		return true
	}
	if m.err != "" {
		add(p.th.Err, "refresh failed: "+m.err)
	}
	for _, n := range m.data.Notes {
		if !add(p.th.Normal, n) {
			break
		}
		notes++
	}
	more := ""
	if left := len(m.data.Notes) - notes; left > 0 {
		more = p.ellipsis() + " " + strconv.Itoa(left) + " more"
	}
	if len(lines) == 0 {
		add(p.th.Dim, "No notes: the last scan had nothing to report.")
	}
	title := "notes of the last scan (any key closes)"
	if Width(title)+6 > p.w-2 {
		title = "notes (any key closes)"
	}
	p.box(title, lines, more)
}
