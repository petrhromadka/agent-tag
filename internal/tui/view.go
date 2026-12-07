package tui

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

// Minimum screen size; a smaller one gets a message instead of a broken
// layout.
const (
	minW = 40
	minH = 6
)

// seg is a run of text in one style.
type seg struct {
	s  string
	st Style
}

// painter draws one frame.
type painter struct {
	m     *Model
	c     *Canvas
	th    *Theme
	w, h  int
	ascii bool
	now   time.Time
	// plain draws a table for a pipe: no sort marker.
	plain bool
}

// View draws the screen for the time now.
func (m *Model) View(now time.Time) *Canvas {
	m.now = now
	c := NewCanvas(m.w, m.h)
	p := &painter{m: m, c: c, th: m.th, w: m.w, h: m.h, ascii: m.ascii, now: now}
	if m.w < minW || m.h < minH {
		p.tooSmall()
		return c
	}
	p.draw()
	return c
}

// tooSmall draws the message of a terminal below the minimum size. It fits: the full
// sentence if the width allows it, else a shorter one, else the same words over as many
// lines as there are.
func (p *painter) tooSmall() {
	need := strconv.Itoa(minW) + "x" + strconv.Itoa(minH)
	have := strconv.Itoa(p.w) + "x" + strconv.Itoa(p.h)
	full := "terminal too small: " + have + ", " + need + " needed"
	for _, text := range []string{full, "terminal too small, need " + need} {
		if Width(text) <= p.w {
			p.put(0, 0, text, p.th.Warn)
			return
		}
	}
	lines := Wrap(full, p.w)
	if len(lines) > p.h {
		lines = []string{"need " + need}
	}
	for i, l := range lines {
		p.put(0, i, Truncate(l, p.w, p.ascii), p.th.Warn)
	}
}

func (p *painter) put(x, y int, s string, st Style) int { return p.c.Put(x, y, s, st) }

// segs draws runs of text one after the other and returns the end x.
func (p *painter) segs(x, y int, ss ...seg) int {
	for _, s := range ss {
		x = p.put(x, y, s.s, s.st)
	}
	return x
}

// right draws runs of text ending at the right margin.
func (p *painter) right(y int, ss ...seg) {
	n := 0
	for _, s := range ss {
		n += Width(s.s)
	}
	p.segs(max(0, p.w-1-n), y, ss...)
}

func (p *painter) sep() string {
	if p.ascii {
		return " | "
	}
	return " · "
}

func (p *painter) rule(y int, left string, rightText string) {
	line := "─"
	if p.ascii {
		line = "-"
	}
	p.c.Fill(0, y, p.w, 1, p.th.Rule)
	for x := range p.w {
		p.put(x, y, line, p.th.Rule)
	}
	if left != "" {
		p.put(1, y, " "+left+" ", p.th.Dim.bold())
	}
	if rightText != "" {
		p.put(max(1, p.w-2-Width(rightText)-1), y, " "+rightText+" ", p.th.Dim)
	}
}

func (p *painter) draw() {
	m := p.m
	p.header()
	p.summary()
	// The body: from row 2 to the status line.
	top, bottom := 2, p.h-2
	body := bottom - top
	detail := 0
	switch {
	case m.zoom:
		detail = body
	case body >= 15:
		detail = min(14, max(7, body/2))
	}
	listH := body - detail
	if m.zoom {
		listH = 0
	}
	switch p.m.list() {
	case listAgents:
		p.agentList(top, listH)
	case listLog:
		p.logList(top, listH)
	case listActivity:
		p.activityList(top, listH)
	case listPending:
		p.pendingList(top, listH)
	default:
		if m.gwUse {
			p.gatewayUseList(top, listH)
		} else {
			p.gatewayList(top, listH)
		}
	}
	if detail > 0 {
		p.detail(top+listH, detail)
	}
	p.status()
	p.helpBar()
	switch m.over {
	case overlayHelp:
		p.helpBox()
	case overlayNotes:
		p.notesBox()
	}
}

// onBar returns st drawn on the header band: the band's background shows through
// text that has no background of its own.
func (p *painter) onBar(st Style) Style {
	if p.th.Bar.BG != Default && st.BG == Default && !st.Reverse {
		st.BG = p.th.Bar.BG
	}
	return st
}

// tabLabel is one tab of the header band.
type tabLabel struct {
	text string
	on   bool
}

// tabNames are the names of the tabs, the ones the dashboard's navigation and pages use
// (Agents, Launch log - Gateway on the gateway view -, Activity timeline, Approvals), longest
// first: a narrow terminal gets the shorter forms, "Activity" and then "Log" as well.
func (p *painter) tabNames(set int) [4]string {
	logWord := "Launch log"
	if p.m.gwView {
		logWord = "Gateway"
	}
	switch set {
	case 0:
		return [4]string{"Agents", logWord, "Activity timeline", "Approvals"}
	case 1:
		return [4]string{"Agents", logWord, "Activity", "Approvals"}
	}
	if p.m.gwView {
		return [4]string{"Agents", "Gateway", "Activity", "Approvals"}
	}
	return [4]string{"Agents", "Log", "Activity", "Approvals"}
}

// tabNameSets is the number of forms tabNames has.
const tabNameSets = 3

// tabsAt returns the tabs of the header at a density: 0 names every tab and
// pads it, 1 names every tab and drops the padding of the inactive ones,
// 2 names the active tab only, 3 shows the digits. set picks the names (see tabNames).
// The Approvals tab always keeps its count, so that requests waiting for a person show
// from every tab.
func (p *painter) tabsAt(set, tier int) []tabLabel {
	m := p.m
	names := p.tabNames(set)
	active := []bool{m.tab == tabAgents, m.tab == tabLog, m.tab == tabActivity, m.tab == tabPending}
	count := ""
	if n := m.pendingCount(); n > 0 {
		count = strconv.Itoa(n)
	}
	out := make([]tabLabel, len(names))
	for i, name := range names {
		digit := strconv.Itoa(i + 1)
		var text string
		switch {
		case tier == 0:
			text = " " + digit + " " + name + " "
			if i == 3 && count != "" {
				text = " " + digit + " " + name + " " + count + " "
			}
		case tier == 1 && !active[i]:
			text = digit + " " + name
			if i == 3 && count != "" {
				text += " " + count
			}
		case tier == 1 || tier == 2 && active[i]:
			text = " " + digit + " " + name + " "
			if i == 3 && count != "" {
				text = " " + digit + " " + name + " " + count + " "
			}
		case active[i]:
			text = " " + digit + " "
			if i == 3 && count != "" {
				text = " " + digit + ":" + count + " "
			}
		default:
			text = digit
			if i == 3 && count != "" {
				text += ":" + count
			}
		}
		out[i] = tabLabel{text, active[i]}
	}
	return out
}

// tabsWidth is the width of the tabs with gap cells between two of them and one
// at the right edge.
func tabsWidth(tabs []tabLabel, gap int) int {
	n := 1 - gap
	for _, t := range tabs {
		n += Width(t.text) + gap
	}
	return n
}

// header draws the band on top: the title, the posture (one sentence on
// whether every agent is accounted for), the device and the tabs. When the
// width is short, the posture keeps its place and the rest gives way: the
// device name is cut or left out first, then the tabs lose their names, and
// the posture shrinks to its short form and to "x 4/7" last.
func (p *painter) header() {
	m := p.m
	p.c.Fill(0, 0, p.w, 1, p.th.Bar)
	const title = "agent-tag top"
	long, short, ultra, pst := p.posture()
	type plan struct {
		text      string
		set, tier int
	}
	// From the widest to the narrowest. Every tab keeps its name as long as it can, and the
	// sentence goes before a tab name does: first the sentence, then its short form, in front of
	// tabs with the long names (Launch log, Activity timeline), the short ones (Activity, Log) and
	// no padding; then the same with the name of the active tab only, and last the symbol and the
	// count (x 3/7) with digits only.
	named := [][2]int{{0, 0}, {1, 0}, {2, 0}, {2, 1}}
	var plans []plan
	if long == "" {
		for _, st := range append(named, [2]int{2, 2}) {
			plans = append(plans, plan{"", st[0], st[1]})
		}
		plans = append(plans, plan{"", 2, 3})
	} else {
		for _, text := range []string{long, short} {
			for _, st := range named {
				plans = append(plans, plan{text, st[0], st[1]})
			}
		}
		plans = append(plans, plan{long, 2, 2}, plan{short, 2, 2}, plan{ultra, 2, 2}, plan{ultra, 2, 3})
	}
	// The first plan that fits; the last one, the least, when none does.
	chosen := plans[len(plans)-1]
	for _, pl := range plans {
		tabs := p.tabsAt(pl.set, pl.tier)
		end := 1 + Width(title)
		if pl.text != "" {
			end += 2 + Width(pl.text)
		}
		if end+2 <= p.w-tabsWidth(tabs, p.tabGap(pl.tier)) {
			chosen = pl
			break
		}
	}
	tabs := p.tabsAt(chosen.set, chosen.tier)
	gap := p.tabGap(chosen.tier)
	tabX := max(0, p.w-tabsWidth(tabs, gap))
	x := p.segs(1, 0, seg{title, p.onBar(p.th.Title)})
	if x > tabX {
		// Not even the title fits beside the tabs: the tabs are cut, not the title.
		tabX = x
	}
	// The posture keeps its place; the device takes what is left of the room, cut to fit, or goes.
	postureW := Width(chosen.text)
	free := tabX - 2 - (x + 2 + postureW)
	if postureW == 0 {
		free = tabX - 2 - (x + 2)
	}
	if dev := Sanitize(m.data.Device); dev != "" {
		shift := 0
		if postureW > 0 {
			shift = 4 // the cells between the device, the separator and the posture
		}
		if w := min(Width("on "+dev), free-shift); w >= 6 {
			x = p.put(x+2, 0, Truncate("on "+dev, w, p.ascii), p.onBar(p.th.Dim))
			if postureW > 0 {
				x = p.put(x+2, 0, p.sepBar(), p.onBar(p.th.Dim)) - 2
			}
		}
	}
	if postureW > 0 {
		p.put(x+2, 0, chosen.text, p.onBar(pst))
	}
	x = tabX
	for _, t := range tabs {
		st := p.onBar(p.th.TabOff)
		if t.on {
			st = p.th.TabOn
		}
		x = p.put(x, 0, t.text, st) + gap
	}
}

// tabGap is the space between two tabs: the padded forms get one cell, the tight ones two.
func (p *painter) tabGap(tier int) int {
	if tier == 1 || tier == 2 {
		return 2
	}
	return 1
}

func (p *painter) sepBar() string {
	if p.ascii {
		return "| "
	}
	return "│ "
}

// posture is the header's verdict on the whole machine, worst first, in the
// style of the verdict it is about: the same sentence the dashboard leads with,
// a short form for a narrow terminal and the shortest, the verdict symbol and
// the count of agents accounted for ("× 4/7"), for the narrowest.
func (p *painter) posture() (long, short, ultra string, st Style) {
	m := p.m
	if !m.loaded || m.err != "" && len(m.data.Agents) == 0 {
		return "", "", "", p.th.Dim
	}
	n := counts(m.data.Agents)
	total := len(m.data.Agents)
	// An agent whose tag lapsed since the launch is no longer accounted for, whatever its class.
	accounted, lapses := 0, 0
	for i := range m.data.Agents {
		a := &m.data.Agents[i]
		gone := a.Lapse != "" || a.Enforce != nil
		if gone {
			lapses++
		}
		if !gone && a.Class.Accounted() {
			accounted++
		}
	}
	ratio := strconv.Itoa(accounted) + "/" + strconv.Itoa(total)
	tally := ratio + " accounted for"
	switch {
	case total == 0:
		return "no agents running", "no agents", "0", p.th.Dim
	case lapses > 0:
		sym := ClassInvalid.Symbol(p.ascii) + " "
		return sym + plural(lapses, "agent on a lapsed tag", "agents on lapsed tags") + p.sep() + tally, sym + tally, sym + ratio, p.th.Badge[ClassInvalid]
	case n[ClassInvalid] > 0:
		verb := " do not hold"
		if n[ClassInvalid] == 1 {
			verb = " does not hold"
		}
		sym := ClassInvalid.Symbol(p.ascii) + " "
		return sym + plural(n[ClassInvalid], "claim", "claims") + verb + p.sep() + tally, sym + tally, sym + ratio, p.th.Badge[ClassInvalid]
	case n[ClassUntagged] > 0:
		verb := " have no tag"
		if n[ClassUntagged] == 1 {
			verb = " has no tag"
		}
		sym := ClassUntagged.Symbol(p.ascii) + " "
		return sym + plural(n[ClassUntagged], "agent", "agents") + verb + p.sep() + tally, sym + tally, sym + ratio, p.th.Badge[ClassUntagged]
	}
	sym := ClassMine.Symbol(p.ascii) + " "
	return sym + "all " + strconv.Itoa(total) + " accounted for", sym + tally, sym + ratio, p.th.Badge[ClassMine]
}

// gauge draws the fleet as a bar of w cells, each class its share in its own
// color and its own fill, so it reads without color too.
func (p *painter) gauge(x, y, w int, n [numClasses]int) int {
	total := 0
	for _, v := range n {
		total += v
	}
	if total == 0 || w < 4 {
		return x
	}
	// Each class has its own fill in every theme, so the bar reads with the colors stripped.
	var fills [numClasses]string
	for c := range fills {
		fills[c] = classTokens[c].Fill
		if p.ascii {
			fills[c] = classTokens[c].ASCIIFill
		}
	}
	// Largest remainder: every class with an agent gets at least one cell.
	cells := [numClasses]int{}
	used := 0
	for c := Class(0); c < numClasses; c++ {
		if n[c] > 0 {
			cells[c] = max(1, n[c]*w/total)
			used += cells[c]
		}
	}
	for used > w {
		big := Class(0)
		for c := Class(1); c < numClasses; c++ {
			if cells[c] > cells[big] {
				big = c
			}
		}
		cells[big]--
		used--
	}
	for used < w {
		big := Class(0)
		for c := Class(1); c < numClasses; c++ {
			if n[c]*w-cells[c]*total > n[big]*w-cells[big]*total {
				big = c
			}
		}
		cells[big]++
		used++
	}
	// Worst first, as the list is sorted.
	for _, c := range []Class{ClassInvalid, ClassUntagged, ClassOther, ClassVerified, ClassMine} {
		x = p.put(x, y, strings.Repeat(fills[c], cells[c]), p.th.Class[c])
	}
	return x
}

// summary draws the line under the title: what the lists hold.
func (p *painter) summary() {
	m := p.m
	if !m.loaded {
		text := "scanning..."
		if !p.ascii {
			text = "scanning…"
		}
		if m.err != "" {
			p.put(1, 1, Truncate("scan failed: "+m.err, p.w-2, p.ascii), p.th.Err)
			return
		}
		p.put(1, 1, text, p.th.Dim)
		return
	}
	var info []string
	var leftEnd int // where the left side of the line ends
	switch p.m.list() {
	case listAgents:
		n := counts(m.data.Agents)
		// The counts with the names of the verdicts; on a narrow screen the symbols and the numbers.
		named := 1
		for c := Class(0); c < numClasses; c++ {
			if c != ClassVerified || n[c] > 0 {
				named += Width(c.Symbol(p.ascii)+" "+strconv.Itoa(n[c])+" "+c.Label()) + 3
			}
		}
		x := 1
		for c := Class(0); c < numClasses; c++ {
			if c == ClassVerified && n[c] == 0 {
				continue // the class of a key you trust and do not own is rare: it shows when there is one
			}
			text := c.Symbol(p.ascii) + " " + strconv.Itoa(n[c])
			if named <= p.w {
				text += " " + c.Label()
			}
			x = p.segs(x, 1, seg{text, p.th.Class[c]}) + 3
		}
		if k := lapsed(m.data.Agents); k > 0 {
			sym := "⚠"
			if p.ascii {
				sym = "!"
			}
			x = p.segs(x, 1, seg{sym + " " + strconv.Itoa(k) + " lapsed", p.th.Warn}) + 3
		}
		ls := &m.lists[listAgents]
		info = append(info, "sort "+sortNames[m.sortBy]+map[bool]string{true: " (reversed)"}[m.sortRev])
		if ls.filter >= 0 {
			info = append(info, "filter: "+Class(ls.filter).Label()) //nolint:gosec // filter is below numClasses, which fits a uint8
		}
		if ls.query != "" {
			info = append(info, "search: "+strconv.Quote(Sanitize(ls.query)))
		}
		// The fleet gauge, only in the room the sort, filter and search leave whole.
		if w := min(24, p.w-1-x-2-Width(strings.Join(info, p.sep()))-2); w >= 8 && len(m.data.Agents) > 0 {
			x = p.gauge(x, 1, w, n) + 2
		}
		leftEnd = x
	case listPending:
		var left string
		left, info = p.pendingSummary()
		style := p.th.Normal
		if m.pendingCount() > 0 {
			style = p.th.Warn
		}
		leftEnd = p.put(1, 1, left, style)
	case listLog:
		ls := &m.lists[listLog]
		shown := len(m.logRows())
		text := strconv.Itoa(len(m.events)) + " launch log records"
		if shown != len(m.events) {
			text = strconv.Itoa(shown) + " of " + strconv.Itoa(len(m.events)) + " launch log records"
		}
		leftEnd = p.put(1, 1, text, p.th.Normal)
		if g := logGroups[ls.filter]; g != "all" {
			info = append(info, "filter: "+g)
		}
		if ls.query != "" {
			info = append(info, "search: "+strconv.Quote(Sanitize(ls.query)))
		}
		if m.opt.Gateway {
			info = append(info, "g gateway view")
		}
		if m.data.LogPath != "" {
			info = append(info, Sanitize(m.data.LogPath))
		}
	case listActivity:
		leftEnd, info = p.activitySummary()
	default:
		gw := m.gw
		if gw == nil {
			p.put(1, 1, "reading the gateway log...", p.th.Dim)
			return
		}
		if m.gwUse {
			text := plural(len(gw.Quotas), "quota use", "quota uses") + ", " + plural(len(gw.Denials), "refusal reason", "refusal reasons")
			if gw.TokensIn+gw.TokensOut > 0 {
				text += ", " + compact(gw.TokensIn) + " tokens in, " + compact(gw.TokensOut) + " out"
				if gw.Unknown > 0 {
					text += " (" + strconv.Itoa(gw.Unknown) + " unread)"
				}
			}
			leftEnd = p.put(1, 1, text, p.th.Normal)
			info = append(info, "u launches")
		} else {
			leftEnd = p.put(1, 1, plural(len(gw.Launches), "launch", "launches")+", "+plural(len(gw.Findings), "finding", "findings")+", "+plural(gw.Untagged, "request", "requests")+" without a launch id", p.th.Normal)
			if len(gw.Quotas)+len(gw.Denials) > 0 {
				info = append(info, "u quota use")
			}
		}
		if q := m.lists[listGateway].query; q != "" {
			info = append(info, "search: "+strconv.Quote(Sanitize(q)))
		}
		info = append(info, "g launch log")
	}
	if len(info) > 0 {
		// What is left of the line after the counts.
		if room := p.w - 1 - leftEnd - 2; room >= 8 {
			p.right(1, seg{Truncate(strings.Join(info, p.sep()), room, p.ascii), p.th.Dim})
		}
	}
}

// colSpec describes a column of a table.
type colSpec struct {
	title string
	min   int // narrowest useful width
	fixed int // width when not flexible (> 0)
	flex  bool
	right bool
	floor int // narrowest it can be squeezed to when even the minimums do not fit (0: min)
	need  int // widest content, for flexible columns
	w     int // the width chosen
}

// layout assigns widths: fixed columns first, the rest shared among the
// flexible ones (each takes what its content needs, up to an equal share of
// the space left). Columns listed in dropOrder disappear, in that order,
// while the rest does not fit. It returns the columns kept.
func layout(cols []colSpec, avail int, dropOrder []int) []colSpec {
	// A column whose content is narrower than its minimum needs only the content.
	cols = append([]colSpec(nil), cols...)
	for i := range cols {
		if cols[i].flex && cols[i].need > 0 && cols[i].need < cols[i].min {
			cols[i].min = cols[i].need
		}
	}
	keep := make([]bool, len(cols))
	for i := range keep {
		keep[i] = true
	}
	const gap = 2
	need := func() int {
		n := 0
		for i, c := range cols {
			if !keep[i] {
				continue
			}
			if c.flex {
				n += c.min
			} else {
				n += c.fixed
			}
			n += gap
		}
		return n - gap
	}
	for _, d := range dropOrder {
		if need() <= avail {
			break
		}
		keep[d] = false
	}
	// With every droppable column gone and still no room, the flexible columns give up
	// what they can, the last of them first (the first holds the name that tells rows apart).
	for i := len(cols) - 1; i >= 0 && need() > avail; i-- {
		if cols[i].flex && keep[i] && cols[i].floor > 0 && cols[i].floor < cols[i].min {
			cols[i].min = max(cols[i].floor, cols[i].min-(need()-avail))
		}
	}
	var out []colSpec
	space := avail
	for i, c := range cols {
		if !keep[i] {
			continue
		}
		out = append(out, c)
		space -= gap
		if !c.flex {
			space -= c.fixed
		}
	}
	space += gap
	var flexIdx []int
	for i := range out {
		if out[i].flex {
			flexIdx = append(flexIdx, i)
		} else {
			out[i].w = out[i].fixed
		}
	}
	// Water-filling: columns that need less than an equal share keep what
	// they need and leave the rest to the others.
	left := space
	pending := flexIdx
	for len(pending) > 0 {
		share := left / len(pending)
		var next []int
		settled := false
		for _, i := range pending {
			if out[i].need <= share || share < out[i].min {
				w := min(out[i].need, share)
				if share < out[i].min {
					w = out[i].min
				}
				out[i].w = max(w, 1)
				left -= out[i].w
				settled = true
			} else {
				next = append(next, i)
			}
		}
		if !settled {
			for _, i := range next {
				out[i].w = max(share, 1)
			}
			break
		}
		pending = next
	}
	return out
}

// tableHeader draws the column titles, with the sort column marked.
func (p *painter) tableHeader(y int, cols []colSpec, sorted string) {
	p.c.Fill(0, y, p.w, 1, p.th.Head)
	x := 2
	for _, c := range cols {
		t := c.title
		if sorted != "" && strings.EqualFold(strings.Fields(t)[0], sorted) {
			t += map[bool]string{true: "▾", false: "v"}[!p.ascii]
		}
		p.put(x, y, Pad(t, c.w, c.right, p.ascii), p.th.Head)
		x += c.w + 2
	}
}

// scrollTo moves the first visible row so that the selection is in view.
func (ls *listState) scrollTo(rows int) {
	if rows <= 0 {
		return
	}
	if ls.cur < ls.top {
		ls.top = ls.cur
	}
	if ls.cur >= ls.top+rows {
		ls.top = ls.cur - rows + 1
	}
	if ls.top < 0 {
		ls.top = 0
	}
}

// selected draws the selection marker and the highlight of the selected row.
// A theme that highlights by reverse video would turn every colored cell of the
// row into a block of its color (the verdict, the owner and the reason of an
// invalid claim, in red, over a grey bar). So the row is one bar, and only
// the first colored run, the verdict, keeps its color, as the badge of the row.
func (p *painter) selected(y int) {
	mark := "▶"
	if p.ascii {
		mark = ">"
	}
	p.put(0, y, mark, p.th.Normal.bold())
	sel := p.th.Sel
	const (
		before = iota // no colored cell yet
		inside        // in the first colored run
		after         // past it
	)
	state := before
	p.c.Restyle(0, y, p.w, func(s Style) Style {
		if sel.Reverse {
			switch colored := s.FG != Default; {
			case colored && state != after:
				state = inside
			case colored:
				s.FG = Default
			case state == inside:
				state = after
			}
			s.Reverse = true
		}
		if sel.BG != Default && sel.BG != 0 {
			s.BG = sel.BG
		}
		if sel.Bold {
			s.Bold = true
		}
		return s
	})
}

// listArea clamps the list to the rows it has and returns how many rows
// there are for it below the header.
func (p *painter) listRows(listH int) int {
	rows := listH - 1 // the column header
	if rows < 0 {
		rows = 0
	}
	p.m.vh = rows
	return rows
}

func (p *painter) empty(y, h int, lines ...string) {
	for i, l := range lines {
		if i >= h {
			return
		}
		st := p.th.Dim
		if i == 0 {
			st = p.th.Normal
		}
		p.put(2, y+i, Truncate(l, p.w-3, p.ascii), st)
	}
}

// What the narrow columns of the agents table keep before another column goes: the name of an agent
// is what tells two rows apart (a name of up to 14 cells shows whole), the owner is next.
const (
	agentMin = 14
	ownerMin = 10
)

// agentList draws the agents table. The columns go in a fixed order when the screen
// is narrow: the tag (it is in the detail), then the purpose, then the owner.
func (p *painter) agentList(y0, listH int) {
	m := p.m
	rows := m.agents()
	ls := &m.lists[listAgents]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "VERDICT", fixed: 10},
		{title: "AGENT", flex: true, min: agentMin, floor: 8},
		{title: "OWNER", flex: true, min: ownerMin, floor: 8},
		{title: "PURPOSE / REASON", flex: true, min: 8},
		{title: "TAG", fixed: 14},
		{title: "PID", fixed: 7, right: true},
		{title: "UPTIME", fixed: 7, right: true},
	}
	drop := []int{4, 3, 2}
	withListens := anyListens(m.data.Agents)
	if withListens {
		// The LISTENS column is there only when some agent listens on a socket.
		// It is the last to go: an exposed listener is what the column is for.
		cols = append(cols[:4:4], append([]colSpec{{title: "LISTENS", flex: true, min: 10}}, cols[4:]...)...)
		drop = []int{5, 3, 2}
	}
	for _, a := range m.data.Agents {
		cols[1].need = max(cols[1].need, Width(Sanitize(a.Label())))
		cols[2].need = max(cols[2].need, Width(Sanitize(a.Owner)))
		cols[3].need = max(cols[3].need, Width(p.purpose(&a)))
		if withListens {
			cols[4].need = max(cols[4].need, Width(p.listens(&a)))
		}
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, drop)
	if len(cols) > 0 {
		for i := range cols {
			if cols[i].title == "PURPOSE / REASON" && cols[i].w < 18 {
				cols[i].title = "PURPOSE"
			}
		}
	}
	sorted := sortNames[m.sortBy]
	if p.plain {
		sorted = ""
	}
	p.tableHeader(y0, cols, sorted)
	if !m.loaded {
		return
	}
	if len(rows) == 0 {
		switch {
		case len(m.data.Agents) > 0:
			p.empty(y0+2, n-1, "No agent matches the filter or search.", "Press Esc to clear it.")
		default:
			p.empty(y0+2, n-1, "No agents are running.",
				"Agents started with 'agent-tag run' and the products of the catalog (Claude Code, Codex CLI, ...) show up here.",
				"r scans again now.")
		}
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		a := rows[ls.top+i]
		y := y0 + 1 + i
		x := 2
		for _, c := range cols {
			p.agentCell(x, y, c, a)
			x += c.w + 2
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

// anyListens reports whether some agent listens on a socket.
func anyListens(agents []Agent) bool {
	for i := range agents {
		if len(agents[i].Listens) > 0 {
			return true
		}
	}
	return false
}

// listens is the LISTENS cell: the sockets of the agent, the exposed ones
// first ("0.0.0.0:11434 !" for one that other machines can reach), and how
// many more there are.
func (p *painter) listens(a *Agent) string {
	if len(a.Listens) == 0 {
		return ""
	}
	ls := append([]Listen(nil), a.Listens...)
	sort.SliceStable(ls, func(i, j int) bool { return ls[i].Exposed && !ls[j].Exposed })
	l := ls[0]
	text := Sanitize(l.Addr) + ":" + strconv.Itoa(l.Port)
	if strings.Contains(l.Addr, ":") {
		text = "[" + Sanitize(l.Addr) + "]:" + strconv.Itoa(l.Port)
	}
	if l.Exposed {
		text += " !"
	}
	if len(ls) > 1 {
		text += " +" + strconv.Itoa(len(ls)-1)
	}
	return text
}

// purpose is the PURPOSE / REASON cell: the tag's purpose, or why a claim
// fails.
func (p *painter) purpose(a *Agent) string {
	switch {
	case a.enforceWord() != "":
		return Sanitize(a.enforceWord())
	case a.Class == ClassInvalid && a.Reason != "":
		return Sanitize(ui.ReasonTitle(a.Reason))
	case a.Purpose != "":
		return Sanitize(a.Purpose)
	}
	return ""
}

// lapsed counts the agents whose tag no longer holds while they run.
func lapsed(agents []Agent) int {
	n := 0
	for i := range agents {
		if agents[i].Lapse != "" || agents[i].Enforce != nil {
			n++
		}
	}
	return n
}

// failed reports whether the enforcer could not do what it was set to: it
// was not permitted to end the agent, or processes survived.
func (e *Enforced) failed() bool { return e.Outcome == "denied" || e.Outcome == "failed" }

func (e *Event) failed() bool { return e.Outcome == "denied" || e.Outcome == "failed" }

func (p *painter) dash() string {
	if p.ascii {
		return "-"
	}
	return "–"
}

func (p *painter) agentCell(x, y int, c colSpec, a *Agent) {
	text, st := "", p.th.Normal
	switch c.title {
	case "VERDICT":
		text, st = a.Class.Symbol(p.ascii)+" "+a.Class.Label(), p.th.Badge[a.Class]
	case "AGENT":
		text = Sanitize(a.Label())
	case "OWNER":
		text, st = Sanitize(a.Owner), p.th.Class[a.Class]
		if a.Class.Accounted() {
			st = p.th.Normal
		}
	case "PURPOSE", "PURPOSE / REASON":
		text = p.purpose(a)
		if a.Class == ClassInvalid {
			st = p.th.Class[ClassInvalid]
		}
		if a.enforceWord() != "" {
			st = p.th.Warn
			if a.Enforce != nil && a.Enforce.failed() {
				st = p.th.Err
			}
		}
	case "LISTENS":
		text, st = p.listens(a), p.th.Dim
		if strings.HasSuffix(strings.TrimRight(text, " +0123456789"), "!") {
			st = p.th.Warn
		}
	case "TAG":
		text, st = ShortID(Sanitize(a.TagID), p.ascii), p.th.Dim
	case "PID":
		text = strconv.Itoa(a.PID)
	case "UPTIME":
		text = "?"
		if !a.Start.IsZero() {
			text = Uptime(p.now.Sub(a.Start))
		}
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, c.w, c.right, p.ascii), st)
}

// eventTime formats a record's time: the clock for today, the date and
// minute for older records.
func (p *painter) eventTime(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	t = t.In(p.now.Location())
	if t.Year() == p.now.Year() && t.YearDay() == p.now.YearDay() {
		return t.Format("15:04:05")
	}
	return t.Format("01-02 15:04")
}

func eventDetail(e *Event, ascii bool) string {
	var parts []string
	switch e.Kind {
	case "stop":
		if e.HasExit {
			parts = append(parts, "exit "+strconv.Itoa(e.Exit))
		}
	case "refused":
		parts = append(parts, ui.ReasonTitle(e.Reason))
		if e.Detail != "" {
			parts = append(parts, e.Detail)
		}
	case "config":
		parts = append(parts, ui.ReasonTitle(e.Reason), e.Detail)
	case "enforced":
		parts = append(parts, enforceReason(e.Reason), e.Outcome+" ("+e.Action+")")
		if e.TagID != "" {
			parts = append(parts, "tag "+ShortID(e.TagID, ascii))
		}
	case "agent-start", "agent-change", "agent-stop":
		if e.Reason != "" {
			parts = append(parts, ui.ReasonTitle(e.Reason))
		}
		if e.TagID != "" {
			parts = append(parts, "tag "+ShortID(e.TagID, ascii))
		} else if e.Detail != "" {
			parts = append(parts, e.Detail)
		}
	default:
		if e.TagID != "" {
			parts = append(parts, "tag "+ShortID(e.TagID, ascii))
		}
		if e.Launch != "" && e.Launch != "run" {
			parts = append(parts, e.Launch)
		}
	}
	return Sanitize(strings.Join(parts, ": "))
}

func (p *painter) logList(y0, listH int) {
	m := p.m
	rows := m.logRows()
	ls := &m.lists[listLog]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "TIME", fixed: 11},
		{title: "EVENT", fixed: 12},
		{title: "VERDICT", fixed: 10},
		{title: "AGENT", flex: true, min: 8},
		{title: "OWNER", flex: true, min: 8},
		{title: "PID", fixed: 7, right: true},
		{title: "DETAIL", flex: true, min: 10},
	}
	for i := range rows {
		e := rows[i]
		cols[3].need = max(cols[3].need, Width(Sanitize(e.Name)))
		cols[4].need = max(cols[4].need, Width(Sanitize(e.Owner)))
		cols[6].need = max(cols[6].need, Width(eventDetail(e, p.ascii)))
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, []int{4, 2, 5})
	p.tableHeader(y0, cols, "")
	if !m.loaded {
		return
	}
	if len(rows) == 0 {
		if len(m.events) > 0 {
			p.empty(y0+2, n-1, "No record matches the filter or search.", "Press Esc to clear it.")
		} else {
			p.empty(y0+2, n-1, "The launch log has no records yet.",
				"agent-tag run, wrap and attach append a record when they start an agent, and watch when an agent appears or changes.")
		}
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		e := rows[ls.top+i]
		y := y0 + 1 + i
		x := 2
		for _, c := range cols {
			p.eventCell(x, y, c, e)
			x += c.w + 2
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

func (p *painter) eventCell(x, y int, c colSpec, e *Event) {
	text, st := "", p.th.Normal
	switch c.title {
	case "TIME":
		text, st = p.eventTime(e.Time), p.th.Dim
	case "EVENT":
		text = e.Kind
		switch e.Kind {
		case "refused":
			st = p.th.Class[ClassInvalid]
		case "stop", "agent-stop":
			st = p.th.Dim
		case "enforced", "config":
			st = p.th.Warn
		}
	case "VERDICT":
		switch {
		case e.Kind == "enforced":
			text, st = e.Outcome, p.th.Warn
			if e.failed() {
				st = p.th.Badge[ClassInvalid]
			}
		case e.Kind == "refused":
			text, st = ClassInvalid.Symbol(p.ascii)+" refused", p.th.Badge[ClassInvalid]
		case e.Verdict != "":
			text, st = e.Class.Symbol(p.ascii)+" "+e.Class.Label(), p.th.Badge[e.Class]
		}
	case "AGENT":
		text = Sanitize(e.Name)
	case "OWNER":
		text = Sanitize(e.Owner)
	case "PID":
		if e.PID > 0 {
			text = strconv.Itoa(e.PID)
		}
	case "DETAIL":
		text = eventDetail(e, p.ascii)
		if e.Kind == "refused" {
			st = p.th.Class[ClassInvalid]
		}
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, c.w, c.right, p.ascii), st)
}

func (p *painter) gatewayList(y0, listH int) {
	m := p.m
	rows := m.gwRows()
	ls := &m.lists[listGateway]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "VERDICT", fixed: 10},
		{title: "AGENT", flex: true, min: 8},
		{title: "OWNER", flex: true, min: 8},
		{title: "REQ", fixed: 6, right: true},
		{title: "FWD", fixed: 6, right: true},
		{title: "REJ", fixed: 6, right: true},
		{title: "LAST", fixed: 11},
		{title: "LAUNCH", fixed: 10},
	}
	for _, r := range rows {
		if l := r.launch; l != nil {
			cols[1].need = max(cols[1].need, Width(Sanitize(l.Agent)))
			cols[2].need = max(cols[2].need, Width(Sanitize(l.Owner)))
		}
		if f := r.finding; f != nil {
			cols[1].need = max(cols[1].need, Width(Sanitize(f.Finding)))
			cols[2].need = max(cols[2].need, Width(shortLaunch(f.LaunchID)))
		}
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, []int{7, 2, 5, 4})
	p.tableHeader(y0, cols, "")
	if m.gw == nil {
		return
	}
	if len(rows) == 0 {
		if m.gw.Skipped > 0 {
			// Lines that were left out are not an empty log: say how many and why, and where the notes are.
			why := ""
			if m.gw.SkippedWhy != "" {
				why = ": " + m.gw.SkippedWhy
			}
			p.empty(y0+2, n-1, plural(m.gw.Skipped, "line", "lines")+" skipped"+why+".",
				"Lines that are not valid records are skipped. Press n to read why.")
			return
		}
		p.empty(y0+2, n-1, "The gateway log has no records for launches.",
			"Point agents at 'agent-tag gateway' (run --proxy) and its log fills this view.")
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		r := rows[ls.top+i]
		y := y0 + 1 + i
		if r.finding != nil {
			f := r.finding
			x := p.segs(2, y, seg{Pad("! finding", 10, false, p.ascii), p.th.Warn.bold()})
			// The kind sits under AGENT, the launch under OWNER, the detail where the counts are.
			pos := map[string][2]int{}
			cx := 2
			for _, c := range cols {
				pos[c.title] = [2]int{cx, c.w}
				cx += c.w + 2
			}
			a, o := pos["AGENT"], pos["OWNER"]
			if a[1] > 0 && o[1] > 0 {
				p.put(a[0], y, Truncate(Sanitize(f.Finding), a[1], p.ascii), p.th.Warn)
				p.put(o[0], y, Truncate(shortLaunch(f.LaunchID), o[1], p.ascii), p.th.Dim)
				dx := o[0] + o[1] + 2
				p.put(dx, y, Truncate(Sanitize(f.Detail), max(0, p.w-dx-1), p.ascii), p.th.Normal)
			} else {
				x = p.segs(x+2, y, seg{Sanitize(f.Finding), p.th.Warn}, seg{"  " + shortLaunch(f.LaunchID), p.th.Dim})
				p.put(x+2, y, Truncate(Sanitize(f.Detail), max(0, p.w-x-3), p.ascii), p.th.Normal)
			}
		} else {
			x := 2
			for _, c := range cols {
				p.gwCell(x, y, c, r.launch)
				x += c.w + 2
			}
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

func shortLaunch(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func (p *painter) gwCell(x, y int, c colSpec, l *GWLaunch) {
	text, st := "", p.th.Normal
	switch c.title {
	case "VERDICT":
		if l.HasClass {
			text, st = l.Class.Symbol(p.ascii)+" "+l.Class.Label(), p.th.Badge[l.Class]
		} else {
			text, st = "unknown", p.th.Warn
		}
	case "AGENT":
		text = Sanitize(l.Agent)
	case "OWNER":
		text = Sanitize(l.Owner)
	case "REQ":
		text = strconv.Itoa(l.Requests)
	case "FWD":
		text = strconv.Itoa(l.Forwarded)
	case "REJ":
		text = strconv.Itoa(l.Rejected)
		if l.Rejected > 0 {
			st = p.th.Class[ClassInvalid]
		}
	case "LAST":
		text, st = p.eventTime(l.Last), p.th.Dim
	case "LAUNCH":
		text, st = shortLaunch(Sanitize(l.LaunchID)), p.th.Dim
		if len(l.Findings) > 0 {
			text, st = "! "+text, p.th.Warn
		}
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, c.w, c.right, p.ascii), st)
}

// plural returns "1 launch" or "2 launches".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
