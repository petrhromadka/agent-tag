package tui

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// Action is what the run loop must do after a key.
type Action int

// Actions.
const (
	ActNone    Action = iota
	ActQuit           // leave
	ActRefresh        // scan now
	ActRedraw         // clear and redraw the whole screen
)

// Options configure the model.
type Options struct {
	// Interval is the time between refreshes.
	Interval time.Duration
	Theme    *Theme
	// ASCII draws with plain ASCII instead of Unicode symbols and lines.
	ASCII bool
	// Gateway says that gateway logs were given: the Log tab then also has
	// the gateway view.
	Gateway bool
	// LogPath is shown on the Log tab.
	LogPath string
}

// Tabs.
const (
	tabAgents = iota
	tabLog
	tabActivity
	tabPending
	numTabs
)

// Lists that keep their own selection.
const (
	listAgents = iota
	listLog
	listGateway
	listActivity
	listPending
	numLists
)

type sortKey int

const (
	sortVerdict sortKey = iota
	sortAgent
	sortOwner
	sortPID
	sortUptime
	numSorts
)

var sortNames = [numSorts]string{"verdict", "agent", "owner", "pid", "uptime"}

// logGroups are the filters of the Log tab.
var logGroups = []string{"all", "launch", "watch", "refused"}

// intervals are the refresh intervals + and - step through.
var intervals = []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute}

// maxEvents is how many launch log records the Log tab keeps.
const maxEvents = 2000

type overlay int

const (
	overlayNone overlay = iota
	overlayHelp
	overlayNotes
)

// listState is the selection, scroll position and filters of one list.
type listState struct {
	sel    string // key of the selected row
	cur    int    // its index in the visible rows
	top    int    // the first row on screen
	query  string
	filter int // agents: -1 all or a Class; log: index in logGroups
}

// Model is everything the screen shows and the keys change.
type Model struct {
	opt   Options
	th    *Theme
	ascii bool

	w, h int
	now  time.Time

	data     Data
	loaded   bool
	err      string // the last refresh's error, "" when it worked
	fetching bool
	fetched  time.Time
	events   []Event // oldest first
	seq      int
	gw       *Gateway
	// acts are the tool calls of the Activity tab, oldest first; calls finds
	// the one a record belongs to.
	acts   []*call
	calls  map[string]*call
	actSeq int

	tab     int
	gwView  bool
	gwUse   bool // the gateway view shows quota use and refusals, not launches
	lists   [numLists]listState
	sortBy  sortKey
	sortRev bool

	searching bool
	zoom      bool
	dscroll   int // scroll of the zoomed detail
	over      overlay
	paused    bool
	notice    string // a one-line message from the last key, such as the theme name

	// vh is the number of list rows on screen at the last draw, which PgUp
	// and PgDn page by.
	vh int
}

// NewModel returns a model for a terminal of w by h cells.
func NewModel(opt Options, w, h int) *Model {
	if opt.Interval <= 0 {
		opt.Interval = 3 * time.Second
	}
	if opt.Theme == nil {
		opt.Theme = ThemeByName("ansi")
	}
	m := &Model{opt: opt, th: opt.Theme, ascii: opt.ASCII, w: w, h: h}
	m.lists[listAgents].filter = -1
	return m
}

// Interval is the current time between refreshes.
func (m *Model) Interval() time.Duration { return m.opt.Interval }

// Paused reports whether automatic refreshes are off.
func (m *Model) Paused() bool { return m.paused }

// Theme returns the theme in use.
func (m *Model) Theme() *Theme { return m.th }

// Resize sets the screen size.
func (m *Model) Resize(w, h int) { m.w, m.h = w, h }

// FetchStarted marks a refresh as running, which the status line shows.
func (m *Model) FetchStarted() { m.fetching = true }

// Apply takes the result of a refresh: the new data, or the error that kept
// it from running (the old data stays on screen, marked as stale).
func (m *Model) Apply(d Data, err error, at time.Time) {
	m.fetching = false
	if err != nil {
		m.err = Sanitize(err.Error())
		return
	}
	m.err = ""
	m.loaded = true
	m.fetched = at
	m.data = d
	for _, e := range d.NewEvents {
		m.seq++
		e.seq = m.seq
		m.events = append(m.events, e)
	}
	if n := len(m.events) - maxEvents; n > 0 {
		m.events = append([]Event(nil), m.events[n:]...)
	}
	if d.Gateway != nil {
		m.gw = d.Gateway
	}
	m.addActivity(d.NewActivity)
	m.reselectAll()
}

func (m *Model) reselectAll() {
	for i := range m.lists {
		m.reselect(i)
	}
}

// list returns the index of the list on screen.
func (m *Model) list() int {
	switch {
	case m.tab == tabAgents:
		return listAgents
	case m.tab == tabActivity:
		return listActivity
	case m.tab == tabPending:
		return listPending
	case m.gwView:
		return listGateway
	}
	return listLog
}

// agents returns the agents to show: filtered, searched and sorted.
func (m *Model) agents() []*Agent {
	ls := &m.lists[listAgents]
	var out []*Agent
	for i := range m.data.Agents {
		a := &m.data.Agents[i]
		if ls.filter >= 0 && int(a.Class) != ls.filter {
			continue
		}
		if !a.matches(ls.query) {
			continue
		}
		out = append(out, a)
	}
	less := func(a, b *Agent) bool {
		switch m.sortBy {
		case sortAgent:
			if x, y := strings.ToLower(a.Label()), strings.ToLower(b.Label()); x != y {
				return x < y
			}
		case sortOwner:
			if x, y := strings.ToLower(a.Owner), strings.ToLower(b.Owner); x != y {
				return x < y
			}
		case sortPID:
		case sortUptime:
			// Newest first.
			if !a.Start.Equal(b.Start) {
				return a.Start.After(b.Start)
			}
		default:
			if x, y := a.severity(), b.severity(); x != y {
				return x < y
			}
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		return a.Device < b.Device
	}
	sort.SliceStable(out, func(i, j int) bool {
		if m.sortRev {
			return less(out[j], out[i])
		}
		return less(out[i], out[j])
	})
	return out
}

// logRows returns the launch log records to show, newest first.
func (m *Model) logRows() []*Event {
	ls := &m.lists[listLog]
	var out []*Event
	for i := len(m.events) - 1; i >= 0; i-- {
		e := &m.events[i]
		if g := logGroups[ls.filter]; g != "all" && e.group() != g {
			continue
		}
		if !e.matches(ls.query) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// pendingRows returns the requests to show: those that wait for a person
// first, then the approved ones, each newest first.
func (m *Model) pendingRows() []*Approval {
	ls := &m.lists[listPending]
	var out []*Approval
	for i := range m.data.Approvals {
		a := &m.data.Approvals[i]
		if g := pendingGroups[ls.filter]; g != "all" && a.State != g {
			continue
		}
		if !a.matches(ls.query) {
			continue
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if pi, pj := out[i].State == "pending", out[j].State == "pending"; pi != pj {
			return pi
		}
		return out[i].Last.After(out[j].Last)
	})
	return out
}

// pendingCount is the number of requests that wait for a person.
func (m *Model) pendingCount() int {
	n := 0
	for i := range m.data.Approvals {
		if m.data.Approvals[i].State == "pending" {
			n++
		}
	}
	return n
}

// gwRow is a row of the gateway view: a launch, or a finding; in the use
// view a quota of a tag, or a reason for refusals.
type gwRow struct {
	launch  *GWLaunch
	finding *GWFinding
	quota   *GWQuota
	denial  *GWDenial
	key     string
}

// gwRows returns the findings, which need a look, then the launches by last
// request.
func (m *Model) gwRows() []gwRow {
	if m.gw == nil {
		return nil
	}
	ls := &m.lists[listGateway]
	if m.gwUse {
		return m.gwUseRows(ls.query)
	}
	var out []gwRow
	for i := range m.gw.Findings {
		f := &m.gw.Findings[i]
		if !containsAll(strings.ToLower(f.Finding+"\x00"+f.LaunchID+"\x00"+f.Detail+"\x00"+f.Device), ls.query) {
			continue
		}
		out = append(out, gwRow{finding: f, key: "F" + strconv.Itoa(i) + f.LaunchID})
	}
	var ls2 []gwRow
	for i := range m.gw.Launches {
		l := &m.gw.Launches[i]
		if !containsAll(strings.ToLower(l.LaunchID+"\x00"+l.Agent+"\x00"+l.Owner+"\x00"+l.TagID+"\x00"+l.Verdict+"\x00"+l.Reason+"\x00"+l.Device), ls.query) {
			continue
		}
		ls2 = append(ls2, gwRow{launch: l, key: "L" + l.LaunchID})
	}
	sort.SliceStable(ls2, func(i, j int) bool { return ls2[i].launch.Last.After(ls2[j].launch.Last) })
	return append(out, ls2...)
}

// gwUseRows returns the rows of the use view: the quotas, those that were
// used up first (the log is already in that order), then the refusals by
// reason and rule.
func (m *Model) gwUseRows(query string) []gwRow {
	var out []gwRow
	for i := range m.gw.Quotas {
		q := &m.gw.Quotas[i]
		if !containsAll(strings.ToLower(q.Rule+"\x00"+q.TagID+"\x00"+q.Owner+"\x00"+q.Agent), query) {
			continue
		}
		out = append(out, gwRow{quota: q, key: "Q" + q.Rule + "\x00" + q.TagID})
	}
	for i := range m.gw.Denials {
		d := &m.gw.Denials[i]
		if !containsAll(strings.ToLower(d.Reason+"\x00"+d.Rule), query) {
			continue
		}
		out = append(out, gwRow{denial: d, key: "D" + d.Reason + "\x00" + d.Rule})
	}
	return out
}

// keys returns the keys of the rows of list i, in screen order.
func (m *Model) keys(i int) []string {
	switch i {
	case listAgents:
		rows := m.agents()
		out := make([]string, len(rows))
		for j, a := range rows {
			k := a.key()
			out[j] = k.device + "/" + strconv.Itoa(k.pid) + "/" + strconv.FormatInt(k.start, 10)
		}
		return out
	case listLog:
		rows := m.logRows()
		out := make([]string, len(rows))
		for j, e := range rows {
			out[j] = strconv.Itoa(e.seq)
		}
		return out
	case listActivity:
		rows := m.actRows()
		out := make([]string, len(rows))
		for j, c := range rows {
			out[j] = strconv.Itoa(c.seq)
		}
		return out
	case listPending:
		rows := m.pendingRows()
		out := make([]string, len(rows))
		for j, a := range rows {
			out[j] = a.Request
		}
		return out
	}
	rows := m.gwRows()
	out := make([]string, len(rows))
	for j, r := range rows {
		out[j] = r.key
	}
	return out
}

// reselect keeps the selection on the same row after the rows changed (new
// data, another sort or filter): by identity if the row is still there,
// otherwise at the same position.
func (m *Model) reselect(i int) {
	ls := &m.lists[i]
	keys := m.keys(i)
	for j, k := range keys {
		if k == ls.sel {
			ls.cur = j
			return
		}
	}
	if ls.cur >= len(keys) {
		ls.cur = len(keys) - 1
	}
	if ls.cur < 0 {
		ls.cur = 0
	}
	ls.sel = ""
	if ls.cur < len(keys) {
		ls.sel = keys[ls.cur]
	}
}

// move changes the selection by delta rows, or to an end of the list.
func (m *Model) move(delta int, abs bool) {
	i := m.list()
	ls := &m.lists[i]
	keys := m.keys(i)
	if len(keys) == 0 {
		return
	}
	n := ls.cur + delta
	if abs {
		n = delta
		if delta < 0 {
			n = len(keys) - 1
		}
	}
	n = max(0, min(n, len(keys)-1))
	ls.cur, ls.sel = n, keys[n]
	m.dscroll = 0
}

// Key handles one key press.
func (m *Model) Key(k Key) Action {
	m.notice = ""
	if k.Code == KeyCtrlC {
		return ActQuit
	}
	if m.over != overlayNone {
		// Any key closes the box; q and Ctrl-C still leave.
		if k.Code == KeyRune && k.Rune == 'q' {
			return ActQuit
		}
		m.over = overlayNone
		return ActNone
	}
	if m.searching {
		return m.searchKey(k)
	}
	ls := &m.lists[m.list()]
	switch k.Code {
	case KeyUp:
		m.step(-1)
	case KeyDown:
		m.step(1)
	case KeyPgUp:
		m.step(-max(1, m.vh-1))
	case KeyPgDn:
		m.step(max(1, m.vh-1))
	case KeyHome:
		m.moveOrScroll(0, true)
	case KeyEnd:
		m.moveOrScroll(-1, true)
	case KeyTab, KeyRight:
		m.setTab((m.tab + 1) % numTabs)
	case KeyBackTab, KeyLeft:
		m.setTab((m.tab + numTabs - 1) % numTabs)
	case KeyEnter:
		m.zoom, m.dscroll = !m.zoom, 0
	case KeyEsc:
		switch {
		case m.zoom:
			m.zoom = false
		case ls.query != "" || m.hasFilter():
			ls.query = ""
			m.clearFilter()
			m.reselect(m.list())
		}
	case KeyCtrlL:
		return ActRedraw
	case KeyRune:
		return m.runeKey(k.Rune)
	}
	return ActNone
}

func (m *Model) hasFilter() bool {
	ls := &m.lists[m.list()]
	if m.list() == listAgents {
		return ls.filter >= 0
	}
	return (m.list() == listLog || m.list() == listActivity || m.list() == listPending) && ls.filter != 0
}

func (m *Model) clearFilter() {
	ls := &m.lists[m.list()]
	ls.filter = 0
	if m.list() == listAgents {
		ls.filter = -1
	}
}

// step moves the selection by n rows, or scrolls the detail when it is
// zoomed.
func (m *Model) step(n int) {
	if m.zoom {
		m.dscroll = max(0, m.dscroll+n)
		return
	}
	m.move(n, false)
}

func (m *Model) moveOrScroll(n int, abs bool) {
	if m.zoom {
		if n == 0 {
			m.dscroll = 0
		} else {
			m.dscroll = 1 << 20 // the view clamps it to the last line
		}
		return
	}
	m.move(n, abs)
}

func (m *Model) setTab(t int) {
	m.tab, m.zoom, m.dscroll = t, false, 0
	m.reselect(m.list())
}

func (m *Model) runeKey(r rune) Action {
	i := m.list()
	ls := &m.lists[i]
	switch r {
	case 'q':
		return ActQuit
	case 'j':
		m.step(1)
	case 'k':
		m.step(-1)
	case 'G':
		m.moveOrScroll(-1, true)
	case ']':
		m.move(1, false)
	case '[':
		m.move(-1, false)
	case '1':
		m.setTab(tabAgents)
	case '2':
		m.setTab(tabLog)
	case '3':
		m.setTab(tabActivity)
	case '4':
		m.setTab(tabPending)
	case 'g':
		if m.opt.Gateway && m.tab == tabLog {
			m.gwView, m.zoom, m.dscroll = !m.gwView, false, 0
			m.reselect(m.list())
		}
	case 'u':
		if m.opt.Gateway && m.tab == tabLog && m.gwView {
			m.gwUse, m.zoom, m.dscroll = !m.gwUse, false, 0
			m.reselect(listGateway)
			if m.gwUse {
				m.notice = "quota use and refusals by rule"
			} else {
				m.notice = "launches"
			}
		}
	case 'd':
		m.zoom, m.dscroll = !m.zoom, 0
	case 's':
		if m.tab == tabAgents {
			m.sortBy = (m.sortBy + 1) % numSorts
			m.sortRev = false
			m.reselect(i)
			m.notice = "sorted by " + sortNames[m.sortBy]
		}
	case 'S':
		if m.tab == tabAgents {
			m.sortRev = !m.sortRev
			m.reselect(i)
		}
	case 'f':
		switch i {
		case listAgents:
			ls.filter++
			if ls.filter >= int(numClasses) {
				ls.filter = -1
			}
			m.reselect(i)
		case listLog:
			ls.filter = (ls.filter + 1) % len(logGroups)
			m.reselect(i)
		case listActivity:
			ls.filter = (ls.filter + 1) % len(actGroups)
			m.reselect(i)
		case listPending:
			ls.filter = (ls.filter + 1) % len(pendingGroups)
			m.reselect(i)
		}
	case '/':
		m.searching = true
	case 'p':
		m.paused = !m.paused
		if m.paused {
			m.notice = "paused: automatic refresh is off, r refreshes once"
		} else {
			m.notice = "refreshing every " + m.opt.Interval.String()
			return ActRefresh
		}
	case 'r':
		return ActRefresh
	case '+', '=':
		m.stepInterval(-1)
	case '-', '_':
		m.stepInterval(1)
	case 't':
		m.cycleTheme()
	case '?':
		m.over = overlayHelp
	case 'n':
		m.over = overlayNotes
	}
	return ActNone
}

func (m *Model) stepInterval(dir int) {
	cur := 0
	for i, d := range intervals {
		if d <= m.opt.Interval {
			cur = i
		}
	}
	cur = max(0, min(cur+dir, len(intervals)-1))
	m.opt.Interval = intervals[cur]
	m.notice = "refreshing every " + m.opt.Interval.String()
}

func (m *Model) cycleTheme() {
	next := 0
	for i, n := range ThemeNames {
		if n == m.th.Name {
			next = (i + 1) % len(ThemeNames)
		}
	}
	m.th = ThemeByName(ThemeNames[next])
	m.notice = "theme " + m.th.Name
}

// searchKey edits the search text; the rows follow as it is typed.
func (m *Model) searchKey(k Key) Action {
	ls := &m.lists[m.list()]
	switch k.Code {
	case KeyEnter:
		m.searching = false
	case KeyEsc:
		m.searching, ls.query = false, ""
	case KeyBackspace:
		if r := []rune(ls.query); len(r) > 0 {
			ls.query = string(r[:len(r)-1])
		}
	case KeyRune:
		if len(ls.query) < 80 && RuneWidth(k.Rune) > 0 {
			ls.query += string(k.Rune)
		}
	case KeyUp:
		m.move(-1, false)
	case KeyDown:
		m.move(1, false)
	}
	m.reselect(m.list())
	return ActNone
}

// selectedAgent returns the selected agent, or nil.
func (m *Model) selectedAgent() *Agent {
	ls := &m.lists[listAgents]
	rows := m.agents()
	if ls.cur >= 0 && ls.cur < len(rows) {
		return rows[ls.cur]
	}
	return nil
}
