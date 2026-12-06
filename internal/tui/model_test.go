package tui

import (
	"strings"
	"testing"
	"time"
)

func rowPIDs(m *Model) []int {
	var out []int
	for _, a := range m.agents() {
		out = append(out, a.PID)
	}
	return out
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDefaultSortPutsWhatNeedsALookFirst(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	// invalid (by pid), untagged, other, mine
	if got, want := rowPIDs(m), []int{5002, 6002, 7001, 7420, 6001, 4243, 5120}; !equalInts(got, want) {
		t.Fatalf("verdict sort: got %v, want %v", got, want)
	}
}

func TestSortKeysCycleAndReverse(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('s')) // agent
	if got := m.agents()[0].Label(); got != "Aider" {
		t.Errorf("sorted by agent, first is %q, want Aider", got)
	}
	m.Key(R('s')) // owner
	m.Key(R('s')) // pid
	if got, want := rowPIDs(m), []int{4243, 5002, 5120, 6001, 6002, 7001, 7420}; !equalInts(got, want) {
		t.Errorf("pid sort: got %v, want %v", got, want)
	}
	m.Key(R('s')) // uptime: newest first
	if got := rowPIDs(m)[0]; got != 7420 {
		t.Errorf("uptime sort starts with pid %d, want the newest, 7420", got)
	}
	m.Key(R('S'))
	if got := rowPIDs(m)[0]; got != 7001 {
		t.Errorf("reversed uptime sort starts with pid %d, want the oldest, 7001", got)
	}
	m.Key(R('s')) // back to verdict, not reversed
	if m.sortRev || m.sortBy != sortVerdict {
		t.Errorf("after a full cycle: sortBy %v, reversed %v, want verdict, not reversed", m.sortBy, m.sortRev)
	}
}

func TestFilterCyclesThroughVerdicts(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	want := map[Class][]int{
		ClassMine: {4243, 5120}, ClassOther: {6001}, ClassInvalid: {5002, 6002}, ClassUntagged: {7001, 7420},
	}
	for c := Class(0); c < numClasses; c++ {
		m.Key(R('f'))
		if got := rowPIDs(m); !equalInts(got, want[c]) {
			t.Errorf("filter %s: got %v, want %v", c.Label(), got, want[c])
		}
	}
	m.Key(R('f'))
	if n := len(m.agents()); n != 7 {
		t.Errorf("after the last filter all agents show again, got %d", n)
	}
}

func TestSearchNarrowsAsYouTypeAndEscClears(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('/'))
	for _, r := range "acme" {
		m.Key(R(r))
	}
	if got := rowPIDs(m); !equalInts(got, []int{6001}) {
		t.Errorf("search acme: got %v, want [6001]", got)
	}
	m.Key(Key{Code: KeyEnter})
	if m.searching {
		t.Error("Enter leaves the search prompt")
	}
	if got := rowPIDs(m); len(got) != 1 {
		t.Errorf("Enter keeps the search, got %v", got)
	}
	m.Key(Key{Code: KeyEsc})
	if got := len(rowPIDs(m)); got != 7 {
		t.Errorf("Esc clears the search, got %d rows", got)
	}
	// By pid, by reason, with backspace.
	m.Key(R('/'))
	m.Type("5002")
	if got := rowPIDs(m); !equalInts(got, []int{5002}) {
		t.Errorf("search by pid: got %v", got)
	}
	m.Key(Key{Code: KeyBackspace})
	m.Key(Key{Code: KeyBackspace})
	m.Key(Key{Code: KeyBackspace})
	m.Key(Key{Code: KeyBackspace})
	m.Type("binding-mismatch")
	if got := rowPIDs(m); !equalInts(got, []int{6002}) {
		t.Errorf("search by reason: got %v", got)
	}
	// Esc in the prompt cancels it and clears the text.
	m.Key(Key{Code: KeyEsc})
	if m.searching || m.lists[listAgents].query != "" {
		t.Error("Esc in the prompt cancels the search")
	}
}

// Type enters text as key presses.
func (m *Model) Type(s string) {
	for _, r := range s {
		m.Key(R(r))
	}
}

func TestSelectionFollowsTheSameAgentAcrossRefreshes(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(Key{Code: KeyDown})
	m.Key(Key{Code: KeyDown}) // pid 7001
	if a := m.selectedAgent(); a == nil || a.PID != 7001 {
		t.Fatalf("selected %+v, want pid 7001", a)
	}
	// A new invalid agent appears above it: the selection stays on 7001.
	d := demoData()
	d.NewEvents = nil
	d.Agents = append(d.Agents, Agent{Device: "build-1", PID: 100, Start: testNow.Add(-time.Second), Class: ClassInvalid, Name: "x"})
	m.Apply(d, nil, testNow)
	if a := m.selectedAgent(); a == nil || a.PID != 7001 {
		t.Errorf("after a refresh the selection is %+v, want pid 7001", a)
	}
	// The selected agent exits: the selection stays at its position.
	d.Agents = d.Agents[:0:0]
	for _, a := range demoData().Agents {
		if a.PID != 7001 {
			d.Agents = append(d.Agents, a)
		}
	}
	m.Apply(d, nil, testNow)
	if a := m.selectedAgent(); a == nil {
		t.Error("when the selected agent exits another row is selected")
	}
	// Everything exits.
	d.Agents = nil
	m.Apply(d, nil, testNow)
	if a := m.selectedAgent(); a != nil {
		t.Errorf("no agents, yet %+v is selected", a)
	}
	if !strings.Contains(screen(m), "No agents are running.") {
		t.Errorf("an empty machine says so:\n%s", screen(m))
	}
}

func TestMovementKeysClampAndPage(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(Key{Code: KeyUp})
	if m.lists[listAgents].cur != 0 {
		t.Error("Up at the top stays at the top")
	}
	m.Key(R('G'))
	if m.lists[listAgents].cur != 6 {
		t.Errorf("G goes to the last row, got %d", m.lists[listAgents].cur)
	}
	m.Key(Key{Code: KeyDown})
	if m.lists[listAgents].cur != 6 {
		t.Error("Down at the bottom stays at the bottom")
	}
	m.Key(Key{Code: KeyHome})
	if m.lists[listAgents].cur != 0 {
		t.Error("Home goes to the first row")
	}
	m.View(testNow) // sets the page size
	m.Key(Key{Code: KeyPgDn})
	if m.lists[listAgents].cur != 6 {
		t.Errorf("PgDn on a short list goes to the end, got %d", m.lists[listAgents].cur)
	}
}

func TestScrollingKeepsTheSelectionOnScreen(t *testing.T) {
	d := Data{Time: testNow, Device: "h"}
	for i := range 60 {
		d.Agents = append(d.Agents, Agent{Device: "h", PID: 1000 + i, Start: testNow.Add(-time.Duration(i) * time.Minute), Class: ClassUntagged, Name: "claude"})
	}
	m := NewModel(Options{Theme: ThemeByName("mono")}, 80, 20)
	m.Apply(d, nil, testNow)
	m.View(testNow)
	for i := range 40 {
		m.Key(R('j'))
		s := screen(m)
		if !strings.Contains(s, "▶") {
			t.Fatalf("no selected row on screen after %d moves:\n%s", i+1, s)
		}
	}
	if !strings.Contains(screen(m), "1040") {
		t.Errorf("the 41st row (pid 1040) is selected and shown:\n%s", screen(m))
	}
}

func TestTabsAndGatewayView(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	if m.tab != tabAgents || m.list() != listAgents {
		t.Fatal("starts on the Agents tab")
	}
	m.Key(Key{Code: KeyTab})
	if m.list() != listLog {
		t.Error("Tab shows the Log tab")
	}
	m.Key(R('g'))
	if m.list() != listGateway {
		t.Error("g shows the gateway view")
	}
	if rows := m.gwRows(); len(rows) != 3 || rows[0].finding == nil {
		t.Errorf("the gateway view lists findings first, then launches: %+v", rows)
	}
	m.Key(R('g'))
	m.Key(R('1'))
	if m.list() != listAgents {
		t.Error("1 shows the Agents tab")
	}
	m.Key(R('g'))
	if m.gwView {
		t.Error("g does nothing on the Agents tab")
	}
	// Without gateway logs, g does nothing.
	m2 := NewModel(Options{Theme: ThemeByName("mono")}, 100, 30)
	m2.Apply(demoData(), nil, testNow)
	m2.Key(R('2'))
	m2.Key(R('g'))
	if m2.list() != listLog {
		t.Error("g without --gateway-log stays on the launch log")
	}
}

func TestLogFilterAndNewestFirst(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('2'))
	rows := m.logRows()
	if len(rows) != 6 || rows[0].Kind != "agent-start" || rows[0].PID != 7420 {
		t.Fatalf("log rows are newest first: %d rows, first %+v", len(rows), rows[0])
	}
	for i, want := range []string{"launch", "watch", "refused"} {
		m.Key(R('f'))
		for _, e := range m.logRows() {
			if e.group() != want {
				t.Errorf("filter %d (%s) shows a %s record", i, want, e.Kind)
			}
		}
		if len(m.logRows()) == 0 {
			t.Errorf("filter %s shows nothing", want)
		}
	}
	m.Key(R('f'))
	if len(m.logRows()) != 6 {
		t.Error("the filter cycle ends at all")
	}
	// Records arrive incrementally and keep their order.
	m.Apply(Data{Time: testNow, NewEvents: []Event{{Time: testNow, Kind: "stop", PID: 1}}}, nil, testNow)
	if rows := m.logRows(); len(rows) != 7 || rows[0].PID != 1 {
		t.Errorf("a new record is first: %d rows", len(rows))
	}
}

func TestLogKeepsTheLastRecordsOnly(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 30)
	var evs []Event
	for i := range maxEvents + 50 {
		evs = append(evs, Event{Time: testNow, Kind: "start", PID: i + 1})
	}
	m.Apply(Data{Time: testNow, NewEvents: evs}, nil, testNow)
	if len(m.events) != maxEvents || m.events[len(m.events)-1].PID != maxEvents+50 || m.events[0].PID != 51 {
		t.Errorf("kept %d records from pid %d to %d, want the last %d", len(m.events), m.events[0].PID, m.events[len(m.events)-1].PID, maxEvents)
	}
}

func TestRefreshErrorKeepsOldDataAndSaysSo(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Apply(Data{}, testError("launch log: permission denied"), testNow)
	s := screen(m)
	if !strings.Contains(s, "refresh failed, showing the last scan: launch log: permission denied") || !strings.Contains(s, "release-bot") {
		t.Errorf("the error shows and the old agents stay:\n%s", s)
	}
	m.Apply(demoData(), nil, testNow)
	if strings.Contains(screen(m), "refresh failed") {
		t.Error("the next good scan clears the error")
	}
}

type testError string

func (e testError) Error() string { return string(e) }

func TestFirstScanFailureIsShown(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 30)
	if !strings.Contains(screen(m), "scanning") {
		t.Error("before the first scan the screen says scanning")
	}
	m.Apply(Data{}, testError("cannot read the host name"), testNow)
	if !strings.Contains(screen(m), "scan failed: cannot read the host name") {
		t.Errorf("a failed first scan says why:\n%s", screen(m))
	}
}

func TestPauseIntervalThemeAndQuit(t *testing.T) {
	m := loaded(t, 100, 30, Options{Interval: 3 * time.Second})
	m.Key(R('p'))
	if !m.Paused() || !strings.Contains(screen(m), "paused") {
		t.Error("p pauses and the status line says so")
	}
	if act := m.Key(R('p')); act != ActRefresh || m.Paused() {
		t.Error("p again resumes with a refresh")
	}
	if act := m.Key(R('r')); act != ActRefresh {
		t.Error("r refreshes")
	}
	m.Key(R('-'))
	if m.Interval() != 5*time.Second {
		t.Errorf("- slows down to the next step, got %v", m.Interval())
	}
	m.Key(R('+'))
	m.Key(R('+'))
	if m.Interval() != 2*time.Second {
		t.Errorf("+ speeds up, got %v", m.Interval())
	}
	for range 10 {
		m.Key(R('+'))
	}
	if m.Interval() != time.Second {
		t.Errorf("the fastest refresh is 1s, got %v", m.Interval())
	}
	seen := map[string]bool{m.Theme().Name: true}
	for range ThemeNames {
		m.Key(R('t'))
		seen[m.Theme().Name] = true
	}
	if len(seen) != len(ThemeNames) {
		t.Errorf("t cycles through %d themes, got %v", len(ThemeNames), seen)
	}
	if m.Key(R('q')) != ActQuit || m.Key(Key{Code: KeyCtrlC}) != ActQuit {
		t.Error("q and Ctrl-C quit")
	}
	if m.Key(Key{Code: KeyCtrlL}) != ActRedraw {
		t.Error("Ctrl-L redraws")
	}
}

func TestOverlaysCloseOnAnyKeyAndQuitStillQuits(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('?'))
	if !strings.Contains(screen(m), "agent-tag top: keys") {
		t.Error("? shows the help")
	}
	m.Key(R('j'))
	if m.over != overlayNone || m.lists[listAgents].cur != 0 {
		t.Error("a key closes the help and does nothing else")
	}
	m.Key(R('n'))
	if !strings.Contains(screen(m), "3 processes could not be read") {
		t.Errorf("n shows the notes:\n%s", screen(m))
	}
	if m.Key(R('q')) != ActQuit {
		t.Error("q quits from an overlay")
	}
}

func TestZoomScrollsTheDetailAndSteps(t *testing.T) {
	m := loaded(t, 100, 12, Options{})
	m.Key(Key{Code: KeyEnter})
	if !m.zoom {
		t.Fatal("Enter zooms the detail")
	}
	first := screen(m)
	for range 30 {
		m.Key(Key{Code: KeyDown})
	}
	if screen(m) == first {
		t.Error("Down scrolls a zoomed detail longer than the screen")
	}
	m.Key(R(']'))
	if a := m.selectedAgent(); a == nil || a.PID != 6002 {
		t.Errorf("] steps to the next row, selected %+v", a)
	}
	m.Key(Key{Code: KeyEsc})
	if m.zoom {
		t.Error("Esc leaves the zoom")
	}
}

func TestSmallTerminalsGetAMessageNotABrokenLayout(t *testing.T) {
	m := loaded(t, 30, 5, Options{})
	if s := screen(m); !strings.Contains(s, "terminal too small") {
		t.Errorf("30x5 shows %q", s)
	}
	for _, size := range [][2]int{{40, 6}, {41, 7}, {60, 10}, {80, 24}, {200, 60}} {
		m.Resize(size[0], size[1])
		for _, key := range []Key{R('1'), R('2'), R('g'), R('1'), {Code: KeyEnter}, {Code: KeyEnter}} {
			m.Key(key)
			c := m.View(testNow)
			if c.W != size[0] || c.H != size[1] {
				t.Fatalf("canvas %dx%d for %dx%d", c.W, c.H, size[0], size[1])
			}
		}
	}
}

func TestPendingRowsOrderFilterAndSearch(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('4'))
	rows := m.pendingRows()
	if len(rows) != 4 {
		t.Fatalf("%d rows, want 4", len(rows))
	}
	// Requests that wait for a person come first, newest first; the approved one last.
	want := []string{"apr_9c65b1b00a3c4cd3", "apr_c9bb76fd46486b53", "apr_51d0e8a7b32c9f64", "apr_77aa10c4e2b9d358"}
	for i, a := range rows {
		if a.Request != want[i] {
			t.Errorf("row %d is %s, want %s", i, a.Request, want[i])
		}
	}
	if n := m.pendingCount(); n != 3 {
		t.Errorf("pendingCount = %d, want 3", n)
	}
	m.Key(R('f')) // pending only
	if rows := m.pendingRows(); len(rows) != 3 {
		t.Errorf("filter pending: %d rows, want 3", len(rows))
	}
	m.Key(R('f')) // approved only
	if rows := m.pendingRows(); len(rows) != 1 || rows[0].State != "approved" {
		t.Errorf("filter approved: %v", rows)
	}
	m.Key(Key{Code: KeyEsc})
	m.Key(R('/'))
	for _, r := range "terraform" {
		m.Key(R(r))
	}
	if rows := m.pendingRows(); len(rows) != 1 || rows[0].Request != "apr_77aa10c4e2b9d358" {
		t.Errorf("search: %v", rows)
	}
}

// The tabs cycle with Tab and Shift-Tab, and 4 goes to Pending.
func TestTabsCycleThroughPending(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(Key{Code: KeyTab})
	m.Key(Key{Code: KeyTab})
	m.Key(Key{Code: KeyTab})
	if m.tab != tabPending {
		t.Fatalf("three Tabs: tab %d, want Pending", m.tab)
	}
	m.Key(Key{Code: KeyTab})
	if m.tab != tabAgents {
		t.Fatalf("a fourth Tab: tab %d, want Agents", m.tab)
	}
	m.Key(Key{Code: KeyBackTab})
	if m.tab != tabPending {
		t.Fatalf("Shift-Tab from Agents: tab %d, want Pending", m.tab)
	}
}

// The Pending tab never approves: no key writes anything, and the command is text.
func TestPendingDetailShowsTheCommand(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('4'))
	m.Key(Key{Code: KeyEnter})
	if s := screen(m); !strings.Contains(s, "agent-tag approve apr_9c65b1b00a3c4cd3 --ttl 10m") {
		t.Errorf("the detail pane does not show the approve command:\n%s", s)
	}
}
