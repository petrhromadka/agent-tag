package tui

import (
	"strings"
	"testing"
	"time"
)

// The Activity tab: the tool calls the agents' hooks and OpenTelemetry exports
// recorded, newest first. Its golden screens are the screenshots of
// docs/top.md.

func TestGoldenActivityTab(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('3'))
	golden(t, "activity-100x30", screen(m))
}

func TestGoldenActivityTabASCII(t *testing.T) {
	m := loaded(t, 100, 24, Options{ASCII: true})
	m.Key(R('3'))
	golden(t, "activity-100x24-ascii", screen(m))
}

func TestGoldenActivityTabNarrow(t *testing.T) {
	m := loaded(t, 64, 20, Options{})
	m.Key(R('3'))
	golden(t, "activity-64x20", screen(m))
}

func TestGoldenActivityDetail(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('3'))
	m.Key(Key{Code: KeyDown})
	m.Key(Key{Code: KeyEnter})
	golden(t, "activity-detail-100x30", screen(m))
}

func TestGoldenActivityEmpty(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 20)
	m.Apply(Data{Time: testNow, Device: "laptop"}, nil, testNow)
	m.Key(R('3'))
	golden(t, "activity-empty-100x20", screen(m))
}

func TestTabsCycleThroughActivity(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	for i, want := range []int{tabLog, tabActivity, tabPending, tabAgents} {
		m.Key(Key{Code: KeyTab})
		if m.tab != want {
			t.Fatalf("Tab %d: tab %d, want %d", i+1, m.tab, want)
		}
	}
	m.Key(Key{Code: KeyBackTab})
	if m.tab != tabPending {
		t.Errorf("Shift-Tab goes back: tab %d", m.tab)
	}
	m.Key(R('1'))
	m.Key(R('3'))
	if m.tab != tabActivity || m.list() != listActivity {
		t.Errorf("3 opens the Activity tab: tab %d list %d", m.tab, m.list())
	}
}

// A hook record and an OpenTelemetry record of the same call (same session and
// call id) are one row; a pre record and its post record are one row.
func TestCallsAreJoinedBySessionAndCallID(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	rows := m.actRows()
	// 21 records make 12 rows: 6 calls and a prompt of release-bot (one call reported by both
	// sources), 3 calls and a prompt of review-bot's export, and 1 call of audit-bot.
	var both, running, failed, denied, prompts int
	for _, c := range rows {
		switch {
		case c.source() == "both":
			both++
		}
		switch c.result(testNow) {
		case "running":
			running++
		case "error":
			failed++
		case "denied":
			denied++
		}
		if c.group() == "prompt" {
			prompts++
		}
	}
	if len(rows) != 12 || both != 1 || running != 2 || failed != 1 || denied != 1 || prompts != 2 {
		t.Errorf("%d calls, %d reported by both sources, %d running, %d failed, %d denied, %d prompts", len(rows), both, running, failed, denied, prompts)
	}
	// Newest first.
	for i := 1; i < len(rows); i++ {
		if rows[i].time().After(rows[i-1].time()) {
			t.Fatalf("row %d is newer than row %d", i, i-1)
		}
	}
	// A call that runs for longer than two minutes without a result has none.
	if res := rows[len(rows)-1].result(testNow.Add(10 * time.Minute)); res == "running" {
		t.Errorf("a call with no result after 10 minutes is %q", res)
	}
}

func TestActivityFilterAndSearch(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('3'))
	counts := map[string]int{}
	for range actGroups {
		counts[actGroups[m.lists[listActivity].filter]] = len(m.actRows())
		m.Key(R('f'))
	}
	for g, want := range map[string]int{"all": 12, "shell": 5, "file": 2, "mcp": 2, "web": 1, "other": 0, "prompt": 2, "failed": 1, "denied": 1} {
		if counts[g] != want {
			t.Errorf("filter %s: %d rows, want %d (%v)", g, counts[g], want, counts)
		}
	}
	m.Key(Key{Code: KeyEsc})
	m.Key(R('/'))
	m.Type("codex")
	if rows := m.actRows(); len(rows) != 4 {
		t.Errorf("search codex: %d rows, want the 3 calls and the prompt of review-bot's export", len(rows))
	}
	m.Key(Key{Code: KeyEsc})
	m.Key(R('/'))
	m.Type("release-bot")
	if rows := m.actRows(); len(rows) != 7 {
		t.Errorf("search by the agent a tag names: %d rows", len(rows))
	}
}

func TestActivityDetailNamesTheAgentAndHoldsNoArguments(t *testing.T) {
	m := loaded(t, 100, 40, Options{})
	m.Key(R('3'))
	m.Key(Key{Code: KeyEnter})
	s := screen(m)
	for _, want := range []string{"call", "result", "agent", "release-bot", "source", "session", "call id"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	// The record's size is shown, the arguments never.
	m.Key(Key{Code: KeyEsc})
	for range 12 {
		m.Key(Key{Code: KeyDown})
	}
	if s := screen(m); strings.Contains(s, "SECRET") {
		t.Errorf("arguments on screen:\n%s", s)
	}
}

// Records are read in time order whatever order the files gave them, and the
// tab keeps only the last maxActivity calls.
func TestActivityIsOrderedAndBounded(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 30)
	var batch []Activity
	for i := range maxActivity + 50 {
		batch = append(batch, Activity{Time: testNow.Add(-time.Duration(i) * time.Second), Source: "hook", Phase: "pre", Tool: "Bash", Class: "shell", Decision: "allow", CallID: "c" + string(rune('a'+i%26)) + strings.Repeat("x", i/26), SessionID: "s"})
	}
	m.Apply(Data{Time: testNow, NewActivity: batch}, nil, testNow)
	if len(m.acts) != maxActivity || len(m.calls) != maxActivity {
		t.Fatalf("%d calls kept, %d keys; want %d", len(m.acts), len(m.calls), maxActivity)
	}
	for i := 1; i < len(m.acts); i++ {
		if m.acts[i].time().Before(m.acts[i-1].time()) {
			t.Fatal("calls are not in time order")
		}
	}
	// The newest are the ones kept.
	if !m.acts[len(m.acts)-1].time().Equal(testNow) {
		t.Errorf("newest call %v", m.acts[len(m.acts)-1].time())
	}
}

func TestActivityTextFromOutsideIsSanitized(t *testing.T) {
	d := demoData()
	evil := "\x1b[2J\x1b]0;pwned\x07\x1b[31mred\u202etxt"
	for i := range d.NewActivity {
		d.NewActivity[i].Tool, d.NewActivity[i].Summary, d.NewActivity[i].Kind, d.NewActivity[i].SessionID = evil, evil, evil, evil
	}
	d.ActivityFiles = []string{evil}
	for _, theme := range ThemeNames {
		m := NewModel(Options{Theme: ThemeByName(theme), Gateway: true}, 120, 40)
		m.Apply(d, nil, testNow)
		m.Key(R('3'))
		for _, keys := range []string{"", "\r"} {
			for _, r := range keys {
				m.Key(Key{Code: KeyEnter})
				_ = r
			}
			clean := stripKnown(string(m.View(testNow).ANSI(nil)))
			if strings.ContainsAny(clean, "\x1b\x07\u202e") {
				t.Fatalf("theme %s: control characters from a record reach the terminal: %q", theme, clean)
			}
		}
	}
}

// A call that names a path of the sensitive path list is marked in the list,
// counted under the title and explained in the detail.
func TestActivityMarksSecretAccess(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 30)
	call := func(id, summary, finding string, classes []string) []Activity {
		a := Activity{Time: testNow.Add(-time.Minute), Source: "hook", Phase: "pre", Event: "PreToolUse", Kind: "claude-code", SessionID: "s", CallID: id,
			Tool: "Read", Class: "file", Summary: summary, Decision: "allow", Finding: finding, Sensitive: classes}
		b := a
		b.Phase, b.Event, b.Status, b.Time = "post", "PostToolUse", "ok", testNow
		return []Activity{a, b}
	}
	acts := append(call("c1", "/work/README.md", "", nil), call("c2", "~/.netrc", "secret-access", []string{"netrc"})...)
	m.Apply(Data{Time: testNow, Device: "laptop", NewActivity: acts}, nil, testNow)
	m.Key(R('3'))
	s := screen(m)
	for _, want := range []string{"1 secret access", "! ~/.netrc"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "! /work/README.md") {
		t.Errorf("a call that names no secret is marked:\n%s", s)
	}
	m.Key(Key{Code: KeyEnter})
	if s := screen(m); !strings.Contains(s, "names a credential path") || !strings.Contains(s, "netrc") {
		t.Errorf("the detail does not explain the mark:\n%s", s)
	}
}
