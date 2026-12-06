package tui

import (
	"strings"
	"testing"
)

// The tool scope in 'top': the agent's detail lists what its tag signs, and the Activity tab marks
// the calls the hook refused or would refuse.

func TestGoldenAgentDetailShowsTheScope(t *testing.T) {
	m := loadedScope(t, 100, 30)
	m.Key(R('/'))
	m.Type("4243")
	m.Key(Key{Code: KeyEnter})
	m.Key(Key{Code: KeyEnter})
	s := screen(m)
	for _, want := range []string{"scope", "tools: deny WebFetch", "paths: deny ~/.ssh/*", "hosts: allow *.example.com", "outside_workspace: forbidden"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in the agent detail:\n%s", want, s)
		}
	}
	golden(t, "scope-detail-100x30", s)
}

func TestGoldenActivityMarksScopeDecisions(t *testing.T) {
	m := loadedScope(t, 100, 30)
	m.Key(R('3'))
	s := screen(m)
	if !strings.Contains(s, "denied") || !strings.Contains(s, "would deny") {
		t.Errorf("the Activity tab does not mark the calls:\n%s", s)
	}
	golden(t, "scope-activity-100x30", s)
	// The detail of the refused call (the newest first: the unreadable one, the would-deny pair, then the refused).
	m.Key(Key{Code: KeyDown})
	m.Key(Key{Code: KeyDown})
	m.Key(Key{Code: KeyEnter})
	d := screen(m)
	if !strings.Contains(d, "refused by the tool scope") || !strings.Contains(d, "paths.deny") {
		t.Errorf("the detail of a refused call:\n%s", d)
	}
	golden(t, "scope-activity-detail-100x30", d)
}

func TestGoldenActivityScopeASCII(t *testing.T) {
	m := loadedScope(t, 100, 24)
	m.Key(R('3'))
	golden(t, "scope-activity-100x24-ascii", screen(m))
}

func TestScopeDecisionsCount(t *testing.T) {
	m := loadedScope(t, 100, 30)
	rows := m.actRows()
	var denied, would int
	for _, c := range rows {
		switch c.result(testNow) {
		case "denied":
			denied++
		case "would deny":
			would++
		}
	}
	if denied != 1 || would != 1 || len(rows) != 3 {
		t.Errorf("%d rows, %d denied, %d would deny", len(rows), denied, would)
	}
	if !(&call{pre: &Activity{Decision: "denied:rule"}}).denied() || (&call{pre: &Activity{Decision: "allow", Scope: "would-deny"}}).denied() {
		t.Error("denied() does not tell a refused call from one that only would be")
	}
}
