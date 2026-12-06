package tui

import (
	"strings"
	"testing"
)

// A gateway log whose lines were all skipped is not an empty log: the view
// says how many lines were left out, why, and where the notes are.
func TestGatewayViewSaysHowManyLinesWereSkippedAndWhy(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, 100, 24)
	d := demoData()
	d.Gateway = &Gateway{Files: []string{"gateway.jsonl"}, Skipped: 1000, SkippedWhy: "unknown verdict"}
	m.Apply(d, nil, testNow)
	m.Key(R('2'))
	m.Key(R('g'))
	s := screen(m)
	for _, want := range []string{"1000 lines skipped: unknown verdict.", "Press n to read why."} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "has no records for launches") {
		t.Errorf("a log of skipped lines is not an empty log:\n%s", s)
	}

	d.Gateway = &Gateway{Files: []string{"gateway.jsonl"}, Skipped: 1}
	m.Apply(d, nil, testNow)
	if s := screen(m); !strings.Contains(s, "1 line skipped.") {
		t.Errorf("one line, no reason known:\n%s", s)
	}

	d.Gateway = &Gateway{Files: []string{"gateway.jsonl"}}
	m.Apply(d, nil, testNow)
	if s := screen(m); !strings.Contains(s, "The gateway log has no records for launches.") {
		t.Errorf("a log with no skipped line keeps its own message:\n%s", s)
	}
}
