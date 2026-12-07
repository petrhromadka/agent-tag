package tui

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// The golden screens of a small terminal (docs/top.md, "Small terminals"): 80x24 is the
// default size of a terminal window, 60x20 a split pane, 40x10 the least that works.

func TestGoldenSmallTerminals(t *testing.T) {
	golden(t, "agents-80x24", screen(loaded(t, 80, 24, Options{})))
	golden(t, "agents-60x20", screen(loaded(t, 60, 20, Options{})))
	golden(t, "agents-40x10", screen(loaded(t, 40, 10, Options{})))
	golden(t, "agents-40x10-ascii", screen(loaded(t, 40, 10, Options{ASCII: true})))
}

func TestGoldenSmallHelp(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {60, 20}, {40, 10}} {
		m := loaded(t, size[0], size[1], Options{})
		m.Key(R('?'))
		golden(t, fmt.Sprintf("help-%dx%d", size[0], size[1]), screen(m))
	}
}

func TestGoldenTooSmall(t *testing.T) {
	golden(t, "agents-24x6", screen(loaded(t, 24, 6, Options{})))
	golden(t, "agents-30x5", screen(loaded(t, 30, 5, Options{})))
}

// The posture, one sentence on whether every agent is accounted for, is on the top row at any
// width: whole, in its short form, or as the symbol and the count, never dropped.
func TestPostureIsOnTheTopRowAtEveryWidth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		data  Data
		forms []string // the long, the short and the shortest form
	}{
		{"claims that do not hold", demoData(), []string{"2 claims do not hold · 3/7 accounted for", "× 3/7 accounted for", "× 3/7"}},
		{"nothing running", Data{Time: testNow, Device: "build-1"}, []string{"no agents running", "no agents", "0"}},
	} {
		for _, ascii := range []bool{false, true} {
			for w := minW; w <= 140; w++ {
				m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true, ASCII: ascii}, w, 24)
				m.Apply(tc.data, nil, testNow)
				c := m.View(testNow)
				top := c.Row(0)
				if Width(top) > w {
					t.Fatalf("%s %d wide: the top row is %d cells", tc.name, w, Width(top))
				}
				found := false
				for _, f := range tc.forms {
					if ascii {
						f = strings.NewReplacer("·", "|", "×", "x").Replace(f)
					}
					found = found || strings.Contains(top, f)
				}
				if !found {
					t.Errorf("%s, %d wide, ascii %v: no posture in %q", tc.name, w, ascii, top)
				}
				if !strings.Contains(top, "agent-tag top") {
					t.Errorf("%d wide: no title in %q", w, top)
				}
			}
		}
	}
}

// At 80x24 every agent shows its whole name, up to 14 cells, and the columns that go are
// the tag and the purpose (the detail pane has both).
func TestAgentNamesShowWholeAt80x24(t *testing.T) {
	d := demoData()
	names := []string{"Kimi Code CLI", "fourteen-chars", "Claude Code"}
	for i, n := range names {
		d.Agents[i].Name, d.Agents[i].Agent = n, n
	}
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, 80, 24)
	m.Apply(d, nil, testNow)
	s := screen(m)
	for _, a := range d.Agents {
		if want := a.Label(); Width(want) <= 14 && !strings.Contains(s, want+" ") {
			t.Errorf("the name %q is cut in\n%s", want, s)
		}
	}
	if strings.Contains(s, "TAG ") {
		t.Errorf("the TAG column is kept at 80 columns while names would be cut:\n%s", s)
	}
}

// 1,000 notes: the box shows what fits and the bottom edge counts the rest.
func TestNotesOverlayCountsTheNotesItDoesNotShow(t *testing.T) {
	d := demoData()
	d.Notes = nil
	for i := 1; i <= 1000; i++ {
		d.Notes = append(d.Notes, fmt.Sprintf("gatewaylog gateway.jsonl: line %d: skipped: unknown verdict %q", i, ""))
	}
	for _, tc := range []struct {
		ascii bool
		more  string
	}{{false, "… 964 more"}, {true, "... 964 more"}} {
		m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true, ASCII: tc.ascii}, 140, 40)
		m.Apply(d, nil, testNow)
		m.Key(R('n'))
		s := screen(m)
		var edge string
		for _, l := range strings.Split(s, "\n") {
			if strings.Contains(l, "└") || strings.Contains(l, "+-") && strings.Contains(l, "more") {
				edge = l
			}
		}
		if !strings.Contains(edge, tc.more) {
			t.Errorf("ascii %v: the bottom edge of the box should say %q:\n%s", tc.ascii, tc.more, s)
		}
		if !strings.Contains(s, "line 36:") || strings.Contains(s, "line 37:") {
			t.Errorf("ascii %v: the box shows 36 notes at 40 rows:\n%s", tc.ascii, s)
		}
	}
	// A short list shows no count.
	m := loaded(t, 100, 30, Options{})
	m.Key(R('n'))
	for _, l := range strings.Split(screen(m), "\n") {
		if strings.Contains(l, "└") && strings.Contains(l, "more") {
			t.Errorf("a note that fits has no count: %q", l)
		}
	}
}

var quitLine = regexp.MustCompile(`(?m)(│|\s)q {2,}quit\s`)

// The help keeps q quit on every screen size, and the legend of the verdicts on a short one.
func TestHelpKeepsQuitOnASmallTerminal(t *testing.T) {
	for _, size := range [][2]int{{60, 20}, {80, 24}, {50, 14}, {40, 10}, {40, 6}, {100, 30}, {140, 40}} {
		m := loaded(t, size[0], size[1], Options{})
		m.Key(R('?'))
		s := screen(m)
		if !quitLine.MatchString(s) {
			t.Errorf("%dx%d: the help box has no q quit:\n%s", size[0], size[1], s)
		}
		for y := range m.View(testNow).H {
			if Width(m.View(testNow).Row(y)) > size[0] {
				t.Fatalf("%dx%d: row %d is too wide", size[0], size[1], y)
			}
		}
	}
	m := loaded(t, 60, 20, Options{})
	m.Key(R('?'))
	if s := screen(m); !strings.Contains(s, "! untagged") || !strings.Contains(s, "more keys") {
		t.Errorf("60x20: the legend comes first, and the box counts the keys it leaves out:\n%s", s)
	}
}

// The footer drops its hints by importance, and ? and q stay to the end.
func TestFooterDropsHintsByPriority(t *testing.T) {
	wantOrder := []string{"select", "detail", "search", "filter", "sort", "log"}
	for w := minW; w <= 110; w++ {
		m := loaded(t, w, 24, Options{})
		row := m.View(testNow).Row(23)
		if !strings.HasSuffix(row, "? help  q quit") {
			t.Fatalf("%d wide: ? and q are not last: %q", w, row)
		}
		// A hint of lower importance is never shown without those above it.
		missing := false
		for _, word := range wantOrder {
			has := strings.Contains(row, word)
			if missing && has {
				t.Errorf("%d wide: %q is shown while a more important hint is not: %q", w, word, row)
			}
			missing = missing || !has
		}
	}
}

// A selected row keeps the color of its verdict in a theme that highlights with reverse video:
// the row is one bar, and the verdict is the one colored cell on it.
func TestSelectedRowKeepsTheVerdictColor(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("ansi"), Gateway: true}, 100, 24)
	m.Apply(demoData(), nil, testNow)
	c := m.View(testNow)
	y := 3 // the first row of the list: the first claim that does not hold
	colored, first, last := 0, -1, -1
	for x := range c.W {
		cell := c.At(x, y)
		if !cell.St.Reverse {
			t.Errorf("x=%d of the selected row is not highlighted: %+v", x, cell)
		}
		if cell.St.FG != Default {
			colored++
			if first < 0 {
				first = x
			}
			last = x
		}
	}
	if colored == 0 || last-first+1 != colored {
		t.Errorf("the verdict should be the one run of colored cells in the row: %d cells from %d to %d", colored, first, last)
	}
	if got := c.At(first, y).St.FG; got != ThemeByName("ansi").Class[ClassInvalid].FG {
		t.Errorf("the colored cell has color %d, not the color of the verdict", got)
	}
	if !strings.Contains(c.Row(y), "invalid") {
		t.Errorf("the selected row is %q", c.Row(y))
	}
}
