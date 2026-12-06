package tui

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

// TestEveryClassHasATokenInEveryTheme: the classes are the verdict classes of internal/ui, in every theme each
// has a style (a colour apart in the colour themes), and the fleet bar gives each its own fill.
func TestEveryClassHasATokenInEveryTheme(t *testing.T) {
	if int(numClasses) != len(ui.Verdicts) {
		t.Fatalf("top has %d classes, internal/ui has %d", numClasses, len(ui.Verdicts))
	}
	for c := Class(0); c < numClasses; c++ {
		v, ok := ui.Find(c.Label())
		if !ok {
			t.Errorf("class %s is no verdict class of internal/ui", c.Label())
			continue
		}
		if c.Symbol(false) != v.Glyph || c.Symbol(true) != v.ASCII {
			t.Errorf("class %s draws %q and %q, the table says %q and %q", c.Label(), c.Symbol(false), c.Symbol(true), v.Glyph, v.ASCII)
		}
		if classTokens[c].Fill != v.Fill || classTokens[c].ASCIIFill != v.ASCIIFill {
			t.Errorf("class %s has the fills %q and %q, the table says %q and %q", c.Label(), classTokens[c].Fill, classTokens[c].ASCIIFill, v.Fill, v.ASCIIFill)
		}
	}
	for _, name := range ThemeNames {
		th := ThemeByName(name)
		fgs := map[Color]Class{}
		for c := Class(0); c < numClasses; c++ {
			if !th.Colors {
				continue
			}
			if th.Class[c].FG == Default {
				t.Errorf("theme %s: class %s has no color", name, c.Label())
			}
			if other, dup := fgs[th.Class[c].FG]; dup {
				t.Errorf("theme %s: classes %s and %s share a color", name, other.Label(), c.Label())
			}
			fgs[th.Class[c].FG] = c
		}
	}
}

// TestTheFleetBarReadsWithoutColor: in every theme, also the colour ones, each class that has agents is a run
// of its own fill, so the bar can be read from a screen that was stripped of colour.
func TestTheFleetBarReadsWithoutColor(t *testing.T) {
	counts := [numClasses]int{ClassMine: 3, ClassVerified: 2, ClassOther: 2, ClassInvalid: 2, ClassUntagged: 2}
	for _, name := range ThemeNames {
		for _, ascii := range []bool{false, true} {
			th := ThemeByName(name)
			cv := NewCanvas(40, 2)
			p := &painter{c: cv, th: th, ascii: ascii, w: 40, h: 2}
			p.gauge(0, 0, 24, counts)
			row := cv.Row(0)
			for c := Class(0); c < numClasses; c++ {
				fill := classTokens[c].Fill
				if ascii {
					fill = classTokens[c].ASCIIFill
				}
				if !strings.Contains(row, fill) {
					t.Errorf("theme %s (ascii %v): the fleet bar %q has no %q for the class %s", name, ascii, row, fill, c.Label())
				}
			}
		}
	}
}
