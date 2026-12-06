package report

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

// TestEveryVerdictHasTokensInTheReport enumerates the verdicts of internal/reconcile: each gets a color class
// whose colors the stylesheet defines in the light and the dark scheme and in print, and a glyph before its badge.
func TestEveryVerdictHasTokensInTheReport(t *testing.T) {
	for _, word := range reconcile.AllVerdicts {
		class := verdictClass(word)
		name := strings.TrimPrefix(class, "g-")
		v, ok := ui.Find(name)
		if !ok {
			t.Errorf("verdict %q is drawn with %q, which is no class of internal/ui", word, class)
			continue
		}
		if v.Reconcile != word {
			t.Errorf("verdict %q is drawn as the class %q, which shows %q", word, name, v.Reconcile)
		}
		for _, want := range []string{
			"." + class + "{",                                           // the rules of the classes use the tokens ...
			"--" + name + ":", "--" + name + "-t:", "--" + name + "-f:", // ... and the three colors are defined
			`.badge.` + class + `:before`, `content:"` + v.Glyph + `"`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("verdict %q (%s): the stylesheet has no %q", word, name, want)
			}
		}
	}
	// A verdict of your own key is a green check on the chip of the agent.
	if m, _ := ui.Find("mine"); !strings.Contains(css, ".mine:before{content:\""+m.Glyph+"\"") {
		t.Error("the mine chip has no glyph")
	}
	// The three schemes define the same tokens: light, dark, and print (which reuses the light ones).
	if strings.Count(css, "--invalid-f:") != 3 {
		t.Errorf("--invalid-f is defined %d times, want 3 (light, dark, print)", strings.Count(css, "--invalid-f:"))
	}
}

// TestReportTrafficUsesTheTrafficTokens: the timelines draw let-through and refused requests with the colors of
// the gateway everywhere else.
func TestReportTrafficUsesTheTrafficTokens(t *testing.T) {
	for _, want := range []string{".tl-gw{fill:var(--traffic-through-f)}", ".tl-bad{fill:var(--traffic-refused-f)"} {
		if !strings.Contains(css, want) {
			t.Errorf("the stylesheet has no %q", want)
		}
	}
}
