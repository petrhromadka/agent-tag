package cli

import (
	"runtime"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/tui"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

func TestTopClasses(t *testing.T) {
	cases := []struct {
		verdict string
		mine    bool
		want    tui.Class
	}{
		{reconcile.Verified, true, tui.ClassMine},
		{reconcile.Verified, false, tui.ClassVerified}, // no key of yours: a key you trust
		{reconcile.OtherOwner, false, tui.ClassOther},
		{reconcile.ClaimInvalid, false, tui.ClassInvalid},
		{reconcile.ClaimInvalid, true, tui.ClassInvalid},
		{reconcile.Untagged, false, tui.ClassUntagged},
		{"something-new", false, tui.ClassUntagged},
	}
	for _, c := range cases {
		if got := classOf(c.verdict, c.mine); got != c.want {
			t.Errorf("classOf(%s, mine=%v) = %v, want %v", c.verdict, c.mine, got, c.want)
		}
	}
}

// TestTopHasAClassForEveryVerdict enumerates the verdicts of internal/reconcile: each lands on a class of the
// verdict language (internal/ui) that shows that verdict, with the glyph of the dashboard and the report.
func TestTopHasAClassForEveryVerdict(t *testing.T) {
	for _, word := range reconcile.AllVerdicts {
		for _, mine := range []bool{false, true} {
			c := classOf(word, mine)
			v, ok := ui.Find(c.Label())
			if !ok {
				t.Errorf("classOf(%s, mine=%v) is %q, which is no class of internal/ui", word, mine, c.Label())
				continue
			}
			if v.Reconcile != word {
				t.Errorf("classOf(%s, mine=%v) is %q, which shows the verdict %q", word, mine, v.Name, v.Reconcile)
			}
			if c.Symbol(false) != v.Glyph {
				t.Errorf("classOf(%s, mine=%v) draws %q, want the glyph %q", word, mine, c.Symbol(false), v.Glyph)
			}
		}
	}
}

func TestTopCharset(t *testing.T) {
	if !useASCII("ascii") || useASCII("unicode") {
		t.Error("an explicit charset wins")
	}
	if runtime.GOOS == "windows" {
		return
	}
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"UTF-8 locale", map[string]string{"LANG": "en_US.UTF-8"}, false},
		{"utf8 spelling", map[string]string{"LC_ALL": "C.utf8"}, false},
		{"LC_ALL beats LANG", map[string]string{"LC_ALL": "C", "LANG": "en_US.UTF-8"}, true},
		{"C locale", map[string]string{"LANG": "C"}, true},
		{"no locale at all", nil, true},
		{"the Linux console", map[string]string{"LANG": "en_US.UTF-8", "TERM": "linux"}, true},
	}
	for _, c := range cases {
		for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG", "TERM"} {
			t.Setenv(k, "")
		}
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		if got := useASCII("auto"); got != c.want {
			t.Errorf("%s: useASCII = %v, want %v", c.name, got, c.want)
		}
	}
}
