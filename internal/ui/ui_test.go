package ui_test

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

const root = "../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n") // a checkout on Windows has CRLF
}

// TestGeneratedFilesAreCurrent fails when a renderer's copy of the tokens is not what tokens.go says.
func TestGeneratedFilesAreCurrent(t *testing.T) {
	stale, err := ui.Generate(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) > 0 {
		t.Errorf("out of date: %v: run 'go generate ./internal/ui'", stale)
	}
}

// TestEveryVerdictOfTheReconcilerHasAClass: a new verdict word of internal/reconcile fails here until it has a
// token (colour, glyph, word), which the three renderers then get by generation.
func TestEveryVerdictOfTheReconcilerHasAClass(t *testing.T) {
	for _, word := range reconcile.AllVerdicts {
		if len(ui.ByReconcile(word)) == 0 {
			t.Errorf("the verdict %q has no class in internal/ui/tokens.go", word)
		}
	}
	for _, v := range ui.Verdicts {
		known := false
		for _, word := range reconcile.AllVerdicts {
			known = known || word == v.Reconcile
		}
		if !known {
			t.Errorf("the class %q names the verdict %q, which internal/reconcile does not have", v.Name, v.Reconcile)
		}
	}
}

// TestGlyphsAreFixed: × ! ◇ ○ ✓ everywhere, one for each class, and an ASCII stand-in and a bar fill that are
// not shared either.
func TestGlyphsAreFixed(t *testing.T) {
	want := map[string]string{"invalid": "×", "untagged": "!", "other": "◇", "verified": "○", "mine": "✓"}
	if len(ui.Verdicts) != len(want) {
		t.Fatalf("%d verdict classes, want %d", len(ui.Verdicts), len(want))
	}
	seen := map[string]string{}
	for _, v := range ui.Verdicts {
		if v.Glyph != want[v.Name] {
			t.Errorf("class %s has the glyph %q, want %q", v.Name, v.Glyph, want[v.Name])
		}
		for kind, s := range map[string]string{"glyph": v.Glyph, "ascii": v.ASCII, "fill": v.Fill, "ascii fill": v.ASCIIFill} {
			key := kind + " " + s
			if s == "" {
				t.Errorf("class %s has no %s", v.Name, kind)
			}
			if other, dup := seen[key]; dup {
				t.Errorf("classes %s and %s share the %s %q", other, v.Name, kind, s)
			}
			seen[key] = v.Name
		}
	}
}

var hexRe = regexp.MustCompile(`^#[0-9a-f]{6}$`)

func TestTokensAreComplete(t *testing.T) {
	for _, g := range ui.Groups() {
		names := map[string]bool{}
		for _, tok := range g.Tokens {
			id := g.Prefix + tok.Name
			if names[id] || tok.Name == "" || tok.Word == "" {
				t.Errorf("token %q is empty or listed twice", id)
			}
			names[id] = true
			for theme, tone := range map[string]ui.Tone{"light": tok.Light, "dark": tok.Dark} {
				for kind, c := range map[string]string{"bg": tone.BG, "ink": tone.Ink, "bar": tone.Bar} {
					if !hexRe.MatchString(c) {
						t.Errorf("%s %s %s is %q, want #rrggbb", id, theme, kind, c)
					}
				}
			}
		}
	}
	for _, name := range []string{"through", "refused", "error", "would-refuse"} {
		found := false
		for _, tok := range ui.Traffic {
			found = found || tok.Name == name
		}
		if !found {
			t.Errorf("no traffic token %q", name)
		}
	}
}

func channel(c float64) float64 {
	c /= 255
	if c <= 0.03928 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func luminance(hex string) float64 {
	n, _ := strconv.ParseUint(hex[1:], 16, 32)
	return 0.2126*channel(float64(n>>16&255)) + 0.7152*channel(float64(n>>8&255)) + 0.0722*channel(float64(n&255))
}

func ratio(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestContrast: the ink reads on its tint (4.5:1), the mark shows on the surfaces the dashboard and the report
// put it on (3:1), and the text that the report prints on a bar reads on it (3:1, for bold figures).
func TestContrast(t *testing.T) {
	surfaces := map[string][]string{
		"light": {"#ffffff", "#f3f5f9", "#f0f3f8", "#f4f6f8"}, // dashboard surface, bg, surface-2; report bg
		"dark":  {"#121825", "#0b0f17", "#182030", "#171c23", "#0f1318"},
	}
	onBar := map[string]string{"light": "#ffffff", "dark": "#0f1318"}
	for _, g := range ui.Groups() {
		for _, tok := range g.Tokens {
			for theme, tone := range map[string]ui.Tone{"light": tok.Light, "dark": tok.Dark} {
				id := g.Prefix + tok.Name + " " + theme
				if r := ratio(tone.Ink, tone.BG); r < 4.5 {
					t.Errorf("%s: ink on its tint is %.2f:1, want 4.5", id, r)
				}
				for _, s := range surfaces[theme] {
					if r := ratio(tone.Bar, s); r < 3 {
						t.Errorf("%s: the mark on %s is %.2f:1, want 3", id, s, r)
					}
					if r := ratio(tone.Ink, s); r < 4.5 {
						t.Errorf("%s: the ink on %s is %.2f:1, want 4.5", id, s, r)
					}
				}
				if r := ratio(onBar[theme], tone.Bar); r < 3 {
					t.Errorf("%s: text on the mark is %.2f:1, want 3", id, r)
				}
			}
		}
	}
}

var propRe = regexp.MustCompile(`--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b`)

// TestDashboardDefinesEveryToken: app.css has the three colours of every token in the light and the dark theme,
// with the values of the table, and core.js draws the class with the glyph's icon and the word of the table.
func TestDashboardDefinesEveryToken(t *testing.T) {
	css := read(t, ui.DashboardCSS)
	i := strings.Index(css, "@media screen and (prefers-color-scheme: dark)")
	if i < 0 {
		t.Fatal("app.css has no dark theme")
	}
	themes := map[string]map[string]string{"light": {}, "dark": {}}
	for theme, part := range map[string]string{"light": css[:i], "dark": css[i:]} {
		for _, m := range propRe.FindAllStringSubmatch(part, -1) {
			themes[theme][m[1]] = m[2]
		}
	}
	for _, g := range ui.Groups() {
		for _, tok := range g.Tokens {
			for theme, tone := range map[string]ui.Tone{"light": tok.Light, "dark": tok.Dark} {
				for kind, want := range map[string]string{"bg": tone.BG, "ink": tone.Ink, "bar": tone.Bar} {
					name := g.Prefix + tok.Name + "-" + kind
					if got := themes[theme][name]; got != want {
						t.Errorf("app.css %s theme: --%s is %q, want %q", theme, name, got, want)
					}
				}
			}
		}
	}
	js := read(t, "internal/dashboard/web/core.js")
	keys := map[string]string{"invalid": "claim-invalid", "untagged": "untagged", "other": "other-owner", "verified": "verified", "mine": "mine"}
	for _, v := range ui.Verdicts {
		line := "{ key: '" + keys[v.Name] + "', label: '" + v.Word + "', "
		at := strings.Index(js, line)
		if at < 0 {
			t.Errorf("core.js CATS has no entry %q", line)
			continue
		}
		rest := js[at:]
		rest = rest[:strings.Index(rest, "\n")]
		if !strings.Contains(rest, "icon: '"+v.Icon+"'") || !strings.Contains(rest, "help: '"+v.Help+"'") {
			t.Errorf("core.js CATS entry of %s is not the icon %q and the help %q of the table: %s", v.Name, v.Icon, v.Help, rest)
		}
	}
}

// TestSpliceKeepsTheRestOfTheFile: the regions are replaced, the lines around them are not.
func TestSpliceKeepsTheRestOfTheFile(t *testing.T) {
	css := read(t, ui.DashboardCSS)
	out, err := ui.DashboardSource(css)
	if err != nil {
		t.Fatal(err)
	}
	if out != css {
		t.Error("app.css is not what the generator makes of it")
	}
	if _, err := ui.DashboardSource("no markers here"); err == nil {
		t.Error("a file without regions was accepted")
	}
}
