package report

import (
	"bytes"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// The report draws every color from the tokens of its style sheet (light, dark, and print, which is the light
// one on white), so the contrast of the token pairs is the contrast of the page: 4.5:1 for text (WCAG 1.4.3),
// 3:1 for what is not text (the bars of the timelines, WCAG 1.4.11). The dark scheme once drew the axis text of
// the agent timelines in a color of the light one; this keeps any text of the report, in the HTML or in the SVG,
// from falling below the line in one of the three.

var reportTokenRe = regexp.MustCompile(`--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6}|#[0-9a-fA-F]{3})\b`)

func readReportTokens(s string) map[string]string {
	m := map[string]string{}
	for _, x := range reportTokenRe.FindAllStringSubmatch(s, -1) {
		hex := x[2]
		if len(hex) == 4 { // #fff is #ffffff
			hex = "#" + strings.Repeat(string(hex[1]), 2) + strings.Repeat(string(hex[2]), 2) + strings.Repeat(string(hex[3]), 2)
		}
		m[x[1]] = hex
	}
	return m
}

// block returns the text from the first start in s to the next end after it.
func block(t *testing.T, s, start, end string) string {
	t.Helper()
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatalf("the style sheet has no %q", start)
	}
	j := strings.Index(s[i:], end)
	if j < 0 {
		t.Fatalf("the style sheet has no %q after %q", end, start)
	}
	return s[i : i+j]
}

// reportSchemes returns the tokens of the three schemes: each is the light ones with the overrides of its block.
func reportSchemes(t *testing.T) map[string]map[string]string {
	t.Helper()
	sheet := strings.ReplaceAll(css, "\n", "")
	light := readReportTokens(block(t, sheet, ":root{", "}@media (prefers-color-scheme:dark)"))
	over := func(start, end string) map[string]string {
		m := map[string]string{}
		for k, v := range light {
			m[k] = v
		}
		for k, v := range readReportTokens(block(t, sheet, start, end)) {
			m[k] = v
		}
		return m
	}
	return map[string]map[string]string{
		"light": light,
		"dark":  over("@media (prefers-color-scheme:dark){:root{", "}}"),
		"print": over("@media print{:root{", "}*{"),
	}
}

func relLuminance(hex string) float64 {
	n, _ := strconv.ParseUint(hex[1:], 16, 32)
	ch := func(c float64) float64 {
		c /= 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(float64(n>>16&255)) + 0.7152*ch(float64(n>>8&255)) + 0.0722*ch(float64(n&255))
}

func contrastRatio(a, b string) float64 {
	la, lb := relLuminance(a), relLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// colorFamilies are the verdict, traffic and severity colors: each has the ink (-name), the tint (-t) and the
// fill (-f).
var colorFamilies = []string{"invalid", "untagged", "other", "verified", "mine", "neutral",
	"traffic-through", "traffic-refused", "traffic-error", "traffic-would-refuse", "sev-high", "sev-medium", "sev-low", "sev-info"}

func TestReportTextReachesAA(t *testing.T) {
	for scheme, tok := range reportSchemes(t) {
		check := func(floor float64, fg, bg, what string) {
			t.Helper()
			f, ok1 := tok[fg]
			b, ok2 := tok[bg]
			if !ok1 || !ok2 {
				t.Errorf("%s: no token %q or %q for %s", scheme, fg, bg, what)
				return
			}
			if r := contrastRatio(f, b); r < floor {
				t.Errorf("%s: %s is %s on %s (%s on %s) = %.2f:1, want %.1f:1", scheme, what, fg, bg, f, b, r, floor)
			}
		}
		// The text of the page, and the muted text: the axis, the lane names and the notes of the timelines, the
		// metadata of the cards, the column heads.
		for _, bg := range []string{"bg", "card", "soft"} {
			check(4.5, "text", bg, "body text")
			check(4.5, "muted", bg, "muted text")
		}
		// The ink of a verdict, a traffic class or a severity: on its tint (badges, the number chips), and on the
		// card (the numbers of the tiles, the counts, the changes).
		for _, c := range colorFamilies {
			check(4.5, c, c+"-t", c+" ink")
			check(4.5, c, "card", c+" ink")
		}
		// The labels in the bars: the count in the summary bar, the label inside a bar of a timeline, the glyph of
		// a legend swatch.
		// The two bars whose fill is too light for white text in the light scheme have the dark ink.
		for _, c := range []string{"invalid", "other", "verified"} {
			check(4.5, "on-bar", c+"-f", "the label in a "+c+" bar")
		}
		for _, c := range []string{"untagged", "traffic-through"} {
			check(4.5, "on-bar-dk", c+"-f", "the label in a "+c+" bar")
		}
		// What is not text: the bars of the timelines against the card.
		for _, c := range []string{"other", "traffic-through", "traffic-refused"} {
			check(3, c+"-f", "card", "the "+c+" bar")
		}
	}
}

// TestTimelineTextHasAFillOfItsOwn: every class the SVG of a timeline writes text in has a fill from the tokens.
// An SVG text without one is drawn black, which is what the dark card showed.
func TestTimelineTextHasAFillOfItsOwn(t *testing.T) {
	sheet := strings.ReplaceAll(css, "\n", "")
	for _, want := range []string{
		".agent-tl .axis{fill:var(--muted);",
		".agent-tl .axis.on{fill:var(--on-bar);",
		".agent-tl .axis.on.dk{fill:var(--on-bar-dk)}",
	} {
		if !strings.Contains(sheet, want) {
			t.Errorf("the style sheet has no %q: the text of the timelines would be drawn black", want)
		}
	}
	rep := Build(Options{}, []*reconcile.Report{reconcileWithTimelines(3)}, []string{"reconcile.json"}, nil, nil)
	var b bytes.Buffer
	if err := rep.WriteHTML(&b); err != nil {
		t.Fatal(err)
	}
	h := b.String()
	for _, m := range regexp.MustCompile(`<text class="([^"]*)"`).FindAllStringSubmatch(h, -1) {
		for _, class := range strings.Fields(m[1]) {
			if class != "axis" && class != "dim" && class != "on" && class != "dk" {
				t.Errorf("a timeline text has the class %q, which no rule gives a fill", class)
			}
		}
	}
}

var tokenNameRe = regexp.MustCompile(`--([a-z0-9-]+):`)

// TestPrintUsesTheLightTokens: the paper is white whatever the screen of the person who prints prefers, so the
// print block sets every token the dark block sets (and the controls of the screen are hidden, and a finding is
// kept whole).
func TestPrintUsesTheLightTokens(t *testing.T) {
	sheet := strings.ReplaceAll(css, "\n", "")
	dark := block(t, sheet, "@media (prefers-color-scheme:dark){:root{", "}}")
	printed := block(t, sheet, "@media print{:root{", "}*{")
	have := map[string]bool{}
	for _, m := range tokenNameRe.FindAllStringSubmatch(printed, -1) {
		have[m[1]] = true
	}
	for _, m := range tokenNameRe.FindAllStringSubmatch(dark, -1) {
		if !have[m[1]] {
			t.Errorf("the dark scheme sets --%s and printing does not set it back: it would print dark", m[1])
		}
	}
	for _, want := range []string{
		"nav,.skip{display:none}",                                  // the controls
		".card,tr,figure,.actions li,.tile,.finding,.findings li,", // a finding is kept whole
		"-webkit-print-color-adjust:exact;print-color-adjust:exact",
	} {
		if !strings.Contains(sheet[strings.Index(sheet, "@media print"):], want) {
			t.Errorf("the print block has no %q", want)
		}
	}
}
