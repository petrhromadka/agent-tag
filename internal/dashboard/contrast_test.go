package dashboard

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The pages use the colour tokens of app.css and no colour of their own, so the contrast the
// tokens reach is the contrast of every page: 4.5:1 for text (WCAG AA), 3:1 for the marks that
// are not text (bars, borders, icons), in the light and in the dark theme. This computes the
// ratios of the token pairs the Fleet, Hosts and Changes pages put on top of each other.

var tokenRe = regexp.MustCompile(`--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b`)

// tokens returns the colour tokens of the light and the dark theme.
func tokens(t *testing.T) (light, dark map[string]string) {
	t.Helper()
	css := strings.ReplaceAll(webFiles(t)["app.css"], "\r\n", "\n") // a checkout on Windows has CRLF
	i := strings.Index(css, "@media screen and (prefers-color-scheme: dark)")
	if i < 0 {
		t.Fatal("app.css has no dark theme")
	}
	j := strings.Index(css[i:], "\n}\n")
	read := func(s string) map[string]string {
		m := map[string]string{}
		for _, x := range tokenRe.FindAllStringSubmatch(s, -1) {
			m[x[1]] = x[2]
		}
		return m
	}
	light = read(css[:i])
	dark = read(css[i : i+j])
	for k, v := range light {
		if _, ok := dark[k]; !ok {
			dark[k] = v
		}
	}
	return light, dark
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

func TestFleetPagesReachTheContrastOfTheTokens(t *testing.T) {
	light, dark := tokens(t)
	if light["bg"] == "" || light["bg"] == dark["bg"] || light["mine-bar"] == dark["mine-bar"] {
		t.Fatalf("the two themes were not read apart: bg %q and %q", light["bg"], dark["bg"])
	}
	surfaces := []string{"bg", "surface", "surface-2", "surface-3", "row-hover"}
	type pair struct {
		fg, bg string
		min    float64
	}
	var pairs []pair
	for _, s := range surfaces {
		pairs = append(pairs, pair{"text", s, 4.5}, pair{"muted", s, 4.5}, pair{"accent", s, 4.5})
	}
	pairs = append(pairs, pair{"text", "accent-soft", 4.5}, pair{"muted", "accent-soft", 4.5}, pair{"accent-ink", "accent", 4.5}, pair{"focus", "surface", 3})
	for _, v := range []string{"mine", "verified", "other", "invalid", "untagged", "neutral"} {
		// Badges and banners: the tone's ink on its background and on the page.
		pairs = append(pairs, pair{v + "-ink", v + "-bg", 4.5}, pair{v + "-ink", "surface", 4.5})
		// Bars, segments and keys: marks on the surfaces they sit on.
		pairs = append(pairs, pair{v + "-bar", "surface", 3}, pair{v + "-bar", "surface-3", 3})
	}
	pairs = append(pairs, pair{"border-strong", "surface", 3}, pair{"border-strong", "bg", 3})

	for name, theme := range map[string]map[string]string{"light": light, "dark": dark} {
		for _, p := range pairs {
			fg, ok1 := theme[p.fg]
			bg, ok2 := theme[p.bg]
			if !ok1 || !ok2 {
				t.Errorf("%s: no token --%s or --%s", name, p.fg, p.bg)
				continue
			}
			if r := ratio(fg, bg); r < p.min {
				t.Errorf("%s theme: --%s (%s) on --%s (%s) is %.2f:1, want %.1f:1", name, p.fg, fg, p.bg, bg, r, p.min)
			}
		}
	}
}

func TestFleetStylesUseOnlyTokensForColour(t *testing.T) {
	css := webFiles(t)["fleet.css"]
	light, _ := tokens(t)
	for _, m := range regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(|\boklch\(|\blab\(`).FindAllString(css, -1) {
		t.Errorf("fleet.css has the colour literal %q: use a token of app.css so the contrast holds in both themes", m)
	}
	for _, m := range regexp.MustCompile(`var\(--([a-z0-9-]+)`).FindAllStringSubmatch(css, -1) {
		name := m[1]
		if _, ok := light[name]; ok {
			continue
		}
		switch name {
		case "sp-1", "sp-2", "sp-3", "sp-4", "sp-5", "sp-6", "sp-8", "sp-10", "fs-xs", "fs-note", "fs-sm", "fs-md", "fs-lg", "fs-xl",
			"radius", "radius-sm", "gap", "sans", "mono", "shadow", "shadow-md", "t", "t-ink":
		default:
			t.Errorf("fleet.css uses var(--%s), which app.css does not define", name)
		}
	}
	// The scripts colour nothing: every mark takes its colour from a data-cat class.
	for _, f := range []string{"fleet.js", "hosts.js"} {
		if m := regexp.MustCompile(`\.style\.(?:color|background\w*|fill|stroke)\b`).FindString(webFiles(t)[f]); m != "" {
			t.Errorf("%s sets %s: colours come from the stylesheet", f, m)
		}
	}
}
