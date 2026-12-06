// Package tui is the terminal user interface of 'agent-tag top': a model of
// what is on screen (which rows exist, which is selected, how they are
// sorted and filtered), a view that draws the model onto a character canvas,
// and a small terminal layer that puts the canvas on a real terminal
// (raw mode, alternate screen, key parsing, flicker-free redraws). The
// model and the view never touch a terminal, so tests drive them with a
// fake one.
package tui

import (
	"os"
	"strconv"
	"strings"
)

// Color is a terminal color: -1 is the terminal's default, 0-15 the ANSI
// colors of the terminal's own palette, 16-255 the xterm 256-color palette.
type Color int16

// Default is the terminal's default foreground or background.
const Default Color = -1

// Style is how a run of text looks. The zero Style is plain text in the
// terminal's default colors; use Plain for a Style with default colors.
type Style struct {
	FG, BG    Color
	Bold      bool
	Dim       bool
	Underline bool
	Reverse   bool
}

// Plain returns the style of unstyled text.
func Plain() Style { return Style{FG: Default, BG: Default} }

// fg returns the plain style with a foreground color.
func fg(c Color) Style { s := Plain(); s.FG = c; return s }

func (s Style) bold() Style      { s.Bold = true; return s }
func (s Style) dim() Style       { s.Dim = true; return s }
func (s Style) reverse() Style   { s.Reverse = true; return s }
func (s Style) underline() Style { s.Underline = true; return s }

func (s Style) on(bg Color) Style { s.BG = bg; return s }

// sgr returns the escape sequence that switches to s from any other style.
func (s Style) sgr() string {
	var b strings.Builder
	b.WriteString("\x1b[0")
	if s.Bold {
		b.WriteString(";1")
	}
	if s.Dim {
		b.WriteString(";2")
	}
	if s.Underline {
		b.WriteString(";4")
	}
	if s.Reverse {
		b.WriteString(";7")
	}
	writeColor(&b, s.FG, 30, 90, "38")
	writeColor(&b, s.BG, 40, 100, "48")
	b.WriteByte('m')
	return b.String()
}

func writeColor(b *strings.Builder, c Color, base, bright int, ext string) {
	switch {
	case c < 0:
	case c < 8:
		b.WriteString(";" + strconv.Itoa(base+int(c)))
	case c < 16:
		b.WriteString(";" + strconv.Itoa(bright+int(c)-8))
	default:
		b.WriteString(";" + ext + ";5;" + strconv.Itoa(int(c)))
	}
}

// Theme is a set of styles for the roles the view draws.
type Theme struct {
	Name string
	// Colors says whether the theme uses colors; false for mono, which
	// keeps to bold, dim, underline and reverse video.
	Colors bool

	Normal  Style
	Dim     Style // secondary text, labels
	Bar     Style // the header band; its background is put under everything on the first row
	Title   Style
	TabOn   Style
	TabOff  Style
	Head    Style // column headers
	Sel     Style // the selected row: Reverse and/or BG are applied over the row's own styles
	Rule    Style
	Key     Style // a key in the help bar
	Hint    Style // the words next to it
	Err     Style
	Warn    Style
	Overlay Style // help and notes boxes

	// Class holds the text style of each verdict class, Badge the style of
	// the badge that names it.
	Class [numClasses]Style
	Badge [numClasses]Style
}

// ThemeNames lists the themes in the order 't' cycles through them.
var ThemeNames = []string{"ansi", "dark", "light", "contrast", "mono"}

// classes: mine, other, invalid, untagged. Each theme sets its colors in
// that order.
func newTheme(name string, colors bool, normal, dim, sel Style, class, badge [numClasses]Style) *Theme {
	t := &Theme{Name: name, Colors: colors, Normal: normal, Dim: dim, Sel: sel, Class: class, Badge: badge}
	t.Bar = normal
	t.Title = normal.bold()
	t.TabOn = normal.bold().reverse()
	t.TabOff = dim
	t.Head = normal.bold()
	t.Rule = dim
	t.Key = normal.bold()
	t.Hint = dim
	t.Overlay = normal
	return t
}

// ThemeByName returns the theme with this name, or nil. "auto" is not a
// theme; see ResolveTheme.
func ThemeByName(name string) *Theme {
	p := Plain()
	switch strings.ToLower(name) {
	case "ansi":
		// The terminal's own palette: right on any background.
		t := newTheme("ansi", true, p, p.dim(), p.reverse(),
			[numClasses]Style{fg(2), fg(6), fg(1).bold(), fg(3)},
			[numClasses]Style{fg(2).bold(), fg(6).bold(), fg(1).bold(), fg(3).bold()})
		t.Err, t.Warn = fg(1).bold(), fg(3)
		return t
	case "dark":
		t := newTheme("dark", true, fg(252), fg(244), p.on(238),
			[numClasses]Style{fg(114), fg(110), fg(203).bold(), fg(221)},
			[numClasses]Style{fg(114).bold(), fg(110).bold(), fg(203).bold(), fg(221).bold()})
		t.Bar = fg(252).on(236)
		t.Title = fg(255).bold()
		t.TabOn = fg(16).on(110).bold()
		t.Head = fg(250).bold().underline()
		t.Key = fg(221).bold()
		t.Err, t.Warn = fg(203).bold(), fg(221)
		return t
	case "light":
		t := newTheme("light", true, fg(235), fg(243), p.on(254),
			[numClasses]Style{fg(28), fg(25), fg(160).bold(), fg(130)},
			[numClasses]Style{fg(28).bold(), fg(25).bold(), fg(160).bold(), fg(130).bold()})
		t.Bar = fg(235).on(253)
		t.Title = fg(16).bold()
		t.TabOn = fg(255).on(25).bold()
		t.Head = fg(238).bold().underline()
		t.Key = fg(25).bold()
		t.Err, t.Warn = fg(160).bold(), fg(130)
		return t
	case "contrast":
		// Bright colors, bold text and reverse-video badges, for low-contrast
		// displays and projectors.
		t := newTheme("contrast", true, p, p.bold(), p.reverse().bold(),
			[numClasses]Style{fg(10).bold(), fg(14).bold(), fg(9).bold(), fg(11).bold()},
			[numClasses]Style{fg(0).on(10).bold(), fg(0).on(14).bold(), fg(15).on(9).bold(), fg(0).on(11).bold()})
		t.Dim = p
		t.Hint = p
		t.Rule = p.bold()
		t.Err, t.Warn = fg(9).bold(), fg(11).bold()
		return t
	case "mono":
		// No colors, for NO_COLOR and monochrome terminals: the badge words
		// and symbols carry the verdicts, bold marks what needs attention.
		t := newTheme("mono", false, p, p.dim(), p.reverse(),
			[numClasses]Style{p, p, p.bold(), p},
			[numClasses]Style{p, p, p.bold(), p})
		t.Err, t.Warn = p.bold(), p.bold()
		return t
	}
	return nil
}

// ResolveTheme picks the theme. An explicit name (the --theme flag, then
// $AGENT_TAG_THEME) wins; otherwise $NO_COLOR (any non-empty value, see
// no-color.org) and TERM=dumb select the mono theme, and the terminal's own
// palette ("ansi") is the default. It returns the theme, or an error text
// when the name is unknown.
func ResolveTheme(flagName string) (*Theme, string) {
	name := flagName
	if name == "" {
		name = os.Getenv("AGENT_TAG_THEME")
	}
	if name != "" && !strings.EqualFold(name, "auto") {
		if t := ThemeByName(name); t != nil {
			return t, ""
		}
		return ThemeByName("ansi"), "unknown theme " + strconv.Quote(name) + ": want auto, " + strings.Join(ThemeNames, ", ")
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return ThemeByName("mono"), ""
	}
	return ThemeByName("ansi"), ""
}
