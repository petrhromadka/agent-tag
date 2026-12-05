package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Sanitize makes text from the outside (process names, owners, reasons, log
// lines) safe to draw: control characters, which could move the cursor or
// change the terminal's state, and bidirectional overrides, which could
// reorder what a person reads, become '?'; runs of white space become one
// space.
func Sanitize(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case r == utf8.RuneError || r == 0xFEFF:
			r = '?'
		case unicode.IsSpace(r) || r == 0x85:
			space = true
			continue
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0), r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
			r = '?'
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// RuneWidth is how many terminal cells r takes: 0 for marks and zero-width
// characters, 2 for East Asian wide characters and emoji, otherwise 1.
func RuneWidth(r rune) int {
	switch {
	case r == 0 || r < 0x20 || (r >= 0x7f && r < 0xa0):
		return 0
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0xa4cf, r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff, r >= 0xfe30 && r <= 0xfe6f, r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1f64f, r >= 0x1f900 && r <= 0x1f9ff,
		r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

// Width is the number of terminal cells s takes.
func Width(s string) int {
	n := 0
	for _, r := range s {
		n += RuneWidth(r)
	}
	return n
}

// Truncate shortens s to at most w cells, ending it with an ellipsis ("..."
// in ASCII mode) when it was cut.
func Truncate(s string, w int, ascii bool) string {
	if w <= 0 {
		return ""
	}
	if Width(s) <= w {
		return s
	}
	ell := "…"
	if ascii {
		ell = "..."
	}
	if w <= Width(ell) {
		return strings.Repeat(".", w)
	}
	limit := w - Width(ell)
	var b strings.Builder
	n := 0
	for _, r := range s {
		rw := RuneWidth(r)
		if n+rw > limit {
			break
		}
		b.WriteRune(r)
		n += rw
	}
	return b.String() + ell
}

// Pad returns s cut or padded with spaces to exactly w cells; right aligns
// it to the right edge.
func Pad(s string, w int, right, ascii bool) string {
	s = Truncate(s, w, ascii)
	gap := w - Width(s)
	if gap <= 0 {
		return s
	}
	if right {
		return strings.Repeat(" ", gap) + s
	}
	return s + strings.Repeat(" ", gap)
}

// Wrap breaks s into lines of at most w cells, at spaces where it can and
// inside long words (paths, hashes) where it cannot.
func Wrap(s string, w int) []string {
	if w < 1 {
		w = 1
	}
	var lines []string
	var cur strings.Builder
	n := 0
	flush := func() {
		lines = append(lines, cur.String())
		cur.Reset()
		n = 0
	}
	for _, word := range strings.Fields(s) {
		ww := Width(word)
		switch {
		case n > 0 && n+1+ww <= w:
			cur.WriteByte(' ')
			n++
		case n > 0:
			flush()
		}
		if ww <= w {
			cur.WriteString(word)
			n += ww
			continue
		}
		// A word longer than a line is cut where the line ends.
		for _, r := range word {
			rw := RuneWidth(r)
			if n+rw > w {
				flush()
			}
			cur.WriteRune(r)
			n += rw
		}
	}
	if n > 0 || len(lines) == 0 {
		flush()
	}
	return lines
}

// Uptime formats a duration the way top does: "12s", "5m07s", "3h12m",
// "2d04h".
func Uptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int64(d / time.Second)
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	case s < 86400:
		return fmt.Sprintf("%dh%02dm", s/3600, s%3600/60)
	case s < 100*86400:
		return fmt.Sprintf("%dd%02dh", s/86400, s%86400/3600)
	}
	return fmt.Sprintf("%dd", s/86400)
}

// ShortID shortens a tag id for a table cell: "agt2_56475aa7…". The
// whole id is in the detail pane.
func ShortID(id string, ascii bool) string {
	const keep = 13 // "agt2_" and the first 8 hex digits of the key
	if len(id) <= keep+1 {
		return id
	}
	if ascii {
		return id[:keep] + "~"
	}
	return id[:keep] + "…"
}
