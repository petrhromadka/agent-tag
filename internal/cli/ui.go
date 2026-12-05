package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Terminal output helpers shared by every command: colour that is only used
// on a terminal, aligned tables, key/value blocks and checklists. Nothing in
// here is used for --json output, and text that scripts parse (a token, a tag
// id on its own line, CSV) is never styled.

// style paints text with ANSI SGR codes when on is true and returns it
// unchanged otherwise.
type style struct{ on bool }

func (s style) paint(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s style) bold(t string) string   { return s.paint("1", t) }
func (s style) dim(t string) string    { return s.paint("2", t) }
func (s style) red(t string) string    { return s.paint("31", t) }
func (s style) green(t string) string  { return s.paint("32", t) }
func (s style) yellow(t string) string { return s.paint("33", t) }

// state colours a status word: green for good, yellow for a warning, red for
// a failure. Words it does not know stay plain.
func (s style) state(word string) string {
	switch word {
	case "valid", "running", "attached", "verified", "pass", "ok", "trusted", "current":
		return s.green(word)
	case "skip":
		return s.dim(word)
	case "unverified", "stale", "warn", "untagged", "not-yet-valid", "other-owner":
		return s.yellow(word)
	case "expired", "revoked", "invalid", "claim-invalid", "fail", "untrusted":
		return s.red(word)
	}
	return word
}

// colorOn reports whether output to w may use colour: only when w is a
// terminal, TERM is not "dumb", and NO_COLOR is unset or empty
// (https://no-color.org). AGENT_TAG_COLOR=never or always overrides the
// terminal check, but never NO_COLOR.
func colorOn(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	switch os.Getenv("AGENT_TAG_COLOR") {
	case "never":
		return false
	case "always":
		return true
	}
	if t := os.Getenv("TERM"); t == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	return ok && enableColor(f)
}

// outStyle and errStyle are the styles of stdout and stderr: each stream
// decides for itself, so 'agent-tag list | less' stays plain while its
// errors on a terminal are coloured.
func (a *App) outStyle() style { return style{on: !a.jsonMode() && colorOn(a.Stdout)} }
func (a *App) errStyle() style { return style{on: !a.jsonMode() && colorOn(a.Stderr)} }

// visibleWidth is the number of terminal columns text takes, not counting
// ANSI escape sequences.
func visibleWidth(text string) int {
	n := 0
	for i := 0; i < len(text); {
		if text[i] == 0x1b && i+1 < len(text) && text[i+1] == '[' {
			j := i + 2
			for j < len(text) && (text[j] < '@' || text[j] > '~') {
				j++
			}
			i = j + 1
			continue
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		n++
		i += size
	}
	return n
}

func pad(text string, width int, right bool) string {
	gap := width - visibleWidth(text)
	if gap <= 0 {
		return text
	}
	if right {
		return strings.Repeat(" ", gap) + text
	}
	return text + strings.Repeat(" ", gap)
}

// column is one table column; a right-aligned column holds numbers.
type column struct {
	Title string
	Right bool
}

// writeTable prints an aligned table: a bold header row, two spaces between
// columns, no trailing blanks. Cells may carry ANSI styling.
func writeTable(w io.Writer, st style, cols []column, rows [][]string) {
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = visibleWidth(c.Title)
	}
	for _, r := range rows {
		for i := range cols {
			if i < len(r) {
				widths[i] = max(widths[i], visibleWidth(r[i]))
			}
		}
	}
	line := func(cells []string, head bool) {
		var b strings.Builder
		for i, c := range cols {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			if i > 0 {
				b.WriteString("  ")
			}
			if i == len(cols)-1 && !c.Right {
				b.WriteString(cell) // no trailing padding
				continue
			}
			b.WriteString(pad(cell, widths[i], c.Right))
		}
		out := strings.TrimRight(b.String(), " ")
		if head {
			out = st.bold(out)
		}
		fmt.Fprintln(w, out)
	}
	titles := make([]string, len(cols))
	for i, c := range cols {
		titles[i] = c.Title
	}
	line(titles, true)
	for _, r := range rows {
		line(r, false)
	}
}

// field is one line of a key/value block.
type field struct{ Key, Value string }

// writeFields prints key/value lines with the values aligned, the keys dim:
//
//	owner:    Petr Hromadka
//	expires:  2027-03-01T12:00:00Z
func writeFields(w io.Writer, st style, indent string, fields []field) {
	writeFieldsMin(w, st, indent, 0, fields)
}

// writeFieldsMin is writeFields with the key column at least minKey wide.
func writeFieldsMin(w io.Writer, st style, indent string, minKey int, fields []field) {
	width := minKey
	for _, f := range fields {
		width = max(width, utf8.RuneCountInString(f.Key))
	}
	for _, f := range fields {
		key := pad(f.Key+":", width+1, false)
		fmt.Fprintf(w, "%s%s %s\n", indent, st.dim(key), f.Value)
	}
}

// writeHeading prints a bold heading line.
func writeHeading(w io.Writer, st style, title string) {
	fmt.Fprintln(w, st.bold(title))
}
