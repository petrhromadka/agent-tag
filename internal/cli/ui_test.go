package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestVisibleWidthIgnoresANSI(t *testing.T) {
	plain := "valid"
	painted := style{on: true}.green(plain)
	if painted == plain {
		t.Fatal("style{on: true} did not paint")
	}
	if got := visibleWidth(painted); got != len(plain) {
		t.Errorf("visibleWidth(%q) = %d, want %d", painted, got, len(plain))
	}
	if got := visibleWidth("Hromádka"); got != 8 {
		t.Errorf("visibleWidth counts runes: got %d, want 8", got)
	}
}

func TestStyleOffReturnsTextUnchanged(t *testing.T) {
	s := style{}
	for _, got := range []string{s.bold("x"), s.dim("x"), s.red("x"), s.green("x"), s.yellow("x"), s.state("revoked")} {
		if strings.Contains(got, "\x1b") {
			t.Errorf("style off painted %q", got)
		}
	}
}

func TestColorOnRules(t *testing.T) {
	var buf bytes.Buffer
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	t.Setenv("AGENT_TAG_COLOR", "")
	if colorOn(&buf) {
		t.Error("colour on a buffer (not a terminal)")
	}
	t.Setenv("AGENT_TAG_COLOR", "always")
	if !colorOn(&buf) {
		t.Error("AGENT_TAG_COLOR=always did not force colour")
	}
	t.Setenv("NO_COLOR", "1")
	if colorOn(&buf) {
		t.Error("NO_COLOR did not beat AGENT_TAG_COLOR=always")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	// always still forces: TERM=dumb only stops the automatic choice.
	if !colorOn(&buf) {
		t.Error("AGENT_TAG_COLOR=always should win over TERM=dumb")
	}
	t.Setenv("AGENT_TAG_COLOR", "never")
	if colorOn(&buf) {
		t.Error("AGENT_TAG_COLOR=never still coloured")
	}
}

func TestWriteTableAlignsColumnsAndStyledCells(t *testing.T) {
	st := style{on: true}
	rows := [][]string{
		{"agt2_a", "Petr", st.green("valid"), "7"},
		{"agt2_bbbbbb", "Hromádka", st.red("revoked"), "123"},
	}
	cols := []column{{"TAG", false}, {"OWNER", false}, {"STATE", false}, {"PID", true}}

	var colour bytes.Buffer
	writeTable(&colour, st, cols, rows)
	var plain bytes.Buffer
	writeTable(&plain, style{}, cols, [][]string{{"agt2_a", "Petr", "valid", "7"}, {"agt2_bbbbbb", "Hromádka", "revoked", "123"}})

	// The painted table has the same layout as the plain one once the escape
	// sequences are removed.
	if got, want := stripANSI(colour.String()), plain.String(); got != want {
		t.Errorf("painted table differs from the plain one after stripping escapes:\n%s\nwant:\n%s", got, want)
	}
	want := "TAG          OWNER     STATE    PID\n" +
		"agt2_a       Petr      valid      7\n" +
		"agt2_bbbbbb  Hromádka  revoked  123\n"
	if plain.String() != want {
		t.Errorf("table:\n%s\nwant:\n%s", plain.String(), want)
	}
	for _, line := range strings.Split(plain.String(), "\n") {
		if line != strings.TrimRight(line, " ") {
			t.Errorf("trailing blanks in %q", line)
		}
	}
}

func TestWriteFieldsAlignsValues(t *testing.T) {
	var buf bytes.Buffer
	writeFields(&buf, style{}, "  ", []field{{"id", "agt2_x"}, {"fingerprint", "abc"}})
	want := "  id:          agt2_x\n  fingerprint: abc\n"
	if buf.String() != want {
		t.Errorf("fields:\n%q\nwant:\n%q", buf.String(), want)
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && (s[i] < '@' || s[i] > '~') {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
