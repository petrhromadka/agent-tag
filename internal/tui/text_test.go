package tui

import (
	"strings"
	"testing"
	"time"
)

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"":                   "",
		"plain":              "plain",
		"  two   words \t\n": "two words",
		"a\x1b[31mred":       "a?[31mred",
		"bell\x07":           "bell?",
		"c1\u009bcontrol":    "c1?control",
		"rtl‮override":       "rtl?override",
		"nul\x00byte":        "nul?byte",
		"bad\xffutf8":        "bad?utf8",
		"日本語 and émoji 🙂":    "日本語 and émoji 🙂",
		" nbsp around":       "nbsp around",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWidthTruncatePad(t *testing.T) {
	if Width("abc") != 3 || Width("日本") != 4 || Width("é") != 1 {
		t.Errorf("widths: %d %d %d", Width("abc"), Width("日本"), Width("é"))
	}
	cases := []struct {
		in    string
		w     int
		ascii bool
		want  string
	}{
		{"hello", 10, false, "hello"},
		{"hello world", 8, false, "hello w…"},
		{"hello world", 8, true, "hello..."},
		{"日本語テキスト", 7, false, "日本語…"},
		{"abc", 0, false, ""},
		{"abcdef", 1, false, "."},
		{"abcdef", 2, true, ".."},
	}
	for _, c := range cases {
		if got := Truncate(c.in, c.w, c.ascii); got != c.want || Width(got) > c.w {
			t.Errorf("Truncate(%q, %d, %v) = %q, want %q", c.in, c.w, c.ascii, got, c.want)
		}
	}
	if got := Pad("ab", 5, false, false); got != "ab   " {
		t.Errorf("Pad left %q", got)
	}
	if got := Pad("ab", 5, true, false); got != "   ab" {
		t.Errorf("Pad right %q", got)
	}
	if got := Pad("abcdefgh", 5, true, true); got != "ab..." {
		t.Errorf("Pad cut %q", got)
	}
}

func TestWrap(t *testing.T) {
	got := Wrap("one two three four five", 9)
	want := []string{"one two", "three", "four five"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("Wrap = %q, want %q", got, want)
	}
	long := Wrap("/very/long/path/without/spaces/at/all", 10)
	for _, l := range long {
		if Width(l) > 10 {
			t.Errorf("line %q is wider than 10", l)
		}
	}
	if strings.Join(long, "") != "/very/long/path/without/spaces/at/all" {
		t.Errorf("a long word is cut without losing text: %q", long)
	}
	if got := Wrap("", 10); len(got) != 1 || got[0] != "" {
		t.Errorf("Wrap of nothing = %q", got)
	}
	for _, l := range Wrap("日本語日本語日本語 テキスト", 5) {
		if Width(l) > 5 {
			t.Errorf("wide line %q is wider than 5", l)
		}
	}
}

func TestUptime(t *testing.T) {
	cases := map[time.Duration]string{
		-time.Second:                       "0s",
		0:                                  "0s",
		59 * time.Second:                   "59s",
		time.Minute:                        "1m00s",
		5*time.Minute + 7*time.Second:      "5m07s",
		3*time.Hour + 12*time.Minute:       "3h12m",
		26*time.Hour + 3*time.Minute:       "1d02h",
		200 * 24 * time.Hour:               "200d",
		99*24*time.Hour + 23*time.Hour:     "99d23h",
		23*time.Hour + 59*time.Minute + 59: "23h59m",
	}
	for d, want := range cases {
		if got := Uptime(d); got != want {
			t.Errorf("Uptime(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestShortID(t *testing.T) {
	id := "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
	if got := ShortID(id, false); got != "agt2_56475aa7…" || Width(got) != 14 {
		t.Errorf("ShortID = %q", got)
	}
	if got := ShortID(id, true); got != "agt2_56475aa7~" {
		t.Errorf("ShortID ascii = %q", got)
	}
	if got := ShortID("agt1_abc", false); got != "agt1_abc" {
		t.Errorf("a short id stays: %q", got)
	}
}
