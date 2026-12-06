package tui

import (
	"strings"
	"testing"
)

func TestResolveThemeHonorsNoColor(t *testing.T) {
	reset := func() {
		t.Setenv("NO_COLOR", "")
		t.Setenv("AGENT_TAG_THEME", "")
		t.Setenv("TERM", "xterm-256color")
	}
	cases := []struct {
		name  string
		env   map[string]string
		flag  string
		want  string
		wants string // error text, if any
	}{
		{"default is the terminal's own colors", nil, "", "ansi", ""},
		{"NO_COLOR selects mono", map[string]string{"NO_COLOR": "1"}, "", "mono", ""},
		{"NO_COLOR with any non-empty value", map[string]string{"NO_COLOR": "false"}, "", "mono", ""},
		{"an empty NO_COLOR is ignored", map[string]string{"NO_COLOR": ""}, "", "ansi", ""},
		{"TERM=dumb has no colors", map[string]string{"TERM": "dumb"}, "", "mono", ""},
		{"the flag overrides NO_COLOR", map[string]string{"NO_COLOR": "1"}, "dark", "dark", ""},
		{"the environment theme overrides NO_COLOR", map[string]string{"NO_COLOR": "1", "AGENT_TAG_THEME": "light"}, "", "light", ""},
		{"the flag wins over the environment theme", map[string]string{"AGENT_TAG_THEME": "light"}, "contrast", "contrast", ""},
		{"auto is the default", map[string]string{"NO_COLOR": "1"}, "auto", "mono", ""},
		{"names are not case sensitive", nil, "DARK", "dark", ""},
		{"an unknown theme is reported", nil, "neon", "ansi", `unknown theme "neon"`},
	}
	for _, c := range cases {
		reset()
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		th, msg := ResolveTheme(c.flag)
		if th == nil || th.Name != c.want {
			t.Errorf("%s: got %v, want %s", c.name, th, c.want)
		}
		if (msg == "") != (c.wants == "") || !strings.Contains(msg, c.wants) {
			t.Errorf("%s: message %q, want it to contain %q", c.name, msg, c.wants)
		}
	}
}

func TestEveryThemeIsDefined(t *testing.T) {
	for _, n := range ThemeNames {
		th := ThemeByName(n)
		if th == nil || th.Name != n {
			t.Fatalf("theme %s: %v", n, th)
		}
		if th.Colors == (n == "mono") {
			t.Errorf("theme %s: Colors is %v", n, th.Colors)
		}
	}
	if ThemeByName("nope") != nil {
		t.Error("an unknown theme is nil")
	}
}

func TestSGR(t *testing.T) {
	cases := []struct {
		st   Style
		want string
	}{
		{Plain(), "\x1b[0m"},
		{Plain().bold(), "\x1b[0;1m"},
		{fg(2), "\x1b[0;32m"},
		{fg(9).bold(), "\x1b[0;1;91m"},
		{fg(203).on(238), "\x1b[0;38;5;203;48;5;238m"},
		{Plain().reverse().dim().underline(), "\x1b[0;2;4;7m"},
		{fg(0).on(10), "\x1b[0;30;102m"},
	}
	for _, c := range cases {
		if got := c.st.sgr(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.st, got, c.want)
		}
	}
}
