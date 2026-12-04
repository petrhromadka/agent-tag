package cli

import (
	"bytes"
	"testing"
	"time"
)

func TestParseTTL(t *testing.T) {
	ok := map[string]time.Duration{
		"90d": 90 * 24 * time.Hour, "1d": 24 * time.Hour, "36h": 36 * time.Hour, "1s": time.Second,
	}
	for in, want := range ok {
		if got, err := parseTTL(in); err != nil || got != want {
			t.Errorf("parseTTL(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0d", "-1d", "xd", "-5h", "abc", "1.5d"} {
		if _, err := parseTTL(in); err == nil {
			t.Errorf("parseTTL(%q) succeeded, want an error", in)
		}
	}
}

func TestWithoutEnvIsCaseInsensitiveAndKeepsOthers(t *testing.T) {
	env := []string{"PATH=/bin", "agent_tag_id=old", "AGENT_TAG_TOKEN=old", "KEEP=1", "X=agent_tag_id=inside"}
	got := withoutEnv(env, []string{"AGENT_TAG_ID", "AGENT_TAG_TOKEN", ""})
	want := []string{"PATH=/bin", "KEEP=1", "X=agent_tag_id=inside"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errb, Version: "test"}
	for _, args := range [][]string{{}, {"nope"}, {"issue"}, {"verify"}, {"run"}, {"run", "--tag", "x"}, {"revoke"}, {"trust"}} {
		if code := app.Run(args); code != exitUsage {
			t.Errorf("Run(%v) = %d, want %d", args, code, exitUsage)
		}
	}
	if code := app.Run([]string{"version"}); code != 0 || out.String() != "agent-tag test\n" {
		t.Errorf("version: code %d, output %q", code, out.String())
	}
}
