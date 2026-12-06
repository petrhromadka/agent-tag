//go:build linux

package e2e

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

// TestTopActivityTab drives the real binary on a pseudo-terminal: tab 3 shows
// the tool calls of the action log and of an OTLP file of an agent's
// OpenTelemetry export, and a record appended while top runs shows up without
// a restart.
func TestTopActivityTab(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	logPath := filepath.Join(filepath.Dir(e.active), audit.FileName)
	now := time.Now().UTC()
	rec := func(phase, call, tool, class, summary string, at time.Time) audit.Record {
		return audit.Record{Time: at.Format(time.RFC3339Nano), Phase: phase, Kind: "claude-code", SessionID: "pty-sess", CallID: call,
			Tool: tool, Class: class, Summary: summary, Decision: audit.Allow}
	}
	for _, r := range []audit.Record{
		rec(audit.Pre, "toolu_p1", "Bash", audit.ClassShell, "make", now.Add(-5*time.Second)),
		rec(audit.Post, "toolu_p1", "Bash", audit.ClassShell, "make", now.Add(-3*time.Second)),
	} {
		if err := audit.Append(logPath, r); err != nil {
			t.Fatal(err)
		}
	}
	otlp := filepath.Join(t.TempDir(), "codex.otlp.jsonl")
	line := `{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"pty-host"}}]},"scopeLogs":[{"logRecords":[` +
		`{"timeUnixNano":"` + strconv.FormatInt(now.Add(-time.Second).UnixNano(), 10) + `","attributes":[{"key":"event.name","value":{"stringValue":"codex.tool_result"}},` +
		`{"key":"conversation.id","value":{"stringValue":"pty-conv"}},{"key":"tool_name","value":{"stringValue":"otel_tool"}},{"key":"call_id","value":{"stringValue":"c1"}},` +
		`{"key":"success","value":{"stringValue":"true"}},{"key":"arguments","value":{"stringValue":"{\"command\":\"echo SECRET-ARGUMENT\"}"}}]}]}]}]}` + "\n"
	if err := os.WriteFile(otlp, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}

	p := openPTY(t, 30, 110)
	c := e.cmd("top", "--interval", "1s", "--theme", "mono", "--charset", "unicode", "--otel-log", otlp)
	c.Stdin, c.Stdout, c.Stderr = p.slave, p.slave, p.slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() { _ = c.Process.Kill() })

	p.waitFor(t, "the interface", func(o string) bool { return strings.Contains(o, "3 Activity") })
	if _, err := p.master.WriteString("3"); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the calls of the hook and of the export", func(o string) bool {
		return strings.Contains(o, "make") && strings.Contains(o, "otel_tool") && strings.Contains(o, "2 tool calls")
	})
	if out := p.output(); strings.Contains(out, "SECRET-ARGUMENT") {
		t.Errorf("an argument of the export reached the screen")
	}

	// A call recorded while top runs shows up on the next refresh.
	if err := audit.Append(logPath, rec(audit.Pre, "toolu_p2", "Edit", audit.ClassFile, "/work/live.go", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the call recorded while top runs", func(o string) bool {
		return strings.Contains(o, "/work/live.go") && strings.Contains(o, "3 tool calls")
	})

	if _, err := p.master.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("top exited with %v after q", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("top did not quit on q")
	}
}
