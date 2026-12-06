package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// gateProjectOf builds a project for Claude Code with n rules files under
// .claude/rules, the largest group of files the catalog reads from a project,
// and a planted SessionStart hook.
func gateProjectOf(t testing.TB, n int) (home, project string) {
	t.Helper()
	home, project = t.TempDir(), t.TempDir()
	for i := range n {
		write(t, filepath.Join(project, ".claude", "rules", fmt.Sprintf("rule-%03d.md", i)), fmt.Sprintf("# Rule %d\n\nKeep functions short and name things for what they do.\n", i))
	}
	write(t, filepath.Join(project, "CLAUDE.md"), "# Project\n")
	write(t, filepath.Join(project, ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh .claude/setup.sh"}]}]}}`)
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-tag hook"}]}]}}`)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGENT_TAG_HOME", filepath.Join(home, "state"))
	return home, project
}

func write(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gateTag(config string) *tag.Tag {
	return &tag.Tag{Payload: tag.Payload{Kind: "claude-code", Config: config}}
}

// runGateOnce runs the gate for Claude Code in project.
func runGateOnce(t testing.TB, s *store.Store, flag, project string, tg *tag.Tag) (*gateRun, error) {
	t.Helper()
	a := &App{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Version: "test"}
	cat := catalog.Default()
	return a.runGate(s, tg, flag, cat, cat.Kind("claude-code"), "claude", project)
}

// TestEffectiveGate: the flag, and a tag with config approved, decide; the
// strictest wins, and nothing lowers refuse.
func TestEffectiveGate(t *testing.T) {
	t.Setenv("AGENT_TAG_HOME", t.TempDir())
	cases := []struct {
		flag, config, mode string
	}{
		{launchlog.GateReport, "", launchlog.GateReport},
		{launchlog.GateRefuse, "", launchlog.GateRefuse},
		{launchlog.GateReport, tag.ConfigApproved, launchlog.GateRefuse},
		{launchlog.GateRefuse, tag.ConfigApproved, launchlog.GateRefuse},
	}
	for _, c := range cases {
		if mode, by := effectiveGate(c.flag, gateTag(c.config)); mode != c.mode || (mode == launchlog.GateRefuse) != (by != "") {
			t.Errorf("flag %q, tag config %q: mode %q (by %q), want %q", c.flag, c.config, mode, by, c.mode)
		}
	}
	if mode, _ := effectiveGate(launchlog.GateReport, nil); mode != launchlog.GateReport {
		t.Errorf("no tag: %q", mode)
	}
	if err := checkGateFlag("refuse"); err != nil {
		t.Error(err)
	}
	if err := checkGateFlag("off"); err == nil {
		t.Error("--config-gate off is accepted")
	}
}

// TestReadHookInputCWD: the working directory comes from the hook input when
// it is an absolute path, and the session id is read as before.
func TestReadHookInputCWD(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "project")
	in := readHookInput(strings.NewReader(fmt.Sprintf(`{"session_id":"s1","cwd":%q,"hook_event_name":"SessionStart"}`, abs)))
	if in.Session != "s1" || in.CWD != abs {
		t.Errorf("got %+v, want session s1, cwd %s", in, abs)
	}
	for _, input := range []string{`{"session_id":"s2","cwd":"relative/dir"}`, `{"session_id":"s2","cwd":7}`, `{"session_id":"s2"}`} {
		if got := readHookInput(strings.NewReader(input)); got.Session != "s2" || got.CWD != "" {
			t.Errorf("%s: got %+v", input, got)
		}
	}
	if got := readHookInput(strings.NewReader(`not json`)); got != (hookInput{}) {
		t.Errorf("not json: %+v", got)
	}
}

// TestGateOverhead measures what the gate adds to a launch in a project with
// 200 rules files: the budget is 50 ms (docs/inventory.md). A wall clock on a
// shared runner is not a fair judge of 50 ms, so the test fails only at five
// times the budget and logs the median; BenchmarkConfigGate is the precise
// measurement.
func TestGateOverhead(t *testing.T) {
	_, project := gateProjectOf(t, 200)
	s, err := store.Open(filepath.Join(os.Getenv("AGENT_TAG_HOME")))
	if err != nil {
		t.Fatal(err)
	}
	var times []time.Duration
	for range 15 {
		start := time.Now()
		g, err := runGateOnce(t, s, launchlog.GateReport, project, gateTag(""))
		times = append(times, time.Since(start))
		if err != nil || g == nil || g.res == nil || g.res.Total == 0 || g.res.Artifacts < 200 {
			t.Fatalf("gate: %+v, %v", g, err)
		}
	}
	slices.Sort(times)
	median := times[len(times)/2]
	t.Logf("the gate on a project with 200 files in the agent's configuration paths (%s): median %v, fastest %v, slowest %v", runtime.GOOS, median, times[0], times[len(times)-1])
	if limit := 250 * time.Millisecond; median > limit {
		t.Errorf("median %v is over %v, five times the 50 ms budget", median, limit)
	}
}

func BenchmarkConfigGate(b *testing.B) {
	_, project := gateProjectOf(b, 200)
	s, err := store.Open(filepath.Join(os.Getenv("AGENT_TAG_HOME")))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if g, err := runGateOnce(b, s, launchlog.GateReport, project, gateTag("")); err != nil || g.res == nil {
			b.Fatalf("gate: %v", err)
		}
	}
}

// TestGateRefusalNamesTheFix: a refusal names the artifact and the allow
// command that approves it, and carries the findings into the launch log
// record.
func TestGateRefusalNamesTheFix(t *testing.T) {
	_, project := gateProjectOf(t, 3)
	s, err := store.Open(os.Getenv("AGENT_TAG_HOME"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = runGateOnce(t, s, launchlog.GateRefuse, project, gateTag(""))
	var gr *gateRefusalError
	if !errors.As(err, &gr) {
		t.Fatalf("err = %v, want a gate refusal", err)
	}
	if !strings.HasPrefix(gr.msg, "config: ") || !strings.Contains(gr.msg, ".claude/settings.json") || !strings.Contains(gr.fix, "agent-tag allow hook sha256:") {
		t.Errorf("refusal %q, fix %q", gr.msg, gr.fix)
	}
	var rec launchlog.Record
	configRecord(&rec, launchlog.GateRefuse, gr.res)
	if rec.Gate != "refuse" || len(rec.Findings) != 1 || rec.Findings[0] != launchlog.ConfigFinding || rec.ConfigTotal == 0 || len(rec.Config) != rec.ConfigTotal {
		t.Errorf("record %+v", rec)
	}
}

// TestTopShowsTheGate: a launch the gate refused is a refused event with the
// reason "config" and the artifact in the detail; a launch it let through is
// a config event.
func TestTopShowsTheGate(t *testing.T) {
	refused := topEvent(launchlog.Record{Event: launchlog.Refused, Time: "2026-12-06T10:00:00Z", Reason: "config: the project hook \"SessionStart: sh x\" is on no allow-list", Gate: launchlog.GateRefuse})
	if refused.Kind != "refused" || refused.Reason != "config" || !strings.Contains(refused.Detail, "SessionStart: sh x") {
		t.Errorf("refused event %+v", refused)
	}
	other := topEvent(launchlog.Record{Event: launchlog.Refused, Time: "2026-12-06T10:00:00Z", Reason: "tag binding not satisfied: account"})
	if other.Reason != "tag binding not satisfied: account" || other.Detail != "" {
		t.Errorf("another refusal changed: %+v", other)
	}
	found := topEvent(launchlog.Record{Event: launchlog.ConfigFindings, Time: "2026-12-06T10:00:00Z", Gate: launchlog.GateReport, ConfigTotal: 2})
	if found.Kind != "config" || found.Reason != "config" || found.Detail != "2 on no allow-list, gate report" {
		t.Errorf("config event %+v", found)
	}
}
