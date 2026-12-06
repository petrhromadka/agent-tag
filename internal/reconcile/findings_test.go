package reconcile_test

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// findingsOf returns the names of the findings of a row.
func findingsOf(row *reconcile.Row) string {
	var names []string
	for _, f := range row.Findings {
		names = append(names, f.Finding)
	}
	return strings.Join(names, ",")
}

// TestUnsafeModeFindings: a bypass flag on the agent's command line is a
// finding next to every verdict (events.ndjson, cases 17 to 20): allowed by
// a tag that lists the mode, a claim that does not hold when the tag has no
// such mode, and next to untagged when there is no tag. A mode below the one
// the tag lists is allowed too.
func TestUnsafeModeFindings(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents})
	cases := []struct {
		pid       int
		verdict   string
		reason    string
		mode      string
		allowed   bool
		flag, why string
	}{
		{17002, reconcile.Verified, "", "bypass", true, "--dangerously-skip-permissions", "the tag allows it"},
		{18002, reconcile.ClaimInvalid, "binding-mismatch:mode", "bypass", false, "--dangerously-skip-permissions", "the tag allows interactive (the tag has no modes binding)"},
		{19002, reconcile.Untagged, "", "bypass", false, "--dangerously-skip-permissions", "no valid tag allows it"},
		{20002, reconcile.Verified, "", "auto-approve", true, "--permission-mode acceptEdits", "the tag allows it"},
	}
	for _, c := range cases {
		row := scenario.Verdict(rep, scenario.Device, c.pid)
		if row == nil {
			t.Errorf("pid %d: no row", c.pid)
			continue
		}
		if row.Verdict != c.verdict || row.Reason != c.reason {
			t.Errorf("pid %d: %s %s, want %s %s", c.pid, row.Verdict, row.Reason, c.verdict, c.reason)
		}
		if len(row.Findings) != 1 {
			t.Errorf("pid %d: findings %q, want one unsafe-mode", c.pid, findingsOf(row))
			continue
		}
		f := row.Findings[0]
		if f.Finding != reconcile.FindingUnsafeMode || f.Mode != c.mode || f.Allowed != c.allowed ||
			len(f.Flags) != 1 || f.Flags[0] != c.flag || !strings.Contains(f.Detail, c.why) {
			t.Errorf("pid %d: finding %+v, want %s %s allowed=%v flag %s detail with %q", c.pid, f, reconcile.FindingUnsafeMode, c.mode, c.allowed, c.flag, c.why)
		}
	}
	if rep.Counts.UnsafeMode != 4 {
		t.Errorf("unsafe_mode count %d, want 4", rep.Counts.UnsafeMode)
	}
	// The agents of the other cases ran in the default mode: no finding.
	for _, pid := range []int{1002, 10002, 12002, 15002} {
		if row := scenario.Verdict(rep, scenario.Device, pid); row == nil || len(row.Findings) != 0 {
			t.Errorf("pid %d: findings %q, want none", pid, findingsOf(row))
		}
	}
}

// TestS1ngularityReplay replays the process tree of the s1ngularity attack
// on the nx package (August 2025): npm install runs the postinstall script
// `node telemetry.js` through a shell, which starts the AI CLIs installed on
// the machine with their permission-bypass flags. Both agents are untagged
// and carry the unsafe-mode and the lifecycle-ancestor findings. The
// controls are not flagged: an agent started through `npm exec`, one started
// by a person from a shell and one a non-install npm script starts.
func TestS1ngularityReplay(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/s1ngularity.ndjson", Read: telemetry.ReadEvents})
	const device = "dev-laptop.example.com"
	cases := []struct {
		pid      int
		verdict  string
		findings string
	}{
		{104, reconcile.Untagged, "unsafe-mode,lifecycle-ancestor"}, // claude --dangerously-skip-permissions
		{105, reconcile.Untagged, "unsafe-mode,lifecycle-ancestor"}, // gemini --yolo
		{203, reconcile.Untagged, ""},                               // npm exec: a person started the program
		{301, reconcile.Untagged, ""},                               // a person at a shell
		{403, reconcile.Untagged, ""},                               // npm run agent: not an install script
		{503, reconcile.Untagged, "lifecycle-ancestor"},             // pnpm install, an agent without a bypass flag
	}
	for _, c := range cases {
		row := scenario.Verdict(rep, device, c.pid)
		if row == nil {
			t.Errorf("pid %d: no row", c.pid)
			continue
		}
		if row.Verdict != c.verdict {
			t.Errorf("pid %d: verdict %s, want %s", c.pid, row.Verdict, c.verdict)
		}
		if got := findingsOf(row); got != c.findings {
			t.Errorf("pid %d: findings %q, want %q", c.pid, got, c.findings)
		}
	}
	row := scenario.Verdict(rep, device, 104)
	if row != nil && len(row.Findings) == 2 {
		if d := row.Findings[1].Detail; !strings.Contains(d, "npm install") || !strings.Contains(d, "-> dash -> node") || strings.Contains(d, "telemetry.js") {
			t.Errorf("the lifecycle finding does not show the chain of image names (and no command line): %s", d)
		}
	}
	if rep.Counts.UnsafeMode != 2 || rep.Counts.LifecycleAncestor != 3 {
		t.Errorf("counts unsafe_mode=%d lifecycle_ancestor=%d, want 2 and 3", rep.Counts.UnsafeMode, rep.Counts.LifecycleAncestor)
	}
	scenario.Golden(t, rep, "s1ngularity")
}

// TestConfigUnapprovedAtLaunch: the launcher's configuration gate reports
// what no allow-list approved in a config-findings record of its launch; the
// agent of that launch carries the finding (and its framework ids) next to
// its verdict, and the agent of a launch whose gate found nothing does not.
func TestConfigUnapprovedAtLaunch(t *testing.T) {
	rep := scenario.Run(t,
		scenario.Input{Format: "events", Path: "testdata/configgate.events.ndjson", Read: telemetry.ReadEvents},
		scenario.Input{Format: "launchlog", Path: "testdata/configgate.launches.jsonl", Read: launches.Read})
	row := scenario.Verdict(rep, scenario.Device, 7002)
	if row == nil || row.Verdict != reconcile.Verified || row.Role != reconcile.RoleAgent {
		t.Fatalf("the gated launch: %+v", row)
	}
	if len(row.Findings) != 1 {
		t.Fatalf("findings %q, want one config-unapproved-at-launch", findingsOf(row))
	}
	f := row.Findings[0]
	if f.Finding != reconcile.FindingConfigUnapproved || f.Config == nil || f.Config.Mode != "report" || f.Config.Total != 2 || len(f.Config.Artifacts) != 2 ||
		f.Config.Artifacts[0].Kind != "hook" || f.Config.Artifacts[0].Source != ".claude/settings.json" ||
		!strings.Contains(f.Detail, "2 artifacts") || !strings.Contains(f.Detail, "reported by the launcher") {
		t.Errorf("finding %+v", f)
	}
	if f.Frameworks == nil || f.Frameworks.String() != "AML.T0081 AML.M0014 AML.M0038 ASI04 LLM03:2025" {
		t.Errorf("framework ids of the finding: %v", f.Frameworks)
	}
	if row.Frameworks == nil || !strings.Contains(row.Frameworks.String(), "AML.T0081") {
		t.Errorf("the row's framework ids: %v", row.Frameworks)
	}
	if rep.Counts.ConfigUnapproved != 1 {
		t.Errorf("config_unapproved count %d, want 1", rep.Counts.ConfigUnapproved)
	}
	if other := scenario.Verdict(rep, scenario.Device, 7102); other == nil || other.Verdict != reconcile.Verified || len(other.Findings) != 0 {
		t.Errorf("a launch whose gate reported nothing: %+v", other)
	}
}
