package launches_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

var logInput = scenario.Input{Format: "launchlog", Path: "testdata/launches.jsonl", Read: launches.Read}

// TestGoldenLaunchLogOnly: the launch log is written by the launcher about
// itself, so on its own it can verify nothing. Every claim in it, the
// genuine ones included, is launcher-not-genuine.
func TestGoldenLaunchLogOnly(t *testing.T) {
	rep := scenario.Run(t, logInput)
	if rep.Counts.Agents != 8 || rep.Counts.LaunchersWithoutAgent != 1 {
		t.Errorf("got %d agents and %d launchers without an agent, want 8 and 1 (the refused launch)", rep.Counts.Agents, rep.Counts.LaunchersWithoutAgent)
	}
	for _, r := range rep.Processes {
		if r.Verdict != reconcile.ClaimInvalid || r.Reason != reconcile.ReasonLauncher {
			t.Errorf("%s pid %d: %s %s, want %s %s", r.Device, r.PID, r.Verdict, r.Reason, reconcile.ClaimInvalid, reconcile.ReasonLauncher)
		}
	}
	scenario.Golden(t, rep, "launchlog-only")
}

// TestGoldenWithTelemetry joins the launch log with observed process events
// whose launcher command lines name tag files: the tag ids come from the
// launch log, which records the short host name, and everything else from
// the telemetry.
func TestGoldenWithTelemetry(t *testing.T) {
	rep := scenario.Run(t, logInput, scenario.Input{Format: "events", Path: "testdata/observed.ndjson", Read: telemetry.ReadEvents})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "launchlog-telemetry")
}
