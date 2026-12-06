package reconcile_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// siemScenarios are the reconcile scenarios whose SIEM events are compared with
// golden files: the normalized events (every verdict, and the findings of
// unsafe permission modes), the same with the gateway logs (gateway findings),
// and the s1ngularity replay (a lifecycle-ancestor finding).
func siemScenarios(t *testing.T) map[string]*reconcile.Report {
	t.Helper()
	return map[string]*reconcile.Report{
		"events":      scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents}),
		"gateway":     gatewayReport(t),
		"s1ngularity": scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/s1ngularity.ndjson", Read: telemetry.ReadEvents}),
	}
}

func goldenSIEM(t *testing.T, f siemfmt.Format) {
	for name, rep := range siemScenarios(t) {
		scenario.GoldenSIEM(t, rep, name, f)
	}
}

// TestGoldenOCSF: the scenarios as OCSF 1.10 events, validated against the
// vendored schema, one event per agent and per finding.
func TestGoldenOCSF(t *testing.T) { goldenSIEM(t, siemfmt.FormatOCSF) }

// TestGoldenCEF: the scenarios as CEF lines.
func TestGoldenCEF(t *testing.T) { goldenSIEM(t, siemfmt.FormatCEF) }

// TestGoldenLEEF: the scenarios as LEEF 2.0 lines.
func TestGoldenLEEF(t *testing.T) { goldenSIEM(t, siemfmt.FormatLEEF) }
