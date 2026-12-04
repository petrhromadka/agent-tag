package reconcile_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// TestGoldenEvents reconciles the scenario written in the normalized event
// format, including the cases only that format can express, and compares
// the outputs byte for byte.
func TestGoldenEvents(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents})
	scenario.Check(t, rep)
	scenario.CheckCases(t, rep, scenario.ExtraCases)
	scenario.Golden(t, rep, "events")
}
