package falcon_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry/falcon"
)

// The fixtures are synthetic Falcon exports of the reconcile scenario
// (cases 1 to 8 and 10), with other event types and unrelated processes
// mixed in. Falcon records the SID and the bare account name (no domain),
// the Windows image as a \Device\HarddiskVolumeN path, no code signature, and
// the parent only by id and file name.

// TestGoldenCSV reads an Event Search CSV export (quoted values, CRLF line
// ends, a byte order mark).
func TestGoldenCSV(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "falcon", Path: "testdata/falcon-events.csv", Read: falcon.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "falcon-csv")
}

// TestGoldenJSON reads a JSON array, with some values as numbers.
func TestGoldenJSON(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "falcon", Path: "testdata/falcon-events.json", Read: falcon.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "falcon-json")
}

// TestGoldenNDJSON reads a LogScale / Next-Gen SIEM export: one event per
// line, the event name as the tag #event_simpleName and the time as
// @timestamp.
func TestGoldenNDJSON(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "falcon", Path: "testdata/falcon-events.ndjson", Read: falcon.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "falcon-ndjson")
}
