package osquery_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry/osquery"
)

// TestGoldenResultLog reads the event format of the osqueryd results log of
// process_events on two hosts (two hostIdentifiers), with a row of another
// query, a removed row and unrelated processes between the launches.
func TestGoldenResultLog(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "osquery", Path: "testdata/resultlog.ndjson", Read: osquery.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "osquery-resultlog")
}

// TestGoldenBatchAndSnapshot reads the batch format (diffResults, the host
// named by a decoration) for cases 1 to 7 and the snapshot format (numeric
// values) for the launches of cases 8 and 10, which the batch file does not
// hold.
func TestGoldenBatchAndSnapshot(t *testing.T) {
	rep := scenario.Run(t,
		scenario.Input{Format: "osquery", Path: "testdata/batch.ndjson", Read: osquery.Read},
		scenario.Input{Format: "osquery", Path: "testdata/snapshot.ndjson", Read: osquery.Read},
	)
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "osquery-batch")
}

// TestGoldenOsqueryi reads the array of `osqueryi --json` for
// es_process_events of one macOS host, which the output does not name: the
// device is given, as reconcile --device does. A second host cannot be named
// in that form, so case 5 (build-2) is not part of the fixture.
func TestGoldenOsqueryi(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "osquery", Path: "testdata/es_process_events.json", Read: osquery.Read, Device: scenario.Device})
	scenario.Check(t, rep, 5)
	scenario.Golden(t, rep, "osquery-osqueryi")
}
