package agentsinfo_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/agentsinfo"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

// FuzzRead: for any bytes, the Microsoft Defender AgentsInfo reader (an
// advanced hunting export as CSV, NDJSON or Graph JSON) never panics, reads
// the same bytes the same way twice, stops at the error of the function it
// emits to, and gives profiles that name their source and an agent. A profile
// is inventory, not a verdict, and the reader takes an io.Reader, so it
// writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Reader(f, agentsinfo.Read, func(t *testing.T, a telemetry.InventoryAgent) {
		t.Helper()
		if a.Source != agentsinfo.Source {
			t.Fatalf("a profile of source %q", a.Source)
		}
	}, "testdata/accept.csv", "testdata/accept.events.ndjson", "testdata/accept.graph.json")
}
