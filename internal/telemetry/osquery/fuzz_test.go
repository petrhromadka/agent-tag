package osquery_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/osquery"
)

// FuzzRead: for any bytes, the osquery reader (the differential result log,
// batch and snapshot logs, osqueryi JSON and es_process_events rows) never
// panics, reads the same bytes the same way twice, stops at the error of the
// function it emits to, and gives events the reconciler can normalize and
// place. It makes events, never a verdict, and takes an io.Reader, so it
// writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Process(f, osquery.Read, "testdata/*.ndjson", "testdata/es_process_events.json")
}
