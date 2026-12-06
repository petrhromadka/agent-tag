package falcon_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/falcon"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

// FuzzRead: for any bytes, the CrowdStrike Falcon reader (an event search
// export as CSV, JSON or NDJSON) never panics, reads the same bytes the same
// way twice, stops at the error of the function it emits to, and gives events
// the reconciler can normalize and place. It makes events, never a verdict,
// and takes an io.Reader, so it writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Process(f, falcon.Read, "testdata/falcon-events.*")
}
