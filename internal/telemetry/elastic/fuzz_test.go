package elastic_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

// FuzzRead: for any bytes, the Elastic reader (Elastic Defend and Winlogbeat
// Sysmon documents as NDJSON or a search response) never panics, reads the
// same bytes the same way twice, stops at the error of the function it emits
// to, and gives events the reconciler can normalize and place. It makes
// events, never a verdict, and takes an io.Reader, so it writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Process(f, elastic.Read, "testdata/*.ndjson", "testdata/winlogbeat-sysmon-search.json")
}
