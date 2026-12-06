package defender_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

// FuzzRead: for any bytes, the Microsoft Defender reader (advanced hunting
// CSV, Graph and API JSON, a bare array) never panics, reads the same bytes
// the same way twice, stops at the error of the function it emits to, and
// gives events the reconciler can normalize and place: a source, a stable
// Normalize and bounded listening sockets. A reader makes events, never a
// verdict, and takes an io.Reader, so it writes no file. The seeds are the
// four export shapes of testdata and the malformed shapes of fuzzcheck.
func FuzzRead(f *testing.F) {
	fuzzcheck.Process(f, defender.Read, "testdata/*.json", "testdata/export.csv")
}
