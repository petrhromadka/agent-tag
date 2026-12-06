package launches_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// FuzzRead: for any bytes, the launch log reader never panics, reads the
// same bytes the same way twice, stops at the error of the function it emits
// to, and gives events the reconciler can normalize and place. Every event is
// marked self-reported: the launch log is the launcher's claim about itself
// and no reader of it makes a verdict. It takes an io.Reader, so it writes no
// file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Reader(f, launches.Read, func(t *testing.T, e telemetry.ProcessEvent) {
		t.Helper()
		if e.Source != launches.Source || !e.SelfReported {
			t.Fatalf("an event of the launch log that is not marked self-reported: %+v", e)
		}
	}, "testdata/launches.jsonl", "testdata/observed.ndjson")
}

// FuzzDecode: for any line, Decode never panics and accepts only a record of
// the supported version, and Events of a record it accepted never panics and
// gives only events of the launch log's source.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"v":1,"event":"start","time":"2026-12-01T10:01:00.26Z","launch_id":"1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a","child_pid":2}`))
	f.Add([]byte(`{"v":2}`))
	f.Add([]byte(`{"v":1,"event":"attach","attach_id":"x","user":{"id":"1"}}`))
	f.Add([]byte(`{"v":1,"event":"config-findings","config":{"mode":"report","total":99999999999999999999}}`))
	f.Add([]byte(`{"v":1,"event":"refused","receipts":["a","b"],"time":"junk"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, line []byte) {
		rec, err := launches.Decode(line)
		if err != nil {
			return
		}
		if rec.V != 1 {
			t.Fatalf("Decode accepted version %d", rec.V)
		}
		for _, e := range launches.Events(rec) {
			if e.Source != launches.Source {
				t.Fatalf("an event of source %q", e.Source)
			}
		}
	})
}
