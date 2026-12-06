package files_test

import (
	"io"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/files"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

// checkEvent asserts what the file readers promise about every event they
// emit: it names its source and Normalize does not change it any more. The
// reconciler runs Validate on every event and lists the ones it refuses as
// problems, so a reader need not emit only valid ones; strict is set for the
// reader that does promise it.
func checkEvent(strict bool) func(*testing.T, files.Event) {
	return func(t *testing.T, e files.Event) {
		t.Helper()
		if e.Source == "" {
			t.Fatalf("an event without a source: %+v", e)
		}
		once := e
		once.Normalize()
		twice := once
		twice.Normalize()
		if once != twice {
			t.Fatalf("Normalize is not idempotent:\n%+v\n%+v", once, twice)
		}
		if strict {
			if err := e.Validate(); err != nil {
				t.Fatalf("an event that Validate refuses (%v): %+v", err, e)
			}
		}
	}
}

func fuzzReader(f *testing.F, read files.Reader, strict bool, globs ...string) {
	f.Helper()
	fuzzcheck.Reader(f, func(r io.Reader, emit func(files.Event) error) error { return read(r, emit) }, checkEvent(strict), globs...)
}

// FuzzReadEvents: for any bytes, the reader of normalized file events never
// panics, reads the same bytes the same way twice, stops at the error of the
// function it emits to, and emits only events that Validate accepts: an
// operation, a path of at most MaxPath bytes and a time. It takes an
// io.Reader, so it writes no file, and its events carry no verdict.
func FuzzReadEvents(f *testing.F) {
	fuzzReader(f, files.ReadEvents, true, "testdata/eslogger.jsonl")
}

// FuzzReadSysmon: for any bytes, the Sysmon file creation (event 11) reader
// never panics, reads the same bytes the same way twice, stops at the error of
// the function it emits to, and gives events with a source and a stable
// Normalize.
func FuzzReadSysmon(f *testing.F) {
	fuzzReader(f, files.ReadSysmon, false, "testdata/sysmon-file.xml")
}

// FuzzReadDefender: for any bytes, the Defender DeviceFileEvents and
// SensitiveFileRead reader never panics, reads the same bytes the same way
// twice, stops at the error of the function it emits to, and gives events with
// a source and a stable Normalize.
func FuzzReadDefender(f *testing.F) {
	fuzzReader(f, files.ReadDefender, false, "testdata/defender-file.csv")
}

// FuzzReadOSQuery: for any bytes, the osquery process_file_events reader
// never panics, reads the same bytes the same way twice, stops at the error of
// the function it emits to, and gives events with a source and a stable
// Normalize.
func FuzzReadOSQuery(f *testing.F) {
	fuzzReader(f, files.ReadOSQuery, false, "testdata/osquery-file.*")
}

// FuzzReadESLogger: for any bytes, the macOS eslogger reader never panics,
// reads the same bytes the same way twice, stops at the error of the function
// it emits to, and gives events with a source and a stable Normalize.
func FuzzReadESLogger(f *testing.F) {
	fuzzReader(f, files.ReadESLogger, false, "testdata/eslogger.jsonl")
}
