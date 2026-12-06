package sysmon_test

import (
	"io"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// FuzzRead: for any bytes, the Sysmon reader (event 1 as wevtutil XML, as
// evtx_dump JSON, with a byte order mark or as UTF-16) never panics, reads the
// same bytes the same way twice, stops at the error of the function it emits
// to, and gives events the reconciler can normalize and place. It makes events,
// never a verdict, and takes an io.Reader, so it writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Process(f, sysmon.Read, "testdata/sysmon-events.*")
}

// FuzzEach: for any bytes, the record reader that the network and file
// readers of Sysmon are built on never panics, reads the same bytes the same
// way twice and stops at the error of its callback.
func FuzzEach(f *testing.F) {
	fuzzcheck.Reader(f, func(r io.Reader, emit func(sysmon.Record) error) error {
		return sysmon.Each(r, func(_ int, rec sysmon.Record) error { return emit(rec) })
	}, nil, "testdata/sysmon-events.*")
}
