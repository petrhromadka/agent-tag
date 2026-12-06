// Package fuzzcheck is the shared body of the fuzz targets of the telemetry
// readers (docs/quality.md#fuzzing). A reader takes bytes it does not control
// (an EDR export, a log shipped from a host) and calls a function for every
// event in it; the properties that hold for every one of them are checked
// here, and the package's own fuzz_test.go adds its seeds.
//
// A reader only takes an io.Reader, so it cannot write a file: that property
// holds by construction and is not tested. A reader produces events and never a
// verdict: the event types carry none.
package fuzzcheck

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// MaxInput is the longest input one iteration reads; longer ones are skipped
// so that an iteration stays cheap.
const MaxInput = 1 << 18

var errStop = errors.New("fuzzcheck: the consumer refused the event")

// Malformed returns the shapes every reader is seeded with next to its own
// fixtures: nothing, structure of the wrong kind, NUL and invalid UTF-8,
// nesting, a long line, a number past every integer type and a byte order
// mark.
func Malformed() []string {
	return []string{
		"",
		"\n\n",
		"[",
		"{}",
		"[]",
		"null",
		"{\"a\":",
		"\x00",
		"a\x00b,c\x00\n1,2\n",
		"\xff\xfe\xfd",
		"\xef\xbb\xbf{}\n",
		strings.Repeat("[", 4096),
		strings.Repeat(`{"a":`, 2048) + "1" + strings.Repeat("}", 2048),
		strings.Repeat("a", 1<<17) + "\n",
		`{"pid":99999999999999999999999999,"ppid":-1e999,"time":1e999}`,
		"<Event>",
		"<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System/></Event>",
		"a,b,c\n\"unterminated,1,2\n",
	}
}

// Seeds adds the content of every file that matches one of the globs (relative
// to the package under test) and the malformed shapes to f.
func Seeds(f *testing.F, globs ...string) {
	f.Helper()
	for _, g := range globs {
		files, err := filepath.Glob(g)
		if err != nil {
			f.Fatal(err)
		}
		if len(files) == 0 {
			f.Fatalf("no seed file matches %s", g)
		}
		for _, name := range files {
			b, err := os.ReadFile(name)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(b)
		}
	}
	for _, s := range Malformed() {
		f.Add([]byte(s))
	}
}

// CheckText fails t when s, a string that a reader took from untrusted input
// and promises to have cleaned, has more than limit runes (plus the ellipsis that
// marks a cut), a control character or a bidirectional control character: it
// is safe in a table, a terminal and Markdown.
func CheckText(t *testing.T, field, s string, limit int) {
	t.Helper()
	n := 0
	for _, r := range s {
		n++
		if r < 0x20 || r == 0x7f || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			t.Fatalf("%s holds the control character %U: %q", field, r, s)
		}
	}
	if n > limit+1 {
		t.Fatalf("%s is %d runes, the bound is %d: %.80q", field, n, limit, s)
	}
}

// SeedWith adds the content of the file and a string argument to f, for a
// target whose fuzz function takes ([]byte, string).
func SeedWith(f *testing.F, name, arg string) {
	f.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b, arg)
}

// Reader fuzzes a reader of any event type E with the seeds in globs. For any
// input the reader must:
//
//   - return, without a panic;
//   - give the same events and the same error for the same bytes;
//   - hand every event to check, which asserts what the event type guarantees;
//   - return the error of the function it emits to, wrapped or not, when it
//     emitted at least one event (an error of emit stops the read).
func Reader[E any](f *testing.F, read func(io.Reader, func(E) error) error, check func(*testing.T, E), globs ...string) {
	f.Helper()
	Seeds(f, globs...)
	f.Fuzz(func(t *testing.T, data []byte) { Body(t, data, read, check) })
}

// Body is one iteration of Reader, for a target whose reader also depends on
// other arguments of the fuzz function.
func Body[E any](t *testing.T, data []byte, read func(io.Reader, func(E) error) error, check func(*testing.T, E)) {
	t.Helper()
	if len(data) > MaxInput {
		t.Skip("input too long for one iteration")
	}
	var got []E
	err := read(bytes.NewReader(data), func(e E) error {
		got = append(got, e)
		return nil
	})
	for _, e := range got {
		if check != nil {
			check(t, e)
		}
	}
	var again []E
	err2 := read(bytes.NewReader(data), func(e E) error {
		again = append(again, e)
		return nil
	})
	if (err == nil) != (err2 == nil) || (err != nil && err.Error() != err2.Error()) || !reflect.DeepEqual(got, again) {
		t.Fatalf("two reads of the same bytes differ: %d events, error %v, then %d events, error %v", len(got), err, len(again), err2)
	}
	if len(got) == 0 {
		return
	}
	stopped := 0
	err = read(bytes.NewReader(data), func(E) error {
		stopped++
		return errStop
	})
	if !errors.Is(err, errStop) || stopped != 1 {
		t.Fatalf("emit refused the first of %d events: the read returned %v after %d calls", len(got), err, stopped)
	}
}

// Process fuzzes a reader of normalized process events. On top of Reader's
// properties, an event that Normalize and Validate have seen is one the
// reconciler can place: Normalize is idempotent, Validate does not panic,
// the source is named, and what an export can make grow (the listening
// sockets and the detached launch) is bounded.
func Process(f *testing.F, read telemetry.Reader, globs ...string) {
	f.Helper()
	Reader(f, read, func(t *testing.T, e telemetry.ProcessEvent) {
		t.Helper()
		if e.Source == "" {
			t.Fatalf("an event without a source: %+v", e)
		}
		once := e
		once.Normalize()
		twice := once
		twice.Normalize()
		if !reflect.DeepEqual(once, twice) {
			t.Fatalf("Normalize is not idempotent:\n%+v\n%+v", once, twice)
		}
		_ = once.Validate()
		if len(once.Listens) > 64 {
			t.Fatalf("%d listening sockets survive Normalize", len(once.Listens))
		}
		if d := once.Detached; d != nil && (len(d.LaunchID) > 256 || len(d.Owner) > 256 || len(d.Agent) > 256 || len(d.TagID) > 256) {
			t.Fatalf("an unbounded detached launch survives Normalize: %+v", d)
		}
	}, globs...)
}
