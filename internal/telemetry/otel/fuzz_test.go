package otel_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// FuzzRead: for any bytes, the OTLP JSON logs reader never panics, reads the
// same bytes the same way twice, returns no error for input that is in memory,
// counts every record once (mapped, known, of another source or without a time),
// and emits only events whose action record is one 'audit import' accepts
// (audit.Decode), of source otel, with no arguments in clear, and whose launch
// and tag ids are well formed: what an agent exports about itself is joined to
// a launch by the reconciler, never trusted as one. A line that is no export
// request is reported and skipped. It takes an io.Reader, so it writes no file.
func FuzzRead(f *testing.F) {
	fuzzcheck.Seeds(f, "testdata/*.otlp.jsonl")
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzcheck.MaxInput {
			t.Skip("input too long for one iteration")
		}
		run := func() ([]otel.Event, otel.Stats, []int, error) {
			var evs []otel.Event
			var bad []int
			st, err := otel.Read(bytes.NewReader(data), func(n int, _ error) { bad = append(bad, n) }, func(e otel.Event) { evs = append(evs, e) })
			return evs, st, bad, err
		}
		evs, st, bad, err := run()
		if err != nil {
			t.Fatalf("an error from an input in memory: %v", err)
		}
		if got := st.Mapped + st.Known + st.Other + st.NoTime; got != st.Records {
			t.Fatalf("%d records, %d counted: %+v", st.Records, got, st)
		}
		if len(evs) != st.Mapped+st.Known || len(bad) > st.Lines {
			t.Fatalf("%d events for %+v, %d bad lines", len(evs), st, len(bad))
		}
		for _, e := range evs {
			checkEvent(t, e)
		}
		evs2, st2, bad2, err2 := run()
		if err2 != nil || st != st2 || !reflect.DeepEqual(evs, evs2) || !reflect.DeepEqual(bad, bad2) {
			t.Fatalf("two reads of the same bytes differ: %+v then %+v", st, st2)
		}
	})
}

func checkEvent(t *testing.T, e otel.Event) {
	t.Helper()
	if e.Origin.Product != otel.ProductClaudeCode && e.Origin.Product != otel.ProductCodex {
		t.Fatalf("an event of product %q", e.Origin.Product)
	}
	if e.Origin.LaunchID != "" && !audit.ValidLaunchID(e.Origin.LaunchID) || e.Origin.TagID != "" && !audit.ValidTagID(e.Origin.TagID) {
		t.Fatalf("a malformed launch or tag id survives: %+v", e.Origin)
	}
	if e.Rec == nil {
		return
	}
	line, err := json.Marshal(e.Rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := audit.Decode(line); err != nil {
		t.Fatalf("the mapped record is not a valid action record: %v\n%s", err, line)
	}
	if e.Rec.Source != audit.SourceOTel || len(e.Rec.Args) != 0 {
		t.Fatalf("a mapped record of source %q with arguments %q", e.Rec.Source, e.Rec.Args)
	}
}

// FuzzDecode: for any line, Decode never panics, refuses what is no export
// request, and keeps what a hostile file could grow within the limits of the
// reader: at most 256 attributes of at most 16 KiB, a body of at most 4 KiB
// and an event name of at most 256 bytes. Map of what it decoded never panics
// and keeps the same bounds.
func FuzzDecode(f *testing.F) {
	fuzzcheck.Seeds(f, "testdata/*.otlp.jsonl")
	f.Fuzz(func(t *testing.T, line []byte) {
		if len(line) > fuzzcheck.MaxInput {
			t.Skip("input too long for one iteration")
		}
		err := otel.Decode(line, func(res otel.Resource, rec otel.LogRecord) {
			for _, attrs := range []map[string]string{res.Attrs, rec.Attrs} {
				if len(attrs) > 256 {
					t.Fatalf("%d attributes survive", len(attrs))
				}
				for k, v := range attrs {
					if len(k) > 256 || len(v) > 16<<10 {
						t.Fatalf("an attribute of %d and %d bytes survives", len(k), len(v))
					}
				}
			}
			if len(rec.Body) > 4<<10 || len(rec.EventName) > 256 {
				t.Fatalf("a body of %d and an event name of %d bytes survive", len(rec.Body), len(rec.EventName))
			}
			if ev, ok := otel.Map(res, rec); ok {
				checkEvent(t, ev)
			}
		})
		if err != nil && otel.Decode(line, func(otel.Resource, otel.LogRecord) { t.Fatal("a record of a line that was refused") }) == nil {
			t.Fatalf("Decode is not deterministic: %v", err)
		}
	})
}
