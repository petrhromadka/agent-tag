package connector_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// fakeSource is a product with one process start every 10 minutes. It
// serves a window in one-hour slices and fails at failAt, when set.
type fakeSource struct {
	windows []connector.Window
	failAt  time.Time
}

func (f *fakeSource) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	f.windows = append(f.windows, w)
	for from := w.From; from.Before(w.To); from = from.Add(time.Hour) {
		to := from.Add(time.Hour)
		if to.After(w.To) {
			to = w.To
		}
		if !f.failAt.IsZero() && !to.Before(f.failAt) {
			return errors.New("HTTP 500 on the third page")
		}
		for t := from.Truncate(10 * time.Minute); t.Before(to); t = t.Add(10 * time.Minute) {
			if t.Before(from) {
				continue
			}
			if err := sink.Event(event(t)); err != nil {
				return err
			}
		}
		sink.Through(to)
	}
	return nil
}

func event(t time.Time) telemetry.ProcessEvent {
	return telemetry.ProcessEvent{Source: "fake", Time: t, Device: "build-1", PID: int(t.Unix() % 100000), Start: t, Name: "claude"}
}

func spooled(t *testing.T, st *connector.State, name string) []time.Time {
	t.Helper()
	var out []time.Time
	if err := st.Events(name, time.Time{}, func(e telemetry.ProcessEvent) error {
		out = append(out, e.Time)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRunnerCheckpoints covers what the runner promises around checkpoints:
// a pull that fails mid-window keeps the slices before the failure, the next
// pull resumes from the checkpoint minus the overlap, the overlap does not
// duplicate events, events older than the lookback are dropped, and a
// changed configuration or a longer lookback starts over.
func TestRunnerCheckpoints(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	st := &connector.State{Dir: t.TempDir()}
	src := &fakeSource{failAt: t0.Add(-3 * time.Hour)}
	r := &connector.Runner{
		Sources:  []connector.NamedSource{{Name: "fake", Type: "fake", Hash: "h1", Source: src}},
		State:    st,
		Lookback: 6 * time.Hour,
		Overlap:  30 * time.Minute,
	}

	// Run 1 at t0: the window is [t0-6h, t0); the slice ending at t0-3h fails.
	res := r.Pull(context.Background(), t0)[0]
	if res.Err == nil {
		t.Fatal("run 1: want the source's error")
	}
	if want := t0.Add(-4 * time.Hour); !res.Through.Equal(want) {
		t.Fatalf("run 1: checkpoint %v, want the end of the last complete slice %v", res.Through, want)
	}
	if got := len(spooled(t, st, "fake")); got != 12 {
		t.Fatalf("run 1: %d events spooled, want the 12 of the two complete slices", got)
	}

	// Run 2 at t0+1h: resumes at the checkpoint minus the overlap.
	src.failAt = time.Time{}
	res = r.Pull(context.Background(), t0.Add(time.Hour))[0]
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	want := connector.Window{From: t0.Add(-4*time.Hour - 30*time.Minute), To: t0.Add(time.Hour)}
	if got := src.windows[1]; !got.From.Equal(want.From) || !got.To.Equal(want.To) {
		t.Fatalf("run 2: window %s, want %s", got, want)
	}
	times := spooled(t, st, "fake")
	// Every 10 minutes from t0-5h (the cutoff of run 2) to t0+1h, once each.
	if len(times) != 36 {
		t.Fatalf("run 2: %d events spooled, want 36 (no duplicates from the overlap, none before the lookback)", len(times))
	}
	seen := map[time.Time]bool{}
	for _, tm := range times {
		if seen[tm] {
			t.Fatalf("run 2: event at %v spooled twice", tm)
		}
		seen[tm] = true
		if tm.Before(t0.Add(-5 * time.Hour)) {
			t.Fatalf("run 2: event at %v is older than the lookback", tm)
		}
	}
	cp, ok, err := st.Checkpoint("fake")
	if err != nil || !ok || !cp.Through.Equal(t0.Add(time.Hour)) {
		t.Fatalf("run 2: checkpoint %+v %v %v, want through %v", cp, ok, err, t0.Add(time.Hour))
	}

	// Run 3: a changed configuration discards the spool and starts over.
	r.Sources[0].Hash = "h2"
	res = r.Pull(context.Background(), t0.Add(2*time.Hour))[0]
	if res.Err != nil || !res.Reset {
		t.Fatalf("run 3: err %v reset %v, want a reset", res.Err, res.Reset)
	}
	if got := src.windows[2]; !got.From.Equal(t0.Add(-4 * time.Hour)) {
		t.Fatalf("run 3: window %s, want the whole lookback", got)
	}
	if got := len(spooled(t, st, "fake")); got != 36 {
		t.Fatalf("run 3: %d events spooled, want 36", got)
	}

	// Run 4: the same lookback pulls only what is new, run 5: a longer one
	// reaches before what the spool covers, so it starts over too.
	res = r.Pull(context.Background(), t0.Add(3*time.Hour))[0]
	if res.Err != nil || res.Reset || !src.windows[3].From.Equal(t0.Add(2*time.Hour-30*time.Minute)) {
		t.Fatalf("run 4: err %v reset %v window %s, want the new hour and the overlap", res.Err, res.Reset, src.windows[3])
	}
	r.Lookback = 12 * time.Hour
	res = r.Pull(context.Background(), t0.Add(4*time.Hour))[0]
	if res.Err != nil || !res.Reset || !src.windows[4].From.Equal(t0.Add(-8*time.Hour)) {
		t.Fatalf("run 5: err %v reset %v window %s, want a reset to the whole longer lookback", res.Err, res.Reset, src.windows[4])
	}
}

// TestSlicerSplitsFullPages checks the paging of APIs without a cursor: a
// full page splits its slice in halves until every half fits, and every
// completed slice is marked Through in order.
func TestSlicerSplitsFullPages(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	var all []time.Time
	for i := range 40 {
		all = append(all, t0.Add(time.Duration(i)*90*time.Second))
	}
	const limit = 10
	var queries int
	s := &connector.Slicer{Step: time.Hour, Query: func(_ context.Context, w connector.Window) (connector.Page, error) {
		queries++
		var p connector.Page
		for _, tm := range all {
			if !tm.Before(w.From) && tm.Before(w.To) {
				if len(p.Events) == limit {
					p.Full = true
					break
				}
				p.Events = append(p.Events, event(tm))
			}
		}
		return p, nil
	}}
	var buf connector.Buffer
	if err := s.Pull(context.Background(), connector.Window{From: t0, To: t0.Add(time.Hour)}, &buf); err != nil {
		t.Fatal(err)
	}
	if len(buf.Events) != 40 {
		t.Fatalf("%d events, want all 40", len(buf.Events))
	}
	for i := 1; i < len(buf.Events); i++ {
		if !buf.Events[i].Time.After(buf.Events[i-1].Time) {
			t.Fatalf("events out of order or repeated at %d", i)
		}
	}
	if queries < 5 {
		t.Fatalf("%d queries: the full page did not split", queries)
	}
	if !buf.Last.Equal(t0.Add(time.Hour)) {
		t.Fatalf("through %v, want the window's end", buf.Last)
	}
}
