package connector

import (
	"context"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Defaults of a Runner.
const (
	// DefaultLookback is how much history the verdicts cover. The Defender
	// verdict rules look one day back, so the lookup must cover at least
	// that.
	DefaultLookback = 24 * time.Hour
	// DefaultOverlap is how far before its checkpoint a source is pulled
	// again, for records that reach the product late (ingestion delay).
	DefaultOverlap = 15 * time.Minute
)

// Runner pulls every source into its spool and pushes verdicts to every
// target.
type Runner struct {
	Sources []NamedSource
	// Inventories are the sources of an inventory (NamedSource.Inventory),
	// pulled whole on every run by PullInventories.
	Inventories []NamedSource
	Targets     []NamedTarget
	State       *State
	// Lookback is how far back the spools reach; zero is DefaultLookback.
	Lookback time.Duration
	// Overlap is how far before the checkpoint a pull starts; zero is
	// DefaultOverlap.
	Overlap time.Duration
	Logf    func(format string, args ...any)
}

// PullResult is what one source's pull did.
type PullResult struct {
	Name, Type string
	Window     Window
	// Events is how many events the pull delivered and kept.
	Events int
	// Through is the source's checkpoint after the pull.
	Through time.Time
	// Reset is set when the configuration changed and the spool started over.
	Reset bool
	Err   error
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *Runner) lookback() time.Duration {
	if r.Lookback > 0 {
		return r.Lookback
	}
	return DefaultLookback
}

// Cutoff is the oldest record time the verdicts of a run at now cover.
func (r *Runner) Cutoff(now time.Time) time.Time { return now.Add(-r.lookback()) }

// Pull pulls every source, one after the other, and returns one result per
// source. A failing source does not stop the others; what it delivered
// before it failed is kept.
func (r *Runner) Pull(ctx context.Context, now time.Time) []PullResult {
	var out []PullResult
	for _, s := range r.Sources {
		res := r.pullOne(ctx, s, now)
		if res.Err != nil {
			r.logf("source %s: %s", s.Name, Describe(s.Name, res.Err))
		} else {
			r.logf("source %s: %d events from %s", s.Name, res.Events, res.Window)
		}
		out = append(out, res)
		if ctx.Err() != nil {
			break
		}
	}
	return out
}

func (r *Runner) pullOne(ctx context.Context, s NamedSource, now time.Time) PullResult {
	res := PullResult{Name: s.Name, Type: s.Type}
	if err := validName(s.Name); err != nil {
		res.Err = err
		return res
	}
	cp, ok, err := r.State.Checkpoint(s.Name)
	if err != nil {
		res.Err = err
		return res
	}
	cutoff := r.Cutoff(now)
	w := Window{From: cutoff, To: now}
	reset := false
	switch {
	case ok && (cp.Config != s.Hash || cp.Type != s.Type):
		reset = true
		r.logf("source %s: the configuration or its query changed; starting over from %s", s.Name, telemetry.FormatTime(cutoff))
	case ok && cutoff.Before(cp.Since):
		reset = true
		r.logf("source %s: the lookback reaches before the pulled events (from %s); starting over from %s", s.Name, telemetry.FormatTime(cp.Since), telemetry.FormatTime(cutoff))
	}
	if ok && !reset {
		overlap := r.Overlap
		if overlap <= 0 {
			overlap = DefaultOverlap
		}
		if from := cp.Through.Add(-overlap); from.After(w.From) {
			w.From = from
		}
	}
	res.Window, res.Reset = w, reset
	buf := &Buffer{}
	res.Err = PullInto(ctx, s.Source, w, buf)
	through := buf.Last
	if ok && !reset && !through.After(cp.Through) {
		// Nothing new is complete: keep the checkpoint, but still prune the
		// spool to the lookback.
		through = cp.Through
	}
	res.Events, res.Through = len(buf.Events), through
	if !ok && through.IsZero() {
		// The first pull, and nothing of it is complete: write nothing.
		return res
	}
	since := w.From
	if ok && !reset {
		since = cp.Since
		if cutoff.After(since) {
			since = cutoff
		}
	}
	next := Checkpoint{Source: s.Name, Type: s.Type, Config: s.Hash, Since: since.UTC(), Through: through, Updated: now.UTC()}
	if cerr := r.State.Commit(next, buf.Events, cutoff, reset); cerr != nil {
		if res.Err == nil {
			res.Err = cerr
		} else {
			res.Err = fmt.Errorf("%w; saving what was pulled failed too: %w", res.Err, cerr)
		}
	}
	return res
}

// InventoryResult is what one inventory source's pull did.
type InventoryResult struct {
	Name, Type string
	// Agents are the profiles the pull delivered; with an error, the ones it
	// read before it failed.
	Agents []telemetry.InventoryAgent
	Err    error
}

// PullInventories pulls every inventory source, one after the other. A
// failing source does not stop the others. Nothing is kept between runs: an
// inventory is a snapshot.
func (r *Runner) PullInventories(ctx context.Context) []InventoryResult {
	var out []InventoryResult
	for _, s := range r.Inventories {
		res := InventoryResult{Name: s.Name, Type: s.Type}
		res.Err = s.Inventory.PullInventory(ctx, func(a telemetry.InventoryAgent) error {
			res.Agents = append(res.Agents, a)
			return nil
		})
		if res.Err != nil {
			r.logf("source %s: %s", s.Name, Describe(s.Name, res.Err))
		} else {
			r.logf("source %s: %d inventory records", s.Name, len(res.Agents))
		}
		out = append(out, res)
		if ctx.Err() != nil {
			break
		}
	}
	return out
}

// Buffer is a Sink that keeps the events of complete slices: an event
// counts once the source marks its slice complete with Through.
type Buffer struct {
	// Events are the events of complete slices, in delivery order.
	Events []telemetry.ProcessEvent
	// Last is the latest Through.
	Last    time.Time
	pending []telemetry.ProcessEvent
}

func (b *Buffer) Event(e telemetry.ProcessEvent) error {
	b.pending = append(b.pending, e)
	return nil
}

func (b *Buffer) Through(t time.Time) {
	b.Events = append(b.Events, b.pending...)
	b.pending = nil
	if t.After(b.Last) {
		b.Last = t
	}
}

// PullInto pulls w from s into sink and, when the pull succeeds, marks the
// whole window complete.
func PullInto(ctx context.Context, s Source, w Window, sink Sink) error {
	if err := s.Pull(ctx, w, sink); err != nil {
		return err
	}
	sink.Through(w.To)
	return nil
}

// PushResult is what one target's push did.
type PushResult struct {
	Name, Type string
	Err        error
}

// Push pushes the verdicts to every target; a failing target does not stop
// the others.
func (r *Runner) Push(ctx context.Context, v *Verdicts) []PushResult {
	var out []PushResult
	for _, t := range r.Targets {
		err := t.Target.Push(ctx, v)
		if err != nil {
			r.logf("target %s: %s", t.Name, Describe(t.Name, err))
		} else {
			r.logf("target %s: pushed %d rows", t.Name, len(v.Report.Processes))
		}
		out = append(out, PushResult{Name: t.Name, Type: t.Type, Err: err})
		if ctx.Err() != nil {
			break
		}
	}
	return out
}
