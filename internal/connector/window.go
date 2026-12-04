package connector

import (
	"context"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Page is the result of one query of a slice.
type Page struct {
	Events []telemetry.ProcessEvent
	// Full reports that the query hit its row limit, so the slice may hold
	// more records than were returned.
	Full bool
}

// Slicer pulls a window from an API that returns at most a fixed number of
// rows per query and has no cursor (Defender advanced hunting, ES|QL): it
// queries consecutive slices of at most Step, and splits a slice whose page
// came back full in two halves until each half fits, down to MinSpan. Each
// completed slice is delivered and marked Through, in order, so a failure
// keeps everything before it.
type Slicer struct {
	// Step is the longest slice; zero queries the whole window at once.
	Step time.Duration
	// MinSpan is the shortest slice; a full page of a slice this short is an
	// error, because no split can page it. Zero is one second.
	MinSpan time.Duration
	// Query reads one slice.
	Query func(ctx context.Context, w Window) (Page, error)
}

// Pull pulls w into sink.
func (s *Slicer) Pull(ctx context.Context, w Window, sink Sink) error {
	minSpan := s.MinSpan
	if minSpan <= 0 {
		minSpan = time.Second
	}
	for from := w.From; from.Before(w.To); {
		to := w.To
		if s.Step > 0 && from.Add(s.Step).Before(to) {
			to = from.Add(s.Step)
		}
		if err := s.slice(ctx, Window{from, to}, minSpan, sink); err != nil {
			return err
		}
		from = to
	}
	return nil
}

func (s *Slicer) slice(ctx context.Context, w Window, minSpan time.Duration, sink Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := s.Query(ctx, w)
	if err != nil {
		return err
	}
	if p.Full {
		span := w.To.Sub(w.From)
		if span <= minSpan {
			return fmt.Errorf("the window %s returns a full page of %d rows and cannot be split further: raise the page limit or narrow the query", w, len(p.Events))
		}
		mid := w.From.Add(span / 2).Truncate(time.Millisecond)
		if !mid.After(w.From) || !mid.Before(w.To) {
			mid = w.From.Add(span / 2)
		}
		if err := s.slice(ctx, Window{w.From, mid}, minSpan, sink); err != nil {
			return err
		}
		return s.slice(ctx, Window{mid, w.To}, minSpan, sink)
	}
	for _, e := range p.Events {
		if err := sink.Event(e); err != nil {
			return err
		}
	}
	sink.Through(w.To)
	return nil
}

// Collect returns a function that reads with an adapter of
// internal/telemetry into a slice, for sources that receive a response in
// an export format the adapters already read.
func Collect(events *[]telemetry.ProcessEvent) func(telemetry.ProcessEvent) error {
	return func(e telemetry.ProcessEvent) error {
		*events = append(*events, e)
		return nil
	}
}
