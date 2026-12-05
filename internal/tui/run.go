package tui

import (
	"context"
	"fmt"
	"time"
)

// Source produces the data of a refresh. Fetch runs on its own goroutine, so
// that a slow scan (the first one hashes executables) never freezes the
// screen.
type Source interface {
	Fetch(now time.Time) (Data, error)
}

// tickEvery is how often the loop looks at the clock and the window size:
// often enough that uptimes count up smoothly and a resize redraws at once.
const tickEvery = 250 * time.Millisecond

type fetched struct {
	data Data
	err  error
	at   time.Time
}

// Run shows the interface on t until the user quits, ctx is done or the
// keyboard ends. It refreshes from src every opt.Interval (the + and -
// keys change it) and on demand. clock returns the current time; nil is
// time.Now.
func Run(ctx context.Context, t Terminal, src Source, opt Options, clock func() time.Time) error {
	if clock == nil {
		clock = time.Now
	}
	w, h := t.Size()
	m := NewModel(opt, w, h)

	requests := make(chan struct{}, 1)
	results := make(chan fetched, 1)
	defer close(requests)
	go func() {
		for range requests {
			now := clock()
			d, err := fetch(src, now)
			select {
			case results <- fetched{d, err, now}:
			case <-ctx.Done():
				return
			}
		}
	}()
	refresh := func() {
		if !m.fetching {
			m.FetchStarted()
			requests <- struct{}{}
		}
	}

	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	var last time.Time // when the last refresh finished (or failed)
	refresh()
	for {
		t.Draw(m.View(clock()))
		select {
		case <-ctx.Done():
			return nil
		case k, ok := <-t.Keys():
			if !ok {
				return nil
			}
			switch m.Key(k) {
			case ActQuit:
				return nil
			case ActRefresh:
				refresh()
			case ActRedraw:
				t.Invalidate()
			}
		case r := <-results:
			m.Apply(r.data, r.err, r.at)
			last = clock()
		case <-tick.C:
			if nw, nh := t.Size(); nw != m.w || nh != m.h {
				m.Resize(nw, nh)
			}
			if !m.Paused() && !m.fetching && !last.IsZero() && clock().Sub(last) >= m.Interval() {
				refresh()
			}
		}
	}
}

// fetch calls the source and turns a panic into an error, so that a bug in
// one scan shows on the status line instead of leaving the terminal in raw
// mode on the alternate screen.
func fetch(src Source, now time.Time) (d Data, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return src.Fetch(now)
}
