package tui_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tui"
	"github.com/petrhromadka/agent-tag/internal/tui/tuitest"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// fakeSource returns scripted data and counts the fetches.
type fakeSource struct {
	mu    sync.Mutex
	calls int
	// next returns the data of fetch number n (from 1).
	next func(n int) (tui.Data, error)
}

func (s *fakeSource) Fetch(time.Time) (tui.Data, error) {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	return s.next(n)
}

func (s *fakeSource) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func agents(names ...string) tui.Data {
	d := tui.Data{Time: now, Device: "build-1"}
	for i, n := range names {
		d.Agents = append(d.Agents, tui.Agent{Device: "build-1", PID: 100 + i, Start: now.Add(-time.Hour), Class: tui.ClassUntagged, Verdict: "untagged", Name: n})
	}
	return d
}

type running struct {
	term *tuitest.Terminal
	src  *fakeSource
	done chan error
}

func start(t *testing.T, src *fakeSource, opt tui.Options, w, h int) *running {
	t.Helper()
	r := &running{term: tuitest.New(w, h), src: src, done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	opt.Theme = tui.ThemeByName("mono")
	go func() { r.done <- tui.Run(ctx, r.term, src, opt, nil) }()
	return r
}

func (r *running) waitFor(t *testing.T, what string, cond func(string) bool) string {
	t.Helper()
	s, ok := r.term.WaitFor(cond)
	if !ok {
		t.Fatalf("waiting for %s, the screen is:\n%s", what, s)
	}
	return s
}

func (r *running) quit(t *testing.T) {
	t.Helper()
	r.term.Type("q")
	select {
	case err := <-r.done:
		if err != nil {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("q does not end Run")
	}
}

func TestRunShowsScanningThenTheAgentsAndQuitsOnQ(t *testing.T) {
	release := make(chan struct{})
	src := &fakeSource{next: func(int) (tui.Data, error) { <-release; return agents("claude", "codex"), nil }}
	r := start(t, src, tui.Options{Interval: time.Hour}, 100, 24)
	r.waitFor(t, "the scanning message", func(s string) bool { return strings.Contains(s, "scanning") })
	// A slow scan does not freeze the keys: the help opens meanwhile.
	r.term.Type("?")
	r.waitFor(t, "the help during a scan", func(s string) bool { return strings.Contains(s, "agent-tag top: keys") })
	r.term.Type("x")
	close(release)
	s := r.waitFor(t, "the agents", func(s string) bool { return strings.Contains(s, "codex") })
	if !strings.Contains(s, "2 untagged") {
		t.Errorf("the summary counts the agents:\n%s", s)
	}
	r.quit(t)
}

func TestRunKeysDriveTheModel(t *testing.T) {
	src := &fakeSource{next: func(int) (tui.Data, error) { return agents("claude", "codex", "aider"), nil }}
	r := start(t, src, tui.Options{Interval: time.Hour}, 100, 24)
	r.waitFor(t, "the agents", func(s string) bool { return strings.Contains(s, "aider") })
	r.term.Type("/")
	r.term.Type("cod")
	r.waitFor(t, "the search", func(s string) bool { return strings.Contains(s, `search: "cod"`) && !strings.Contains(s, "aider") })
	r.term.Send(tui.Key{Code: tui.KeyEsc})
	r.waitFor(t, "the search cleared", func(s string) bool { return strings.Contains(s, "aider") })
	r.term.Send(tui.Key{Code: tui.KeyTab})
	r.waitFor(t, "the Log tab", func(s string) bool { return strings.Contains(s, "launch log records") })
	r.quit(t)
}

func TestRunRefreshesOnDemandAndOnTheInterval(t *testing.T) {
	src := &fakeSource{next: func(n int) (tui.Data, error) { return agents(strings.Repeat("a", n)), nil }}
	r := start(t, src, tui.Options{Interval: time.Second}, 100, 24)
	r.waitFor(t, "the first scan", func(s string) bool { return src.Calls() >= 1 && strings.Contains(s, "scanned") })
	// r scans at once, without waiting for the interval.
	r.term.Type("r")
	r.waitFor(t, "a scan on demand", func(string) bool { return src.Calls() >= 2 })
	// Paused, the interval does not scan; r still does.
	r.term.Type("p")
	r.waitFor(t, "the pause", func(s string) bool { return strings.Contains(s, "paused") })
	calls := src.Calls()
	time.Sleep(1500 * time.Millisecond)
	if got := src.Calls(); got != calls {
		t.Errorf("paused, yet %d scans ran", got-calls)
	}
	r.term.Type("r")
	r.waitFor(t, "a scan while paused", func(string) bool { return src.Calls() > calls })
	// Resumed, it scans again by itself.
	r.term.Type("p")
	calls = src.Calls()
	r.waitFor(t, "the interval scan", func(string) bool { return src.Calls() > calls+1 })
	r.quit(t)
}

func TestRunKeepsTheOldScreenWhenAScanFails(t *testing.T) {
	src := &fakeSource{next: func(n int) (tui.Data, error) {
		if n == 1 {
			return agents("claude"), nil
		}
		return tui.Data{}, errors.New("launch log: permission denied")
	}}
	r := start(t, src, tui.Options{Interval: time.Hour}, 100, 24)
	r.waitFor(t, "the agent", func(s string) bool { return strings.Contains(s, "claude") })
	r.term.Type("r")
	s := r.waitFor(t, "the error", func(s string) bool { return strings.Contains(s, "permission denied") })
	if !strings.Contains(s, "claude") {
		t.Errorf("the last scan stays on screen:\n%s", s)
	}
	r.quit(t)
}

func TestRunSurvivesAPanickingScan(t *testing.T) {
	src := &fakeSource{next: func(n int) (tui.Data, error) {
		if n == 2 {
			panic("boom")
		}
		return agents("claude"), nil
	}}
	r := start(t, src, tui.Options{Interval: time.Hour}, 100, 24)
	r.waitFor(t, "the agent", func(s string) bool { return strings.Contains(s, "claude") })
	r.term.Type("r")
	s := r.waitFor(t, "the error", func(s string) bool { return strings.Contains(s, "internal error: boom") })
	if !strings.Contains(s, "claude") {
		t.Errorf("the last scan stays on screen:\n%s", s)
	}
	r.quit(t)
}

func TestRunFollowsTheWindowSize(t *testing.T) {
	src := &fakeSource{next: func(int) (tui.Data, error) { return agents("claude"), nil }}
	r := start(t, src, tui.Options{Interval: time.Hour}, 100, 24)
	r.waitFor(t, "the agent", func(s string) bool { return strings.Contains(s, "claude") })
	r.term.Resize(60, 12)
	s := r.waitFor(t, "the resized screen", func(s string) bool { return strings.Contains(s, "? help") && !strings.Contains(s, "p pause") })
	for _, l := range strings.Split(s, "\n") {
		if tui.Width(l) > 60 {
			t.Errorf("line %q is wider than the 60 columns", l)
		}
	}
	r.quit(t)
}

func TestRunEndsWhenTheKeyboardEndsOrTheContextIsDone(t *testing.T) {
	src := &fakeSource{next: func(int) (tui.Data, error) { return agents("claude"), nil }}
	term := tuitest.New(80, 24)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- tui.Run(ctx, term, src, tui.Options{Interval: time.Hour}, nil) }()
	if _, ok := term.WaitFor(func(s string) bool { return strings.Contains(s, "claude") }); !ok {
		t.Fatal("no agents")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a done context does not end Run")
	}
}
