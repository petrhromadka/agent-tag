// Package tuitest has a fake terminal for tests of package tui: keys go in
// through Send, every frame the interface draws is kept, and the screen can
// be read back as text.
package tuitest

import (
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tui"
)

// Terminal is a fake terminal of a fixed (but changeable) size.
type Terminal struct {
	mu     sync.Mutex
	w, h   int
	keys   chan tui.Key
	frames []*tui.Canvas
	closed bool
	// Invalidated counts the calls of Invalidate.
	invalidated int
}

// New returns a fake terminal of w by h cells.
func New(w, h int) *Terminal {
	return &Terminal{w: w, h: h, keys: make(chan tui.Key, 256)}
}

// Size implements tui.Terminal.
func (t *Terminal) Size() (int, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.w, t.h
}

// Resize changes the size, as a user dragging the window would.
func (t *Terminal) Resize(w, h int) {
	t.mu.Lock()
	t.w, t.h = w, h
	t.mu.Unlock()
}

// Keys implements tui.Terminal.
func (t *Terminal) Keys() <-chan tui.Key { return t.keys }

// Draw implements tui.Terminal: it keeps the frame.
func (t *Terminal) Draw(c *tui.Canvas) {
	t.mu.Lock()
	t.frames = append(t.frames, c)
	t.mu.Unlock()
}

// Invalidate implements tui.Terminal.
func (t *Terminal) Invalidate() {
	t.mu.Lock()
	t.invalidated++
	t.mu.Unlock()
}

// Close implements tui.Terminal.
func (t *Terminal) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}

// Closed reports whether Close was called.
func (t *Terminal) Closed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// Send types keys: a rune key for each character of a string argument is
// not made here, use tui.R and the Key codes.
func (t *Terminal) Send(keys ...tui.Key) {
	for _, k := range keys {
		t.keys <- k
	}
}

// Type sends the characters of s as key presses.
func (t *Terminal) Type(s string) {
	for _, r := range s {
		t.keys <- tui.R(r)
	}
}

// Frames returns the number of frames drawn so far.
func (t *Terminal) Frames() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.frames)
}

// Screen returns the last frame as text.
func (t *Terminal) Screen() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.frames) == 0 {
		return ""
	}
	return t.frames[len(t.frames)-1].String()
}

// WaitFor polls the screen until it satisfies cond, or fails after a few
// seconds; it returns the last screen either way.
func (t *Terminal) WaitFor(cond func(screen string) bool) (string, bool) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := t.Screen()
		if cond(s) {
			return s, true
		}
		if time.Now().After(deadline) {
			return s, false
		}
		time.Sleep(5 * time.Millisecond)
	}
}
