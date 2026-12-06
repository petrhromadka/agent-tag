package tui

import (
	"errors"
	"os"

	"golang.org/x/term"
)

// Terminal is what the run loop needs of a screen and a keyboard. TTY is the
// real one; package tuitest has a fake one for tests.
type Terminal interface {
	// Size returns the width and height in cells.
	Size() (w, h int)
	// Keys delivers the keys pressed. It is closed when the input ends.
	Keys() <-chan Key
	// Draw shows the canvas.
	Draw(c *Canvas)
	// Invalidate forgets what is on screen, so that the next Draw clears
	// and repaints everything (after the terminal was disturbed).
	Invalidate()
	// Close gives the terminal back as it was.
	Close() error
}

// IsTerminal reports whether f is an interactive terminal.
func IsTerminal(f *os.File) bool {
	return f != nil && term.IsTerminal(int(f.Fd()))
}

// TTY is the controlling terminal: raw input, the alternate screen, a hidden
// cursor. Close restores it.
type TTY struct {
	in, out    *os.File
	state      *term.State
	restoreOut func()
	keys       chan Key
	prev       *Canvas
	closed     bool
}

const (
	enterScreen = "\x1b[?1049h\x1b[?25l\x1b[2J" // alternate screen, hide the cursor, clear it
	leaveScreen = "\x1b[0m\x1b[?25h\x1b[?1049l" // reset styles, show the cursor, back to the normal screen
)

// OpenTTY puts in (the keyboard) in raw mode and switches out (the screen)
// to the alternate screen. The caller must Close it, also when it panics,
// or the user's terminal stays in raw mode.
func OpenTTY(in, out *os.File) (*TTY, error) {
	if !IsTerminal(in) || !IsTerminal(out) {
		return nil, errors.New("not an interactive terminal")
	}
	restoreOut, err := prepareOutput(out)
	if err != nil {
		return nil, err
	}
	state, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		restoreOut()
		return nil, err
	}
	t := &TTY{in: in, out: out, state: state, keys: make(chan Key, 64)}
	t.restoreOut = restoreOut
	if _, err := out.WriteString(enterScreen); err != nil {
		_ = t.Close()
		return nil, err
	}
	go t.readKeys()
	return t, nil
}

func (t *TTY) readKeys() {
	defer close(t.keys)
	var p keyParser
	buf := make([]byte, 256)
	for {
		n, err := t.in.Read(buf)
		for _, k := range p.Feed(buf[:n]) {
			t.keys <- k
		}
		if err != nil {
			return
		}
	}
}

// Size returns the terminal's size; 80 by 24 when it cannot be read.
func (t *TTY) Size() (int, int) {
	w, h, err := term.GetSize(int(t.out.Fd()))
	if err != nil || w <= 0 || h <= 0 {
		return 80, 24
	}
	return w, h
}

// Keys delivers the keys pressed.
func (t *TTY) Keys() <-chan Key { return t.keys }

// Draw writes what changed since the last canvas. A canvas of another size
// than the last one (the window was resized) is drawn whole after clearing
// the screen.
func (t *TTY) Draw(c *Canvas) {
	if t.closed {
		return
	}
	if t.prev != nil && (t.prev.W != c.W || t.prev.H != c.H) {
		_, _ = t.out.WriteString("\x1b[2J")
		t.prev = nil
	}
	if b := c.ANSI(t.prev); len(b) > 0 {
		_, _ = t.out.Write(b)
	}
	t.prev = c
}

// Invalidate makes the next Draw repaint the whole screen.
func (t *TTY) Invalidate() {
	if !t.closed {
		_, _ = t.out.WriteString("\x1b[2J")
	}
	t.prev = nil
}

// Close leaves the alternate screen and restores the terminal mode.
func (t *TTY) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	_, _ = t.out.WriteString(leaveScreen)
	t.restoreOut()
	return term.Restore(int(t.in.Fd()), t.state)
}
