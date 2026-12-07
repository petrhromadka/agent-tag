//go:build linux

package e2e

import (
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pty is a pseudo-terminal pair: the program under test runs on the
// slave side as on a real terminal, the test types and reads on the master.
type pty struct {
	master, slave *os.File
	mu            sync.Mutex
	out           bytes.Buffer
}

func openPTY(t *testing.T, rows, cols uint16) *pty {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols}); err != nil {
		t.Fatal(err)
	}
	p := &pty{master: master, slave: slave}
	t.Cleanup(func() { master.Close(); slave.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			p.mu.Lock()
			p.out.Write(buf[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return p
}

func (p *pty) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

func (p *pty) waitFor(t *testing.T, what string, cond func(out string) bool) {
	t.Helper()
	waitFor(t, what, func() bool { return cond(p.output()) })
}

// TestTopOnATerminal drives the real binary through a pseudo-terminal: it
// takes over the screen, shows the verdicts, answers keys, and gives the
// terminal back when it is told to quit.
func TestTopOnATerminal(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	id, genuine, untagged := topScenario(t, e)

	p := openPTY(t, 30, 110)
	c := e.cmd("top", "--interval", "1s", "--theme", "ansi", "--charset", "unicode")
	c.Stdin, c.Stdout, c.Stderr = p.slave, p.slave, p.slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() { _ = c.Process.Kill() })

	p.waitFor(t, "the alternate screen", func(o string) bool { return strings.Contains(o, "\x1b[?1049h") })
	// The machine may run other agents, which sort first: the f key filters
	// by verdict, first mine, then (four presses later: verified, other, invalid) untagged.
	typeKeys := func(keys string) {
		t.Helper()
		if _, err := p.master.WriteString(keys); err != nil {
			t.Fatal(err)
		}
	}
	p.waitFor(t, "the interface", func(o string) bool { return strings.Contains(o, "agent-tag top") })
	typeKeys("f")
	p.waitFor(t, "the genuine launch as mine", func(o string) bool {
		return strings.Contains(o, "filter: mine") && strings.Contains(o, "mine") && strings.Contains(o, itoa(genuine)) && strings.Contains(o, id[:13])
	})
	// A busy machine has more untagged agents than rows: search for the pid.
	typeKeys("ffff/" + itoa(untagged) + "\r")
	p.waitFor(t, "the untagged stub", func(o string) bool {
		return strings.Contains(o, "filter: untagged") && strings.Contains(o, `search: "`+itoa(untagged)+`"`) && strings.Contains(o, "untagged")
	})
	typeKeys("\x1b")
	if !strings.Contains(p.output(), "\x1b[0;") {
		t.Error("the ansi theme should set colors and styles")
	}

	// The keys work: Tab shows the launch log (the genuine run wrote its start record).
	if _, err := p.master.WriteString("\t"); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the Log tab", func(o string) bool { return strings.Contains(o, "launch log records") })
	// The help opens and any key closes it.
	if _, err := p.master.WriteString("?"); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the help", func(o string) bool { return strings.Contains(o, "agent-tag top: keys") })
	if _, err := p.master.WriteString("x"); err != nil {
		t.Fatal(err)
	}

	// Resizing the window redraws at the new size.
	if err := unix.IoctlSetWinsize(int(p.slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 12, Col: 60}); err != nil {
		t.Fatal(err)
	}
	before := len(p.output())
	p.waitFor(t, "a redraw after the resize", func(o string) bool { return strings.Contains(o[before:], "\x1b[2J") })

	if _, err := p.master.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("top exited with %v after q", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("top did not quit on q")
	}
	// top has exited, but the goroutine that copies the terminal's output may not have read its last
	// bytes yet: wait for them instead of reading once.
	restored := func(out string) bool {
		return strings.HasSuffix(strings.TrimRight(out, "\r\n"), "\x1b[?25h\x1b[?1049l")
	}
	waitFor(t, "top to show the cursor and leave the alternate screen", func() bool { return restored(p.output()) })
}

// ansiEscape matches the escape sequences a terminal acts on.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// TestTopOnA80x24Terminal drives the real binary in the default size of a terminal window:
// the posture of the machine is on the top row, the agents show their names whole, the help
// leads with the legend and keeps q quit, and the footer keeps ? and q.
func TestTopOnA80x24Terminal(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	_, genuine, _ := topScenario(t, e)

	p := openPTY(t, 24, 80)
	c := e.cmd("top", "--interval", "1s", "--theme", "ansi", "--charset", "unicode")
	c.Stdin, c.Stdout, c.Stderr = p.slave, p.slave, p.slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() { _ = c.Process.Kill() })

	plain := func() string { return ansiEscape.ReplaceAllString(p.output(), "") }
	p.waitFor(t, "the alternate screen", func(o string) bool { return strings.Contains(o, "\x1b[?1049h") })
	// The posture sentence or its short form, then the genuine launch under its whole name.
	p.waitFor(t, "the posture on the top row", func(string) bool { return strings.Contains(plain(), "accounted for") })
	// A busy machine has more agents than rows: search for the pid.
	if _, err := p.master.WriteString("/" + itoa(genuine) + "\r"); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the genuine launch with its name and pid", func(string) bool {
		return regexp.MustCompile(`mine +release-bot +\S.* ` + itoa(genuine) + ` `).MatchString(plain())
	})
	p.waitFor(t, "the footer with q quit", func(string) bool { return strings.Contains(plain(), "? help  q quit") })

	if _, err := p.master.WriteString("?"); err != nil {
		t.Fatal(err)
	}
	p.waitFor(t, "the help with the legend", func(o string) bool {
		return strings.Contains(o, "agent-tag top: keys") && strings.Contains(plain(), "Verdicts")
	})
	if !regexp.MustCompile(`q {2,}quit`).MatchString(plain()) {
		t.Errorf("the help at 80x24 should list q quit:\n%s", plain())
	}
	if _, err := p.master.WriteString("x"); err != nil {
		t.Fatal(err)
	}

	if _, err := p.master.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("top exited with %v after q", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("top did not quit on q")
	}
	waitFor(t, "top to show the cursor and leave the alternate screen", func() bool {
		return strings.HasSuffix(strings.TrimRight(p.output(), "\r\n"), "\x1b[?25h\x1b[?1049l")
	})
}

// TestTopQuitsOnSIGTERMAndRestoresTheTerminal checks that a terminated top
// does not leave the terminal in raw mode on the alternate screen.
func TestTopRestoresTheTerminalOnSIGTERM(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	p := openPTY(t, 24, 80)
	c := e.cmd("top")
	c.Stdin, c.Stdout, c.Stderr = p.slave, p.slave, p.slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() { _ = c.Process.Kill() })
	p.waitFor(t, "the interface", func(o string) bool { return strings.Contains(o, "agent-tag top") })
	_ = c.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-done:
		t.Logf("top ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("top did not end on SIGTERM")
	}
	// top has ended, but the goroutine that copies the terminal's output may not have read its last
	// bytes yet: wait for them instead of reading once.
	p.waitFor(t, "the terminal to be restored after SIGTERM", func(out string) bool {
		return strings.Contains(out, "\x1b[?25h\x1b[?1049l")
	})
}
