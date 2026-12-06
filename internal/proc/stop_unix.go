//go:build !windows

package proc

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// end sends SIGTERM, or SIGKILL when force is set. It takes a handle on the
// process first (on Linux a pidfd, which stays with the process it was opened
// for), and checks the start time through it afterwards, so that the signal
// cannot reach a process that took over the id since the caller read it.
func end(pid int, start time.Time, force bool) error {
	if pid <= 1 {
		return ErrDenied
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return ErrGone
	}
	defer func() { _ = p.Release() }()
	got, err := StartTime(pid)
	if err != nil || !SameStart(got, start) || zombie(pid) {
		return ErrGone
	}
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	err = p.Signal(sig)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrProcessDone), errors.Is(err, syscall.ESRCH):
		return ErrGone
	case errors.Is(err, syscall.EPERM), errors.Is(err, os.ErrPermission):
		return ErrDenied
	}
	return err
}
