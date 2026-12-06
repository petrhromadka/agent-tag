package proc

import (
	"errors"
	"runtime"
	"time"
)

// Errors of Terminate and Kill.
var (
	// ErrGone means the process has exited, or its id now belongs to another
	// process (it started at another time than the caller saw).
	ErrGone = errors.New("the process is gone")
	// ErrDenied means the operating system does not let this account end
	// the process: it runs as another account, and this one has no
	// privileges over it.
	ErrDenied = errors.New("not permitted to end the process (it runs as another account; run as root or administrator)")
)

// Graceful reports whether Terminate asks a process to exit and leaves it a
// moment to do so (SIGTERM on Unix). On Windows there is no such request for
// a process without a window, and Terminate ends the process at once.
const Graceful = runtime.GOOS != "windows"

// Terminate asks process pid, which started at start, to exit: SIGTERM on
// Unix. On Windows it ends the process at once, as Kill. The process is only
// signalled when it is still the one that started at start, so a process id
// that was reused is never hit; it returns ErrGone then, and ErrDenied when
// the account has no right over the process.
func Terminate(pid int, start time.Time) error { return end(pid, start, false) }

// Kill ends process pid, which started at start, without giving it a chance
// to clean up: SIGKILL on Unix, TerminateProcess on Windows. Errors are those
// of Terminate.
func Kill(pid int, start time.Time) error { return end(pid, start, true) }

// Running reports whether the process pid that started at start still runs:
// it has not exited and is not a zombie waiting to be reaped, and its id was
// not reused since.
func Running(pid int, start time.Time) bool {
	if pid <= 0 || !Alive(pid) || zombie(pid) {
		return false
	}
	got, err := StartTime(pid)
	return err == nil && SameStart(got, start)
}
