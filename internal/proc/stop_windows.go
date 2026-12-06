package proc

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// end ends the process with TerminateProcess, whether or not force is set:
// a process without a window has no polite request. The handle is opened
// before the start time is read through it, so the process cannot be
// replaced in between.
func end(pid int, start time.Time, _ bool) error {
	if pid <= 4 {
		return ErrDenied
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)) //nolint:gosec // a process id is a positive 32-bit value
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return ErrDenied
	case errors.Is(err, windows.ERROR_INVALID_PARAMETER):
		return ErrGone
	case err != nil:
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	got, err := startTimeOf(h)
	if err != nil || !SameStart(got, start) {
		return ErrGone
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err == nil && code != stillActive {
		return ErrGone
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return ErrDenied
		}
		return err
	}
	return nil
}
