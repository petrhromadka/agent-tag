//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableColor reports whether f is a console that understands ANSI escape
// sequences, switching on virtual terminal processing when it is off.
func enableColor(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
