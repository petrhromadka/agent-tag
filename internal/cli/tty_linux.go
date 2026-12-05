//go:build linux

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// enableColor reports whether f is a terminal.
func enableColor(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}
