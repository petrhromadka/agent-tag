//go:build windows

package tui

import (
	"os"

	"golang.org/x/sys/windows"
)

// utf8CodePage is the Windows code page number of UTF-8.
const utf8CodePage = 65001

// prepareOutput turns on virtual terminal processing for the console, so
// that Windows Terminal, the Windows 10+ console host and ssh sessions
// interpret the escape sequences the view writes, and the UTF-8 code page,
// so that box drawing characters arrive as they are. The returned function
// restores both.
func prepareOutput(out *os.File) (func(), error) {
	h := windows.Handle(out.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT); err != nil {
		return nil, err
	}
	cp, cpErr := windows.GetConsoleOutputCP()
	if cpErr == nil {
		_ = windows.SetConsoleOutputCP(utf8CodePage)
	}
	return func() {
		_ = windows.SetConsoleMode(h, mode)
		if cpErr == nil {
			_ = windows.SetConsoleOutputCP(cp)
		}
	}, nil
}
