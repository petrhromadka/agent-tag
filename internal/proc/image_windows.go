package proc

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// scriptHost returns the command processor that runs a .bat or .cmd file,
// taken from the system directory rather than the %ComSpec% variable, or "".
func scriptHost(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".bat", ".cmd":
		dir, err := windows.GetSystemDirectory()
		if err != nil {
			return ""
		}
		return filepath.Join(dir, "cmd.exe")
	}
	return ""
}
