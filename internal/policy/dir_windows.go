//go:build windows

package policy

import "golang.org/x/sys/windows"

// programData returns the ProgramData known folder from the shell, not from
// the %ProgramData% environment variable, which every user can change.
func programData() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
}
