package proc

import (
	"errors"

	"golang.org/x/sys/windows"
)

// currentUPN returns the user principal name of the current account, or ""
// for local accounts that have none.
func currentUPN() string {
	n := uint32(256)
	for range 3 {
		buf := make([]uint16, n)
		err := windows.GetUserNameEx(windows.NameUserPrincipal, &buf[0], &n)
		if err == nil {
			return windows.UTF16ToString(buf[:n])
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return ""
		}
	}
	return ""
}
