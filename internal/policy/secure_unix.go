//go:build !windows

package policy

import (
	"fmt"
	"os"
	"syscall"
)

// checkSecure returns nil when path (a directory or a regular file) is owned by
// root and neither group nor others can write it. It does not follow symbolic
// links: a link is an error.
func checkSecure(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mode := fi.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", path)
	}
	if !mode.IsDir() && !mode.IsRegular() {
		return fmt.Errorf("%s is neither a directory nor a regular file", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot determine owner on this platform", path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s is owned by uid %d, not root", path, st.Uid)
	}
	if perm := mode.Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %04o)", path, perm)
	}
	return nil
}
