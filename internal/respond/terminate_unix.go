//go:build !windows

package respond

import "syscall"

// terminate asks process pid to exit (SIGTERM), or kills it (SIGKILL) when force is set.
func terminate(pid int, force bool) error {
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	return syscall.Kill(pid, sig)
}
