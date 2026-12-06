//go:build !windows

package e2e

import (
	"os/exec"
	"syscall"
)

// detachChild puts c in a session of its own, as a daemon does after its
// double fork: it keeps running when its parent and the terminal are gone.
func detachChild(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
