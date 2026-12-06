//go:build windows

package e2e

import (
	"os/exec"
	"syscall"
)

// detachChild starts c detached from its parent's console and process group.
func detachChild(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | 0x00000008} // DETACHED_PROCESS
}
