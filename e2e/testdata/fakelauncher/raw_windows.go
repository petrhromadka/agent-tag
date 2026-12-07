//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// rawCommand returns a command that starts program with the command line `"program" args`
// exactly as written: Windows programs get one command line string and split it themselves, and
// cmd.exe passes the quotes of `claude --permission-mode "bypassPermissions"` through as they are.
func rawCommand(program, args string) *exec.Cmd {
	c := exec.Command(program)
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + program + `" ` + args}
	return c
}
