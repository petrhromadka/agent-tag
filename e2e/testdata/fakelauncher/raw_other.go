//go:build !windows

package main

import (
	"os/exec"
	"strings"
)

// rawCommand returns a command that starts program with args split at spaces: without a shell
// there is no command line string to hand over, only an argument list.
func rawCommand(program, args string) *exec.Cmd {
	return exec.Command(program, strings.Fields(args)...)
}
