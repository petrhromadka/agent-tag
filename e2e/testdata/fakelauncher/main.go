// Command fakelauncher stands for launchers that are not the agent-tag build
// under test, in the end-to-end tests of 'agent-tag scan' and 'watch':
//
//   - the lab's fake launcher: a program named agent-tag that puts
//     "run --tag <id> -- <command>" on its command line and starts the
//     command without verifying anything;
//   - an older genuine agent-tag build that the owner still vouches for but
//     that does not enforce bindings yet, so a stolen tag runs any binary
//     through it.
//
// Built with -ldflags "-X main.build=<name>", every name is a different
// file with a different hash. "detach -- <command>" starts the command and
// exits at once, so that the command runs outside the test's own process
// tree (which may itself run inside an agent). "detach-raw -- <program> <arguments>"
// does the same with the arguments joined by spaces and handed over as the
// command line as they are, quotes included, the way cmd.exe starts a program on
// Windows (elsewhere they are split at spaces: no shell is involved). Without
// "run", "detach" or "detach-raw" as
// its first argument it is an agent instead (the wrong binary of a
// stolen-tag launch): it writes its process id to $E2E_OUT and runs until
// $E2E_STOP exists.
package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// build names the variant; it makes each variant's file differ.
var build = "fake"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "run" || os.Args[1] == "detach") {
		os.Exit(launch(os.Args[2:], os.Args[1] == "detach"))
	}
	if len(os.Args) > 1 && os.Args[1] == "detach-raw" {
		os.Exit(launchRaw(os.Args[2:]))
	}
	os.Exit(agent())
}

// launch starts the command after "--", verifying nothing, and returns its
// exit code, or 0 at once when detach is set.
func launch(args []string, detach bool) int {
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		return 2
	}
	c := exec.Command(args[0], args[1:]...)
	if detach {
		if err := c.Start(); err != nil {
			return 127
		}
		return 0
	}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode()
	case err != nil:
		return 127
	}
	return 0
}

// launchRaw starts the program after "--" and returns at once. The words after the
// program are the command line it gets, joined by spaces and left as they are.
func launchRaw(args []string) int {
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		return 2
	}
	c := rawCommand(args[0], strings.Join(args[1:], " "))
	if err := c.Start(); err != nil {
		return 127
	}
	return 0
}

func agent() int {
	data, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "build": build})
	if out := os.Getenv("E2E_OUT"); out != "" {
		if os.WriteFile(out+".tmp", data, 0o644) != nil || os.Rename(out+".tmp", out) != nil {
			return 3
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for stop := os.Getenv("E2E_STOP"); stop != "" && time.Now().Before(deadline); {
		if _, err := os.Stat(stop); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return 0
}
