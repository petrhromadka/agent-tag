// Command cfgwrite stands for a package's install script in the Sysmon
// end-to-end test: it writes a configuration file of an AI agent
// (.claude/settings.json) below the directory it is given, the way the
// Tensorlake worm plants a hook, and exits. The test also runs a copy of it
// named claude.exe, which stands for the agent changing its own settings.
// The file holds no hook, only an empty JSON object. Usage: cfgwrite <dir>
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: cfgwrite <dir>")
		os.Exit(2)
	}
	dir := filepath.Join(os.Args[1], ".claude")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{}\n"), 0o644); err != nil { //nolint:gosec // a stub of the test writes below the directory the test gave it
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(os.Getpid())
}
