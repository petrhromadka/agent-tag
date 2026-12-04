// Command agent-tag signs, verifies and launches AI agents under an owner tag
// that EDR tools can see. See https://github.com/petrhromadka/agent-tag.
package main

import (
	"os"

	"github.com/petrhromadka/agent-tag/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	app := &cli.App{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Version: version}
	os.Exit(app.Run(os.Args[1:]))
}
