// Command agent-tag signs, verifies and launches AI agents under an owner tag
// that EDR tools can see. See https://github.com/petrhromadka/agent-tag.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/cli"
)

// Set at build time by scripts/build-release.sh with
// -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
// A plain "go build" leaves them empty and the version is "dev".
var (
	version = "dev"
	commit  = ""
	date    = "" // UTC, from SOURCE_DATE_EPOCH, as YYYY-MM-DD
)

// build describes how the binary was made, for "agent-tag version". It is empty for
// development builds.
func build() string {
	var parts []string
	if commit != "" {
		parts = append(parts, "commit "+commit)
	}
	if date != "" {
		parts = append(parts, date)
	}
	if len(parts) == 0 {
		return ""
	}
	parts = append(parts, fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH))
	return strings.Join(parts, ", ")
}

func main() {
	app := &cli.App{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Version: version, Build: build()}
	os.Exit(app.Run(os.Args[1:]))
}
