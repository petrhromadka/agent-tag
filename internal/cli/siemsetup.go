package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector/sentinel"
	"github.com/petrhromadka/agent-tag/internal/connector/splunk"
)

const sentinelUsage = `Usage: agent-tag sentinel dcr [flags]

  agent-tag sentinel dcr [--out <file>]

dcr writes the Azure Resource Manager template that creates the custom table AgentTag_CL, a data
collection endpoint and a data collection rule in a Log Analytics workspace, the setup the
"sentinel-logs" target of 'agent-tag forward' sends to (docs/connectors/microsoft.md).
Run 'agent-tag help sentinel dcr' for the flags.

Example:
  agent-tag sentinel dcr
`

// sentinelCmd runs 'agent-tag sentinel'.
func (a *App) sentinelCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, sentinelUsage)
		return exitUsage
	}
	switch args[0] {
	case "dcr":
		return a.sentinelDCR(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, sentinelUsage)
		return exitOK
	}
	a.errorf("sentinel: unknown subcommand %q (want dcr)", args[0])
	fmt.Fprint(a.Stderr, sentinelUsage)
	return exitUsage
}

func (a *App) sentinelDCR(args []string) int {
	fs := a.bareFlags("sentinel dcr")
	out := fs.String("out", "", "write the template to this file instead of standard output")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	b, err := sentinel.DCRTemplate()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *out == "" {
		_, _ = a.Stdout.Write(b)
		return exitOK
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil { //nolint:gosec // a template with no secret in it
		a.errorf("%v", err)
		return exitInvalid
	}
	fmt.Fprintf(a.Stdout, "wrote the template for table %s and stream %s to %s\n", sentinel.TableName, sentinel.StreamName, *out)
	return exitOK
}

// rulesCmd runs 'agent-tag rules': it writes the detection content that goes
// with the event targets, the Splunk add-on.
func (a *App) rulesCmd(args []string) int {
	fs := a.bareFlags("rules")
	format := fs.String("format", "", "the SIEM to write the content for: splunk")
	out := fs.String("out", "", "the directory to write into (default: the current directory)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *format == "" {
		fs.Usage()
		return exitUsage
	}
	if strings.ToLower(*format) != "splunk" {
		a.errorf("--format %q: want splunk", *format)
		return exitUsage
	}
	dir := *out
	if dir == "" {
		dir = "."
	}
	files := splunk.Addon(a.Version)
	if _, err := os.Stat(filepath.Join(dir, splunk.AddonName)); err == nil {
		a.errorf("%s already exists: remove it or pass another --out", filepath.Join(dir, splunk.AddonName))
		return exitInvalid
	}
	for _, f := range files {
		path := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // an add-on directory with no secret in it
			a.errorf("%v", err)
			return exitInvalid
		}
		if err := os.WriteFile(path, []byte(f.Content), 0o644); err != nil { //nolint:gosec // an add-on file with no secret in it
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	fmt.Fprintf(a.Stdout, "wrote the Splunk add-on %s (%d files) to %s\n", splunk.AddonName, len(files), dir)
	return exitOK
}
