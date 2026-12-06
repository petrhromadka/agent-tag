package e2e

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// commandLineRe matches a command of the help text: two spaces, the name, one
// or more spaces, its description. The continuation lines of a description
// are indented further and do not match.
var commandLineRe = regexp.MustCompile(`(?m)^  ([a-z]+) +\S`)

// TestCLISurface walks every command that `agent-tag help` lists, through the
// real binary: each one prints its usage for -h and exits 0, refuses an
// unknown flag with exit 2 (a mistyped flag must never run a command with a
// default) and has a row in docs/reference/cli.md, so a command cannot be
// added without its documentation.
func TestCLISurface(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	help := e.mustDo("help")
	block, _, _ := strings.Cut(help, "\nState lives in")
	_, block, _ = strings.Cut(block, "Commands:\n")
	var cmds []string
	for _, m := range commandLineRe.FindAllStringSubmatch(block, -1) {
		cmds = append(cmds, m[1])
	}
	if len(cmds) < 20 {
		t.Fatalf("found %d commands in the help text, want at least 20:\n%s", len(cmds), help)
	}
	reference := string(readFile(t, filepath.Join("..", "docs", "reference", "cli.md")))

	for _, c := range cmds {
		t.Run(c, func(t *testing.T) {
			if c == "version" || c == "help" {
				return
			}
			out, errs, code := e.do(c, "-h")
			// A command that only dispatches to subcommands (export, card, managed, pdp, ssf, audit, evidence, receipt, token) lists them
			// and has no flags of its own; respond, sentinel and rules read no state directory.
			if code != 0 || !strings.Contains(out+errs, "Usage") || (c != "export" && c != "card" && c != "managed" && c != "pdp" && c != "ssf" && c != "audit" && c != "evidence" && c != "receipt" && c != "token" && c != "hook" && c != "respond" && c != "sentinel" && c != "rules" && !strings.Contains(out+errs, "-home")) {
				t.Errorf("%s -h: exit %d, want 0 with a usage and the flags\nstdout: %.200s\nstderr: %.300s", c, code, out, errs)
			}
			// attach and hook never fail their agent: they exit 0 on bad input by design
			// (an agent reads exit status 2 of a hook as "block").
			if c != "attach" && c != "hook" {
				if _, errs, code := e.do(c, "--no-such-flag"); code != 2 || !strings.Contains(errs, "no-such-flag") {
					t.Errorf("%s --no-such-flag: exit %d, stderr %.200q, want exit 2 naming the flag", c, code, errs)
				}
			}
			if !strings.Contains(reference, "| `"+c+" ") && !strings.Contains(reference, "| `"+c+"` ") {
				t.Errorf("docs/reference/cli.md has no row for %q", c)
			}
		})
	}

	t.Run("unknown command", func(t *testing.T) {
		if _, errs, code := e.do("no-such-command"); code != 2 || !strings.Contains(errs, "unknown command") {
			t.Errorf("exit %d, stderr %.200q", code, errs)
		}
	})
	t.Run("version", func(t *testing.T) {
		if out := e.mustDo("version"); !strings.HasPrefix(out, "agent-tag ") {
			t.Errorf("version printed %q", out)
		}
	})
	t.Run("state directory is created on use only", func(t *testing.T) {
		e2 := newEnv(t, bin)
		e2.mustDo("version")
		e2.mustDo("help")
		if _, err := os.Stat(e2.home); err == nil {
			t.Errorf("version and help created the state directory %s", e2.home)
		}
	})
}
