package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/integrate"
)

// newApp returns an App that records its output.
func newApp() (*App, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Version: "test"}, &out, &errb
}

// Every command in the command list has a help entry, and the other way round.
func TestHelpTableMatchesCommandList(t *testing.T) {
	listed := map[string]bool{}
	in := false
	for _, line := range strings.Split(usage, "\n") {
		switch {
		case line == "Commands:":
			in = true
		case in && line == "":
			in = false
		case in && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   "):
			listed[strings.Fields(line)[0]] = true
		}
	}
	for name := range listed {
		if _, ok := docOf(name); !ok {
			t.Errorf("command %q is in the command list but has no entry in the help table (help.go)", name)
		}
	}
	for _, d := range docs {
		if !strings.Contains(d.Name, " ") && !listed[d.Name] {
			t.Errorf("help table entry %q is not in the command list (cli.go)", d.Name)
		}
	}
}

// -h of every command prints a usage line, the flags and its example, and
// the example only uses flags the command has.
func TestEveryCommandHasConsistentHelp(t *testing.T) {
	flagRe := regexp.MustCompile(`(?:^|\s)--([a-z][a-z0-9-]*)`)
	for _, d := range docs {
		t.Run(d.Name, func(t *testing.T) {
			if d.Summary == "" || d.Example == "" {
				t.Fatalf("entry needs a summary and an example")
			}
			if !strings.HasPrefix(d.Example, "agent-tag "+strings.Fields(d.Name)[0]) {
				t.Errorf("example %q does not run the command", d.Example)
			}
			app, out, errb := newApp()
			if code := app.Run([]string{"help", d.Name}); code != exitOK {
				t.Fatalf("help %s exited %d: %s", d.Name, code, errb)
			}
			text := out.String()
			if !strings.HasPrefix(text, "Usage: agent-tag "+strings.Fields(d.Name)[0]) {
				t.Errorf("help does not start with a usage line:\n%s", text)
			}
			if !strings.Contains(text, "\nExample:\n  "+d.Example+"\n") {
				t.Errorf("help does not end with the example:\n%s", text)
			}
			flags, _ := app.cmdFlags(d.Name)
			have := map[string]bool{}
			for _, f := range flags {
				have[f.Name] = true
			}
			// A command with subcommands has the flags of its subcommands in its example.
			for _, sub := range d.Sub {
				subFlags, _ := app.cmdFlags(d.Name + " " + sub)
				for _, f := range subFlags {
					have[f.Name] = true
				}
			}
			for _, m := range flagRe.FindAllStringSubmatch(d.Example, -1) {
				if !have[m[1]] {
					t.Errorf("example uses --%s, which %s has not", m[1], d.Name)
				}
			}
			// -h on the command itself says the same, on stderr.
			app2, outb2, errb2 := newApp()
			if code := app2.Run(append(strings.Fields(d.Name), "-h")); code != exitOK && d.Name != "help" {
				t.Errorf("%s -h exited %d", d.Name, code)
			}
			if d.Name != "help" && !strings.Contains(errb2.String()+outb2.String(), "Example:") {
				t.Errorf("%s -h shows no example:\n%s", d.Name, errb2)
			}
		})
	}
}

func TestHelpUnknownCommand(t *testing.T) {
	app, _, errb := newApp()
	if code := app.Run([]string{"help", "nope"}); code != exitUsage || !strings.Contains(errb.String(), "no help for") {
		t.Errorf("help nope: code %d, stderr %q", code, errb)
	}
}

// The generated man pages in docs/man are up to date: run scripts/gen-man.sh.
func TestManPagesAreUpToDate(t *testing.T) {
	app, _, _ := newApp()
	dir := filepath.Join("..", "..", "docs", "man")
	pages := app.manPages()
	for _, p := range pages {
		got, err := os.ReadFile(filepath.Join(dir, p.File))
		if err != nil {
			t.Fatalf("%v (run scripts/gen-man.sh)", err)
		}
		got = bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")) // a Windows checkout may convert line endings
		if !bytes.Equal(got, p.Body) {
			t.Errorf("docs/man/%s is out of date (run scripts/gen-man.sh)", p.File)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != len(pages) {
		t.Errorf("docs/man has %d files, the generator writes %d (run scripts/gen-man.sh)", len(entries), len(pages))
	}
}

// The man pages are valid roff: groff reads them without a warning.
func TestManPagesRender(t *testing.T) {
	groff, err := exec.LookPath("groff")
	if err != nil || runtime.GOOS != "linux" {
		t.Skip("groff is not installed")
	}
	app, _, _ := newApp()
	for _, p := range app.manPages() {
		c := exec.Command(groff, "-man", "-Tutf8", "-ww", "-z")
		c.Stdin = bytes.NewReader(p.Body)
		if out, err := c.CombinedOutput(); err != nil || len(out) > 0 {
			t.Errorf("groff %s: %v\n%s", p.File, err, out)
		}
	}
}

func TestCompletionUsage(t *testing.T) {
	app, _, errb := newApp()
	if code := app.Run([]string{"completion"}); code != exitUsage || !strings.Contains(errb.String(), "Usage: agent-tag completion bash|zsh|fish|powershell") {
		t.Errorf("completion without a shell: code %d, stderr %q", code, errb)
	}
	if code := app.Run([]string{"completion", "tcsh"}); code != exitUsage {
		t.Errorf("completion tcsh: code %d", code)
	}
}

// Every shell's script names every command, and none of the scripts changes
// from one run to the next.
func TestCompletionScriptsListEveryCommand(t *testing.T) {
	for _, shell := range completionShells {
		app, out, errb := newApp()
		if code := app.Run([]string{"completion", shell}); code != exitOK {
			t.Fatalf("completion %s: code %d, %s", shell, code, errb)
		}
		for _, d := range docs {
			if strings.Contains(d.Name, " ") {
				continue
			}
			if !strings.Contains(out.String(), d.Name) {
				t.Errorf("completion %s does not mention %q", shell, d.Name)
			}
		}
		again, out2, _ := newApp()
		again.Run([]string{"completion", shell})
		if out.String() != out2.String() {
			t.Errorf("completion %s is not deterministic", shell)
		}
	}
}

// The bash script completes commands, flags, subcommands and fixed values.
func TestBashCompletion(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	app, out, _ := newApp()
	app.Run([]string{"completion", "bash"})
	script := filepath.ToSlash(filepath.Join(t.TempDir(), "agent-tag.bash")) // Git Bash on Windows reads C:/...
	if err := os.WriteFile(script, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command(bash, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, b)
	}
	cases := []struct {
		words []string
		want  string
	}{
		{[]string{"agent-tag", "ke"}, "keygen"},
		{[]string{"agent-tag", "ini"}, "init"},
		{[]string{"agent-tag", "issue", "--ow"}, "--owner"},
		{[]string{"agent-tag", "init", "--at"}, "--attach"},
		{[]string{"agent-tag", "integrate", ""}, strings.Join(integrate.Agents(), " ")},
		{[]string{"agent-tag", "integrate", "--os", ""}, "linux darwin windows"},
		{[]string{"agent-tag", "device", ""}, "init install show"},
		{[]string{"agent-tag", "export", ""}, "passport sig-agent-card verify"},
		{[]string{"agent-tag", "export", "passport", "--mo"}, "--model"},
		{[]string{"agent-tag", "completion", ""}, "bash zsh fish powershell"},
		{[]string{"agent-tag", "help", "iss"}, "issue"},
		{[]string{"agent-tag", "init", "--attach", "au"}, "auto"},
	}
	for _, c := range cases {
		words := "('" + strings.Join(c.words, "' '") + "')"
		prog := "source " + script + "; COMP_WORDS=" + words + "; COMP_CWORD=$((${#COMP_WORDS[@]} - 1)); _agent_tag; echo \"${COMPREPLY[*]}\""
		got, err := exec.Command(bash, "-c", prog).Output()
		if err != nil {
			t.Fatalf("%v: %v", c.words, err)
		}
		if g := strings.TrimSpace(string(got)); g != c.want {
			t.Errorf("complete %q: got %q, want %q", c.words, g, c.want)
		}
	}
}
