package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestOnboarding is the first run a new user has: 'agent-tag init' with no
// state, twice, then the tag it issued launches an agent. The same steps run
// as a shell script in CI (the "scripted init" step of .github/workflows/ci.yml).
func TestOnboarding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.extra = []string{helperEnv + "=1", "HOME=" + home, "USERPROFILE=" + home}

	// A terminal-less run without --yes refuses instead of waiting for input.
	if _, errs, code := e.do("init"); code != 2 || !strings.Contains(errs, "--yes") {
		t.Fatalf("init without --yes: exit %d, %q", code, errs)
	}

	first := e.mustDo("init", "--yes", "--owner", "Platform team", "--attach", "auto")
	for _, want := range []string{"[1/5] Owner", "created", "issued", "verified", "claude-code", "Done. Next:"} {
		if !strings.Contains(first, want) {
			t.Errorf("first init lacks %q:\n%s", want, first)
		}
	}
	id := tagIDRe.FindString(first)
	if id == "" {
		t.Fatalf("init printed no tag id:\n%s", first)
	}

	second := e.mustDo("init", "--yes", "--owner", "Platform team", "--attach", "auto")
	if !strings.Contains(second, "Already set up, nothing changed.") || !strings.Contains(second, id) {
		t.Errorf("second init is not idempotent:\n%s", second)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Join(e.home, "keys")); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("keys directory: %v %v", st, err)
		}
	}

	// the next commands init printed work as printed
	e.mustDo("verify", id)
	if out := e.mustDo("list", "--tags"); !strings.Contains(out, id) {
		t.Errorf("list --tags does not show %s:\n%s", id, out)
	}
	if _, errs, code := e.do("run", "--tag", id, "--", selfExe(t)); code != 0 {
		t.Fatalf("run under the init tag exited %d: %s", code, errs)
	}
}

// TestOnboardingJSON checks the machine readable form scripts depend on.
func TestOnboardingJSON(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.extra = []string{"HOME=" + t.TempDir(), "USERPROFILE=" + t.TempDir()}
	out := e.mustDo("init", "--json", "--owner", "CI")
	for _, want := range []string{`"key_created": true`, `"tag_created": true`, `"tag_id": "agt2_`, `"next": [`} {
		if !strings.Contains(out, want) {
			t.Errorf("init --json lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[1/5]") {
		t.Errorf("init --json printed the human output:\n%s", out)
	}
}

// TestHelpAndCompletion runs the real binary for the discovery features:
// help text with an example, the completion scripts and the man pages.
func TestHelpAndCompletion(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	if out := e.mustDo("help", "verify"); !strings.Contains(out, "Example:\n  agent-tag verify ") {
		t.Errorf("help verify has no example:\n%s", out)
	}
	for shell, want := range map[string]string{
		"bash":       "complete -F _agent_tag agent-tag",
		"zsh":        "#compdef agent-tag",
		"fish":       "complete -c agent-tag",
		"powershell": "Register-ArgumentCompleter -Native",
	} {
		if out := e.mustDo("completion", shell); !strings.Contains(out, want) {
			t.Errorf("completion %s lacks %q", shell, want)
		}
	}
	if _, _, code := e.do("completion", "tcsh"); code != 2 {
		t.Errorf("completion tcsh: exit %d, want 2", code)
	}
	dir := filepath.Join(t.TempDir(), "man")
	e.mustDo("man", "--out", dir)
	if pages, _ := filepath.Glob(filepath.Join(dir, "*.1")); len(pages) < 20 {
		t.Errorf("man wrote %d pages", len(pages))
	}
	if st, err := os.Stat(filepath.Join(dir, "agent-tag-init.1")); err != nil || st.Size() == 0 {
		t.Errorf("no page for init: %v", err)
	}
}

// TestCompletionScriptsParse loads each generated script into the shell it is
// for, where that shell is installed (CI installs them), and asks it to
// complete.
func TestCompletionScriptsParse(t *testing.T) {
	// AGENT_TAG_REQUIRE_SHELLS (CI) lists the shells that must be installed: a missing one fails the test.
	required := "," + os.Getenv("AGENT_TAG_REQUIRE_SHELLS") + ","
	missing := func(shell string) {
		t.Helper()
		if strings.Contains(required, ","+shell+",") {
			t.Errorf("%s is required but not installed", shell)
		} else {
			t.Logf("%s is not installed", shell)
		}
	}
	bin := buildBinary(t)
	e := newEnv(t, bin)
	script := func(shell string) string {
		ext := shell
		if shell == "powershell" {
			ext = "ps1" // PowerShell opens a file with an unknown extension in an application instead of running it
		}
		path := filepath.Join(t.TempDir(), "agent-tag."+ext)
		if err := os.WriteFile(path, []byte(e.mustDo("completion", shell)), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(name string, args ...string) string {
		t.Helper()
		c := exec.Command(name, args...)
		c.Env = append(os.Environ(), "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"), "AGENT_TAG_HOME="+e.home)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	if sh, err := exec.LookPath("zsh"); err == nil {
		s := script("zsh")
		run(sh, "-n", s)
		out := run(sh, "-fc", "autoload -Uz compinit && compinit -u -d \"$(mktemp -u)\" && source "+s+" && print -r -- ${_comps[agent-tag]}")
		if !strings.Contains(out, "_agent_tag") {
			t.Errorf("zsh did not register the completion:\n%s", out)
		}
	} else {
		missing("zsh")
	}
	if sh, err := exec.LookPath("fish"); err == nil {
		s := script("fish")
		run(sh, "-n", s)
		out := run(sh, "-c", "source "+s+"; complete -C 'agent-tag ke'; complete -C 'agent-tag issue --ow'; complete -C 'agent-tag device '")
		for _, want := range []string{"keygen", "--owner", "init", "install"} {
			if !strings.Contains(out, want) {
				t.Errorf("fish completions lack %q:\n%s", want, out)
			}
		}
	} else {
		missing("fish")
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		pwsh, err = exec.LookPath("powershell")
	}
	if err == nil {
		s := script("powershell")
		cmd := ". '" + s + "'; " +
			"foreach ($line in 'agent-tag ke', 'agent-tag issue --ow', 'agent-tag device ', 'agent-tag integrate --os ') { " +
			"'{0} => {1}' -f $line, ((TabExpansion2 $line $line.Length).CompletionMatches.CompletionText -join ' ') }"
		out := run(pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd)
		for _, want := range []string{"keygen", "--owner", "init install show", "linux darwin windows"} {
			if !strings.Contains(out, want) {
				t.Errorf("PowerShell completions lack %q:\n%s", want, out)
			}
		}
	} else {
		missing("pwsh")
	}
}
