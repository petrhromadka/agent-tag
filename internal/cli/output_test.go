package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/policy"
)

// Run the golden tests with -update to rewrite testdata/golden after an
// intended change of the human output, and read the diff before committing.
var update = flag.Bool("update", false, "rewrite the golden files")

// result is one run of the CLI.
type result struct {
	stdout, stderr string
	code           int
}

// sandbox is an isolated agent-tag environment: its own state directory,
// marker directory, launch log and user home, so a test never reads or
// writes the real ones.
type sandbox struct {
	t    *testing.T
	root string
	home string // AGENT_TAG_HOME
	now  func() time.Time
	// bin maps program names the doctor test finds "on PATH".
	bin map[string]string
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	root := t.TempDir()
	sb := &sandbox{t: t, root: root, home: filepath.Join(root, "state"), now: time.Now, bin: map[string]string{}}
	user := filepath.Join(root, "user")
	if err := os.MkdirAll(user, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_TAG_HOME", sb.home)
	t.Setenv("AGENT_TAG_MARKER_DIR", filepath.Join(root, "markers"))
	t.Setenv("AGENT_TAG_LAUNCH_LOG", filepath.Join(root, "launches.jsonl"))
	t.Setenv("HOME", user)
	t.Setenv("USERPROFILE", user)
	t.Setenv("NO_COLOR", "")
	t.Setenv("AGENT_TAG_COLOR", "")
	t.Setenv("TERM", "xterm")
	if pol, err := policy.Load(); err != nil || pol != nil {
		t.Skip("this machine has a machine policy; the output tests assume none")
	}
	return sb
}

// keygenJSON creates the owner key and returns its short key id.
func (sb *sandbox) keygenJSON() string {
	sb.t.Helper()
	var res struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(sb.mustRun("keygen", "--json").stdout), &res); err != nil || res.KeyID == "" {
		sb.t.Fatalf("keygen --json: %v", err)
	}
	return res.KeyID
}

func (sb *sandbox) user() string { return filepath.Join(sb.root, "user") }

// sysroot is the directory the managed settings files are read below, so that
// a test never reads the real /etc/claude-code or /etc/codex.
func (sb *sandbox) sysroot() string { return filepath.Join(sb.root, "sysroot") }

func (sb *sandbox) run(args ...string) result {
	sb.t.Helper()
	var out, errb bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Version: "v0-test"}
	app.doctorNow = sb.now
	app.now = sb.now
	app.doctorHome = sb.user()
	app.managedRoot = sb.sysroot()
	app.doctorLookPath = func(name string) (string, error) {
		if p, ok := sb.bin[name]; ok {
			return p, nil
		}
		return "", os.ErrNotExist
	}
	code := app.Run(args)
	return result{out.String(), errb.String(), code}
}

func (sb *sandbox) mustRun(args ...string) result {
	sb.t.Helper()
	r := sb.run(args...)
	if r.code != 0 {
		sb.t.Fatalf("agent-tag %v exited %d\nstdout:\n%s\nstderr:\n%s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

// issue issues a tag and returns its id.
func (sb *sandbox) issue() string {
	sb.t.Helper()
	r := sb.mustRun("issue", "--json", "--owner", "Petr Hromadka", "--agent", "release-bot", "--kind", "custom", "--ttl", "90d")
	var res struct{ Tag struct{ ID string } }
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || res.Tag.ID == "" {
		sb.t.Fatalf("issue --json: %v\n%s", err, r.stdout)
	}
	return res.Tag.ID
}

var (
	reTagID = regexp.MustCompile(`agt2?_[0-9a-f]{32}_[0-9a-f]{16}`)
	reDelID = regexp.MustCompile(`agd_[0-9a-f]{32}_[0-9a-f]{16}`)
	reHex32 = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	reHex12 = regexp.MustCompile(`\b[0-9a-f]{12}\b`)
	reTime  = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)
	// The entry of a tag in the status list is drawn at random.
	reEntry = regexp.MustCompile(`entry \d+`)
	// The doctor names the signed list that the clock is furthest behind. The
	// revocation list and the status list are signed one after the other by a
	// single command, so which of the two is later depends on whether a second
	// boundary falls between them.
	reClockList = regexp.MustCompile(`but status list `)
)

// normalize replaces what differs between runs (ids, keys, times, paths) by
// placeholders of the same length, so the golden files keep the real column
// alignment.
func (sb *sandbox) normalize(s string) string {
	s = strings.ReplaceAll(s, sb.root, "$TMP")
	s = strings.ReplaceAll(s, runtime.GOOS+"/"+runtime.GOARCH, "$GOOS/$GOARCH")
	s = reTagID.ReplaceAllString(s, "agt2_"+strings.Repeat("k", 32)+"_"+strings.Repeat("r", 16))
	s = reDelID.ReplaceAllString(s, "agd_"+strings.Repeat("k", 32)+"_"+strings.Repeat("r", 16))
	s = reHex32.ReplaceAllString(s, strings.Repeat("k", 32))
	s = reHex12.ReplaceAllString(s, strings.Repeat("k", 12))
	s = reTime.ReplaceAllString(s, "0000-00-00T00:00:00Z")
	s = reEntry.ReplaceAllString(s, "entry N")
	s = reClockList.ReplaceAllString(s, "but revocation list ")
	return s
}

// golden compares got with testdata/golden/<name>.golden.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the tests with -update to create it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from %s (run with -update if the change is intended):\n--- got\n%s--- want\n%s", name, path, got, want)
	}
}

// skipUnlessLinux limits the tests that print file system paths and
// permissions to Linux: CI runs the formatting unit tests everywhere, and
// these end-to-end outputs once.
func skipUnlessLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("golden output of paths and permissions is checked on Linux")
	}
}

// stream is a result's stdout and stderr labelled, for golden files.
func (sb *sandbox) stream(r result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$ exit %d\n", r.code)
	if r.stdout != "" {
		b.WriteString("--- stdout\n" + sb.normalize(r.stdout))
		if !strings.HasSuffix(r.stdout, "\n") {
			b.WriteString("\n")
		}
	}
	if r.stderr != "" {
		b.WriteString("--- stderr\n" + sb.normalize(r.stderr))
		if !strings.HasSuffix(r.stderr, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func TestGoldenKeyIssueVerifyList(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	golden(t, "keygen", sb.stream(sb.mustRun("keygen")))
	id := sb.issue()
	golden(t, "verify-valid", sb.stream(sb.mustRun("verify", id)))
	golden(t, "list-tags", sb.stream(sb.mustRun("list", "--tags")))
	golden(t, "list-empty", sb.stream(sb.mustRun("list")))
	golden(t, "revoke", sb.stream(sb.mustRun("revoke", "--reason", "test", id)))
	golden(t, "verify-revoked", sb.stream(sb.run("verify", id)))
	golden(t, "list-tags-revoked", sb.stream(sb.mustRun("list", "--tags")))
	golden(t, "list-revoked", sb.stream(sb.mustRun("list", "--revoked")))
}

func TestGoldenErrorsNameTheFix(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	for _, c := range []struct {
		name string
		args []string
	}{
		{"error-unknown-command", []string{"frobnicate"}},
		{"error-unknown-flag", []string{"verify", "--nope", "x"}},
		{"error-verify-no-tag", []string{"verify"}},
		{"error-no-owner-key", []string{"issue", "--owner", "me", "--agent", "bot"}},
		{"error-tag-not-found", []string{"verify", "agt2_00000000000000000000000000000000_0000000000000000"}},
		{"error-revoke-no-args", []string{"revoke"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			golden(t, c.name, sb.stream(sb.run(c.args...)))
		})
	}
}

// The command list changes with every command added, so it is not pinned by
// a golden file.
func TestNoCommandPrintsUsage(t *testing.T) {
	sb := newSandbox(t)
	r := sb.run()
	if r.code != exitUsage || !strings.Contains(r.stderr, "Usage:") || !strings.Contains(r.stderr, "doctor") || r.stdout != "" {
		t.Errorf("no command: exit %d, stdout %q, stderr:\n%s", r.code, r.stdout, r.stderr)
	}
	if h := sb.mustRun("help"); h.stderr != "" || !strings.Contains(h.stdout, "Usage:") {
		t.Errorf("help: %q %q", h.stdout, h.stderr)
	}
}

func TestGoldenHelpExitCodes(t *testing.T) {
	sb := newSandbox(t)
	golden(t, "help-exit-codes", sb.stream(sb.mustRun("help", "exit-codes")))
}

func TestGoldenDoctor(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	// A day ahead of the files the test creates, so ages print the same on
	// every run.
	sb.now = func() time.Time { return time.Now().Add(26 * time.Hour) }

	// Nothing set up yet.
	golden(t, "doctor-fresh", sb.stream(sb.run("doctor")))

	// A key, a tag, a revocation list, and a Claude Code that has no hook.
	sb.mustRun("keygen")
	id := sb.issue()
	sb.mustRun("revoke", id)
	sb.bin["claude"] = "/usr/bin/claude"
	golden(t, "doctor-no-hook", sb.stream(sb.run("doctor")))

	// The hook is installed.
	claude := filepath.Join(sb.user(), ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/usr/local/bin/agent-tag","args":["attach"]}]}]}}`
	if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte(hook), 0o644); err != nil {
		t.Fatal(err)
	}
	golden(t, "doctor-ok", sb.stream(sb.run("doctor")))
	golden(t, "doctor-ok-strict", sb.stream(sb.run("doctor", "--strict")))

	// A private key other accounts can read, and a clock behind a signed list.
	keys, _ := filepath.Glob(filepath.Join(sb.home, "keys", "*.key"))
	if len(keys) != 1 {
		t.Fatalf("keys: %v", keys)
	}
	if err := os.Chmod(keys[0], 0o644); err != nil {
		t.Fatal(err)
	}
	sb.now = func() time.Time { return time.Now().Add(-48 * time.Hour) }
	r := sb.run("doctor")
	if r.code != 1 {
		t.Errorf("doctor with a readable key and a clock behind exits %d, want 1", r.code)
	}
	golden(t, "doctor-fail", sb.stream(r))
}

func TestDoctorJSON(t *testing.T) {
	sb := newSandbox(t)
	sb.mustRun("keygen")
	r := sb.mustRun("doctor", "--json")
	if r.stderr != "" {
		t.Errorf("doctor --json wrote to stderr: %q", r.stderr)
	}
	var rep doctorReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("doctor --json is not JSON: %v\n%s", err, r.stdout)
	}
	if rep.Version != "v0-test" || len(rep.Checks) == 0 || !rep.OK || rep.Summary[checkFail] != 0 {
		t.Errorf("unexpected report: %+v", rep)
	}
	seen := map[string]bool{}
	for _, c := range rep.Checks {
		seen[c.Section] = true
		if c.Status != checkPass && c.Fix == "" {
			t.Errorf("check %q is %s without a fix", c.Name, c.Status)
		}
		if c.Detail == "" {
			t.Errorf("check %q has no detail", c.Name)
		}
	}
	for _, s := range []string{"Keys", "Trust", "Registries and revocations", "Attach hooks", "Launch log", "Clock"} {
		if !seen[s] {
			t.Errorf("doctor has no %q section", s)
		}
	}
}

func TestDoctorExitCodes(t *testing.T) {
	sb := newSandbox(t)
	// Warnings (no key yet) pass, unless --strict.
	if r := sb.run("doctor"); r.code != 0 {
		t.Errorf("doctor with warnings exits %d, want 0", r.code)
	}
	if r := sb.run("doctor", "--strict"); r.code != 1 {
		t.Errorf("doctor --strict with warnings exits %d, want 1", r.code)
	}
	if r := sb.run("doctor", "extra"); r.code != exitUsage {
		t.Errorf("doctor with an argument exits %d, want %d", r.code, exitUsage)
	}
}

func TestDoctorFindsClockBehindRevocationList(t *testing.T) {
	sb := newSandbox(t)
	sb.mustRun("keygen")
	sb.mustRun("revoke", "--refresh")
	sb.now = func() time.Time { return time.Now().Add(-2 * time.Hour) }
	r := sb.run("doctor", "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Checks {
		if c.Name == "system clock" {
			if c.Status != checkFail || !strings.Contains(c.Detail, "revocation list") || c.Fix == "" {
				t.Errorf("clock check: %+v", c)
			}
			return
		}
	}
	t.Error("no system clock check")
}

func TestDoctorFlagsTamperedKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not checked on Windows")
	}
	sb := newSandbox(t)
	sb.mustRun("keygen")
	keys, _ := filepath.Glob(filepath.Join(sb.home, "keys", "*.key"))
	if err := os.Chmod(keys[0], 0o640); err != nil {
		t.Fatal(err)
	}
	r := sb.run("doctor")
	if r.code != 1 || !strings.Contains(r.stdout, "readable by other accounts") || !strings.Contains(r.stdout, "chmod 600") {
		t.Errorf("doctor on a group-readable key: exit %d\n%s", r.code, r.stdout)
	}
}

// TestEveryErrorNamesTheFix runs commands that fail and checks that every
// error line is followed by a fix line.
func TestEveryErrorNamesTheFix(t *testing.T) {
	sb := newSandbox(t)
	cases := [][]string{
		nil, {"nope"}, {"keygen", "x"}, {"issue"}, {"issue", "--owner", "o", "--agent", "a"}, {"issue", "--owner", "o", "--agent", "a", "--ttl", "x"},
		{"verify"}, {"verify", "--bad"}, {"verify", "nofile"}, {"revoke"}, {"revoke", "agt2_00000000000000000000000000000000_0000000000000000"},
		{"trust"}, {"trust", "nofile.pub"}, {"list", "x"}, {"list", "--tags", "--revoked"}, {"list", "--cdb"}, {"list", "--revoked", "--format", "zzz"},
		{"scan", "x"}, {"watch", "--interval", "1ms"}, {"top", "--interval", "1ms"}, {"top", "--theme", "neon"}, {"publish"}, {"bundle", "x"}, {"pull"}, {"device", "x"}, {"device", "install"},
		{"delegate"}, {"integrate"}, {"integrate", "nope", "--tag", "agt2_00000000000000000000000000000000_0000000000000000"},
		{"reconcile"}, {"reconcile", "--input", "bad"}, {"gateway", "x"}, {"gateway", "--mode", "x"}, {"run"}, {"attach", "x"}, {"doctor", "x"},
	}
	for _, args := range cases {
		r := sb.run(args...)
		if r.code == 0 {
			t.Errorf("agent-tag %v succeeded; the test expects a failure", args)
			continue
		}
		lines := strings.Split(strings.TrimRight(r.stderr, "\n"), "\n")
		sawError := false
		for i, l := range lines {
			if !strings.HasPrefix(l, "agent-tag: ") || strings.HasPrefix(l, "agent-tag: note:") {
				continue
			}
			sawError = true
			if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "  fix: ") {
				t.Errorf("agent-tag %v: error %q has no fix line:\n%s", args, l, r.stderr)
			}
		}
		if !sawError && r.code != 0 && !strings.Contains(r.stderr, "Usage:") {
			t.Errorf("agent-tag %v exited %d without an error line:\n%s", args, r.code, r.stderr)
		}
	}
}

// TestJSONFlag checks that every command that prints data takes --json, that
// the result is JSON on stdout, and that it carries no colour even when
// colour is forced.
func TestJSONFlag(t *testing.T) {
	sb := newSandbox(t)
	t.Setenv("AGENT_TAG_COLOR", "always")
	kid := sb.keygenJSON()
	id := sb.issue()
	reg := filepath.Join(sb.root, "reg")
	sb.mustRun("publish", "--to", reg)
	cases := [][]string{
		{"version", "--json"}, {"issue", "--json", "--owner", "o", "--agent", "a"},
		{"verify", "--json", id}, {"list", "--json"}, {"list", "--tags", "--json"}, {"list", "--revoked", "--json"},
		{"revoke", "--json", "--refresh"}, {"trust", "--json", filepath.Join(sb.home, "keys", kid+".pub")},
		{"device", "init", "--json"}, {"device", "--json"}, {"publish", "--json", "--to", filepath.Join(sb.root, "reg2")},
		// reg2 was published after revoke --refresh signed the lists again;
		// reg, from before, carries older lists, which pull refuses.
		{"pull", "--json", filepath.Join(sb.root, "reg2")}, {"doctor", "--json"},
		{"integrate", "claude-code", "--tag", id, "--os", "linux", "--bin", "/usr/local/bin/agent-tag", "--json"},
	}
	for _, args := range cases {
		r := sb.run(args...)
		if r.code != 0 {
			t.Errorf("agent-tag %v exited %d: %s", args, r.code, r.stderr)
			continue
		}
		if !json.Valid([]byte(r.stdout)) {
			t.Errorf("agent-tag %v: stdout is not JSON:\n%s", args, r.stdout)
		}
		if strings.Contains(r.stdout, "\x1b") || strings.Contains(r.stderr, "\x1b") {
			t.Errorf("agent-tag %v: colour in --json mode", args)
		}
	}
	// Errors are JSON too.
	r := sb.run("revoke", "--json")
	var e struct{ Error, Fix string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.stderr)), &e); err != nil || e.Error == "" || e.Fix == "" {
		t.Errorf("revoke --json error is not {error, fix} JSON: %q (%v)", r.stderr, err)
	}
}

func TestColorOnlyWhenAsked(t *testing.T) {
	sb := newSandbox(t)
	sb.mustRun("keygen")
	id := sb.issue()
	if r := sb.mustRun("verify", id); strings.Contains(r.stdout, "\x1b") {
		t.Error("colour in output that is not a terminal")
	}
	t.Setenv("AGENT_TAG_COLOR", "always")
	if r := sb.mustRun("verify", id); !strings.Contains(r.stdout, "\x1b[") {
		t.Error("AGENT_TAG_COLOR=always did not colour the output")
	}
	t.Setenv("NO_COLOR", "1")
	if r := sb.mustRun("verify", id); strings.Contains(r.stdout, "\x1b") {
		t.Error("NO_COLOR did not turn colour off")
	}
	if r := sb.run("verify", "nope"); strings.Contains(r.stderr, "\x1b") {
		t.Error("NO_COLOR did not turn the error colour off")
	}
}

// TestExitCodeDocsMatch keeps docs/reference/output.md, the one place the exit codes are
// documented, equal to the table in the code.
func TestExitCodeDocsMatch(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "reference", "output.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const begin, end = "<!-- exit-codes:begin -->\n", "<!-- exit-codes:end -->"
	text := strings.ReplaceAll(string(data), "\r\n", "\n") // a Windows checkout may convert line endings
	i, j := strings.Index(text, begin), strings.Index(text, end)
	if i < 0 || j < i {
		t.Fatalf("%s lacks the %q ... %q block", path, strings.TrimSpace(begin), end)
	}
	want := exitCodesMarkdown()
	if got := text[i+len(begin) : j]; got != want {
		if *update {
			text = text[:i+len(begin)] + want + text[j:]
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Errorf("the exit code table in %s differs from cli.ExitCodes (run go test ./internal/cli -run TestExitCodeDocsMatch -update):\n%s\nwant:\n%s", path, got, want)
	}
}

// exitCodesMarkdown renders ExitCodes as a Markdown table plus its note.
func exitCodesMarkdown() string {
	var b strings.Builder
	b.WriteString("| Code | Name | Meaning |\n| ---: | --- | --- |\n")
	for _, c := range ExitCodes {
		b.WriteString("| " + strconv.Itoa(c.Code) + " | " + c.Name + " | " + c.Meaning + " |\n")
	}
	b.WriteString("\n" + strings.ToUpper(exitCodesNote[:1]) + exitCodesNote[1:] + "\n")
	return b.String()
}
