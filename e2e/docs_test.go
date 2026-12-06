package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Executable docs. The commands that the quick start pages tell a new user to type are run, the
// way that user types them, against the real binary in a sandbox account, and what the pages show
// as the output is compared with what the commands print. A page that drifts from the binary fails
// here, with the file and the line of the page.
//
// A page opts in with one marker comment in front of each fenced block (a blank line may sit
// between the two):
//
//	<!-- doctest: run [fresh] [agent] [exit=N] [skip=WORD,...] -->   a sh block: run its commands
//	<!-- doctest: output [unix] [cmd: COMMAND LINE] -->                a text block: output to compare
//	<!-- doctest: skip REASON -->                                     not run, and why
//
// Inside the pages in scope every sh and text block needs one of the three, so that a new block
// cannot go untested unnoticed. Details, the tolerated differences and the limits are in
// docs/development.md#executable-docs.
//
// run: every command of the block runs in the page's sandbox account (HOME and the XDG and
// Windows profile directories are empty temporary directories; nothing of the real account is
// read), in order; the state carries over from block to block of a file. "fresh" starts with a
// new account, "agent" keeps an agent started under the current tag running while the block
// runs, "exit=N" is the exit status of the block's last command (every other command must exit
// 0), and "skip=" lists commands that are not run: the first word (go, curl) or the subcommand
// (top). A comment line directly under a command is the output the page shows for it ("#" alone
// is an empty line).
//
// output: the shown text belongs to the last command of the last run block, or to the command
// line after "cmd:", which runs first. "unix" compares it on Linux and macOS only: the output
// names Unix paths and modes that Windows prints differently.
//
// Shown output matches when every shown line occurs, in order, as a line of the real output; the
// real output may have more lines. Both sides are normalised first: a tag id, key id,
// fingerprint, signed token, time, date, process id, host, account and the sandbox's home
// directory are placeholders, and runs of white space are one space. A shown line with "..." has
// to match only up to the "...", a line that is only "..." matches anything, and a prompt line
// of a terminal transcript or a "$ command" line is not compared.

// docScope is one page and the part of it that is tested.
type docScope struct {
	file     string
	sections []string // "## " headings whose body is in scope; empty: the whole file
	optional bool     // the page may not exist yet (it is added by another version)
}

var docScopes = []docScope{
	{file: "README.md", sections: []string{"Try it in 60 seconds", "Quick start"}},
	{file: "docs/getting-started.md"},
	{file: "docs/onboarding.md"},
	{file: "docs/quickstart.md", optional: true},
}

var markerRe = regexp.MustCompile(`^<!--\s*doctest:\s*(.*?)\s*-->\s*$`)

// docBlock is one fenced block of a page, with its marker.
type docBlock struct {
	file    string
	line    int // the line of the opening fence
	lang    string
	body    []string
	marker  *docMarker
	section string
}

type docMarker struct {
	line   int
	kind   string // run, output, skip
	fresh  bool
	agent  bool
	unix   bool // output: not compared on Windows, where the output differs
	exit   int
	skip   []string
	cmd    string // output: the command line to run first
	reason string // skip
}

// parseDoc reads one page and returns the fenced blocks in scope. Problems with the markers are
// returned as errors that name the line.
func parseDoc(root string, sc docScope) ([]docBlock, []string) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(sc.file)))
	if err != nil {
		return nil, []string{fmt.Sprintf("%s: %v", sc.file, err)}
	}
	var (
		blocks  []docBlock
		problem []string
		pending *docMarker
		cur     *docBlock
		section string
		inScope = len(sc.sections) == 0
		fence   string
	)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, ln := range lines {
		n := i + 1
		if cur != nil {
			if strings.HasPrefix(ln, fence) && strings.TrimSpace(ln) == fence {
				blocks = append(blocks, *cur)
				cur = nil
				continue
			}
			cur.body = append(cur.body, ln)
			continue
		}
		if strings.HasPrefix(ln, "## ") {
			section = strings.TrimSpace(strings.TrimPrefix(ln, "## "))
			if len(sc.sections) > 0 {
				inScope = false
				for _, s := range sc.sections {
					if s == section {
						inScope = true
					}
				}
			}
		}
		if m := markerRe.FindStringSubmatch(ln); m != nil {
			if pending != nil {
				problem = append(problem, fmt.Sprintf("%s:%d: a doctest marker follows another one (line %d) with no code block between", sc.file, n, pending.line))
			}
			mk, err := parseMarker(m[1])
			if err != nil {
				problem = append(problem, fmt.Sprintf("%s:%d: %v", sc.file, n, err))
			} else {
				mk.line = n
				pending = &mk
			}
			continue
		}
		if t := strings.TrimSpace(ln); strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			fence = t[:3]
			for len(fence) < len(t) && t[len(fence)] == fence[0] {
				fence += string(fence[0])
			}
			lang := strings.TrimSpace(t[len(fence):])
			cur = &docBlock{file: sc.file, line: n, lang: lang, marker: pending, section: section}
			if !inScope {
				// A block outside the tested sections: its marker, if any, is a mistake.
				if pending != nil {
					problem = append(problem, fmt.Sprintf("%s:%d: a doctest marker outside the sections in scope (%s)", sc.file, pending.line, strings.Join(sc.sections, ", ")))
				}
				cur.marker = nil
				cur.lang = "-" + lang
			}
			pending = nil
			continue
		}
		if pending != nil && strings.TrimSpace(ln) != "" {
			problem = append(problem, fmt.Sprintf("%s:%d: the doctest marker is not followed by a code block", sc.file, pending.line))
			pending = nil
		}
	}
	if cur != nil {
		problem = append(problem, fmt.Sprintf("%s:%d: the code block is never closed", sc.file, cur.line))
	}
	if pending != nil {
		problem = append(problem, fmt.Sprintf("%s:%d: the doctest marker is not followed by a code block", sc.file, pending.line))
	}
	return blocks, problem
}

func parseMarker(text string) (docMarker, error) {
	mk := docMarker{}
	if head, cmd, ok := strings.Cut(text, " cmd:"); ok {
		text, mk.cmd = head, strings.TrimSpace(cmd)
	}
	f := strings.Fields(text)
	if len(f) == 0 {
		return mk, errors.New("empty doctest marker")
	}
	mk.kind = f[0]
	switch mk.kind {
	case "skip":
		mk.reason = strings.TrimSpace(strings.TrimPrefix(text, "skip"))
		if mk.reason == "" {
			return mk, errors.New("a skip marker needs a reason: <!-- doctest: skip why -->")
		}
		return mk, nil
	case "run", "output":
	default:
		return mk, fmt.Errorf("unknown doctest marker %q (run, output or skip)", mk.kind)
	}
	for _, o := range f[1:] {
		switch {
		case o == "fresh" && mk.kind == "run":
			mk.fresh = true
		case o == "agent" && mk.kind == "run":
			mk.agent = true
		case o == "unix" && mk.kind == "output":
			mk.unix = true
		case strings.HasPrefix(o, "exit=") && mk.kind == "run":
			n, err := strconv.Atoi(strings.TrimPrefix(o, "exit="))
			if err != nil {
				return mk, fmt.Errorf("bad exit status in %q", o)
			}
			mk.exit = n
		case strings.HasPrefix(o, "skip=") && mk.kind == "run":
			mk.skip = strings.Split(strings.TrimPrefix(o, "skip="), ",")
		default:
			return mk, fmt.Errorf("unknown option %q of a %s marker", o, mk.kind)
		}
	}
	if mk.cmd != "" && mk.kind != "output" {
		return mk, errors.New("cmd: belongs to an output marker")
	}
	return mk, nil
}

// shellWords splits one command line the way a POSIX shell does for the commands in the pages:
// single and double quotes, backslash escapes and a trailing comment. It has no pipes,
// redirections or variables; a block that needs them is not a run block.
func shellWords(s string) ([]string, error) {
	var (
		words []string
		cur   strings.Builder
		have  bool
		quote rune
	)
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			switch {
			case r == '"':
				quote = 0
			case r == '\\' && i+1 < len(rs) && strings.ContainsRune("\"\\$`", rs[i+1]):
				i++
				cur.WriteRune(rs[i])
			default:
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, have = r, true
		case r == '\\' && i+1 < len(rs):
			i++
			cur.WriteRune(rs[i])
			have = true
		case r == ' ' || r == '\t':
			if have {
				words = append(words, cur.String())
				cur.Reset()
				have = false
			}
		case r == '#' && !have:
			i = len(rs)
		case r == '<' && !have && strings.ContainsRune(string(rs[i:]), '>'):
			// <the id init printed>: a placeholder of the page, one word
			j := i
			for rs[j] != '>' {
				j++
			}
			cur.WriteString(string(rs[i : j+1]))
			have = true
			i = j
		case strings.ContainsRune("|&;<>$`(){}*?", r):
			return nil, fmt.Errorf("%q: shell syntax %q is not supported in a run block", s, string(r))
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("%q: unterminated quote", s)
	}
	if have {
		words = append(words, cur.String())
	}
	return words, nil
}

// docStep is one command of a run block and the output the page shows under it.
type docStep struct {
	line  int
	text  string
	words []string
	want  []wantLine
}

type wantLine struct {
	line int
	text string
}

// docSteps splits the body of a run block into commands (a trailing backslash continues one) and
// the comment lines directly under them.
func docSteps(b docBlock) ([]docStep, error) {
	var (
		steps []docStep
		cont  string
		start int
		last  = -1
	)
	first := b.line + 1
	for i, ln := range b.body {
		n := first + i
		switch {
		case cont != "":
			joined := cont + " " + strings.TrimSpace(ln)
			if strings.HasSuffix(joined, `\`) {
				cont = strings.TrimSpace(strings.TrimSuffix(joined, `\`))
				continue
			}
			cont = ""
			w, err := shellWords(joined)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", b.file, start, err)
			}
			steps = append(steps, docStep{line: start, text: joined, words: w})
			last = len(steps) - 1
		case strings.TrimSpace(ln) == "":
			last = -1
		case strings.HasPrefix(ln, "#"):
			if last >= 0 {
				steps[last].want = append(steps[last].want, wantLine{n, strings.TrimPrefix(strings.TrimPrefix(ln, "#"), " ")})
			}
		case strings.HasSuffix(strings.TrimSpace(ln), `\`):
			cont, start = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(ln), `\`)), n
		default:
			w, err := shellWords(ln)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", b.file, n, err)
			}
			if len(w) == 0 {
				continue
			}
			steps = append(steps, docStep{line: n, text: strings.TrimSpace(ln), words: w})
			last = len(steps) - 1
		}
	}
	return steps, nil
}

// docSandbox is the account the commands of a page run as.
type docSandbox struct {
	t       *testing.T
	bin     string
	home    string
	work    string
	env     []string
	host    string
	account string
	// rawAccount is the account as the system names it (DOMAIN\name on Windows)
	rawAccount string
	tag        string // the id of the tag issued last
	agent      *docAgent
}

var sandboxEnvDrop = []string{"HOME=", "USERPROFILE=", "APPDATA=", "LOCALAPPDATA=", "AGENT_TAG_", "OTEL_RESOURCE_ATTRIBUTES=", "NO_COLOR=", helperEnv + "="}

func newDocSandbox(t *testing.T, bin string) *docSandbox {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	work := filepath.Join(root, "work")
	for _, d := range []string{home, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The agents' own configuration directories exist, as on the account of a user who has them,
	// but empty: init finds an agent by it.
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	var env []string
outer:
	for _, kv := range os.Environ() {
		up := strings.ToUpper(kv)
		for _, p := range sandboxEnvDrop {
			if strings.HasPrefix(up, strings.ToUpper(p)) || strings.HasPrefix(up, "XDG_") {
				continue outer
			}
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+home, "USERPROFILE="+home, "NO_COLOR=1",
		"XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"XDG_STATE_HOME="+filepath.Join(home, ".local", "state"),
		"XDG_DATA_HOME="+filepath.Join(home, ".local", "share"),
		"XDG_CACHE_HOME="+filepath.Join(home, ".cache"),
		"APPDATA="+filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA="+filepath.Join(home, "AppData", "Local"),
	)
	s := &docSandbox{t: t, bin: bin, home: home, work: work, env: env}
	s.host, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		s.rawAccount = u.Username
		s.account = u.Username
		if i := strings.LastIndex(s.account, `\`); i >= 0 {
			s.account = s.account[i+1:]
		}
	}
	return s
}

// docAgent is the stand-in for an agent that runs under the current tag until stopped.
type docAgent struct {
	cmd  *exec.Cmd
	stop string
	done chan error
}

func (s *docSandbox) startAgent() {
	s.t.Helper()
	if s.tag == "" {
		s.t.Fatal("an agent marker, but no tag has been issued yet")
	}
	dir := filepath.Join(s.work, "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.t.Fatal(err)
	}
	// A copy of the test binary named claude: it is the agent the pages launch.
	name := "claude"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(dir, name)
	if _, err := os.Stat(exe); err != nil {
		src, err := os.Open(selfExe(s.t))
		if err != nil {
			s.t.Fatal(err)
		}
		defer src.Close()
		dst, err := os.OpenFile(exe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			s.t.Fatal(err)
		}
		if _, err := io.Copy(dst, src); err != nil {
			dst.Close()
			s.t.Fatal(err)
		}
		if err := dst.Close(); err != nil {
			s.t.Fatal(err)
		}
	}
	up := filepath.Join(s.work, "agent-up")
	stop := filepath.Join(s.work, "agent-stop")
	_ = os.Remove(up)
	_ = os.Remove(stop)
	c := exec.Command(s.bin, "run", "--tag", s.tag, "--", exe)
	c.Dir = s.work
	c.Env = append(append([]string{}, s.env...), helperEnv+"=1", "E2E_OUT="+up, "E2E_STOP="+stop)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		s.t.Fatal(err)
	}
	a := &docAgent{cmd: c, stop: stop, done: make(chan error, 1)}
	go func() { a.done <- c.Wait() }()
	s.agent = a
	waitFor(s.t, "the agent under the tag to start", func() bool { return exists(up) })
}

func (s *docSandbox) stopAgent() {
	s.t.Helper()
	a := s.agent
	if a == nil {
		return
	}
	s.agent = nil
	if err := os.WriteFile(a.stop, nil, 0o644); err != nil {
		s.t.Fatal(err)
	}
	select {
	case err := <-a.done:
		if err != nil {
			s.t.Errorf("the agent under the tag did not end cleanly: %v", err)
		}
	case <-time.After(30 * time.Second):
		_ = a.cmd.Process.Kill()
		s.t.Error("the agent under the tag did not end")
	}
}

// resolve turns the words of a page command into the command to run: the binary for agent-tag,
// the id the page shows for the tag issued in this sandbox, and a command that exits at once for
// the agent the page launches.
func (s *docSandbox) resolve(words []string) []string {
	out := make([]string, 0, len(words)+2)
	out = append(out, s.bin)
	rest := words[1:]
	for i, w := range rest {
		switch {
		case tagIDRe.MatchString(w) && s.tag != "":
			w = tagIDRe.ReplaceAllString(w, s.tag)
		case idPlaceholderRe.MatchString(w) && s.tag != "":
			w = s.tag
		case w == "claude" && i > 0 && rest[i-1] == "--":
			if runtime.GOOS == "windows" {
				out = append(out, "cmd", "/c", "echo", "hello")
			} else {
				out = append(out, "sh", "-c", "echo hello")
			}
			continue
		}
		out = append(out, w)
	}
	return out
}

var (
	idPlaceholderRe = regexp.MustCompile(`^<[^>]*\bid\b[^>]*>$`)
	issuedRe        = regexp.MustCompile(`issued\s+(agt2_[0-9a-f]{32}_[0-9a-f]{16})`)
)

// run executes one command and returns its combined output and exit status.
func (s *docSandbox) run(argv []string) (string, int) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Dir = s.work
	c.Env = s.env
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		return out.String() + err.Error(), -1
	}
	if m := issuedRe.FindStringSubmatch(out.String()); m != nil {
		s.tag = m[1]
	}
	return out.String(), code
}

// normalisers: what may differ between the page and a real run.
var (
	reTagID    = regexp.MustCompile(`agt2_[0-9a-f]{32}_[0-9a-f]{16}`)
	reJWS      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*`)
	reFP       = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	reKID      = regexp.MustCompile(`\b[0-9a-f]{12}\b`)
	reTime     = regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z\b`)
	reDate     = regexp.MustCompile(`\b\d{4}-\d\d-\d\d\b`)
	reDaysLeft = regexp.MustCompile(`\(\d+ days? left\)`)
	rePID      = regexp.MustCompile(`\b\d+ (<TIME>)`)
	reAcctID   = regexp.MustCompile(`\b(uid:\d+|sid:S-1-[0-9-]+)`)
	rePerms    = regexp.MustCompile(`\((mode [0-7]+, only you can read it|readable by your account[^)]*)\)`)
	reSpaces   = regexp.MustCompile(`\s+`)
	rePrompt   = regexp.MustCompile(`\[[^\]]*\]:( |$)|\(Y/n\):`)
)

// docNames are the host and account the pages use in their examples.
const (
	docHost    = "build-1"
	docAccount = "builder"
	docHome    = "/home/builder"
)

func (s *docSandbox) normActual(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if s.home != "" {
		for _, h := range []string{s.home, filepath.ToSlash(s.home)} {
			text = strings.ReplaceAll(text, h, "~")
		}
	}
	// the names of the machine and the account, longest first: the host name can contain the
	// account name (runner, runnervm5g69j) and DOMAIN\name contains both
	names := []struct{ from, to string }{{s.rawAccount, docAccount}, {s.host, docHost}, {s.account, docAccount}}
	sort.SliceStable(names, func(i, j int) bool { return len(names[i].from) > len(names[j].from) })
	for _, n := range names {
		if len(n.from) >= 3 {
			text = strings.ReplaceAll(text, n.from, n.to)
		}
	}
	text = strings.ReplaceAll(text, "\\", "/")
	// the state directory of the platform is the one the pages call ~/.config/agent-tag
	text = strings.ReplaceAll(text, "~/AppData/Roaming/", "~/.config/")
	text = strings.ReplaceAll(text, "~/Library/Application Support/", "~/.config/")
	text = strings.ReplaceAll(text, "claude.exe", "claude")
	var out []string
	for _, ln := range strings.Split(text, "\n") {
		if ln = normLine(ln); ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

func normLine(ln string) string {
	ln = reSpaces.ReplaceAllString(ln, " ")
	ln = reTagID.ReplaceAllString(ln, "<TAG>")
	ln = reJWS.ReplaceAllString(ln, "<JWS>")
	ln = reFP.ReplaceAllString(ln, "<FP>")
	ln = reKID.ReplaceAllString(ln, "<KID>")
	ln = reTime.ReplaceAllString(ln, "<TIME>")
	ln = reDate.ReplaceAllString(ln, "<DATE>")
	ln = reDaysLeft.ReplaceAllString(ln, "(<N> days left)")
	ln = rePID.ReplaceAllString(ln, "<PID> $1")
	ln = reAcctID.ReplaceAllString(ln, "<ACCOUNT-ID>")
	ln = rePerms.ReplaceAllString(ln, "(<PERMISSIONS>)")
	return strings.TrimSpace(ln)
}

// normWant normalises the lines a page shows; lines that are not output are dropped.
func normWant(want []wantLine) []wantLine {
	var out []wantLine
	for _, w := range want {
		txt := w.text
		if strings.HasPrefix(txt, "$ ") || rePrompt.MatchString(txt) {
			continue
		}
		txt = strings.ReplaceAll(txt, docHome, "~")
		txt = strings.ReplaceAll(txt, "\\", "/")
		if txt = normLine(txt); txt != "" && txt != "..." {
			out = append(out, wantLine{w.line, txt})
		}
	}
	return out
}

// matchOutput checks that every shown line occurs, in order, in the real output and returns every
// line that does not, each with its line of the page.
func matchOutput(file string, want []wantLine, got []string) error {
	var missing []string
	p := 0
	for _, w := range want {
		prefix, elided := w.text, false
		if i := strings.Index(prefix, "..."); i >= 0 {
			prefix, elided = strings.TrimSpace(prefix[:i]), true
			if prefix == "" {
				continue
			}
		}
		found := false
		for q := p; q < len(got); q++ {
			if got[q] == prefix || (elided && strings.HasPrefix(got[q], prefix)) {
				found = true
				p = q + 1
				break
			}
		}
		if !found {
			missing = append(missing, fmt.Sprintf("%s:%d: the page shows %q, which the command does not print (after the lines before it, in this order)", file, w.line, w.text))
		}
	}
	if len(missing) > 0 {
		return errors.New(strings.Join(missing, "\n"))
	}
	return nil
}

func TestDocsExecutable(t *testing.T) {
	bin := buildBinary(t)
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range docScopes {
		if sc.optional {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(sc.file))); err != nil {
				continue
			}
		}
		t.Run(sc.file, func(t *testing.T) {
			blocks, problems := parseDoc(root, sc)
			for _, p := range problems {
				t.Error(p)
			}
			runDoc(t, bin, blocks)
		})
	}
}

func runDoc(t *testing.T, bin string, blocks []docBlock) {
	var (
		sb      *docSandbox
		lastOut string // the output of the last command that ran
		lastCmd string
		ran     bool
	)
	defer func() {
		if sb != nil {
			sb.stopAgent()
		}
	}()
	fail := func(format string, a ...any) { t.Helper(); t.Errorf(format, a...) }
	for _, b := range blocks {
		lang := b.lang
		switch lang {
		case "sh", "text":
		default:
			continue // mermaid, json, ...: not commands and not output
		}
		if b.marker == nil {
			fail("%s:%d: a %s block with no doctest marker: add <!-- doctest: run -->, <!-- doctest: output -->, or <!-- doctest: skip why -->", b.file, b.line, lang)
			continue
		}
		mk := b.marker
		switch {
		case mk.kind == "skip":
			continue
		case mk.kind == "run" && lang != "sh":
			fail("%s:%d: a run marker belongs to a sh block, not %q", b.file, mk.line, lang)
			continue
		case mk.kind == "output" && lang != "text":
			fail("%s:%d: an output marker belongs to a text block, not %q", b.file, mk.line, lang)
			continue
		}
		if sb == nil || (mk.kind == "run" && mk.fresh) {
			if sb != nil {
				sb.stopAgent()
			}
			sb = newDocSandbox(t, bin)
		}
		if mk.kind == "run" {
			steps, err := docSteps(b)
			if err != nil {
				fail("%v", err)
				continue
			}
			if mk.agent {
				sb.startAgent()
			}
			for i, st := range steps {
				if skipped(st.words, mk.skip) {
					continue
				}
				if st.words[0] != "agent-tag" {
					fail("%s:%d: %q is not an agent-tag command; add skip=%s to the marker", b.file, st.line, st.text, st.words[0])
					continue
				}
				out, code := sb.run(sb.resolve(st.words))
				lastOut, lastCmd, ran = out, st.text, true
				want := 0
				if i == len(steps)-1 {
					want = mk.exit
				}
				if code != want {
					fail("%s:%d: %s\nexited %d, the page implies %d\n%s", b.file, st.line, st.text, code, want, out)
					continue
				}
				if err := matchOutput(b.file, normWant(st.want), sb.normActual(out)); err != nil {
					fail("%v\n--- %s printed:\n%s", err, st.text, out)
				}
			}
			if mk.agent {
				sb.stopAgent()
			}
			continue
		}
		// output
		out, cmd := lastOut, lastCmd
		if mk.cmd != "" {
			w, err := shellWords(mk.cmd)
			if err != nil || len(w) == 0 || w[0] != "agent-tag" {
				fail("%s:%d: the cmd: of the marker is not an agent-tag command line: %v", b.file, mk.line, err)
				continue
			}
			var code int
			out, code = sb.run(sb.resolve(w))
			cmd = mk.cmd
			if code != 0 {
				fail("%s:%d: %s exited %d\n%s", b.file, mk.line, cmd, code, out)
				continue
			}
		} else if !ran {
			fail("%s:%d: an output marker with no command before it; use cmd: or put it after a run block", b.file, mk.line)
			continue
		}
		if mk.unix && runtime.GOOS == "windows" {
			continue
		}
		var want []wantLine
		for i, ln := range b.body {
			want = append(want, wantLine{b.line + 1 + i, ln})
		}
		if err := matchOutput(b.file, normWant(want), sb.normActual(out)); err != nil {
			fail("%v\n--- %s printed:\n%s", err, cmd, out)
		}
	}
}

func skipped(words, skip []string) bool {
	for _, s := range skip {
		if words[0] == s || (len(words) > 1 && words[0] == "agent-tag" && words[1] == s) {
			return true
		}
	}
	return false
}
