package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestCLIReferenceMatchesHelp checks docs/reference/cli.md against the binary in both directions.
//
// Forward: every command and subcommand the page names exists, and every flag it names in the
// first column of a row exists on that command ('agent-tag help <command>'); a flag the
// description of a row mentions in code must exist on some command.
//
// Reverse: every command of 'agent-tag help' and every page of 'agent-tag man' has a row, and
// every flag a command accepts is on a row of its command or is one of the flags the page's
// introduction documents once for all commands (cliGlobalFlags). The page says it lists the
// "main flags", so the flags it leaves out on purpose are the baseline file
// testdata/cli-flags-undocumented.txt: the test fails when a flag is missing there and from the
// page, and when the baseline names a flag the page documents or the binary no longer has, so the
// file can only shrink as the page is completed. AGENT_TAG_UPDATE_CLI_BASELINE=1 rewrites it.
func TestCLIReferenceMatchesHelp(t *testing.T) {
	bin := buildBinary(t)
	const page = "docs/reference/cli.md"
	data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(page)))
	if err != nil {
		t.Fatal(err)
	}

	cli := newCLIModel(t, bin)
	rows := parseCLIRows(string(data))
	if len(rows) == 0 {
		t.Fatalf("%s: no command rows found; did the table format change?", page)
	}

	documentedFlags := map[string]map[string]bool{} // command path -> flags on its rows
	documentedPaths := map[string]bool{}
	anyFlag := map[string]bool{}
	for _, c := range cli.cmds {
		for f := range c.flags {
			anyFlag[f] = true
		}
	}
	var inherits []cliInherit
	addFlag := func(p, f string) {
		if documentedFlags[p] == nil {
			documentedFlags[p] = map[string]bool{}
		}
		documentedFlags[p][f] = true
	}

	for _, row := range rows {
		for _, sp := range row.spans {
			paths, err := cli.spanPaths(sp.text)
			if err != nil {
				t.Errorf("%s:%d: %v", page, row.line, err)
				continue
			}
			for _, p := range paths {
				documentedPaths[p] = true
				for phrase, from := range cliInheritPhrases {
					if strings.Contains(sp.text, phrase) {
						inherits = append(inherits, cliInherit{path: p, from: from})
					}
				}
			}
			if len(paths) == 0 {
				continue
			}
			// The flags of the span belong to its command: the first path of the span, which is
			// the command itself or, for 'device [init|show]', every alternative.
			for _, f := range cliFlags(sp.text) {
				ok := false
				for _, p := range paths {
					if cli.accepts(p, f) {
						ok = true
					}
					addFlag(p, f)
				}
				if !ok {
					t.Errorf("%s:%d: `agent-tag %s` has no flag %s (agent-tag help %s lists: %s)", page, row.line, paths[0], f, paths[0], cli.flagList(paths[0]))
				}
			}
		}
		// What the description mentions in code: a command with more words after it
		// ('receipt list [--tag ID]') is documented like a row of its own; any flag has to exist
		// on some command at least.
		for _, d := range row.desc {
			if toks := strings.Fields(d); len(toks) > 1 && cli.isCommand(toks[0]) {
				if paths, err := cli.spanPaths(d); err == nil {
					for _, p := range paths {
						documentedPaths[p] = true
						for _, f := range cliFlags(d) {
							if !cli.accepts(p, f) {
								t.Errorf("%s:%d: `agent-tag %s` has no flag %s (agent-tag help %s lists: %s)", page, row.line, p, f, p, cli.flagList(p))
							}
							addFlag(p, f)
						}
					}
				}
			}
			for _, f := range cliFlags(d) {
				if !anyFlag[f] {
					t.Errorf("%s:%d: the description mentions %s, which no command has", page, row.line, f)
				}
				for _, sp := range row.spans {
					if paths, err := cli.spanPaths(sp.text); err == nil && len(paths) > 0 {
						addFlag(paths[0], f)
					}
				}
			}
		}
	}

	// A row that says "[scan options]" takes the flags the row of that command documents.
	for _, in := range inherits {
		for f := range documentedFlags[in.from] {
			if cli.accepts(in.path, f) {
				addFlag(in.path, f)
			}
		}
	}

	// Reverse: commands.
	var undocumentedCmds []string
	for _, p := range cli.order {
		if documentedPaths[p] || cli.hasDocumentedChild(p, documentedPaths) {
			continue
		}
		undocumentedCmds = append(undocumentedCmds, p)
	}
	for _, p := range undocumentedCmds {
		t.Errorf("%s: `agent-tag %s` is in agent-tag help but has no row", page, p)
	}

	// Reverse: flags.
	var missing []string
	for _, p := range cli.order {
		c := cli.cmds[p]
		for f := range c.flags {
			if cliGlobalFlags[f] || documentedFlags[p][f] {
				continue
			}
			missing = append(missing, p+" "+f)
		}
	}
	sort.Strings(missing)
	baselineFile := filepath.Join("testdata", "cli-flags-undocumented.txt")
	if os.Getenv("AGENT_TAG_UPDATE_CLI_BASELINE") == "1" {
		var b bytes.Buffer
		b.WriteString(cliBaselineHeader)
		for _, m := range missing {
			b.WriteString(m + "\n")
		}
		if err := os.WriteFile(baselineFile, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	baseline := readBaseline(t, baselineFile)
	have := map[string]bool{}
	for _, m := range missing {
		have[m] = true
		if !baseline[m] {
			cmd, flag := m[:strings.LastIndex(m, " ")], m[strings.LastIndex(m, " ")+1:]
			t.Errorf("%s: `agent-tag %s` accepts %s, which no row of the page names. Document it on the row of the command, or, if it should stay out of the page, add the line %q to e2e/testdata/cli-flags-undocumented.txt", page, cmd, flag, m)
		}
	}
	for b := range baseline {
		if !have[b] {
			t.Errorf("e2e/testdata/cli-flags-undocumented.txt: %q is documented now or no longer exists; remove the line", b)
		}
	}
}

// cliInheritPhrases are the words of a row that stand for the flags of another command.
var cliInheritPhrases = map[string]string{"scan options": "scan", "run options": "run", "reconcile options": "reconcile"}

type cliInherit struct{ path, from string }

// cliGlobalFlags are documented once, in the introduction of the page, for every command.
var cliGlobalFlags = map[string]bool{"--home": true, "--json": true}

const cliBaselineHeader = `# Flags that a command of agent-tag accepts and docs/reference/cli.md does not name on the row of that
# command, one "<command> <flag>" per line. e2e TestCLIReferenceMatchesHelp keeps this list honest in
# both directions: a new flag must be on its row of the page or on this list, and a line goes when the
# page documents the flag. Regenerate with AGENT_TAG_UPDATE_CLI_BASELINE=1 go test ./e2e -run TestCLIReference
`

func readBaseline(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("%v (create it with AGENT_TAG_UPDATE_CLI_BASELINE=1)", err)
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if ln := strings.TrimSpace(sc.Text()); ln != "" && !strings.HasPrefix(ln, "#") {
			out[strings.Join(strings.Fields(ln), " ")] = true
		}
	}
	return out
}

var (
	cliFlagRe = regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	cliWordRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	spanRe    = regexp.MustCompile("`([^`]+)`")
)

type cliSpan struct{ text string }

// cliFlags returns the long flags written in a code span. A flag family such as --proxy-* and a
// flag that is only part of a word are not flags.
func cliFlags(span string) []string {
	var out []string
	for _, loc := range cliFlagRe.FindAllStringIndex(span, -1) {
		f := span[loc[0]:loc[1]]
		if loc[0] > 0 && strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", rune(span[loc[0]-1])) {
			continue
		}
		if loc[1] < len(span) && span[loc[1]] == '*' {
			continue
		}
		out = append(out, strings.TrimRight(f, "-"))
	}
	return out
}

// cliRow is one row of a table of the page: the code spans of the first column (a command with
// its flags) and the code spans of the second (the description).
type cliRow struct {
	line  int
	spans []cliSpan
	desc  []string
}

// parseCLIRows reads the table rows whose first cell starts with a code span.
func parseCLIRows(md string) []cliRow {
	var rows []cliRow
	for i, ln := range strings.Split(md, "\n") {
		if !strings.HasPrefix(ln, "| `") {
			continue
		}
		cells := splitCells(ln)
		if len(cells) < 2 {
			continue
		}
		r := cliRow{line: i + 1}
		for _, m := range spanRe.FindAllStringSubmatch(cells[0], -1) {
			r.spans = append(r.spans, cliSpan{m[1]})
		}
		for _, m := range spanRe.FindAllStringSubmatch(strings.Join(cells[1:], " "), -1) {
			r.desc = append(r.desc, m[1])
		}
		rows = append(rows, r)
	}
	return rows
}

// splitCells splits a markdown table row on the pipes that are not escaped as \| and unescapes
// the others.
func splitCells(ln string) []string {
	var cells []string
	var cur strings.Builder
	rs := []rune(strings.TrimSpace(ln))
	for i := 0; i < len(rs); i++ {
		switch {
		case rs[i] == '\\' && i+1 < len(rs) && rs[i+1] == '|':
			cur.WriteRune('|')
			i++
		case rs[i] == '|':
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(rs[i])
		}
	}
	if len(cells) > 0 {
		cells = cells[1:] // before the first pipe
	}
	return cells
}

// cliCmd is one command with its own help: what its page of 'agent-tag man' says.
type cliCmd struct {
	path  string
	usage string // the synopsis after "agent-tag"
	flags map[string]bool
}

type cliModel struct {
	t     *testing.T
	cmds  map[string]*cliCmd
	order []string
}

var (
	manFlagRe = regexp.MustCompile(`^\\fB\\-\\-([a-z][a-z0-9\\-]*)\\fR`)
	manDash   = strings.NewReplacer(`\-`, "-", `\\`, `\`)
)

// newCLIModel reads the pages of 'agent-tag man': one per command and subcommand, each with its
// synopsis and every flag, generated from the same tables as 'agent-tag help' (the e2e and unit
// tests keep both in step), in one run of the binary.
func newCLIModel(t *testing.T, bin string) *cliModel {
	t.Helper()
	m := &cliModel{t: t, cmds: map[string]*cliCmd{}}
	dir := t.TempDir()
	if out, err := exec.Command(bin, "man", "--out", dir).CombinedOutput(); err != nil {
		t.Fatalf("agent-tag man: %v\n%s", err, out)
	}
	pages, _ := filepath.Glob(filepath.Join(dir, "agent-tag-*.1"))
	if len(pages) < 20 {
		t.Fatalf("agent-tag man wrote %d command pages", len(pages))
	}
	for _, p := range pages {
		stem := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "agent-tag-"), ".1")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		c := &cliCmd{flags: map[string]bool{}}
		lines := strings.Split(string(data), "\n")
		for i, ln := range lines {
			if ln == ".SH SYNOPSIS" && i+2 < len(lines) {
				c.usage = manDash.Replace(lines[i+2])
			}
			if f := manFlagRe.FindStringSubmatch(ln); f != nil {
				c.flags["--"+manDash.Replace(f[1])] = true
			}
		}
		// the path: the leading plain words of the synopsis that make up the name of the page
		var words []string
		for _, w := range strings.Fields(c.usage) {
			if !cliWordRe.MatchString(w) {
				break
			}
			words = append(words, w)
			if strings.Join(words, "-") == stem {
				c.path = strings.Join(words, " ")
				break
			}
		}
		if c.path == "" {
			t.Errorf("man page %s: its synopsis %q does not start with the command named by the page", filepath.Base(p), c.usage)
			continue
		}
		m.cmds[c.path] = c
		m.order = append(m.order, c.path)
	}
	sort.Strings(m.order)
	return m
}

func (m *cliModel) flagList(p string) string {
	c := m.cmds[p]
	if c == nil {
		c = m.cmds[parentOf(p)]
	}
	if c == nil {
		return "(no such command)"
	}
	var fs []string
	for f := range c.flags {
		fs = append(fs, f)
	}
	sort.Strings(fs)
	return strings.Join(fs, " ")
}

// accepts reports whether the command takes the flag; the flags of a parent of subcommands
// ('audit') are those of its usage text.
func (m *cliModel) accepts(path, flag string) bool {
	if c := m.cmds[path]; c != nil && c.flags[flag] {
		return true
	}
	if !m.isCommand(path) { // a mention such as 'catalog search': the flags of the parent
		c := m.cmds[parentOf(path)]
		return c != nil && c.flags[flag]
	}
	return false
}

func parentOf(p string) string {
	if i := strings.LastIndex(p, " "); i >= 0 {
		return p[:i]
	}
	return ""
}

func (m *cliModel) isCommand(path string) bool { return m.cmds[path] != nil }

// hasDocumentedChild: a parent such as 'audit' is documented by the rows of its subcommands.
func (m *cliModel) hasDocumentedChild(p string, documented map[string]bool) bool {
	for d := range documented {
		if strings.HasPrefix(d, p+" ") {
			return true
		}
	}
	return false
}

// cliSubArgs are words in a bracket group of a row that are arguments, not subcommands.
var cliSubArgs = map[string]bool{"help exit-codes": true}

// spanPaths returns the command paths a code span of the first column names: its leading plain
// words, and for a bracket group right after them ('device [init|show|install <file|->]') one
// path per alternative. It returns an error for a command the binary does not have.
func (m *cliModel) spanPaths(span string) ([]string, error) {
	toks := strings.Fields(span)
	var words []string
	i := 0
	for ; i < len(toks) && cliWordRe.MatchString(toks[i]); i++ {
		words = append(words, toks[i])
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("`%s` does not start with a command", span)
	}
	base := strings.Join(words, " ")
	// the longest prefix that is a command or a known subcommand word
	for len(words) > 0 {
		if m.known(strings.Join(words, " ")) {
			break
		}
		words = words[:len(words)-1]
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("`%s`: agent-tag has no command %q", span, base)
	}
	if len(words) < len(strings.Fields(base)) {
		return nil, fmt.Errorf("`%s`: agent-tag has no command or subcommand %q (agent-tag help %s)", span, base, strings.Join(words, " "))
	}
	path := strings.Join(words, " ")
	paths := []string{path}
	// alternatives in a bracket group after the words
	if i < len(toks) && strings.HasPrefix(toks[i], "[") && !strings.HasPrefix(toks[i], "[-") {
		group := strings.Join(toks[i:], " ")
		group = strings.TrimPrefix(group, "[")
		depth := 1 // the group ends at the bracket that closes the first one
		for j, r := range group {
			if r == '[' {
				depth++
			} else if r == ']' {
				if depth--; depth == 0 {
					group = group[:j]
					break
				}
			}
		}
		var alts []string
		depth, start := 0, 0
		for k, r := range group {
			switch r {
			case '<':
				depth++
			case '>':
				depth--
			case '|':
				if depth == 0 {
					alts = append(alts, group[start:k])
					start = k + 1
				}
			}
		}
		alts = append(alts, group[start:])
		if len(alts) < 2 {
			alts = nil // '[file ...]': an argument, not a choice of subcommands
		}
		for _, a := range alts {
			f := strings.Fields(a)
			if len(f) == 0 || !cliWordRe.MatchString(f[0]) || cliSubArgs[path+" "+f[0]] {
				continue
			}
			sub := path + " " + f[0]
			if !m.known(sub) {
				return nil, fmt.Errorf("`%s`: agent-tag has no subcommand %q (agent-tag help %s)", span, sub, path)
			}
			paths = append(paths, sub)
		}
		if len(paths) > 1 {
			paths = paths[1:] // the alternatives are the commands; the parent only names them
		}
	}
	return paths, nil
}

// known: the path has its own help, or it is a word of the usage of its parent ('catalog search').
func (m *cliModel) known(path string) bool {
	if m.isCommand(path) {
		return true
	}
	parent := parentOf(path)
	if parent == "" {
		return false
	}
	c := m.cmds[parent]
	if c == nil {
		return false
	}
	word := path[len(parent)+1:]
	if strings.Contains(word, " ") {
		return false
	}
	re := regexp.MustCompile(`(^|[\s\[|])` + regexp.QuoteMeta(word) + `($|[\s\]|])`)
	return re.MatchString(c.usage)
}
