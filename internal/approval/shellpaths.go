package approval

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Shell path extraction. A hook sees the command line an agent hands its
// shell tool, and the paths and hosts the command touches are in it: the
// arguments of cat, cp, rm and the like, the targets of redirections, the
// values of options such as curl -o, and the URLs. ShellTouch reads them
// with the same word splitter the commands matcher uses.
//
// It is a guardrail against an agent that does not try to hide what it does,
// like the commands matcher, and says so where it cannot read the line: a
// command or process substitution, a parameter expansion with an operator
// ("${x:-$(cmd)}", the shape of CVE-2026-29783), a variable other than HOME,
// ANSI-C quoting, eval, source and a pipe into a shell are "cannot tell".
// A script file, a program that opens files by itself and a shell glob are
// not read at all.

// Touch is what a command line touches, as far as it can be read.
type Touch struct {
	// Paths are the absolute paths the line names, made absolute against the
	// workspace (or the directory a cd of the line changed to), with "~" and
	// $HOME expanded and symbolic links resolved. A shell glob stays in the
	// path as the pattern it is.
	Paths []string
	// Lexical are the same paths before the links were resolved.
	Lexical []string
	// URLs are the URLs the line names.
	URLs []string
	// CannotTell says why part of the line could not be read; empty when all
	// of it could be.
	CannotTell []string
}

const (
	maxTouchPaths = 256
	maxTouchLine  = 256 << 10
	maxShellDepth = 3
)

// ShellTouch reads a shell command line. workspace is the directory a
// relative path is measured from ("" for the working directory of the
// process), home the directory "~" stands for ("" for the current user's).
func ShellTouch(line, workspace, home string) Touch {
	t := &toucher{cwd: workspace, home: home, seen: map[string]bool{}, seenURL: map[string]bool{}}
	if t.home == "" {
		t.home, _ = os.UserHomeDir()
	}
	if t.cwd == "" {
		t.cwd, _ = os.Getwd()
	}
	if len(line) > maxTouchLine {
		t.unknown("a command line longer than 256 KiB")
		return t.out
	}
	t.walk(line, 0)
	return t.out
}

type toucher struct {
	out     Touch
	cwd     string
	home    string
	cwdLost bool
	seen    map[string]bool
	seenURL map[string]bool
}

func (t *toucher) unknown(why string) {
	for _, w := range t.out.CannotTell {
		if w == why {
			return
		}
	}
	t.out.CannotTell = append(t.out.CannotTell, why)
}

var heredocRe = regexp.MustCompile(`<<-?\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))`)

// stripHeredocs removes the bodies of here-documents: their lines are data
// for the command, not commands.
func stripHeredocs(line string) string {
	if !strings.Contains(line, "<<") {
		return line
	}
	var out []string
	lines := strings.Split(line, "\n")
	for i := 0; i < len(lines); i++ {
		out = append(out, lines[i])
		for _, m := range heredocRe.FindAllStringSubmatch(lines[i], -1) {
			if strings.Contains(m[0], "<<<") {
				continue
			}
			delim := m[1] + m[2] + m[3]
			j := i + 1
			for j < len(lines) && strings.TrimSpace(strings.TrimRight(lines[j], "\r")) != delim {
				j++
			}
			i = j // the delimiter line is dropped with the body
		}
	}
	return strings.Join(out, "\n")
}

// scanDynamic reports what in a command line a shell would expand in a way
// that is not readable here, outside single quotes.
func scanDynamic(line string) []string {
	var why []string
	add := func(s string) {
		for _, w := range why {
			if w == s {
				return
			}
		}
		why = append(why, s)
	}
	inS, inD, esc := false, false, false
	for i := range len(line) {
		c := line[i]
		switch {
		case esc:
			esc = false
		case c == '\\' && !inS:
			esc = true
		case c == '\'' && !inD:
			inS = !inS
		case inS:
		case c == '"':
			inD = !inD
		case c == '`':
			add("command substitution")
		case c == '$' && i+1 < len(line):
			switch n := line[i+1]; {
			case n == '(' && i+2 < len(line) && line[i+2] == '(':
				// arithmetic expansion: a number, not a path
			case n == '(':
				add("command substitution")
			case n == '{':
				end := strings.IndexByte(line[i:], '}')
				if end < 0 || !isSimpleVar(line[i+2:i+end]) {
					add("parameter expansion")
				}
			case n == '\'' || n == '"':
				add("ANSI-C or locale quoting")
			}
		case (c == '<' || c == '>') && !inD && i+1 < len(line) && line[i+1] == '(':
			add("process substitution")
		}
	}
	return why
}

func isSimpleVar(s string) bool { return s != "" && isIdent(s) }

// token is one word of a command as the shell reads it.
type token struct {
	text string
	// quoted: some of the word was quoted or escaped.
	quoted bool
	// expands: a "$" outside single quotes, which the shell expands.
	expands bool
	// tilde: the word starts with an unquoted "~".
	tilde bool
	// op is the redirection operator the word starts with ("", ">", ">>", "2>", "<", "&>").
	op string
}

const literalDollar = '\x01'

// tokenize splits a command at white space outside quotes, the way
// splitWords does, and keeps what the expansion step needs.
func tokenize(seg string) []token {
	var out []token
	var b strings.Builder
	var cur token
	var quote rune
	esc, inWord := false, false
	flush := func() {
		if inWord {
			cur.text = b.String()
			out = append(out, cur)
		}
		b.Reset()
		cur, inWord = token{}, false
	}
	runes := []rune(seg)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case esc:
			esc = false
			if r == '$' {
				r = literalDollar
			}
			b.WriteRune(r)
		case r == '\\' && quote != '\'':
			esc, inWord, cur.quoted = true, true, true
		case quote != 0:
			switch {
			case r == quote:
				quote = 0
			case r == '$' && quote == '\'':
				b.WriteRune(literalDollar)
			default:
				if r == '$' {
					cur.expands = true
				}
				b.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord, cur.quoted = r, true, true
		case unicode.IsSpace(r):
			flush()
		default:
			if !inWord {
				inWord = true
				cur.tilde = r == '~'
				// a redirection operator at the start of a word: [n|&]>, >>, <, >|
				j := i
				for j < len(runes) && (unicode.IsDigit(runes[j]) || runes[j] == '&') {
					j++
				}
				if j < len(runes) && (runes[j] == '>' || runes[j] == '<') {
					for j < len(runes) && strings.ContainsRune("<>|&", runes[j]) {
						j++
					}
					cur.op = string(runes[i:j])
					i = j - 1
					continue
				}
			}
			if r == '$' {
				cur.expands = true
			}
			b.WriteRune(r)
		}
	}
	flush()
	return out
}

// the programs whose every non-option argument is a path.
var pathPrograms = setOfWords("cat cp mv rm ls head tail touch mkdir rmdir chmod chown chgrp ln tee less more cd pushd find stat file wc sort diff cmp du " +
	"truncate shred readlink realpath nano vi vim emacs code open xxd hexdump strings tar zip unzip gzip gunzip bzip2 xz 7z scp rsync install tree bat " +
	"source . sed awk grep egrep fgrep rg ag base64 sha256sum sha1sum md5sum shasum gpg openssl nl od fold cut tr tac rev uniq split csplit")

// the options that take a path as the next word, by program.
var pathOptions = map[string]map[string]bool{
	"curl":    setOfWords("-o --output -T --upload-file -K --config --output-dir -c --cookie-jar -b --cookie --cacert --cert --key -d --data --data-binary --data-raw --data-urlencode -F --form"),
	"wget":    setOfWords("-O --output-document -P --directory-prefix -i --input-file -o --output-file"),
	"tar":     setOfWords("-C --directory -f --file -T --files-from"),
	"git":     setOfWords("-C"),
	"cp":      setOfWords("-t --target-directory"),
	"mv":      setOfWords("-t --target-directory"),
	"install": setOfWords("-t --target-directory"),
	"sed":     setOfWords("-f --file"),
	"grep":    setOfWords("-f --file"),
	"make":    setOfWords("-C -f --file --directory"),
	"unzip":   setOfWords("-d"),
	"ssh":     setOfWords("-i -F"),
	"scp":     setOfWords("-i -F"),
	"gpg":     setOfWords("-o --output"),
	"openssl": setOfWords("-in -out -key -CAfile -cert -infile -outfile"),
	"dd":      nil,
}

func setOfWords(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var devices = map[string]bool{"/dev/null": true, "/dev/stdin": true, "/dev/stdout": true, "/dev/stderr": true, "/dev/tty": true, "/dev/zero": true, "/dev/random": true, "/dev/urandom": true}

func (t *toucher) walk(line string, depth int) {
	line = stripHeredocs(line)
	for _, w := range scanDynamic(line) {
		t.unknown(w)
	}
	for _, seg := range splitCommands(line) {
		t.segment(seg, depth)
	}
}

func (t *toucher) segment(seg string, depth int) {
	var toks []token
	for _, tk := range tokenize(seg) {
		if tk.text == "$" && !tk.quoted && tk.op == "" {
			continue // what is left of "$(" and "${" after the line was split
		}
		toks = append(toks, tk)
	}
	// redirections first: their targets are paths whatever the command is
	var rest []token
	for i := 0; i < len(toks); i++ {
		tk := toks[i]
		if tk.op == "" {
			rest = append(rest, tk)
			continue
		}
		if strings.Contains(tk.op, "<<") {
			if tk.text == "" && i+1 < len(toks) {
				i++ // the delimiter word of a here-document or the text of a here-string
			}
			continue
		}
		target := tk
		if tk.text == "" {
			if i+1 >= len(toks) {
				continue
			}
			i++
			target = toks[i]
		}
		if strings.HasSuffix(tk.op, "&") && (target.text == "-" || isDigits(target.text)) {
			continue // a file descriptor: 2>&1
		}
		t.addPath(target)
	}
	toks = rest
	// leading assignments and wrappers, as commandWords skips them
	for len(toks) > 0 {
		w := toks[0].text
		if i := strings.IndexByte(w, '='); i > 0 && isIdent(w[:i]) {
			toks = toks[1:]
			continue
		}
		base := strings.ToLower(path.Base(strings.ReplaceAll(w, `\`, "/")))
		if !wrappers[base] {
			break
		}
		toks = toks[1:]
		for len(toks) > 0 && strings.HasPrefix(toks[0].text, "-") {
			if wrapperOptionArgs[base][toks[0].text] && len(toks) > 1 {
				toks = toks[1:]
			}
			toks = toks[1:]
		}
	}
	if len(toks) == 0 {
		return
	}
	words := make([]string, len(toks))
	for i, tk := range toks {
		words[i] = strings.ReplaceAll(tk.text, string(literalDollar), "$")
	}
	if toks[0].expands {
		t.unknown("a command name with a variable")
	}
	prog := strings.ToLower(path.Base(strings.ReplaceAll(words[0], `\`, "/")))
	prog = strings.TrimSuffix(prog, ".exe")

	switch {
	case prog == "eval":
		t.unknown("eval")
		if depth < maxShellDepth {
			t.walk(strings.Join(words[1:], " "), depth+1)
		}
		return
	case shells[prog]:
		if inner := shellArgument(words); inner != "" {
			if depth < maxShellDepth {
				t.walk(inner, depth+1)
			} else {
				t.unknown("shells nested deeper than 3")
			}
			return
		}
		if len(words) == 1 || !hasScriptArgument(words[1:]) {
			t.unknown("a pipe into a shell")
		}
	case prog == "source" || prog == ".":
		t.unknown("source")
	case prog == "cd" || prog == "pushd":
		t.changeDir(toks[1:])
		return
	}
	t.arguments(prog, toks[1:])
}

func hasScriptArgument(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return true
		}
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (t *toucher) changeDir(args []token) {
	for _, a := range args {
		if strings.HasPrefix(a.text, "-") && a.text != "-" {
			continue
		}
		p, ok := t.expand(a)
		if !ok {
			t.cwdLost = true
			t.unknown("a directory change that cannot be read")
			return
		}
		t.record(p)
		t.cwd, t.cwdLost = absPathLexical(t.cwd, p), false
		return
	}
}

// arguments finds the paths and URLs among the arguments of one command.
func (t *toucher) arguments(prog string, args []token) {
	allPaths := pathPrograms[prog]
	valueOpts := pathOptions[prog]
	endOpts := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		text := a.text
		if strings.Contains(text, "://") {
			t.addURL(text)
			continue
		}
		switch {
		case !endOpts && text == "--":
			endOpts = true
		case !endOpts && strings.HasPrefix(text, "-") && len(text) > 1:
			if name, val, ok := strings.Cut(text, "="); ok {
				if valueOpts[name] || looksLikePath(val) {
					t.addPath(withText(a, strings.TrimPrefix(val, "@")))
				}
				continue
			}
			if valueOpts[text] && i+1 < len(args) {
				i++
				v := args[i]
				if strings.Contains(v.text, "://") {
					t.addURL(v.text)
					continue
				}
				val := v.text
				if k := strings.Index(val, "=@"); k >= 0 && (text == "-F" || text == "--form") {
					val = val[k+1:]
				}
				if (text == "-d" || text == "--data" || text == "--data-binary" || text == "--data-raw" || text == "--data-urlencode" || text == "-F" || text == "--form") && !strings.HasPrefix(val, "@") {
					continue // a literal body, not a file
				}
				t.addPath(withText(v, strings.TrimPrefix(val, "@")))
			}
		case prog == "dd" && (strings.HasPrefix(text, "if=") || strings.HasPrefix(text, "of=")):
			t.addPath(withText(a, text[3:]))
		case allPaths || looksLikePath(text):
			if text != "" {
				t.addPath(a)
			}
		}
	}
}

func withText(tk token, s string) token {
	tk.text = s
	return tk
}

// looksLikePath: the word is a path where the command is not known to take
// paths: it has a slash, or starts with "~" or ".".
func looksLikePath(s string) bool {
	if s == "" || s == "." || s == ".." {
		return s != ""
	}
	return strings.ContainsAny(s, `/`) || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, `..\`) || strings.HasPrefix(s, `.\`) ||
		(len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') && unicode.IsLetter(rune(s[0])))
}

// expand makes the text of a path word: "~" and $HOME replaced, a literal "$"
// restored. ok is false when the word holds an expansion that cannot be read.
func (t *toucher) expand(tk token) (string, bool) {
	s := tk.text
	if tk.tilde {
		switch {
		case s == "~":
			s = t.home
		case strings.HasPrefix(s, "~/"):
			s = t.home + s[1:]
		default:
			return "", false // ~user
		}
	}
	if tk.expands {
		s = strings.ReplaceAll(s, "${HOME}", t.home)
		s = strings.ReplaceAll(s, "$HOME", t.home)
		if strings.ContainsRune(s, '$') {
			return "", false
		}
	}
	return strings.ReplaceAll(s, string(literalDollar), "$"), true
}

func (t *toucher) addPath(tk token) {
	p, ok := t.expand(tk)
	if !ok {
		t.unknown("a path with a variable or an expansion")
		return
	}
	t.record(p)
}

// record adds a path word.
func (t *toucher) record(p string) {
	if p == "" || devices[p] || len(t.out.Paths) >= maxTouchPaths {
		return
	}
	if t.cwdLost && !filepath.IsAbs(p) {
		return // relative to a directory that is not known; cannot tell was noted
	}
	lex := absPathLexical(t.cwd, p)
	if t.seen[lex] {
		return
	}
	t.seen[lex] = true
	t.out.Lexical = append(t.out.Lexical, lex)
	t.out.Paths = append(t.out.Paths, absPath(t.cwd, p))
}

func (t *toucher) addURL(u string) {
	u = strings.Trim(u, `"'`)
	if t.seenURL[u] || len(t.out.URLs) >= maxTouchPaths {
		return
	}
	// "--url=https://..." and "-H Referer:https://" carry a URL after the first "=" or ":"
	if i := strings.Index(u, "://"); i > 0 {
		start := i
		for start > 0 && (unicode.IsLetter(rune(u[start-1])) || u[start-1] == '+' || u[start-1] == '-' || u[start-1] == '.') {
			start--
		}
		u = u[start:]
	}
	t.seenURL[u] = true
	t.out.URLs = append(t.out.URLs, u)
}

// absPathLexical makes p absolute against base and cleans it, without
// touching the file system.
func absPathLexical(base, p string) string {
	if !filepath.IsAbs(p) {
		if p != "" && (p[0] == '/' || p[0] == '\\') && filepath.VolumeName(p) == "" {
			p = filepath.VolumeName(base) + p
		} else {
			p = filepath.Join(base, p)
		}
	}
	return filepath.Clean(p)
}
