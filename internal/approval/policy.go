package approval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// PolicyFileName is the hook policy file: in the machine policy directory
// (administrator-owned, so a user cannot remove a rule) and in the user's
// store directory. Rules of both apply.
const PolicyFileName = "hook-policy.json"

// PolicyVersion is the value of the "v" member of the hook policy.
const PolicyVersion = 1

// Modes of a hook policy.
const (
	// ModeReport (the default): a call that a rule gates is allowed and
	// logged as approval "required"; nothing is held and no request is
	// written. It shows what enforce mode would hold.
	ModeReport = "report"
	// ModeEnforce: a call that a rule gates is denied until it is approved.
	ModeEnforce = "enforce"
)

const (
	maxPolicySize = 1 << 20
	maxRules      = 1000
	maxEntries    = 256
)

// Rule is one require_approval rule of the hook policy. A rule matches a tool
// call when every matcher it sets matches (a list matches when any of its
// entries does); a rule must set at least one matcher, so that no rule gates
// everything by accident.
type Rule struct {
	// ID names the rule in the log and in the request. Required, unique.
	ID string `json:"id"`
	// Message is the operator's note to the person who is refused and to the
	// approver: why the call is gated, who approves.
	Message string `json:"message,omitempty"`
	// Tools match the tool's name as the agent reports it ("*" in an entry
	// matches any run of characters; case does not matter).
	Tools []string `json:"tools,omitempty"`
	// Classes match what kind of tool it is: shell, file, mcp, web or other.
	Classes []string `json:"classes,omitempty"`
	// Commands match a shell command by its start, word by word: "git push"
	// matches "git push origin main" and "sudo git push", not "git pushx".
	// Each command of a line ("a && b | c") is checked, and the command of a
	// "bash -c" is read. It is a guardrail against an agent that does not try
	// to hide the command, not a sandbox.
	Commands []string `json:"commands,omitempty"`
	// Paths match the absolute path a file tool names ("*" in an entry
	// matches any run of characters, "/" included).
	Paths []string `json:"paths,omitempty"`
	// OutsideWorkspace matches a call that touches a path outside the
	// workspace: the policy's workspace, else the working directory the hook
	// input names, else the one the hook runs in. For a shell command the
	// paths are the ones ShellTouch reads from it.
	OutsideWorkspace bool `json:"outside_workspace,omitempty"`
	// Sensitive matches a call that touches a file of the sensitive path
	// classifier's credential classes (catalog/sensitive-paths.json: SSH
	// keys, cloud credentials, .npmrc, .netrc, browser credential stores,
	// the login files of AI tools, ...). For a shell command the paths are
	// the ones ShellTouch reads from it; with strict a command that cannot be
	// read counts as matching.
	Sensitive bool `json:"sensitive,omitempty"`
	// MCPServers and MCPTools match the MCP server and tool of an MCP call.
	MCPServers []string `json:"mcp_servers,omitempty"`
	MCPTools   []string `json:"mcp_tools,omitempty"`
	// Hosts match the host of a web tool's URL, and of the URLs a shell
	// command names.
	Hosts []string `json:"hosts,omitempty"`
	// Args match a member of the tool's input: a JSON pointer and a glob.
	Args []tag.ArgEntry `json:"args,omitempty"`
	// Strict makes a shell command whose paths or hosts cannot be read
	// (command substitution, "${x:-$(cmd)}", eval, a pipe into a shell)
	// count as matching the paths, outside_workspace, sensitive and hosts
	// matchers.
	// Without it such a command matches them only by the paths that can be
	// read.
	Strict bool `json:"strict,omitempty"`
}

// HookPolicy is a loaded hook policy.
type HookPolicy struct {
	// Mode is ModeReport or ModeEnforce: whether a call that a
	// require_approval rule gates is held.
	Mode string
	// ScopeMode is ModeReport or ModeEnforce: whether a call outside the tag's
	// scope, or one that a deny rule matches, is refused. In report mode it
	// runs and the record says "would-deny".
	ScopeMode string
	// Workspace overrides the directory OutsideWorkspace measures from.
	Workspace string
	// Rules are the require_approval rules, Deny the deny rules.
	Rules []Rule
	Deny  []Rule
	// AuthZEN, when set, names the AuthZEN policy decision point that the
	// hook asks about every tool call (docs/authzen.md), after the deny rules
	// and the scope and before the require_approval rules.
	AuthZEN *authzen.Config
	// Sources are the files it was read from.
	Sources []string
}

// Enforced reports whether a matching call is held.
func (p *HookPolicy) Enforced() bool { return p != nil && p.Mode == ModeEnforce }

// ScopeEnforced reports whether a call outside the scope, or one that a deny
// rule matches, is refused.
func (p *HookPolicy) ScopeEnforced() bool { return p != nil && p.ScopeMode == ModeEnforce }

type policyFile struct {
	V               int             `json:"v"`
	Mode            string          `json:"mode,omitempty"`
	ScopeMode       string          `json:"scope_mode,omitempty"`
	Workspace       string          `json:"workspace,omitempty"`
	RequireApproval []Rule          `json:"require_approval"`
	Deny            []Rule          `json:"deny,omitempty"`
	AuthZEN         *authzen.Config `json:"authzen,omitempty"`
}

var ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ParsePolicy parses and checks one hook policy file: unknown members, a wrong
// version, a missing or repeated rule id, a rule without a matcher and an
// empty entry are errors.
func ParsePolicy(data []byte) (*HookPolicy, error) {
	var f policyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("hook policy: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("hook policy: more than one JSON value")
	}
	if f.V != PolicyVersion {
		return nil, fmt.Errorf("hook policy: v must be %d", PolicyVersion)
	}
	p := &HookPolicy{Mode: ModeReport, ScopeMode: ModeReport, Workspace: f.Workspace, Rules: f.RequireApproval, Deny: f.Deny, AuthZEN: f.AuthZEN}
	if p.AuthZEN != nil {
		if err := p.AuthZEN.Normalize(); err != nil {
			return nil, fmt.Errorf("hook policy: %w", err)
		}
	}
	switch f.Mode {
	case "", ModeReport:
	case ModeEnforce:
		p.Mode = ModeEnforce
	default:
		return nil, fmt.Errorf("hook policy: mode must be %q or %q, not %q", ModeReport, ModeEnforce, f.Mode)
	}
	switch f.ScopeMode {
	case "", ModeReport:
	case ModeEnforce:
		p.ScopeMode = ModeEnforce
	default:
		return nil, fmt.Errorf("hook policy: scope_mode must be %q or %q, not %q", ModeReport, ModeEnforce, f.ScopeMode)
	}
	if f.Workspace != "" && !filepath.IsAbs(f.Workspace) {
		return nil, fmt.Errorf("hook policy: workspace %q must be an absolute path", f.Workspace)
	}
	if len(p.Rules)+len(p.Deny) > maxRules {
		return nil, fmt.Errorf("hook policy: more than %d rules", maxRules)
	}
	seen := map[string]bool{}
	for _, list := range []struct {
		kind  string
		rules []Rule
	}{{"require_approval", p.Rules}, {"deny", p.Deny}} {
		for i := range list.rules {
			r := &list.rules[i]
			if !ruleIDRe.MatchString(r.ID) {
				return nil, fmt.Errorf("hook policy: %s rule %d needs an id of letters, digits, '.', '_' and '-' (at most 64)", list.kind, i+1)
			}
			if seen[r.ID] {
				return nil, fmt.Errorf("hook policy: rule id %q is used twice", r.ID)
			}
			seen[r.ID] = true
			if err := r.check(); err != nil {
				return nil, fmt.Errorf("hook policy: rule %q: %w", r.ID, err)
			}
		}
	}
	return p, nil
}

func (r *Rule) check() error {
	n := len(r.Tools) + len(r.Classes) + len(r.Commands) + len(r.Paths) + len(r.MCPServers) + len(r.MCPTools) + len(r.Hosts) + len(r.Args)
	if n == 0 && !r.OutsideWorkspace && !r.Sensitive {
		return errors.New("sets no tools, classes, commands, paths, outside_workspace, sensitive, mcp_servers, mcp_tools, hosts or args")
	}
	if len(r.Args) > maxEntries {
		return fmt.Errorf("args has more than %d entries", maxEntries)
	}
	for _, a := range r.Args {
		if err := (&tag.ToolScope{Args: &tag.ArgList{Allow: []tag.ArgEntry{a}}}).Validate(); err != nil {
			return fmt.Errorf("args: %s", strings.TrimPrefix(err.Error(), tag.ErrScopeBad.Error()+": args allow: "))
		}
	}
	if len(r.Message) > MaxMessage {
		return fmt.Errorf("message is longer than %d bytes", MaxMessage)
	}
	for name, list := range map[string][]string{"tools": r.Tools, "classes": r.Classes, "commands": r.Commands, "paths": r.Paths,
		"mcp_servers": r.MCPServers, "mcp_tools": r.MCPTools, "hosts": r.Hosts} {
		if len(list) > maxEntries {
			return fmt.Errorf("%s has more than %d entries", name, maxEntries)
		}
		for _, v := range list {
			if strings.TrimSpace(v) == "" || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return fmt.Errorf("%s has an empty entry or one with a control character", name)
			}
		}
	}
	for _, c := range r.Classes {
		switch c {
		case audit.ClassShell, audit.ClassFile, audit.ClassMCP, audit.ClassWeb, audit.ClassOther:
		default:
			return fmt.Errorf("class %q is not shell, file, mcp, web or other", c)
		}
	}
	for _, p := range r.Paths {
		if !filepath.IsAbs(p) && !strings.HasPrefix(p, "*") && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~/") {
			return fmt.Errorf("path %q must be absolute (or start with \"*\" or \"~/\")", p)
		}
	}
	return nil
}

// Source is a place a hook policy is read from.
type Source struct {
	Path string
	// Check, when set, is called for the file before it is read, if it
	// exists: the machine policy's ownership check.
	Check func(path string) error
}

// LoadPolicy reads the hook policy files of the sources (missing files are
// skipped) and merges them: the rules of every file apply, and the mode is
// enforce when any file says enforce, so that a user's file cannot relax the
// machine policy's. It returns nil when none of the files exists.
func LoadPolicy(sources ...Source) (*HookPolicy, error) {
	var merged *HookPolicy
	var authzenFrom string
	seen := map[string]string{}
	for _, src := range sources {
		p := src.Path
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if src.Check != nil {
			if err := src.Check(p); err != nil {
				return nil, err
			}
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("hook policy: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(f, maxPolicySize+1))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("hook policy: %w", err)
		}
		if len(data) > maxPolicySize {
			return nil, fmt.Errorf("hook policy: %s is larger than %d bytes", p, maxPolicySize)
		}
		pol, err := ParsePolicy(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if merged == nil {
			merged = &HookPolicy{Mode: ModeReport, ScopeMode: ModeReport}
		}
		if pol.Mode == ModeEnforce {
			merged.Mode = ModeEnforce
		}
		if pol.ScopeMode == ModeEnforce {
			merged.ScopeMode = ModeEnforce
		}
		if merged.Workspace == "" {
			merged.Workspace = pol.Workspace
		}
		for _, r := range append(append([]Rule(nil), pol.Rules...), pol.Deny...) {
			if other, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("hook policy: rule id %q is in %s and in %s", r.ID, other, p)
			}
			seen[r.ID] = p
		}
		if pol.AuthZEN != nil {
			if merged.AuthZEN != nil {
				return nil, fmt.Errorf("hook policy: authzen is set in %s and in %s (one policy decision point)", authzenFrom, p)
			}
			merged.AuthZEN, authzenFrom = pol.AuthZEN, p
		}
		merged.Rules = append(merged.Rules, pol.Rules...)
		merged.Deny = append(merged.Deny, pol.Deny...)
		merged.Sources = append(merged.Sources, p)
	}
	return merged, nil
}

// Match returns the first require_approval rule that matches the call, or
// nil. workspace is the directory a relative path and OutsideWorkspace are
// measured from, "" for the working directory of the process.
func (p *HookPolicy) Match(c audit.Call, workspace string) *Rule {
	if p == nil || len(p.Rules) == 0 {
		return nil
	}
	return firstMatch(p.Rules, p.factsOf(c, workspace))
}

// MatchDeny returns the first deny rule that matches the call, or nil. f are
// the facts of the call (FactsOf), which the caller shares with the scope
// check.
func (p *HookPolicy) MatchDeny(f *Facts) *Rule {
	if p == nil || len(p.Deny) == 0 {
		return nil
	}
	return firstMatch(p.Deny, f)
}

// factsOf reads a call's facts against the workspace the policy names, else
// the one given.
func (p *HookPolicy) factsOf(c audit.Call, workspace string) *Facts {
	if p != nil && p.Workspace != "" {
		workspace = p.Workspace
	}
	return FactsOf(c, workspace)
}

// Facts reads a call's facts against the policy's workspace, else workspace.
func (p *HookPolicy) Facts(c audit.Call, workspace string) *Facts { return p.factsOf(c, workspace) }

func firstMatch(rules []Rule, f *Facts) *Rule {
	for i := range rules {
		if rules[i].matches(f) {
			return &rules[i]
		}
	}
	return nil
}

func (r *Rule) matches(f *Facts) bool {
	if len(r.Tools) > 0 && !anyGlobFold(r.Tools, f.Tool) {
		return false
	}
	if len(r.Classes) > 0 && !anyEqual(r.Classes, f.Class) {
		return false
	}
	if len(r.Commands) > 0 && !f.commandStartsWith(r.Commands) {
		return false
	}
	if len(r.MCPServers) > 0 && (f.MCPServer == "" || !anyGlobFold(r.MCPServers, f.MCPServer)) {
		return false
	}
	if len(r.MCPTools) > 0 && (f.MCPTool == "" || !anyGlobFold(r.MCPTools, f.MCPTool)) {
		return false
	}
	if len(r.Args) > 0 && !f.anyArg(r.Args) {
		return false
	}
	if len(r.Hosts) > 0 && !f.anyHost(r.Hosts) && (!r.Strict || !f.cannotTell()) {
		return false
	}
	if r.Sensitive && !f.anySensitive() && (!r.Strict || !f.cannotTell()) {
		return false
	}
	if len(r.Paths) > 0 || r.OutsideWorkspace {
		ok := false
		for _, p := range f.Paths {
			if len(r.Paths) > 0 && !f.pathMatches(r.Paths, p) {
				continue
			}
			if r.OutsideWorkspace && !outside(f.Workspace, p.Abs) {
				continue
			}
			ok = true
			break
		}
		if !ok && (!r.Strict || !f.cannotTell()) {
			return false
		}
	}
	return true
}

func anyEqual(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func anyGlobFold(list []string, s string) bool {
	s = strings.ToLower(s)
	for _, g := range list {
		if glob(strings.ToLower(g), s) {
			return true
		}
	}
	return false
}

// glob matches s against a pattern in which "*" stands for any run of
// characters (including none) and every other character for itself.
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}

// hostOf returns the lower case host of a URL, "" for anything else.
func hostOf(s string) string {
	s = strings.TrimSpace(s)
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, "?")
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if h, _, ok := strings.Cut(host, ":"); ok && !strings.Contains(host[len(h):], "]") {
		host = h
	}
	return strings.ToLower(host)
}

// absPath makes p absolute against base (the current directory when base is
// empty) and cleans it, resolving the symbolic links of the part that exists,
// so that a link inside the workspace that points out of it does not hide the
// path.
func absPath(base, p string) string {
	if !filepath.IsAbs(p) {
		if base == "" {
			base, _ = os.Getwd()
		}
		if p != "" && (p[0] == '/' || p[0] == '\\') && filepath.VolumeName(p) == "" {
			// Rooted without a drive (Windows: "/etc/hosts" is on the current drive, not inside the workspace).
			p = filepath.VolumeName(base) + p
		} else {
			p = filepath.Join(base, p)
		}
	}
	return resolve(filepath.Clean(p))
}

// resolve evaluates the symbolic links of the longest existing prefix of p.
func resolve(p string) string {
	rest := ""
	cur := p
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// outside reports whether the absolute path abs is outside the workspace.
func outside(workspace, abs string) bool {
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	ws := resolve(filepath.Clean(workspace))
	rel, err := filepath.Rel(ws, abs)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// wrappers are the programs that run what follows them: a command behind one
// of them is the command that runs.
var wrappers = map[string]bool{"sudo": true, "doas": true, "env": true, "command": true, "exec": true, "nohup": true, "time": true, "nice": true, "xargs": true, "builtin": true}

// wrapperOptionArgs lists the options of the wrappers that take a value, which is not part of the
// command either.
var wrapperOptionArgs = map[string]map[string]bool{
	"sudo":  {"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-r": true, "-t": true, "-U": true, "-T": true, "--user": true, "--group": true},
	"doas":  {"-u": true, "-C": true},
	"env":   {"-u": true, "-C": true, "--unset": true, "--chdir": true},
	"nice":  {"-n": true},
	"xargs": {"-n": true, "-I": true, "-P": true, "-L": true, "-d": true, "-E": true, "-s": true},
}

// shells are the programs whose -c argument (or /c, -Command) is a command
// line of its own.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "cmd": true, "cmd.exe": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true}

// commandsStartWith reports whether any of the commands starts with one of
// the prefixes, word by word.
func commandsStartWith(cmds [][]string, prefixes []string) bool {
	for _, p := range prefixes {
		w := strings.Fields(p)
		if len(w) == 0 {
			continue
		}
		for _, c := range cmds {
			if hasWordPrefix(c, w) {
				return true
			}
		}
	}
	return false
}

// allCommands returns the words of every command of the line, the command of
// a "bash -c" (to a depth of 3) included next to the shell's own words.
func allCommands(line string) [][]string {
	var out [][]string
	collectCommands(line, 0, &out)
	return out
}

func collectCommands(line string, depth int, out *[][]string) {
	for _, seg := range splitCommands(line) {
		words := commandWords(seg)
		if len(words) == 0 {
			continue
		}
		*out = append(*out, words)
		if depth < 3 {
			if inner := shellArgument(words); inner != "" {
				collectCommands(inner, depth+1, out)
			}
		}
	}
}

func hasWordPrefix(words, prefix []string) bool {
	if len(words) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		if words[i] != p {
			return false
		}
	}
	return true
}

// commandWords reads the words of one command: quotes removed, leading
// variable assignments and wrapper programs (sudo, env, ...) skipped, and a
// directory in front of the program name dropped ("/usr/bin/git" is "git").
func commandWords(seg string) []string {
	words := splitWords(seg)
	for len(words) > 0 {
		w := words[0]
		if i := strings.IndexByte(w, '='); i > 0 && isIdent(w[:i]) {
			words = words[1:]
			continue
		}
		base := strings.ToLower(path.Base(strings.ReplaceAll(w, `\`, "/")))
		if wrappers[base] {
			words = words[1:]
			// the options of the wrapper (sudo -u root, env -i) are not part of the command
			for len(words) > 0 && strings.HasPrefix(words[0], "-") {
				if wrapperOptionArgs[base][words[0]] && len(words) > 1 {
					words = words[1:]
				}
				words = words[1:]
			}
			continue
		}
		break
	}
	if len(words) > 0 && strings.ContainsAny(words[0], `/\`) {
		words[0] = path.Base(strings.ReplaceAll(words[0], `\`, "/"))
	}
	return words
}

func isIdent(s string) bool {
	for i, r := range s {
		if r != '_' && !unicode.IsLetter(r) && (i == 0 || !unicode.IsDigit(r)) {
			return false
		}
	}
	return s != ""
}

// shellArgument returns the command line a shell is told to run: the word
// after -c, /c or -Command.
func shellArgument(words []string) string {
	if !shells[strings.ToLower(strings.TrimSuffix(words[0], ".exe"))] && !shells[strings.ToLower(words[0])] {
		return ""
	}
	for i := 1; i < len(words)-1; i++ {
		switch strings.ToLower(words[i]) {
		case "-c", "/c", "-command", "-lc", "-ic", "-ec":
			return words[i+1]
		}
	}
	return ""
}

// splitCommands splits a command line at the separators that start another
// command: ; & | ( ) { } ` and a newline, outside quotes. A "${...}"
// parameter expansion is not split.
func splitCommands(line string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	esc := false
	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case esc:
			esc = false
			b.WriteRune(r)
		case r == '\\' && quote != '\'':
			esc = true
			b.WriteRune(r)
		case quote != 0:
			if r == quote {
				quote = 0
			}
			b.WriteRune(r)
		case r == '\'' || r == '"':
			quote = r
			b.WriteRune(r)
		case r == '$' && i+1 < len(runes) && runes[i+1] == '{':
			depth := 0
			for ; i < len(runes); i++ {
				b.WriteRune(runes[i])
				if runes[i] == '{' {
					depth++
				} else if runes[i] == '}' {
					if depth--; depth == 0 {
						break
					}
				}
			}
		case strings.ContainsRune(";&|(){}`\n\r", r):
			flush()
		default:
			b.WriteRune(r)
		}
	}
	flush()
	return out
}

// splitWords splits a command into words at white space outside quotes and
// removes the quotes.
func splitWords(seg string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	esc, inWord := false, false
	for _, r := range seg {
		switch {
		case esc:
			esc = false
			b.WriteRune(r)
		case r == '\\' && quote != '\'':
			esc, inWord = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case unicode.IsSpace(r):
			if inWord {
				out = append(out, b.String())
				b.Reset()
				inWord = false
			}
		default:
			b.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		out = append(out, b.String())
	}
	return out
}
