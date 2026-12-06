package tag

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Tool scope (spec section 6, "scope"). The owner signs what the agent may
// do, not only who it is: allow and deny lists over the same matchers the
// hook policy has. The hook (internal/approval, ToolScope.Check) enforces it
// on every tool call, the gateway maps its hosts and MCP servers onto its
// routes, and a delegation receipt may narrow it and never widen it.

const (
	maxScopeEntries = 64
	maxScopeEntry   = 256
)

// ErrScopeBad reports a malformed scope claim.
var ErrScopeBad = errors.New("tool scope invalid")

// ErrScopeWidened reports a receipt whose scope allows more than its
// parent's. It matches ErrWidened too, and has its own reason word.
var ErrScopeWidened = receiptError{"receipt widens the tool scope of its parent", ErrWidened}

// ScopeList is one matcher of a scope: the entries that allow and the
// entries that deny. A call is out of scope when an entry of Deny matches it,
// or when the matcher has an Allow list, the call has a value for the matcher
// and no entry of Allow matches it.
type ScopeList struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// ArgEntry matches one member of a tool's input: Pointer is an RFC 6901 JSON
// pointer into the input, Glob matches the member's value ("*" is any run of
// characters, "/" included; case counts).
type ArgEntry struct {
	Pointer string `json:"pointer"`
	Glob    string `json:"glob"`
}

// ArgList is the args matcher of a scope.
type ArgList struct {
	Allow []ArgEntry `json:"allow,omitempty"`
	Deny  []ArgEntry `json:"deny,omitempty"`
}

// ToolScope is the scope claim of a tag or a delegation receipt.
//
//	tools, classes      the tool's name (case does not matter) and class
//	commands            a shell command by its start, word by word ("git push")
//	paths               every absolute path a file tool or a shell command touches
//	mcp_servers/_tools  the MCP server and tool of an MCP call
//	hosts               the host of a web tool's URL or of a URL in a shell command
//	args                a JSON pointer into the tool input against a glob
//	outside_workspace   false forbids a path outside the workspace; true or absent restricts nothing
//	strict              a call whose paths or hosts cannot be read (command
//	                    substitution, eval, ...) is out of scope
type ToolScope struct {
	Tools            *ScopeList `json:"tools,omitempty"`
	Classes          *ScopeList `json:"classes,omitempty"`
	Commands         *ScopeList `json:"commands,omitempty"`
	Paths            *ScopeList `json:"paths,omitempty"`
	MCPServers       *ScopeList `json:"mcp_servers,omitempty"`
	MCPTools         *ScopeList `json:"mcp_tools,omitempty"`
	Hosts            *ScopeList `json:"hosts,omitempty"`
	Args             *ArgList   `json:"args,omitempty"`
	OutsideWorkspace *bool      `json:"outside_workspace,omitempty"`
	Strict           bool       `json:"strict,omitempty"`
}

// Lists returns the string matchers by name, in the order they are checked.
func (s *ToolScope) Lists() []NamedList {
	if s == nil {
		return nil
	}
	return []NamedList{
		{"tools", s.Tools}, {"classes", s.Classes}, {"commands", s.Commands}, {"paths", s.Paths},
		{"mcp_servers", s.MCPServers}, {"mcp_tools", s.MCPTools}, {"hosts", s.Hosts},
	}
}

// NamedList is a ScopeList with the name of its matcher.
type NamedList struct {
	Name string
	List *ScopeList
}

// Empty reports whether the scope restricts nothing.
func (s *ToolScope) Empty() bool {
	if s == nil {
		return true
	}
	for _, l := range s.Lists() {
		if l.List != nil && (len(l.List.Allow) > 0 || len(l.List.Deny) > 0) {
			return false
		}
	}
	if s.Args != nil && (len(s.Args.Allow) > 0 || len(s.Args.Deny) > 0) {
		return false
	}
	return (s.OutsideWorkspace == nil || *s.OutsideWorkspace) && !s.Strict
}

// Summary is a short text for a person: the matchers the scope sets with
// their counts, "tools allow 2, deny 1; paths deny 3; outside_workspace
// forbidden".
func (s *ToolScope) Summary() string {
	if s.Empty() {
		return ""
	}
	var parts []string
	for _, l := range s.Lists() {
		if l.List == nil || len(l.List.Allow)+len(l.List.Deny) == 0 {
			continue
		}
		parts = append(parts, l.Name+" "+countText(len(l.List.Allow), len(l.List.Deny)))
	}
	if s.Args != nil && len(s.Args.Allow)+len(s.Args.Deny) > 0 {
		parts = append(parts, "args "+countText(len(s.Args.Allow), len(s.Args.Deny)))
	}
	if s.OutsideWorkspace != nil && !*s.OutsideWorkspace {
		parts = append(parts, "outside_workspace forbidden")
	}
	if s.Strict {
		parts = append(parts, "strict")
	}
	return strings.Join(parts, "; ")
}

func countText(allow, deny int) string {
	var p []string
	if allow > 0 {
		p = append(p, fmt.Sprintf("allow %d", allow))
	}
	if deny > 0 {
		p = append(p, fmt.Sprintf("deny %d", deny))
	}
	return strings.Join(p, ", ")
}

// Validate checks the structure of a scope: bounded lists, no empty or
// control-character entry, known classes, absolute paths, valid JSON pointers.
// It is the same for a tag and for a receipt; unknown members are refused by
// the strict decoder of the issuing commands, and ignored by a verifier of a
// later version only where the claim says nothing it must enforce.
func (s *ToolScope) Validate() error {
	if s == nil {
		return nil
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrScopeBad, fmt.Sprintf(format, args...))
	}
	for _, nl := range s.Lists() {
		if nl.List == nil {
			continue
		}
		for kind, entries := range map[string][]string{"allow": nl.List.Allow, "deny": nl.List.Deny} {
			if len(entries) > maxScopeEntries {
				return bad("%s %s has more than %d entries", nl.Name, kind, maxScopeEntries)
			}
			for _, e := range entries {
				if err := checkScopeEntry(e); err != nil {
					return bad("%s %s: %v", nl.Name, kind, err)
				}
				switch nl.Name {
				case "classes":
					switch e {
					case "shell", "file", "mcp", "web", "other":
					default:
						return bad("classes %s: %q is not shell, file, mcp, web or other", kind, e)
					}
				case "paths":
					if !strings.HasPrefix(e, "/") && !strings.HasPrefix(e, "*") && !strings.HasPrefix(e, "~/") && e != "~" && !isWindowsAbs(e) {
						return bad("paths %s: %q must be absolute, start with \"~/\" or start with \"*\"", kind, e)
					}
				case "commands":
					if len(strings.Fields(e)) == 0 {
						return bad("commands %s: an empty command", kind)
					}
				}
			}
		}
	}
	if s.Args != nil {
		for kind, entries := range map[string][]ArgEntry{"allow": s.Args.Allow, "deny": s.Args.Deny} {
			if len(entries) > maxScopeEntries {
				return bad("args %s has more than %d entries", kind, maxScopeEntries)
			}
			for _, e := range entries {
				if err := checkPointer(e.Pointer); err != nil {
					return bad("args %s: %v", kind, err)
				}
				if err := checkScopeEntry(e.Glob); err != nil {
					return bad("args %s %s: %v", kind, e.Pointer, err)
				}
			}
		}
	}
	return nil
}

func isWindowsAbs(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') && unicode.IsLetter(rune(p[0]))
}

func checkScopeEntry(e string) error {
	if strings.TrimSpace(e) == "" {
		return errors.New("an empty entry")
	}
	if len(e) > maxScopeEntry {
		return fmt.Errorf("an entry is longer than %d bytes", maxScopeEntry)
	}
	if strings.IndexFunc(e, unicode.IsControl) >= 0 {
		return errors.New("an entry has a control character")
	}
	return nil
}

func checkPointer(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("pointer %q must start with \"/\" (RFC 6901)", p)
	}
	if len(p) > maxScopeEntry || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return fmt.Errorf("pointer %q is too long or has a control character", p)
	}
	for i := range len(p) {
		if p[i] == '~' && (i+1 >= len(p) || (p[i+1] != '0' && p[i+1] != '1')) {
			return fmt.Errorf("pointer %q has a \"~\" that is not \"~0\" or \"~1\"", p)
		}
	}
	return nil
}

// Narrows reports whether child is no wider than s in every dimension, and
// otherwise returns an error that wraps ErrScopeWidened (and so ErrWidened)
// and names the matcher and the first entry that is not covered. s nil or
// empty restricts nothing, so any child is narrower. A child that is nil or
// does not restrict a dimension that s restricts is wider.
//
// The rules, per matcher: every Allow entry of the child must lie inside an
// Allow entry of the parent (when the parent has an Allow list, the child
// must have one), and every Deny entry of the parent must lie inside a Deny
// entry of the child. "Lies inside" is checked conservatively: an entry is
// covered by an equal entry, by "*", or by a glob that matches the entry's
// text with its own "*" taken as a plain character; a command by one of its
// word prefixes. A case the check cannot prove is reported as widened.
func (s *ToolScope) Narrows(child *ToolScope) error {
	if s.Empty() {
		return nil
	}
	wide := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrScopeWidened, fmt.Sprintf(format, args...))
	}
	for i, pl := range s.Lists() {
		if pl.List == nil {
			continue
		}
		var cl *ScopeList
		if child != nil {
			cl = child.Lists()[i].List
		}
		covers := globCovers
		fold := pl.Name == "tools" || pl.Name == "mcp_servers" || pl.Name == "mcp_tools" || pl.Name == "hosts"
		switch pl.Name {
		case "commands":
			covers = commandCovers
		case "classes":
			covers = func(p, c string) bool { return p == c }
		}
		if fold {
			covers = func(p, c string) bool { return globCovers(strings.ToLower(p), strings.ToLower(c)) }
		}
		if err := narrowList(pl.Name, pl.List, cl, covers, wide); err != nil {
			return err
		}
	}
	if s.Args != nil {
		var ca *ArgList
		if child != nil {
			ca = child.Args
		}
		pa := &ScopeList{}
		ch := &ScopeList{}
		for _, e := range s.Args.Allow {
			pa.Allow = append(pa.Allow, e.Pointer+"\x00"+e.Glob)
		}
		for _, e := range s.Args.Deny {
			pa.Deny = append(pa.Deny, e.Pointer+"\x00"+e.Glob)
		}
		if ca != nil {
			for _, e := range ca.Allow {
				ch.Allow = append(ch.Allow, e.Pointer+"\x00"+e.Glob)
			}
			for _, e := range ca.Deny {
				ch.Deny = append(ch.Deny, e.Pointer+"\x00"+e.Glob)
			}
		}
		covers := func(p, c string) bool {
			pp, pg, _ := strings.Cut(p, "\x00")
			cp, cg, _ := strings.Cut(c, "\x00")
			return pp == cp && globCovers(pg, cg)
		}
		if err := narrowList("args", pa, ch, covers, wide); err != nil {
			return err
		}
	}
	if s.OutsideWorkspace != nil && !*s.OutsideWorkspace && (child == nil || child.OutsideWorkspace == nil || *child.OutsideWorkspace) {
		return wide("outside_workspace (the parent forbids paths outside the workspace, the receipt does not)")
	}
	if s.Strict && (child == nil || !child.Strict) {
		return wide("strict (the parent is strict, the receipt is not)")
	}
	return nil
}

func narrowList(name string, parent, child *ScopeList, covers func(p, c string) bool, wide func(string, ...any) error) error {
	if len(parent.Allow) > 0 {
		if child == nil || len(child.Allow) == 0 {
			return wide("%s (the parent allows only %s, the receipt names no allow list)", name, quoteList(printable(parent.Allow)))
		}
		for _, c := range child.Allow {
			if !anyCovers(parent.Allow, c, covers) {
				return wide("%s allow %q (the parent allows only %s)", name, printable1(c), quoteList(printable(parent.Allow)))
			}
		}
	}
	for _, p := range parent.Deny {
		var cd []string
		if child != nil {
			cd = child.Deny
		}
		covered := false
		for _, c := range cd {
			if covers(c, p) {
				covered = true
				break
			}
		}
		if !covered {
			return wide("%s deny %q (the parent denies it, the receipt does not)", name, printable1(p))
		}
	}
	return nil
}

func anyCovers(parents []string, c string, covers func(p, c string) bool) bool {
	for _, p := range parents {
		if covers(p, c) {
			return true
		}
	}
	return false
}

func printable(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = printable1(s)
	}
	return out
}

func printable1(s string) string { return strings.ReplaceAll(s, "\x00", " ") }

// globCovers reports whether every string that glob c matches is matched by
// glob p ("*" is any run of characters). It treats c's own "*" as a plain
// character, which no literal of p can match, so a "*" of c is always
// absorbed by a "*" of p: sound, and complete for the lists people write.
func globCovers(p, c string) bool { return scopeGlob(p, c) }

// commandCovers reports whether the command prefix c starts with every word
// of the prefix p: every command that starts with c then starts with p.
func commandCovers(p, c string) bool {
	pw, cw := strings.Fields(p), strings.Fields(c)
	if len(pw) > len(cw) {
		return false
	}
	for i := range pw {
		if pw[i] != cw[i] {
			return false
		}
	}
	return true
}

// scopeGlob matches s against a pattern in which "*" stands for any run of
// characters (including none) and every other character for itself.
func scopeGlob(pattern, s string) bool {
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

// Lines describes the scope for a person, one line per matcher it sets:
// "tools: allow Read, Grep; deny WebFetch". Every entry is the owner's text,
// so a caller that prints it to a terminal must clean it.
func (s *ToolScope) Lines() []string {
	if s.Empty() {
		return nil
	}
	var out []string
	one := func(name string, allow, deny []string) {
		var parts []string
		if len(allow) > 0 {
			parts = append(parts, "allow "+strings.Join(allow, ", "))
		}
		if len(deny) > 0 {
			parts = append(parts, "deny "+strings.Join(deny, ", "))
		}
		if len(parts) > 0 {
			out = append(out, name+": "+strings.Join(parts, "; "))
		}
	}
	for _, l := range s.Lists() {
		if l.List != nil {
			one(l.Name, l.List.Allow, l.List.Deny)
		}
	}
	if s.Args != nil {
		text := func(es []ArgEntry) []string {
			var o []string
			for _, e := range es {
				o = append(o, e.Pointer+" = "+e.Glob)
			}
			return o
		}
		one("args", text(s.Args.Allow), text(s.Args.Deny))
	}
	if s.OutsideWorkspace != nil && !*s.OutsideWorkspace {
		out = append(out, "outside_workspace: forbidden")
	}
	if s.Strict {
		out = append(out, "strict: a command that cannot be read is refused")
	}
	return out
}
