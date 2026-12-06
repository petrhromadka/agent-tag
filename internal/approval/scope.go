package approval

import (
	"fmt"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Violation says which matcher of a tool scope a call fails.
type Violation struct {
	// Matcher is the scope member: tools, classes, commands, paths,
	// mcp_servers, mcp_tools, hosts, args or outside_workspace.
	Matcher string
	// List is "deny" (an entry of the deny list matched the value), "allow"
	// (the matcher has an allow list and no entry matched the value) or
	// "cannot-tell" (a strict scope, and part of the shell command could not
	// be read).
	List string
	// Entry is the deny entry that matched.
	Entry string
	// Value is the tool, path, host, command or argument that failed.
	Value string
}

// Key is "<matcher>.<list>", the form the action record's scope_matcher has.
func (v *Violation) Key() string {
	if v.Matcher == "outside_workspace" {
		return v.Matcher
	}
	return v.Matcher + "." + v.List
}

// Detail is a short text for the record and the refusal: the value that
// failed, and the entry it matched for a deny list.
func (v *Violation) Detail() string {
	val := v.Value
	if v.Matcher == "commands" {
		val = firstWords(val, 3)
	}
	val = redact(val)
	switch v.List {
	case "deny":
		return fmt.Sprintf("%s matches the deny entry %q", cutText(val, 120), cutText(v.Entry, 80))
	case "cannot-tell":
		return cutText(val, 160)
	}
	if v.Matcher == "outside_workspace" {
		return cutText(val, 160) + " is outside the workspace"
	}
	return cutText(val, 160) + " is not in the allow list"
}

func firstWords(s string, n int) string {
	w := strings.Fields(s)
	if len(w) > n {
		w = w[:n]
	}
	return strings.Join(w, " ")
}

func cutText(s string, n int) string {
	s, _ = audit.Clean(s, n)
	return s
}

// CheckScope tests a call against a tool scope. It returns the first
// violation, and cannotTell when part of a shell command could not be read
// while the scope restricts what that part names (the paths, hosts or
// commands of the call): a strict scope counts that as a violation, any
// other scope only reports it.
//
// A matcher judges only the calls that have a value for it: the allow list of
// "hosts" does not refuse a shell command that names no URL, and the allow
// list of "mcp_servers" judges MCP calls only. Restrict the other kinds of
// call with "tools" or "classes".
func CheckScope(s *tag.ToolScope, f *Facts) (v *Violation, cannotTell bool) {
	if s == nil || s.Empty() {
		return nil, false
	}
	for _, nl := range s.Lists() {
		if nl.List == nil {
			continue
		}
		if v := checkList(nl.Name, nl.List, f); v != nil {
			return v, false
		}
	}
	if s.Args != nil {
		for _, e := range s.Args.Deny {
			if val, ok := f.argValue(e.Pointer); ok && glob(e.Glob, val) {
				return &Violation{Matcher: "args", List: "deny", Entry: e.Pointer + " " + e.Glob, Value: e.Pointer + "=" + val}, false
			}
		}
		byPointer := map[string][]tag.ArgEntry{}
		var order []string
		for _, e := range s.Args.Allow {
			if _, seen := byPointer[e.Pointer]; !seen {
				order = append(order, e.Pointer)
			}
			byPointer[e.Pointer] = append(byPointer[e.Pointer], e)
		}
		for _, ptr := range order {
			val, ok := f.argValue(ptr)
			if ok && !f.anyArg(byPointer[ptr]) {
				return &Violation{Matcher: "args", List: "allow", Value: ptr + "=" + val}, false
			}
		}
	}
	if s.OutsideWorkspace != nil && !*s.OutsideWorkspace {
		for _, p := range f.Paths {
			if outside(f.Workspace, p.Abs) {
				return &Violation{Matcher: "outside_workspace", List: "deny", Value: p.Abs}, false
			}
		}
	}
	if f.cannotTell() {
		if m := readsShell(s); m != "" {
			if s.Strict {
				return &Violation{Matcher: m, List: "cannot-tell", Value: strings.Join(f.Unreadable, ", ")}, false
			}
			return nil, true
		}
	}
	return nil, false
}

// readsShell names the first matcher of the scope that judges what a shell
// command touches or runs: the one that a command that cannot be read could
// slip past.
func readsShell(s *tag.ToolScope) string {
	switch {
	case s.Paths != nil && len(s.Paths.Allow)+len(s.Paths.Deny) > 0:
		return "paths"
	case s.Hosts != nil && len(s.Hosts.Allow)+len(s.Hosts.Deny) > 0:
		return "hosts"
	case s.OutsideWorkspace != nil && !*s.OutsideWorkspace:
		return "outside_workspace"
	case s.Commands != nil && len(s.Commands.Allow)+len(s.Commands.Deny) > 0:
		return "commands"
	}
	return ""
}

func checkList(name string, l *tag.ScopeList, f *Facts) *Violation {
	if len(l.Allow)+len(l.Deny) == 0 {
		return nil
	}
	var values []string
	var match func(entries []string, i int) (string, bool)
	glob1 := func(entries []string, i int) (string, bool) { return firstGlobFold(entries, values[i]) }
	switch name {
	case "tools":
		values, match = []string{f.Tool}, glob1
	case "classes":
		values = []string{f.Class}
		match = func(entries []string, i int) (string, bool) {
			for _, e := range entries {
				if e == values[i] {
					return e, true
				}
			}
			return "", false
		}
	case "mcp_servers":
		if f.MCPServer != "" {
			values = []string{f.MCPServer}
		}
		match = glob1
	case "mcp_tools":
		if f.MCPTool != "" {
			values = []string{f.MCPTool}
		}
		match = glob1
	case "hosts":
		values, match = f.Hosts, glob1
	case "paths":
		for _, p := range f.Paths {
			values = append(values, p.Abs)
		}
		match = func(entries []string, i int) (string, bool) {
			for _, e := range entries {
				if f.pathMatches([]string{e}, f.Paths[i]) {
					return e, true
				}
			}
			return "", false
		}
	case "commands":
		for _, c := range f.Commands {
			values = append(values, strings.Join(c, " "))
		}
		match = func(entries []string, i int) (string, bool) {
			for _, e := range entries {
				if w := strings.Fields(e); len(w) > 0 && hasWordPrefix(f.Commands[i], w) {
					return e, true
				}
			}
			return "", false
		}
	default:
		return nil
	}
	for i := range values {
		if e, ok := match(l.Deny, i); ok {
			return &Violation{Matcher: name, List: "deny", Entry: e, Value: values[i]}
		}
	}
	if len(l.Allow) > 0 {
		for i := range values {
			if _, ok := match(l.Allow, i); !ok {
				return &Violation{Matcher: name, List: "allow", Value: values[i]}
			}
		}
	}
	return nil
}

func firstGlobFold(entries []string, s string) (string, bool) {
	s = strings.ToLower(s)
	for _, e := range entries {
		if glob(strings.ToLower(e), s) {
			return e, true
		}
	}
	return "", false
}

// Matchers names the matchers a rule sets, joined with "+": what the record
// of a deny rule says in scope_matcher.
func (r *Rule) Matchers() string {
	var m []string
	add := func(name string, n int) {
		if n > 0 {
			m = append(m, name)
		}
	}
	add("tools", len(r.Tools))
	add("classes", len(r.Classes))
	add("commands", len(r.Commands))
	add("paths", len(r.Paths))
	if r.OutsideWorkspace {
		m = append(m, "outside_workspace")
	}
	if r.Sensitive {
		m = append(m, "sensitive")
	}
	add("mcp_servers", len(r.MCPServers))
	add("mcp_tools", len(r.MCPTools))
	add("hosts", len(r.Hosts))
	add("args", len(r.Args))
	return strings.Join(m, "+")
}

// CheckRoute holds the route of a gateway request against the hosts and
// mcp_servers matchers of a tool scope: host is the host of the route's
// upstream and server the MCP server the route names, either may be "".
// Only those two matchers apply, since the gateway sees no tool calls.
func CheckRoute(s *tag.ToolScope, host, server string) *Violation {
	if s == nil {
		return nil
	}
	f := &Facts{MCPServer: server}
	if host != "" {
		f.Hosts = []string{strings.ToLower(host)}
	}
	for _, nl := range []tag.NamedList{{Name: "hosts", List: s.Hosts}, {Name: "mcp_servers", List: s.MCPServers}} {
		if nl.List == nil {
			continue
		}
		if v := checkList(nl.Name, nl.List, f); v != nil {
			return v
		}
	}
	return nil
}
