package approval

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Facts are what a tool call does, as far as the hook can read it: the
// values the matchers of a deny or require_approval rule and of a tool scope
// are tested against. They are read once per call.
type Facts struct {
	Tool      string
	Class     string
	MCPServer string
	MCPTool   string
	// Workspace is the directory relative paths and outside_workspace are
	// measured from ("" is the working directory of the process).
	Workspace string
	// Commands are the words of every command of a shell call, the command
	// of a "bash -c" included.
	Commands [][]string
	// Paths are the paths the call touches: the path a file tool names, the
	// paths ShellTouch reads from a shell command.
	Paths []PathFact
	// Sensitive are the paths among Paths that hold credentials (the
	// classifier of catalog/sensitive-paths.json), with their classes.
	Sensitive []SensitiveFact
	// Hosts are the lower case hosts of the URLs of a web tool and of a
	// shell command.
	Hosts []string
	// Unreadable says why part of a shell command could not be read ("cannot
	// tell"); empty when all of it could.
	Unreadable []string

	args    any
	hasArgs bool
	home    string
}

// PathFact is one path a call touches.
type PathFact struct {
	// Abs is the absolute path with its symbolic links resolved, Lexical the
	// same path before that. Both use the file system's separators.
	Abs     string
	Lexical string
}

func (f *Facts) cannotTell() bool { return len(f.Unreadable) > 0 }

// FactsOf reads a call's facts. workspace is the directory relative paths
// are measured from, "" for the working directory of the process.
func FactsOf(c audit.Call, workspace string) *Facts {
	f := &Facts{Tool: c.Tool, Class: c.Class, MCPServer: c.MCPServer, MCPTool: c.MCPTool, Workspace: workspace}
	f.home, _ = os.UserHomeDir()
	if len(bytes.TrimSpace(c.Args)) > 0 {
		var v any
		dec := json.NewDecoder(bytes.NewReader(c.Args))
		dec.UseNumber()
		if dec.Decode(&v) == nil {
			if s, ok := v.(string); ok { // Copilot CLI sends its arguments as a string of JSON
				dec = json.NewDecoder(strings.NewReader(s))
				dec.UseNumber()
				var inner any
				if dec.Decode(&inner) == nil {
					v = inner
				}
			}
			f.args, f.hasArgs = v, true
		}
	}
	if cmd := c.Command(); cmd != "" && c.Class == audit.ClassShell {
		f.Commands = allCommands(cmd)
		t := ShellTouch(cmd, workspace, f.home)
		for i, p := range t.Paths {
			f.Paths = append(f.Paths, PathFact{Abs: p, Lexical: t.Lexical[i]})
		}
		for _, u := range t.URLs {
			if h := hostOf(u); h != "" {
				f.addHost(h)
			}
		}
		f.Unreadable = t.CannotTell
	}
	if p := c.Path(); p != "" {
		f.Paths = append(f.Paths, PathFact{Abs: absPath(workspace, p), Lexical: absPathLexical(orCwd(workspace), p)})
	}
	if u := c.URL(); u != "" {
		if h := hostOf(u); h != "" {
			f.addHost(h)
		}
	}
	f.classify()
	return f
}

func orCwd(ws string) string {
	if ws != "" {
		return ws
	}
	wd, _ := os.Getwd()
	return wd
}

func (f *Facts) addHost(h string) {
	for _, e := range f.Hosts {
		if e == h {
			return
		}
	}
	f.Hosts = append(f.Hosts, h)
}

func (f *Facts) commandStartsWith(prefixes []string) bool {
	return commandsStartWith(f.Commands, prefixes)
}

func (f *Facts) anyHost(globs []string) bool {
	for _, h := range f.Hosts {
		if anyGlobFold(globs, h) {
			return true
		}
	}
	return false
}

// pathMatches reports whether one of the path globs matches the path. A glob
// may start with "~/", the home directory; the literal directory part of a
// glob has its symbolic links resolved like the path's (so that /tmp/* still
// matches on a system where /tmp is a link), and the path counts when either
// its resolved or its lexical form matches.
func (f *Facts) pathMatches(globs []string, p PathFact) bool {
	for _, g := range globs {
		g = filepath.ToSlash(f.expandGlob(g))
		if glob(g, filepath.ToSlash(p.Abs)) || glob(g, filepath.ToSlash(p.Lexical)) {
			return true
		}
	}
	return false
}

// expandGlob replaces a leading "~" by the home directory and resolves the
// symbolic links of the part of the glob before its first "*".
func (f *Facts) expandGlob(g string) string {
	switch {
	case g == "~":
		g = f.home
	case strings.HasPrefix(g, "~/"):
		g = filepath.Join(f.home, g[2:]) + trailingSlash(g)
	}
	i := strings.IndexByte(g, '*')
	lit := g
	if i >= 0 {
		lit = g[:i]
	}
	j := strings.LastIndexAny(lit, `/\`)
	if j < 0 {
		return g
	}
	dir := lit[:j+1]
	if !filepath.IsAbs(dir) {
		return g
	}
	if r := resolve(filepath.Clean(dir)); r != filepath.Clean(dir) {
		return strings.TrimSuffix(r, string(filepath.Separator)) + string(filepath.Separator) + g[len(dir):]
	}
	return g
}

func trailingSlash(g string) string {
	if strings.HasSuffix(g, "/") && !strings.HasSuffix(g, "*") {
		return "/"
	}
	return ""
}

// argValue returns the value a JSON pointer names in the tool input, as text:
// a string as it is, a number or a boolean as JSON, an object or an array as
// compact JSON. ok is false when the input has no such member.
func (f *Facts) argValue(pointer string) (string, bool) {
	if !f.hasArgs {
		return "", false
	}
	cur := f.args
	if pointer != "" {
		for _, tok := range strings.Split(pointer[1:], "/") {
			tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
			switch v := cur.(type) {
			case map[string]any:
				next, ok := v[tok]
				if !ok {
					return "", false
				}
				cur = next
			case []any:
				i, err := strconv.Atoi(tok)
				if err != nil || i < 0 || i >= len(v) || (len(tok) > 1 && tok[0] == '0') {
					return "", false
				}
				cur = v[i]
			default:
				return "", false
			}
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool, nil:
		b, _ := json.Marshal(v)
		return string(b), true
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

func (f *Facts) anyArg(entries []tag.ArgEntry) bool {
	for _, e := range entries {
		if v, ok := f.argValue(e.Pointer); ok && glob(e.Glob, v) {
			return true
		}
	}
	return false
}
