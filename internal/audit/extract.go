package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Call is what one hook input says about a tool call, before it is made into
// a Record.
type Call struct {
	Tool      string
	Class     string
	MCPServer string
	MCPTool   string
	SessionID string
	CallID    string
	// Cwd is the working directory the hook input names, "" when it names
	// none. It is not logged: the approval policy reads it to tell the
	// workspace from the rest of the file system.
	Cwd string
	// Args is the tool's arguments as JSON; nil when the input has none.
	Args json.RawMessage
	// Summary is the short redacted summary of the arguments.
	Summary  string
	Status   string
	ExitCode *int
	// Notes are Record.Truncated entries found while reading the input.
	Notes []string
}

// Options are what a hook is told on its command line.
type Options struct {
	Kind       string // the agent's kind: selects the dialect
	Phase      string // Pre or Post
	Event      string // the event name as the agent calls it, "" when not given
	RecordArgs bool   // put the arguments in the record in clear
}

// InputLimit caps the hook input that is read, in bytes. An agent's hook
// input holds the whole tool call (a file the agent writes is in it), so the
// limit is generous; what the record holds is bounded separately.
const InputLimit = 8 << 20

// InputWait is how long a hook waits for its input to end.
const InputWait = 2 * time.Second

// ReadInput reads the first JSON value from r: an agent writes one hook
// input and may keep the pipe open, so it stops at the end of that value. It
// waits at most InputWait for a value that does not come and reads at most
// InputLimit bytes. ok is false when no complete JSON object was read; the
// bytes read are then still returned (they may be a truncated input).
func ReadInput(r io.Reader) (raw []byte, ok bool) {
	if r == nil {
		return nil, false
	}
	type result struct {
		raw []byte
		ok  bool
	}
	ch := make(chan result, 1)
	go func() {
		var buf bytes.Buffer
		dec := json.NewDecoder(io.TeeReader(io.LimitReader(r, InputLimit), &buf))
		var v json.RawMessage
		err := dec.Decode(&v)
		if err != nil {
			ch <- result{buf.Bytes(), false}
			return
		}
		ch <- result{bytes.TrimSpace(v), true}
	}()
	select {
	case res := <-ch:
		return res.raw, res.ok
	case <-time.After(InputWait):
		return nil, false
	}
}

// Parse reads a hook input into a Call, for the agent kind's dialect. It
// never fails: what it cannot read stays empty and is noted. raw is the hook
// input; ok says whether it was a complete JSON value.
func Parse(o Options, raw []byte, ok bool) Call {
	var c Call
	var in map[string]json.RawMessage
	if ok {
		if err := json.Unmarshal(raw, &in); err != nil {
			in = nil
		}
	}
	if in == nil {
		c.Notes = append(c.Notes, NoteInput)
		return c
	}
	d := dialectFor(o.Kind)
	c.SessionID = str(in, d.Session)
	c.CallID = str(in, d.Call)
	c.Tool = str(in, d.Tool)
	c.Args = unwrapJSONString(member(in, d.Args))
	c.Cwd = str(in, cwdKeys)
	if d.Fix != nil {
		d.Fix(o, in, &c)
	}
	classify(&c)
	if o.Phase == Post {
		result(o, in, d, &c)
	}
	return c
}

// member returns the first of the dotted paths that holds a value.
func member(in map[string]json.RawMessage, paths []string) json.RawMessage {
	for _, p := range paths {
		if v := lookup(in, p); len(v) > 0 && !bytes.Equal(v, []byte("null")) {
			return v
		}
	}
	return nil
}

// lookup follows a dotted path through nested objects.
func lookup(in map[string]json.RawMessage, p string) json.RawMessage {
	head, rest, nested := strings.Cut(p, ".")
	v, ok := in[head]
	if !ok {
		return nil
	}
	if !nested {
		return v
	}
	var next map[string]json.RawMessage
	if json.Unmarshal(v, &next) != nil {
		return nil
	}
	return lookup(next, rest)
}

// str returns the first of the dotted paths that holds a string.
func str(in map[string]json.RawMessage, paths []string) string {
	for _, p := range paths {
		var s string
		if v := lookup(in, p); v != nil && json.Unmarshal(v, &s) == nil && s != "" {
			return s
		}
	}
	return ""
}

// unwrapJSONString returns the JSON a string holds, for agents that send their
// arguments as a string of JSON (Copilot CLI's toolArgs); any other value
// stays as it is.
func unwrapJSONString(v json.RawMessage) json.RawMessage {
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
		return v
	}
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if json.Valid([]byte(t)) {
			return json.RawMessage(t)
		}
	}
	return v
}

// objectOf decodes arguments into an object: a JSON object as it is, and a
// string that holds a JSON object (Copilot CLI sends its arguments that way)
// as the object it holds.
func objectOf(args json.RawMessage) map[string]json.RawMessage {
	if len(args) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(args, &m) == nil {
		return m
	}
	var s string
	if json.Unmarshal(args, &s) == nil && json.Unmarshal([]byte(s), &m) == nil {
		return m
	}
	return nil
}

// Argument member names, by what they hold.
var (
	commandKeys = []string{"command", "cmd", "command_line", "commandLine", "CommandLine", "script", "shell_command"}
	pathKeys    = []string{"file_path", "filePath", "path", "Path", "notebook_path", "target_file", "TargetFile", "filename", "file", "absolute_path", "AbsolutePath"}
	urlKeys     = []string{"url", "Url", "URL", "uri", "query"}
	cwdKeys     = []string{"cwd", "workspace_root", "workspaceRoot", "working_directory", "workingDirectory", "project_dir", "projectDir"}
)

// Command returns the shell command the call carries, whole and uncleaned, ""
// for a call that carries none. It is for the approval policy, which has to
// read what the call would run; a record never holds it unless the hook was
// told to record the arguments.
func (c Call) Command() string { return strOf(objectOf(c.Args), commandKeys) }

// Path returns the file path the call names, "" when it names none.
func (c Call) Path() string { return strOf(objectOf(c.Args), pathKeys) }

// URL returns the URL (or search query) the call names, "" when it names none.
func (c Call) URL() string { return strOf(objectOf(c.Args), urlKeys) }

// Tool names, lower case and without separators, by class.
var (
	shellTools = setOf("bash", "shell", "powershell", "sh", "cmd", "terminal", "runcommand", "runshellcommand", "executebash", "executecommand",
		"localshell", "execcommand", "shellcommand", "runterminalcommand", "bashoutput", "killshell", "runinterminal", "execute", "exec", "run")
	fileTools = setOf("read", "write", "edit", "multiedit", "notebookedit", "glob", "grep", "ls", "readfile", "writefile", "readmanyfiles",
		"replace", "view", "create", "applypatch", "strreplace", "strreplaceeditor", "listdirectory", "listdir", "searchfilecontent",
		"editfile", "createfile", "deletefile", "readlints", "codebasesearch", "filesearch", "str_replace_based_edit_tool")
	webTools = setOf("webfetch", "websearch", "googlewebsearch", "fetch", "browser", "webfetchtool", "fetchurl")
)

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func squash(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// classify sets the class, the MCP server and tool, and the summary of c from
// its tool name and arguments.
func classify(c *Call) {
	args := objectOf(c.Args)
	if c.MCPServer == "" && c.MCPTool == "" {
		c.MCPServer, c.MCPTool = splitMCP(c.Tool)
	}
	name := squash(c.Tool)
	switch {
	case c.MCPServer != "" || c.MCPTool != "":
		c.Class = ClassMCP
		c.Summary = strings.Trim(c.MCPServer+"/"+c.MCPTool, "/")
	case shellTools[name] || (args != nil && hasAny(args, commandKeys) && !fileTools[name]):
		c.Class = ClassShell
		c.Summary = firstWord(strOf(args, commandKeys))
	case webTools[name]:
		c.Class = ClassWeb
		c.Summary = hostOf(strOf(args, urlKeys))
	case fileTools[name] || (args != nil && hasAny(args, pathKeys)):
		c.Class = ClassFile
		c.Summary = strOf(args, pathKeys)
	default:
		c.Class = ClassOther
	}
}

// Classify sets the class, the MCP server and tool, and the summary of c from
// its tool name and arguments, as 'agent-tag hook' does for a hook input. The
// OpenTelemetry importer uses it for the tool details an agent exports.
func (c *Call) Classify() { classify(c) }

func hasAny(m map[string]json.RawMessage, keys []string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func strOf(m map[string]json.RawMessage, keys []string) string {
	if m == nil {
		return ""
	}
	return str(m, keys)
}

// splitMCP splits the name of an MCP tool as agents write it:
// mcp__<server>__<tool> (Claude Code, Codex, Cursor, Droid, Qwen Code),
// mcp_<server>_<tool> (Gemini CLI), <server>__<tool> and
// mcp_<server>.<tool> (Mistral Vibe) and MCP:<tool> (Cursor, no server). It
// returns "", "" for a name that is not an MCP tool.
func splitMCP(name string) (server, tool string) {
	// Cursor names an MCP tool "MCP:<tool>" and names no server.
	if len(name) > 4 && strings.EqualFold(name[:4], "mcp:") {
		return "", name[4:]
	}
	for _, prefix := range []string{"mcp__", "mcp_", "mcp."} {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok || rest == "" {
			continue
		}
		for _, sep := range []string{"__", ":", ".", "_"} {
			if s, t, found := strings.Cut(rest, sep); found && s != "" && t != "" {
				return s, t
			}
		}
		return rest, ""
	}
	return "", ""
}

// firstWord returns the program a shell command starts: its first word,
// without leading variable assignments (which may hold secrets), redirections
// or a directory path. "FOO=bar /usr/bin/git push" is "git".
func firstWord(cmd string) string {
	for _, w := range strings.Fields(cmd) {
		if i := strings.IndexByte(w, '='); i > 0 && isName(w[:i]) {
			continue
		}
		w = strings.Trim(w, `"'`+"`")
		if w == "" {
			continue
		}
		if strings.ContainsAny(w, `/\`) {
			w = path.Base(strings.ReplaceAll(w, `\`, "/"))
		}
		return w
	}
	return ""
}

func isName(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}

// hostOf returns the host of a URL, and nothing else of it: a path or a query
// string may hold a secret. A string that is not a URL (a search query) gives
// "".
func hostOf(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

// exitTextRe finds the exit status that an error text starts with: Claude
// Code's "Exit code 1" and the "exit status 1" of Go programs (Crush,
// Antigravity).
var exitTextRe = regexp.MustCompile(`(?i)^\s*exit (?:code|status):?\s+(-?\d{1,5})\b`)

// result reads how a finished tool call ended: an exit code, an error flag or
// message, or a success flag in the dialect's result member, or the name of
// the event (a failure event). The status is best effort: without a sign of
// failure a post record says ok, except for an agent that runs its after-tool
// hook for a failed command too (Dialect.ResultUnknown).
func result(o Options, in map[string]json.RawMessage, d Dialect, c *Call) {
	res := member(in, d.Result)
	obj := objectOf(res)
	c.Status = StatusOK
	if d.ResultUnknown {
		c.Status = StatusUnknown
	}
	if strings.Contains(strings.ToLower(o.Event), "failure") {
		c.Status = StatusError
	}
	probe := func(keys ...string) json.RawMessage {
		for _, src := range []map[string]json.RawMessage{obj, in} {
			if src == nil {
				continue
			}
			for _, k := range keys {
				if v := lookup(src, k); len(v) > 0 && !bytes.Equal(v, []byte("null")) {
					return v
				}
			}
		}
		return nil
	}
	setExit := func(n int) {
		c.ExitCode = &n
		c.Status = StatusOK
		if n != 0 {
			c.Status = StatusError
		}
	}
	if v := probe("exit_code", "exitCode", "returncode", "return_code", "metadata.exit_code", "metadata.exitCode", "exit_status"); v != nil {
		var n int
		if json.Unmarshal(v, &n) == nil {
			setExit(n)
			return
		}
	}
	if v := probe("is_error", "isError", "error", "error_message", "tool_error"); v != nil {
		var b bool
		var s string
		switch {
		case json.Unmarshal(v, &b) == nil:
			if b {
				c.Status = StatusError
			}
		case json.Unmarshal(v, &s) == nil:
			if s != "" {
				c.Status = StatusError
				if m := exitTextRe.FindStringSubmatch(s); m != nil {
					n, _ := strconv.Atoi(m[1])
					setExit(n)
				}
			}
		default:
			c.Status = StatusError
		}
		if c.Status == StatusError {
			return
		}
	}
	if v := probe("success"); v != nil {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			c.Status = StatusOK
			if !b {
				c.Status = StatusError
			}
			return
		}
	}
	if v := probe("resultType", "result_type", "tool_status", "status"); v != nil {
		var s string
		if json.Unmarshal(v, &s) == nil {
			switch strings.ToLower(s) {
			case "success", "ok", "completed", "done":
				c.Status = StatusOK
			case "failure", "error", "failed", "denied", "rejected", "timeout", "cancelled", "canceled":
				c.Status = StatusError
			}
		}
	}
}

// Record makes the log record of a call: the digest of the arguments, the
// bounded and cleaned strings, and the arguments in clear only when asked.
func (c Call) Record(o Options) Record {
	r := Record{
		Phase: o.Phase, Kind: o.Kind, Decision: Allow, Class: c.Class, Status: c.Status, ExitCode: c.ExitCode,
		Truncated: append([]string(nil), c.Notes...),
	}
	r.Event, _ = Clean(o.Event, MaxTool)
	r.SessionID, _ = Clean(c.SessionID, MaxID)
	r.CallID, _ = Clean(c.CallID, MaxID)
	var cut bool
	if r.Tool, cut = Clean(c.Tool, MaxTool); cut {
		r.Truncated = append(r.Truncated, NoteTool)
	}
	if r.Tool == "" {
		r.Tool = "unknown"
	}
	r.MCPServer, _ = Clean(c.MCPServer, MaxTool)
	r.MCPTool, _ = Clean(c.MCPTool, MaxTool)
	if r.Summary, cut = Clean(c.Summary, MaxSummary); cut {
		r.Truncated = append(r.Truncated, NoteSummary)
	}
	if len(c.Args) > 0 {
		canon, err := Canonical(c.Args)
		if err != nil {
			canon = bytes.TrimSpace(c.Args)
			r.Truncated = append(r.Truncated, NoteDigestRaw)
		}
		r.ArgsSHA256, r.ArgsBytes = Digest(canon), len(canon)
		if o.RecordArgs {
			if r.Args, cut = Clean(string(canon), MaxArgs); cut {
				r.Truncated = append(r.Truncated, NoteArgs)
			}
		}
	}
	return r
}
