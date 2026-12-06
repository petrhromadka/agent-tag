package inventory

import (
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// str returns a string member, "" when it is missing or not a string.
func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// strs returns a list-of-strings member; non-string elements are dropped.
func strs(m map[string]any, key string) []string {
	list, _ := m[key].([]any)
	var out []string
	for _, v := range list {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case float64, bool:
			out = append(out, fmt.Sprint(v))
		}
	}
	return out
}

// sortedKeys returns the keys of an object, sorted.
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// packageRunners start the program a package or image names in their
// arguments: the hash of the runner does not cover that program.
var packageRunners = map[string]bool{
	"npx": true, "bunx": true, "pnpx": true, "uvx": true, "pipx": true, "dnx": true,
	"docker": true, "podman": true, "npm": true, "pnpm": true, "yarn": true, "uv": true, "deno": true, "bun": true,
}

// mcpEntry describes the MCP server a configuration entry defines. base has
// the agent, scope and source set; dir is where a relative command resolves.
func (c *collector) mcpEntry(base Artifact, name string, raw any, dir string) (Artifact, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		c.problem("%s: MCP server %q %v", base.Source, name, errNotObject)
		return Artifact{}, false
	}
	a := base
	a.Kind, a.Name = KindMCP, name
	a.Command = str(m, "command")
	a.Args = strs(m, "args")
	rawURL := str(m, "url", "httpUrl", "serverUrl", "uri")
	switch t := strings.ToLower(str(m, "type", "transport")); {
	case t == "streamable-http" || t == "streamable_http" || t == "http":
		a.Transport = "http"
	case t != "":
		a.Transport = t
	case rawURL != "":
		a.Transport = "http"
	case a.Command != "":
		a.Transport = "stdio"
	default:
		a.Transport = "unknown"
	}
	if d, ok := m["disabled"].(bool); ok && d {
		a.Disabled = true
	}
	if e, ok := m["enabled"].(bool); ok && !e {
		a.Disabled = true
	}
	if env, ok := m["env"].(map[string]any); ok {
		a.Env = sortedKeys(env)
	}
	if names := strs(m, "env_vars"); len(names) > 0 {
		a.Env = append(a.Env, names...)
		sort.Strings(a.Env)
	}
	hashURL := ""
	if rawURL != "" {
		a.URL, hashURL = redactURL(rawURL)
	}
	rawArgs := a.Args
	a.Args = redactArgs(a.Args)
	var exeHash string
	if a.Command != "" {
		a.Exe, exeHash, a.Note = c.resolveExe(a.Command, dir)
		a.ExeSHA256 = strings.TrimPrefix(exeHash, hashPrefix)
		if packageRunners[strings.ToLower(strings.TrimSuffix(filepath.Base(a.Command), ".exe"))] {
			note := "runs the package or image its arguments name; the hash of the runner does not cover it, the arguments pin it"
			a.Note = joinNote(a.Note, note)
		}
	}
	if a.Command != "" {
		a.Script, a.ScriptSHA256 = c.resolveScript(a.Command, rawArgs, dir)
	}
	a.Hash = canonicalHash("mcp", struct {
		Transport    string   `json:"transport"`
		Command      string   `json:"command"`
		Args         []string `json:"args"`
		URL          string   `json:"url"`
		ExeSHA256    string   `json:"exe_sha256"`
		ScriptSHA256 string   `json:"script_sha256"`
	}{a.Transport, a.Command, orEmpty(rawArgs), hashURL, a.ExeSHA256, a.ScriptSHA256})
	return a, true
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// redactURL removes what a URL must not leak into an inventory: user and
// password, and the values of query parameters (which often hold API keys).
// It returns the display form and the form that is hashed (the same).
func redactURL(raw string) (display, hashed string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Not a URL Go can take apart (a malformed one, or one with a user and
		// no host): the user and password and the query still must not show.
		raw = hideUnparsable(raw)
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		return raw, raw
	}
	u.User = nil
	u.Fragment = ""
	if q := u.Query(); len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = url.QueryEscape(k) + "=" + "<redacted>"
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	s := u.String()
	s = strings.ReplaceAll(s, "%3Credacted%3E", "<redacted>")
	return s, s
}

// hideUnparsable returns a "scheme://..." string that net/url refuses to take
// apart, or that has a user and no host, with nothing after the "://" when it
// holds an "@": a user and password may hold a "/", a "?" or a "#", so there is
// no telling where they end, and a display that shows less is better than one
// that shows half a password. A string without an "@" has no user to hide.
func hideUnparsable(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 || !strings.Contains(raw[i+3:], "@") {
		return raw
	}
	return raw[:i+3] + "<redacted>"
}

var secretFlag = []string{"key", "token", "secret", "password", "passwd", "auth", "credential", "bearer"}

// redactArgs hides the values of arguments that look like credentials: the
// value of a flag whose name says so ("--api-key sk-...", "--token=..."),
// and strings with a well known credential prefix. The hash of an entry
// covers the real arguments; only what is shown is redacted.
func redactArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	hide := false
	for i, a := range args {
		switch {
		case hide:
			out[i], hide = "<redacted>", false
		case strings.HasPrefix(a, "-") && strings.Contains(a, "="):
			name, val, _ := strings.Cut(a, "=")
			if looksSecretName(name) && val != "" {
				out[i] = name + "=<redacted>"
			} else {
				out[i] = a
			}
		case strings.HasPrefix(a, "-") && looksSecretName(a):
			out[i], hide = a, true
		case looksSecretValue(a):
			out[i] = "<redacted>"
		default:
			out[i] = a
		}
	}
	return out
}

func looksSecretName(flag string) bool {
	l := strings.ToLower(flag)
	for _, w := range secretFlag {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func looksSecretValue(s string) bool {
	for _, p := range []string{"sk-", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AKIA", "AIza", "Bearer ", "glpat-", "npm_"} {
		if strings.HasPrefix(s, p) && len(s) >= len(p)+8 {
			return true
		}
	}
	return false
}

// hookText is the command line of a hook handler, as one line.
func hookText(m map[string]any) string {
	cmd := str(m, "command", "bash", "powershell")
	if args := strs(m, "args"); len(args) > 0 {
		cmd = strings.TrimSpace(cmd + " " + strings.Join(args, " "))
	}
	if cmd == "" {
		switch t := str(m, "type"); t {
		case "http":
			cmd = "http " + str(m, "url")
		case "mcp_tool":
			cmd = "mcp_tool " + str(m, "server") + "/" + str(m, "tool")
		case "prompt", "agent":
			cmd = t + " " + oneLine(str(m, "prompt"), 80)
		}
	}
	return oneLine(cmd, 400)
}

// oneLine collapses white space (and so control characters that could break
// a table or a terminal) and cuts the text at max runes.
func oneLine(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

// isAttachHook reports whether a handler is agent-tag's own attach hook: a
// command line that runs agent-tag with the attach command, the test
// 'agent-tag doctor' uses on the files it generates.
func isAttachHook(text string) bool {
	l := strings.ToLower(text)
	return strings.Contains(l, "agent-tag") && strings.Contains(l, "attach")
}

// hookEntries describes the hook handlers below the events object of a
// configuration file, in the nested layout (event, matcher groups, handlers)
// or the flat one (event, handlers).
func (c *collector) hookEntries(base Artifact, events any, nested bool) []Artifact {
	em, ok := events.(map[string]any)
	if !ok {
		c.problem("%s: hooks %v", base.Source, errNotObject)
		return nil
	}
	var out []Artifact
	add := func(event, matcher string, h map[string]any) {
		a := base
		a.Kind, a.Event, a.Matcher = KindHook, event, matcher
		text := hookText(h)
		a.Name = event + ": " + text
		a.AttachHook = isAttachHook(text)
		typ := str(h, "type")
		if typ == "" {
			typ = "command"
		}
		a.Hash = canonicalHash("hook", struct {
			Event   string   `json:"event"`
			Matcher string   `json:"matcher"`
			Type    string   `json:"type"`
			Command string   `json:"command"`
			Args    []string `json:"args"`
			Text    string   `json:"text"`
		}{event, matcher, typ, str(h, "command", "bash", "powershell"), orEmpty(strs(h, "args")), fullHookText(h)})
		out = append(out, a)
	}
	for _, event := range sortedKeys(em) {
		list, _ := em[event].([]any)
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			matcher := matcherText(m["matcher"])
			if !nested {
				add(event, matcher, m)
				continue
			}
			handlers, _ := m["hooks"].([]any)
			for _, h := range handlers {
				if hm, ok := h.(map[string]any); ok {
					add(event, matcher, hm)
				}
			}
			// A matcher group that is itself a handler (a flat entry in a
			// nested file) is read too.
			if len(handlers) == 0 && hookText(m) != "" {
				add(event, matcher, m)
			}
		}
	}
	return out
}

// fullHookText is the whole text a handler can run: unlike hookText it is not
// cut, so that a long command that changes at its end still changes the hash.
func fullHookText(h map[string]any) string {
	return strings.Join([]string{str(h, "command", "bash", "powershell"), str(h, "url"), str(h, "server"), str(h, "tool"), str(h, "prompt")}, "\x00")
}

func matcherText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case map[string]any: // Copilot style matcher objects
		return oneLine(fmt.Sprint(v), 100)
	}
	return ""
}
