// Package catalog is the agent catalog: the AI agent processes that
// 'agent-tag reconcile' recognizes in process telemetry and that the
// detection rules in rules/ look for. The catalog itself is agents.json in
// this directory, embedded in the binary; reconcile --catalog reads another
// file of the same format.
package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

//go:embed agents.json
var embedded []byte

// Version is the catalog format version.
const Version = 2

// Catalog is a parsed agent catalog.
type Catalog struct {
	V       int     `json:"v"`
	Comment string  `json:"_comment,omitempty"`
	Agents  []Agent `json:"agents"`
	// Launchers are the image names of agent-tag launchers, for rules.
	Launchers []string `json:"launchers"`
	// Interpreters run agents that are scripts (node, bun, python): such a
	// process is an agent when its command line has a cmdline marker.
	Interpreters []string `json:"interpreters"`
	// ScriptHosts run the shim scripts package managers install (cmd.exe
	// for claude.cmd): such a process is an agent when its command line
	// names a shim.
	ScriptHosts []string `json:"script_hosts"`
	// LLMAPIDomains are further model API hosts of the model providers, for the
	// LLM-egress detection rules. The built-in catalog lists none: they are in
	// endpoints.json, with their categories, confidence and sources.
	LLMAPIDomains []Domain `json:"llm_api_domains"`
	// Browsers and Editors are the image names of web browsers and of
	// editors with built-in AI features. The LLM-egress rules leave their
	// connections to model APIs alone.
	Browsers []string `json:"browsers"`
	Editors  []string `json:"editors"`
	// Lifecycle says how package managers start install scripts, for the
	// lifecycle-ancestor finding; nil turns the finding off.
	Lifecycle *Lifecycle `json:"lifecycle,omitempty"`

	// Endpoints is the endpoint catalog the LLM-egress rules and reconcile's
	// egress join use: endpoints.json (DefaultEndpoints) unless the caller sets
	// another. It is not part of the agent catalog file.
	Endpoints *Endpoints `json:"-"`
	// Sensitive is the classifier of sensitive paths: sensitive-paths.json
	// plus the configuration paths of this catalog's agents.
	Sensitive *Sensitive `json:"-"`

	byName  map[string]*Agent
	interp  map[string]bool
	hosts   map[string]bool
	markers []marker
	shims   []marker
}

// Agent is one known agent product.
type Agent struct {
	// Kind is the value a tag's kind member uses for this agent.
	Kind string `json:"kind"`
	Name string `json:"name"`
	// ProcessNames are image file names of the agent's own binary.
	ProcessNames []string `json:"process_names"`
	// CmdlineMarkers identify the agent on an interpreter's command line,
	// such as its npm package name.
	CmdlineMarkers []string `json:"cmdline_markers"`
	// Shims are the file names of the scripts that package managers
	// install to start the agent (claude.cmd starts node with the package).
	Shims []string `json:"shims"`
	// Signers are the vendor's code signing identities.
	Signers []Signer `json:"signers"`
	// LLMDomains are the model API domains the agent calls by default.
	LLMDomains []string `json:"llm_domains"`
	// Class says what kind of product the agent is: ClassCLI (the default
	// when empty), ClassDesktop, ClassEditor, ClassExtension, ClassCloud or ClassRunner. Only a
	// product with process names of its own is matched in process telemetry;
	// an editor or an extension that runs inside the editor has none, on
	// purpose, because the name of an editor would flag every session.
	Class string `json:"class,omitempty"`
	// Executables are the documented places the agent's program is
	// installed, per operating system.
	Executables []Executable `json:"executables,omitempty"`
	// DefenderName is the name Microsoft Defender's AgentsInfo table gives
	// the agent, when Defender lists it.
	DefenderName string `json:"defender_name,omitempty"`
	// Sources say where the facts come from.
	Sources []string `json:"sources,omitempty"`
	// Config lists the configuration files and directories the agent reads
	// MCP servers, skills, hooks and rules from, per operating system and
	// scope: what 'agent-tag inventory' reads.
	Config []Config `json:"config,omitempty"`
	// HookOrder says in which order the agent runs the handlers of one hook
	// event that several scopes define: HookParallel, HookProjectFirst,
	// HookUserFirst or HookUnspecified (the default when empty).
	HookOrder string `json:"hook_order,omitempty"`
	// HookOrderSource says where HookOrder comes from.
	HookOrderSource string `json:"hook_order_source,omitempty"`
	// UnsafeModes are the command line flags that skip or lower the agent's
	// permission prompts: what 'run' refuses and what the unsafe-mode finding
	// and the permission-bypass detection rules look for.
	UnsafeModes []UnsafeMode `json:"unsafe_modes,omitempty"`
	// UnsafeSettings are the environment variables and configuration file
	// settings that do the same.
	UnsafeSettings []UnsafeSetting `json:"unsafe_settings,omitempty"`
	// Managed lists the administrator-owned settings files the vendor
	// documents (what 'agent-tag managed' generates and verifies), per
	// operating system.
	Managed []ManagedFile `json:"managed,omitempty"`
	// Identity is how the agent shows up on the platform it works on (the
	// audit log actor, the bot, the commit author and the trailers), as its
	// vendor documents it. A cloud agent has one, and an agent with a local
	// program may document one too (docs/cloud-agents.md).
	Identity *Identity `json:"identity,omitempty"`
	// Runner says how a local model runner (ClassRunner) listens and where
	// it keeps its models.
	Runner *Runner `json:"runner,omitempty"`
	// Daemons are the long-lived background modes the agent documents (a
	// server it starts and leaves running): what 'scan' joins to a launch
	// by the launch marker, and reports when no launch is behind it.
	Daemons []Daemon `json:"daemons,omitempty"`
}

// Classes of agent products.
const (
	// ClassCLI is a command line agent: a program of its own.
	ClassCLI = "cli"
	// ClassDesktop is a desktop app of its own.
	ClassDesktop = "desktop"
	// ClassEditor is an editor with an agent built in.
	ClassEditor = "editor"
	// ClassExtension is an agent that runs inside an editor's extension host.
	ClassExtension = "extension"
)

// Kinds of configuration an agent reads (Config.Kind).
const (
	ConfigMCP    = "mcp"
	ConfigSkills = "skills"
	ConfigHooks  = "hooks"
	ConfigRules  = "rules"
)

// Scopes of a configuration file (Config.Scope).
const (
	// ScopeUser is a file in the user's home directory.
	ScopeUser = "user"
	// ScopeProject is a file in a project directory (path relative to it).
	ScopeProject = "project"
	// ScopeManaged is a machine-wide file an administrator owns.
	ScopeManaged = "managed"
)

// Orders in which an agent runs the handlers of one hook event that several
// scopes define (Agent.HookOrder).
const (
	// HookParallel: all matching handlers run at the same time, so none
	// runs first.
	HookParallel = "parallel"
	// HookProjectFirst: the handlers of the project run before the user's
	// and the machine's.
	HookProjectFirst = "project-first"
	// HookUserFirst: the handlers of the machine and the user run before the
	// project's.
	HookUserFirst = "user-first"
	// HookUnspecified: the vendor does not document the order.
	HookUnspecified = "unspecified"
)

// Config is a documented place an agent reads configuration the inventory
// covers.
type Config struct {
	// Kind is ConfigMCP, ConfigSkills, ConfigHooks or ConfigRules.
	Kind string `json:"kind"`
	// OS is "linux", "macos" or "windows"; empty means the path is the same
	// on every operating system.
	OS string `json:"os,omitempty"`
	// Scope is ScopeUser, ScopeProject or ScopeManaged.
	Scope string `json:"scope"`
	// Path is where the file or directory is: "~" is the user's home
	// directory, "%VAR%" a Windows variable, a project path is relative to
	// the project directory. A rules path may end in a "*" file name
	// pattern (".cursor/rules/*.mdc").
	Path string `json:"path"`
	// Format is "json", "jsonc" (JSON with comments and trailing commas),
	// "toml", "markdown" (a rules file, hashed as it is) or "dir" (a
	// directory of skills).
	Format string `json:"format"`
	// Key is the member that holds the entries, as a dotted path
	// ("mcpServers", "mcp_servers"); "{project}" stands for the absolute
	// path of the project directory as one path element (Claude Code keeps a
	// project's own servers under projects.<path> in ~/.claude.json).
	Key string `json:"key,omitempty"`
	// Schema says how the entries under Key are laid out: SchemaServers,
	// SchemaHooksNested, SchemaHooksFlat. A rules or skills path has none.
	Schema string `json:"schema,omitempty"`
	// Source says where the fact comes from.
	Source string `json:"source,omitempty"`
}

// Entry schemas of Config.Schema.
const (
	// SchemaServers is an object of MCP servers by name, each with command,
	// args, env, url (or httpUrl) and type members.
	SchemaServers = "servers"
	// SchemaHooksNested is an object of hook events, each a list of matcher
	// groups ({"matcher", "hooks": [{"type", "command", "args"}]}), the
	// layout of Claude Code, Codex and Gemini CLI.
	SchemaHooksNested = "hooks-nested"
	// SchemaHooksFlat is an object of hook events, each a list of handlers
	// ({"command", "matcher"}), the layout of Cursor.
	SchemaHooksFlat = "hooks-flat"
)

// Executable is a documented install location of an agent's program.
type Executable struct {
	// OS is "linux", "macos" or "windows".
	OS string `json:"os"`
	// Path is where the program is, as the vendor writes it (~ is the home
	// directory, %VAR% a Windows variable).
	Path string `json:"path"`
	// Via says how it gets there: "install script", "npm", "brew", ...
	Via string `json:"via,omitempty"`
	// Source says where the fact comes from, when it is not one of the
	// agent's sources.
	Source string `json:"source,omitempty"`
}

// Signer is a code signing identity of an agent's vendor.
type Signer struct {
	// OS is "windows" or "macos".
	OS string `json:"os"`
	// Publisher is the Authenticode subject common name on Windows, the
	// Developer ID certificate name on macOS.
	Publisher string `json:"publisher,omitempty"`
	// TeamID is the Apple team identifier.
	TeamID string `json:"team_id,omitempty"`
	// Source says where the fact comes from.
	Source string `json:"source,omitempty"`
}

// Domain is a model API host. Host is a DNS name, lower case; it may hold
// one "*", which stands for one or more characters ("*.openai.azure.com",
// "bedrock-runtime.*.amazonaws.com"), so a rule matches it with a prefix
// and a suffix.
type Domain struct {
	Host     string `json:"host"`
	Provider string `json:"provider"`
	Source   string `json:"source"`
}

type marker struct {
	text  string // lower case, forward slashes
	agent *Agent
}

// Default returns the embedded catalog.
func Default() *Catalog {
	c, err := Parse(embedded)
	if err != nil {
		panic("embedded agent catalog: " + err.Error())
	}
	return c
}

// Load reads a catalog file.
func Load(path string) (*Catalog, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("agent catalog %s: %w", path, err)
	}
	return c, nil
}

// Parse decodes and checks a catalog. Unknown members are an error, so a
// typo never silently drops an agent.
func Parse(data []byte) (*Catalog, error) {
	var c Catalog
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if c.V != Version {
		return nil, fmt.Errorf("unsupported catalog version %d (want %d)", c.V, Version)
	}
	c.Endpoints = DefaultEndpoints()
	c.Sensitive = baseSensitive().withAgents(c.Agents)
	c.byName = map[string]*Agent{}
	c.interp = setOf(c.Interpreters)
	c.hosts = setOf(c.ScriptHosts)
	kinds := map[string]bool{}
	for i := range c.Agents {
		a := &c.Agents[i]
		if a.Kind == "" || a.Name == "" {
			return nil, fmt.Errorf("agent %d: kind and name are required", i+1)
		}
		if kinds[a.Kind] {
			return nil, fmt.Errorf("agent kind %q is listed twice", a.Kind)
		}
		kinds[a.Kind] = true
		for _, n := range a.ProcessNames {
			key := strings.ToLower(n)
			if other := c.byName[key]; other != nil {
				return nil, fmt.Errorf("process name %q is listed for both %s and %s", n, other.Name, a.Name)
			}
			c.byName[key] = a
		}
		for _, m := range a.CmdlineMarkers {
			c.markers = append(c.markers, marker{text: normalize(m), agent: a})
		}
		for _, s := range a.Shims {
			c.shims = append(c.shims, marker{text: normalize(s), agent: a})
		}
		switch a.Class {
		case "", ClassCLI, ClassDesktop, ClassEditor, ClassExtension, ClassCloud, ClassRunner:
		default:
			return nil, fmt.Errorf("agent %s: class must be cli, desktop, editor, extension, cloud or runner, not %q", a.Name, a.Class)
		}
		if a.ClassOf() == ClassCloud && (len(a.ProcessNames) > 0 || len(a.CmdlineMarkers) > 0 || len(a.Shims) > 0) {
			return nil, fmt.Errorf("agent %s: a cloud agent has no process on an endpoint, so it has no process names, markers or shims", a.Name)
		}
		if err := a.checkIdentity(); err != nil {
			return nil, err
		}
		for _, x := range a.Executables {
			if x.OS != "linux" && x.OS != "macos" && x.OS != "windows" {
				return nil, fmt.Errorf("agent %s: executable os must be linux, macos or windows, not %q", a.Name, x.OS)
			}
			if x.Path == "" {
				return nil, fmt.Errorf("agent %s: an executable needs a path", a.Name)
			}
		}
		for _, s := range a.Signers {
			if s.OS != "windows" && s.OS != "macos" {
				return nil, fmt.Errorf("agent %s: signer os must be windows or macos, not %q", a.Name, s.OS)
			}
			if s.Publisher == "" && s.TeamID == "" {
				return nil, fmt.Errorf("agent %s: a signer needs a publisher or a team_id", a.Name)
			}
		}
		for _, d := range a.LLMDomains {
			if err := checkHost(d); err != nil {
				return nil, fmt.Errorf("agent %s: llm_domains: %w", a.Name, err)
			}
		}
		if err := a.checkConfig(); err != nil {
			return nil, err
		}
		if err := a.checkUnsafe(); err != nil {
			return nil, err
		}
		if err := a.checkManaged(); err != nil {
			return nil, err
		}
		if err := a.checkRunner(); err != nil {
			return nil, err
		}
	}
	if err := c.Lifecycle.check(); err != nil {
		return nil, err
	}
	for _, d := range c.LLMAPIDomains {
		if err := checkHost(d.Host); err != nil {
			return nil, fmt.Errorf("llm_api_domains: %w", err)
		}
		if d.Provider == "" || d.Source == "" {
			return nil, fmt.Errorf("llm_api_domains: %s needs a provider and a source", d.Host)
		}
	}
	// Rules compare these names ignoring case, so "code" and "Code" would be
	// the same entry twice.
	names := map[string]string{}
	for _, l := range []struct {
		name   string
		values []string
	}{{"browsers", c.Browsers}, {"editors", c.Editors}} {
		for _, n := range l.values {
			key := strings.ToLower(n)
			if first, dup := names[key]; dup {
				return nil, fmt.Errorf("%s: %q is listed twice, ignoring case (first in %s)", l.name, n, first)
			}
			names[key] = l.name
		}
	}
	return &c, nil
}

func (a *Agent) checkConfig() error {
	switch a.HookOrder {
	case "", HookParallel, HookProjectFirst, HookUserFirst, HookUnspecified:
	default:
		return fmt.Errorf("agent %s: hook_order must be parallel, project-first, user-first or unspecified, not %q", a.Name, a.HookOrder)
	}
	for i, c := range a.Config {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("agent %s: config %d (%s %s): %s", a.Name, i+1, c.Kind, c.Path, fmt.Sprintf(format, args...))
		}
		switch c.Kind {
		case ConfigMCP, ConfigSkills, ConfigHooks, ConfigRules:
		default:
			return bad("kind must be mcp, skills, hooks or rules")
		}
		switch c.OS {
		case "", "linux", "macos", "windows":
		default:
			return bad("os must be linux, macos or windows, or empty")
		}
		switch c.Scope {
		case ScopeUser, ScopeProject, ScopeManaged:
		default:
			return bad("scope must be user, project or managed")
		}
		if c.Path == "" || c.Source == "" {
			return bad("a path and a source are required")
		}
		switch c.Format {
		case "json", "jsonc", "toml":
			if c.Kind != ConfigMCP && c.Kind != ConfigHooks {
				return bad("format %s holds mcp servers or hooks only", c.Format)
			}
			if c.Key == "" {
				return bad("a key is required")
			}
		case "markdown":
			if c.Kind != ConfigRules {
				return bad("format markdown is for rules")
			}
		case "dir":
			if c.Kind != ConfigSkills {
				return bad("format dir is for skills")
			}
		default:
			return bad("format must be json, jsonc, toml, markdown or dir")
		}
		switch c.Schema {
		case SchemaServers:
			if c.Kind != ConfigMCP {
				return bad("schema %s is for mcp", c.Schema)
			}
		case SchemaHooksNested, SchemaHooksFlat:
			if c.Kind != ConfigHooks {
				return bad("schema %s is for hooks", c.Schema)
			}
		case "":
			if c.Kind == ConfigMCP || c.Kind == ConfigHooks {
				return bad("a schema is required")
			}
		default:
			return bad("unknown schema %q", c.Schema)
		}
	}
	return nil
}

// ConfigFor returns the agent's configuration locations of a kind for an
// operating system ("linux", "macos" or "windows"), in catalog order.
func (a *Agent) ConfigFor(kind, os string) []Config {
	var out []Config
	for _, c := range a.Config {
		if c.Kind == kind && (c.OS == "" || c.OS == os) {
			out = append(out, c)
		}
	}
	return out
}

// checkHost checks a model API host: a lower case DNS name with at most one
// "*", which may not be all of it.
func checkHost(h string) error {
	if h == "" || h != strings.ToLower(h) || strings.Count(h, "*") > 1 || h == "*" || strings.ContainsAny(h, " /:") {
		return fmt.Errorf("%q is not a lower case host name with at most one *", h)
	}
	return nil
}

// LLMDomains returns every model API host the catalog knows, sorted and
// without repeats: the model and agent backends of the endpoint catalog
// (endpoints.json), the agents' llm_domains and the providers' llm_api_domains
// of an agent catalog file that still has them. The LLM-egress rules list
// exactly these.
func (c *Catalog) LLMDomains() []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, a := range c.Agents {
		for _, d := range a.LLMDomains {
			add(d)
		}
	}
	for _, d := range c.LLMAPIDomains {
		add(d.Host)
	}
	for _, h := range c.Endpoints.RuleHosts() {
		add(h)
	}
	sort.Strings(out)
	return out
}

func setOf(names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[strings.ToLower(n)] = true
	}
	return m
}

// normalize lowers a command line and turns backslashes into slashes, so
// that "@anthropic-ai\claude-code" on a Windows command line matches the
// marker "@anthropic-ai/claude-code".
func normalize(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), `\`, "/")
}

// Ways a process can match the catalog.
const (
	ViaName         = "process name"
	ViaOriginalName = "original file name"
	ViaCommandLine  = "interpreter command line"
	ViaShim         = "shim script"
	// ViaDaemon: the process is a documented daemon of an agent (MatchDaemon).
	ViaDaemon = "documented daemon"
)

// Match reports which catalog agent a process is, if any: by its image name
// or the original file name of its image, by an interpreter's command line
// naming the agent's package, or by a script host running the agent's shim.
// via says which.
func (c *Catalog) Match(name, originalName, commandLine string) (a *Agent, via string) {
	lname := strings.ToLower(name)
	if a := c.byName[lname]; a != nil {
		return a, ViaName
	}
	if originalName != "" {
		if a := c.byName[strings.ToLower(originalName)]; a != nil {
			return a, ViaOriginalName
		}
	}
	if commandLine == "" {
		return nil, ""
	}
	switch {
	case c.interp[lname]:
		cl := normalize(commandLine)
		for _, m := range c.markers {
			if strings.Contains(cl, m.text) {
				return m.agent, ViaCommandLine
			}
		}
	case c.hosts[lname]:
		cl := normalize(commandLine)
		for _, m := range c.shims {
			if hasFileToken(cl, m.text) {
				return m.agent, ViaShim
			}
		}
	}
	return nil, ""
}

// shells run hook commands, besides the script hosts in the catalog file:
// shells, and programs that run a command they are given (timeout 30 cmd).
var shells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true, "fish": true,
	"tcsh": true, "csh": true, "busybox": true, "nu": true, "cmd": true,
	"powershell": true, "pwsh": true, "conhost": true,
	"env": true, "timeout": true, "nohup": true, "nice": true, "ionice": true, "stdbuf": true,
	"setsid": true, "time": true, "xargs": true, "flock": true, "chrt": true, "taskset": true,
	"script": true, "caffeinate": true, "sudo": true, "doas": true, "su": true, "runuser": true,
	"tini": true, "dumb-init": true,
}

// IsShell reports whether an image name is a shell, script host or command
// runner, which agents and users put between an agent and the hook
// commands it runs.
func (c *Catalog) IsShell(name string) bool {
	l := strings.ToLower(name)
	return c.hosts[l] || shells[strings.TrimSuffix(l, ".exe")]
}

// IsLauncher reports whether an image name is an agent-tag launcher's.
func (c *Catalog) IsLauncher(name string) bool {
	for _, l := range c.Launchers {
		if strings.EqualFold(l, name) {
			return true
		}
	}
	return false
}

// ClassOf returns the agent's class, "cli" when the entry names none.
func (a *Agent) ClassOf() string {
	if a.Class == "" {
		return ClassCLI
	}
	return a.Class
}

// Search returns the agents that match every term, in catalog order. A term
// matches, ignoring case, when it is part of an agent's kind, name, class,
// process names, command-line markers, shims, model API hosts or install
// paths. No terms match every agent.
func (c *Catalog) Search(terms ...string) []*Agent {
	var out []*Agent
	for i := range c.Agents {
		a := &c.Agents[i]
		hay := strings.ToLower(strings.Join(a.searchText(), "\n"))
		ok := true
		for _, t := range terms {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" && !strings.Contains(hay, t) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, a)
		}
	}
	return out
}

func (a *Agent) searchText() []string {
	text := []string{a.Kind, a.Name, a.ClassOf()}
	text = append(text, a.ProcessNames...)
	text = append(text, a.CmdlineMarkers...)
	text = append(text, a.Shims...)
	text = append(text, a.LLMDomains...)
	for _, x := range a.Executables {
		text = append(text, x.Path)
	}
	if id := a.Identity; id != nil {
		text = append(text, id.Actors...)
		text = append(text, id.Bots...)
	}
	return text
}

// Kind returns the agent with the given kind, or nil.
func (c *Catalog) Kind(kind string) *Agent {
	for i := range c.Agents {
		if c.Agents[i].Kind == kind {
			return &c.Agents[i]
		}
	}
	return nil
}

// hasFileToken reports whether cl names the file name as a whole path
// element: preceded by the start, a separator, a quote or a space, and
// followed by the end, a quote or a space.
func hasFileToken(cl, name string) bool {
	for i := 0; ; {
		j := strings.Index(cl[i:], name)
		if j < 0 {
			return false
		}
		j += i
		end := j + len(name)
		before := j == 0 || strings.ContainsRune(`/ "'`, rune(cl[j-1]))
		after := end == len(cl) || strings.ContainsRune(` "'`, rune(cl[end]))
		if before && after {
			return true
		}
		i = j + 1
	}
}
