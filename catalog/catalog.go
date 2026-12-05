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
	// LLMAPIDomains are the model API hosts of the model providers, which
	// custom agents (SDK scripts) call, for the LLM-egress detection rules.
	LLMAPIDomains []Domain `json:"llm_api_domains"`
	// Browsers and Editors are the image names of web browsers and of
	// editors with built-in AI features. The LLM-egress rules leave their
	// connections to model APIs alone.
	Browsers []string `json:"browsers"`
	Editors  []string `json:"editors"`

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
	// when empty), ClassDesktop, ClassEditor or ClassExtension. Only a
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
		case "", ClassCLI, ClassDesktop, ClassEditor, ClassExtension:
		default:
			return nil, fmt.Errorf("agent %s: class must be cli, desktop, editor or extension, not %q", a.Name, a.Class)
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

// checkHost checks a model API host: a lower case DNS name with at most one
// "*", which may not be all of it.
func checkHost(h string) error {
	if h == "" || h != strings.ToLower(h) || strings.Count(h, "*") > 1 || h == "*" || strings.ContainsAny(h, " /:") {
		return fmt.Errorf("%q is not a lower case host name with at most one *", h)
	}
	return nil
}

// LLMDomains returns every model API host the catalog knows, sorted and
// without repeats: the agents' llm_domains and the providers'
// llm_api_domains. The LLM-egress rules list exactly these.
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
