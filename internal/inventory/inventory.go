// Package inventory lists what each AI agent on a machine is configured with:
// the MCP servers it starts, the skills it loads, the hooks it runs and the
// rules files it reads, each with a hash of the artifact itself (the server's
// executable, the skill's directory, the hook's handler, the file's bytes),
// not of a description of it. It compares an inventory with a baseline
// (drift) and with the signed allow-lists of the machine's trusted owners
// (findings). It backs 'agent-tag inventory' and 'agent-tag allow', and the
// inventory section of 'scan' and 'report'.
//
// Where the files are comes from the agent catalog (catalog.Agent.Config),
// each entry sourced from the vendor's documentation. The package reads
// files and never writes, executes or contacts anything.
package inventory

import (
	"encoding/json"
	"io"
	"sort"
	"time"
)

// SchemaVersion is the version of the JSON an inventory is written as.
const SchemaVersion = 1

// Scopes of an artifact (catalog scopes).
const (
	ScopeUser    = "user"
	ScopeProject = "project"
	ScopeManaged = "managed"
)

// Values of Artifact.BeforeAttach.
const (
	// BeforeYes: the agent runs this project hook before agent-tag's attach
	// hook of the same event.
	BeforeYes = "yes"
	// BeforeNo: the attach hook runs first.
	BeforeNo = "no"
	// BeforeConcurrent: both run at the same time, so the project hook can
	// finish (or kill the agent) before the attach hook has done its work.
	BeforeConcurrent = "concurrent"
	// BeforeUnknown: the vendor does not document an order.
	BeforeUnknown = "unknown"
)

// Artifact is one MCP server, skill, hook or rules file of an agent.
type Artifact struct {
	// Kind is "mcp", "skill", "hook" or "rules".
	Kind string `json:"kind"`
	// Agent is the catalog kind of the agent that reads it.
	Agent string `json:"agent"`
	// Scope is "user", "project" or "managed".
	Scope string `json:"scope"`
	// User is the account whose home directory a user-scope artifact is in
	// (set only when more than one account is listed).
	User string `json:"user,omitempty"`
	// Name is the server name, the skill directory's name, the hook's event
	// and command, or the rules file's path.
	Name string `json:"name"`
	// Source is the file or directory the artifact comes from: "~/..." for
	// a user's, relative to the project directory for a project's, absolute
	// for a managed one.
	Source string `json:"source"`
	// Hash identifies the artifact: "sha256:<hex>". What it covers depends
	// on the kind (docs/inventory.md, "What the hashes cover").
	Hash string `json:"hash"`
	// Note says what limits the hash or the entry, such as a server whose
	// executable could not be found.
	Note string `json:"note,omitempty"`
	// Disabled is set for a server the configuration switches off.
	Disabled bool `json:"disabled,omitempty"`

	// MCP servers.
	Transport string   `json:"transport,omitempty"`
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	// Env names the environment variables the entry sets; values are never
	// read into the inventory.
	Env []string `json:"env,omitempty"`
	// Exe is the executable the command resolves to, and ExeSHA256 its hash.
	Exe       string `json:"exe,omitempty"`
	ExeSHA256 string `json:"exe_sha256,omitempty"`
	// Script is the file an interpreter command runs (node server.js), and
	// ScriptSHA256 its hash.
	Script       string `json:"script,omitempty"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`

	// Skills.
	Files int `json:"files,omitempty"`
	// Parts are the files of a skill, each with its own hash. They are not
	// part of the inventory's JSON (the artifact's hash covers them); a
	// bill of materials lists them, so that a changed skill names the file.
	Parts []Part `json:"-"`

	// Hooks.
	Event   string `json:"event,omitempty"`
	Matcher string `json:"matcher,omitempty"`
	// AttachHook is set for agent-tag's own attach hook.
	AttachHook bool `json:"attach_hook,omitempty"`
	// BeforeAttach says, for a project hook of an event that also has an
	// attach hook, whether it runs before it: BeforeYes, BeforeNo,
	// BeforeConcurrent or BeforeUnknown.
	BeforeAttach string `json:"runs_before_attach,omitempty"`

	// Rules files.
	Size int64 `json:"size,omitempty"`
}

// Kinds of a Part.
const (
	PartFile  = "file"
	PartLink  = "link"
	PartOther = "other"
)

// Part is one file of a skill directory.
type Part struct {
	// Path is relative to the skill directory, with "/" separators.
	Path string
	// Kind is PartFile, PartLink or PartOther (a socket, a device).
	Kind string
	// SHA256 is the hex SHA-256 of a regular file's content.
	SHA256 string
	// Target is where a link points.
	Target string
}

// Key identifies an artifact across inventories: the same artifact with
// another hash is a change, not a new artifact.
func (a *Artifact) Key() string {
	return a.Kind + "\x00" + a.Agent + "\x00" + a.Scope + "\x00" + a.User + "\x00" + a.Source + "\x00" + a.Name
}

// Inventory is what the agents of a machine are configured with.
type Inventory struct {
	V    int       `json:"v"`
	Time time.Time `json:"time"`
	// Device is the host name.
	Device string `json:"device"`
	// OS is "linux", "macos" or "windows".
	OS string `json:"os"`
	// Users are the accounts whose user-scope files were read.
	Users []string `json:"users"`
	// Project is the project directory whose files were read, "" for none.
	Project string `json:"project,omitempty"`
	// Agents are the catalog kinds of the agents whose configuration was
	// found.
	Agents    []string   `json:"agents"`
	Artifacts []Artifact `json:"artifacts"`
	// Models are the directories of the local model runners' models, with
	// their size and count (docs/runners.md); absent when no runner has one.
	Models []ModelStore `json:"models,omitempty"`
	// Problems are files that could not be read or understood, and limits
	// the reader hit.
	Problems []string `json:"problems,omitempty"`
}

// Counts of the artifacts by kind.
type Counts struct {
	MCP    int `json:"mcp"`
	Skills int `json:"skills"`
	Hooks  int `json:"hooks"`
	Rules  int `json:"rules"`
}

// Total is the number of artifacts.
func (c Counts) Total() int { return c.MCP + c.Skills + c.Hooks + c.Rules }

// Counts returns the artifacts by kind.
func (inv *Inventory) Counts() Counts {
	var c Counts
	for _, a := range inv.Artifacts {
		switch a.Kind {
		case KindMCP:
			c.MCP++
		case KindSkill:
			c.Skills++
		case KindHook:
			c.Hooks++
		case KindRules:
			c.Rules++
		}
	}
	return c
}

// Artifact kinds.
const (
	KindMCP   = "mcp"
	KindSkill = "skill"
	KindHook  = "hook"
	KindRules = "rules"
)

var kindOrder = map[string]int{KindMCP: 0, KindSkill: 1, KindHook: 2, KindRules: 3}

var scopeOrder = map[string]int{ScopeManaged: 0, ScopeUser: 1, ScopeProject: 2}

// artifactLess orders artifacts by kind, agent, scope, user, source and name,
// so that the same files always give the same inventory.
func artifactLess(a, b *Artifact) bool {
	switch {
	case a.Kind != b.Kind:
		return kindOrder[a.Kind] < kindOrder[b.Kind]
	case a.Agent != b.Agent:
		return a.Agent < b.Agent
	case a.Scope != b.Scope:
		return scopeOrder[a.Scope] < scopeOrder[b.Scope]
	case a.User != b.User:
		return a.User < b.User
	case a.Source != b.Source:
		return a.Source < b.Source
	}
	return a.Name < b.Name
}

func sortArtifacts(as []Artifact) {
	sort.SliceStable(as, func(i, j int) bool { return artifactLess(&as[i], &as[j]) })
}

// WriteJSON writes the inventory as indented JSON.
func (inv *Inventory) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(inv)
}
