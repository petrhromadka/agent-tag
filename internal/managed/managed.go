// Package managed generates and verifies the administrator-owned settings
// files of the agent products: Claude Code's managed-settings.json and
// Codex's requirements.toml (and its macOS configuration profile). A managed
// file installs agent-tag's attach and hook entries where a user cannot
// remove them, forbids the permission bypass modes of the catalog and, where
// the vendor supports it, ignores user and project hooks.
//
// Generation is pure and deterministic and the package writes no file: the
// customer's MDM or configuration management deploys what it generates.
// Verification reads the deployed files from a root directory and compares
// them with what a managed file must hold and with a signed digest of what
// 'agent-tag managed generate' wrote.
//
// The formats follow the vendors' documentation as read on 2026-12-06
// (catalog/agents.json names the sources); none of it has been tested against
// a live installation of the products.
package managed

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/integrate"
)

// Statuses of a deployed managed file. Everything but StatusOK is a problem.
const (
	StatusOK = "ok"
	// StatusMissing: the agent is there (or a signed digest says it must be
	// managed) and no managed file is.
	StatusMissing = "managed-missing"
	// StatusWeaker: the file lacks a hook, or allows a bypass mode, or does
	// not keep user and project hooks out: it holds users back less than what
	// 'managed generate' writes.
	StatusWeaker = "managed-weaker"
	// StatusDrift: the file is as strong as it must be but is not the file
	// that was signed.
	StatusDrift = "managed-drift"
)

// unverified closes the notes of a generated file.
const unverified = "The format follows the vendor's documentation as read on 2026-12-06; it has not been tested against a live installation."

// OSName returns the catalog's name of an operating system: "linux",
// "macos" or "windows". Go's "darwin" is accepted for "macos".
func OSName(s string) (string, error) {
	switch strings.ToLower(s) {
	case "linux":
		return "linux", nil
	case "macos", "darwin":
		return "macos", nil
	case "windows":
		return "windows", nil
	}
	return "", fmt.Errorf("unknown --os %q (linux, macos or windows)", s)
}

// integrateOS is the operating system name of package integrate.
func integrateOS(osName string) string {
	if osName == "macos" {
		return "darwin"
	}
	return osName
}

// Agents returns the kinds of the agents that have managed files, in catalog
// order.
func Agents(cat *catalog.Catalog) []string {
	var out []string
	for _, a := range cat.ManagedAgents() {
		out = append(out, a.Kind)
	}
	return out
}

// Options select what Generate produces.
type Options struct {
	Agent      string // the catalog kind: claude-code, codex
	OS         string // linux, macos or windows
	TagID      string // agt2_...
	Bin        string // absolute path of agent-tag on the target machines
	FailClosed bool
	// RecordArgs makes the tool hooks record the arguments of every tool
	// call in clear.
	RecordArgs bool
}

// File is one generated file.
type File struct {
	// Name is the file name.
	Name string
	// Dest is where the file goes on the target machine (for a profile, the
	// preference domain it sets).
	Dest string
	// Rel is the path below the output directory (and below the root of
	// 'managed verify'), with slashes: the staged layout of Dest.
	Rel string
	// Role is the catalog role: settings or mdm-profile.
	Role    string
	Format  string
	Content []byte
	// Note says how to deploy it.
	Note string
}

// Result is what Generate produces for one agent and operating system.
type Result struct {
	Agent string // display name
	Kind  string
	OS    string
	Files []File
	// Digest is "sha256:" and the hex SHA-256 of the settings file: what
	// 'managed verify' compares a deployed file with once the owner signed
	// it. DigestName is the name of the allow-list entry that holds it.
	Digest     string
	DigestName string
	// Enforcement says what the file enforces and what not.
	Enforcement string
	Notes       []string
}

// Settings returns the settings file of the result.
func (r *Result) Settings() File {
	for _, f := range r.Files {
		if f.Role == catalog.ManagedSettings {
			return f
		}
	}
	return File{}
}

// DigestName is the name of the allow-list entry (kind managed) that holds
// the digest of an agent's settings file for an operating system.
func DigestName(kind, osName string) string { return kind + ":" + osName }

// Digest returns the digest form of content: "sha256:" and 64 hex characters.
func Digest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Generate builds the managed files of an agent for an operating system.
func Generate(cat *catalog.Catalog, o Options) (*Result, error) {
	a := cat.Kind(o.Agent)
	if a == nil || len(a.Managed) == 0 {
		return nil, fmt.Errorf("%q has no documented administrator-owned settings file here (one of %s); 'agent-tag integrate <agent> --managed' prints the configuration of the other agents",
			o.Agent, strings.Join(Agents(cat), ", "))
	}
	osName, err := OSName(o.OS)
	if err != nil {
		return nil, err
	}
	settings, ok := a.ManagedSettingsFile(osName)
	if !ok {
		return nil, fmt.Errorf("%s has no managed settings file on %s", a.Name, osName)
	}
	plan, err := integrate.Generate(integrate.Options{
		Agent: o.Agent, TagID: o.TagID, Bin: o.Bin, OS: integrateOS(osName),
		Managed: true, Audit: true, RecordArgs: o.RecordArgs, FailClosed: o.FailClosed, ForbidBypass: true,
	})
	if err != nil {
		return nil, err
	}
	name := path.Base(strings.ReplaceAll(settings.Path, `\`, "/"))
	var content []byte
	for _, f := range plan.Files {
		if f.Name == name {
			content = f.Content
			if want := settings.Path; f.Dest != want {
				return nil, fmt.Errorf("internal: integrate places %s at %s, the catalog at %s", name, f.Dest, want)
			}
		}
	}
	if content == nil {
		return nil, fmt.Errorf("internal: integrate produced no %s for %s", name, o.Agent)
	}
	res := &Result{
		Agent: a.Name, Kind: o.Agent, OS: osName,
		Digest: Digest(content), DigestName: DigestName(o.Agent, osName),
		Enforcement: plan.Enforcement,
	}
	res.Files = append(res.Files, File{
		Name: name, Dest: settings.Path, Rel: Stage(settings.Path), Role: catalog.ManagedSettings, Format: settings.Format, Content: content,
		Note: settingsNote(o.Agent, settings.Path),
	})
	for _, m := range a.ManagedFor(osName) {
		if m.Role != catalog.ManagedMDM {
			continue
		}
		profile, err := mobileconfig(m, o.Agent, content)
		if err != nil {
			return nil, err
		}
		res.Files = append(res.Files, File{
			Name: "agent-tag-" + o.Agent + ".mobileconfig", Dest: m.Path, Rel: "agent-tag-" + o.Agent + ".mobileconfig",
			Role: catalog.ManagedMDM, Format: catalog.ManagedMobileconfig, Content: profile,
			Note: "The same requirements.toml as a configuration profile: upload it to the MDM (Jamf, Fleet, Kandji), which installs it in the " + m.Path + " preference domain. Use the profile or the file, not both.",
		})
	}
	res.Notes = []string{
		"agent-tag writes files only. Deploy them with your MDM or configuration management, as root or administrator, so that users cannot write them: a managed file a user can edit holds nobody back.",
		"The tool hooks run 'agent-tag hook', which records every tool call in the action log (docs/audit.md); " + o.Bin + " must exist at that path on every machine.",
		"'agent-tag managed generate' records the SHA-256 of the settings file in your signed allow-list (kind managed); 'agent-tag publish' makes it part of your registry, and 'agent-tag managed verify' on a machine reports a deployed file that differs as managed-drift.",
		unverified,
	}
	if o.Agent == "codex" {
		res.Notes = append(res.Notes, "Codex reads requirements.toml before the user's config.toml; the first requirements source that sets a key wins, so a cloud or MDM source can set the same keys first.")
	}
	return res, nil
}

// settingsNote says how to deploy a settings file.
func settingsNote(kind, dest string) string {
	switch kind {
	case "claude-code":
		return "Install it as " + dest + ", mode 0644, owned by root or an administrator. If a managed-settings.json exists, merge the keys, or place this as managed-settings.d/50-agent-tag.json next to it on versions that support drop-ins."
	}
	return "Install it as " + dest + ", mode 0644, owned by root or an administrator. If a requirements.toml exists, merge the keys: Codex merges the hook groups of several requirements layers but fails closed when two layers name different managed directories."
}

// Stage returns the path of a managed file below a staging or verification
// root, with slashes: the path itself without its first slash or drive
// ("etc/codex/requirements.toml", "Program Files/ClaudeCode/managed-settings.json"),
// and a Windows variable as a directory ("ProgramData/OpenAI/Codex/requirements.toml").
func Stage(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) >= 3 && p[1] == ':' && p[2] == '/' {
		p = p[3:]
	}
	if strings.HasPrefix(p, "%") {
		if end := strings.Index(p[1:], "%"); end >= 0 {
			p = p[1:1+end] + p[2+end:]
		}
	}
	return strings.TrimLeft(p, "/")
}
