package catalog

import (
	"fmt"
	"strings"
)

// Roles of a managed file (ManagedFile.Role).
const (
	// ManagedSettings is the administrator-owned settings file of a vendor
	// (Claude Code's managed-settings.json, Codex's requirements.toml):
	// 'agent-tag managed generate' writes it, 'managed verify' reads it.
	ManagedSettings = "settings"
	// ManagedMDM is a configuration profile that delivers the same content
	// through a device management system: generated, never read from disk.
	// Path is its preference domain.
	ManagedMDM = "mdm-profile"
	// ManagedDeployed is the file the operating system keeps for a profile
	// the device management system installed. 'managed verify' reads it
	// when the settings file is not there.
	ManagedDeployed = "mdm-deployed"
)

// Formats of a managed file (ManagedFile.Format).
const (
	ManagedJSON         = "json"
	ManagedTOML         = "toml"
	ManagedMobileconfig = "mobileconfig"
	ManagedPlist        = "plist"
)

// ManagedFile is a place an agent's vendor documents for administrator-owned
// settings that users cannot override: what 'agent-tag managed' generates
// and verifies.
type ManagedFile struct {
	// OS is "linux", "macos" or "windows".
	OS string `json:"os"`
	// Role is ManagedSettings, ManagedMDM or ManagedDeployed.
	Role string `json:"role"`
	// Path is the file: "%VAR%" is a Windows variable. For ManagedMDM it is
	// the preference domain.
	Path string `json:"path"`
	// Format is json, toml, mobileconfig or plist.
	Format string `json:"format"`
	// Key is the member of a profile or plist that holds the settings, for
	// ManagedMDM and ManagedDeployed: Codex keeps the base64 encoded
	// requirements.toml under requirements_toml_base64.
	Key string `json:"key,omitempty"`
	// Note says what the file is, when the path does not.
	Note string `json:"note,omitempty"`
	// Source says where the fact comes from.
	Source string `json:"source"`
}

// ManagedFor returns the agent's managed files for an operating system
// ("linux", "macos" or "windows"), in catalog order.
func (a *Agent) ManagedFor(os string) []ManagedFile {
	var out []ManagedFile
	for _, m := range a.Managed {
		if m.OS == os {
			out = append(out, m)
		}
	}
	return out
}

// ManagedSettingsFile returns the agent's settings file for the operating
// system, the one 'managed generate' writes.
func (a *Agent) ManagedSettingsFile(os string) (ManagedFile, bool) {
	for _, m := range a.ManagedFor(os) {
		if m.Role == ManagedSettings {
			return m, true
		}
	}
	return ManagedFile{}, false
}

// ManagedAgents returns the agents that have managed files.
func (c *Catalog) ManagedAgents() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if len(c.Agents[i].Managed) > 0 {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

func (a *Agent) checkManaged() error {
	seen := map[string]bool{}
	for i, m := range a.Managed {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("agent %s: managed %d (%s): %s", a.Name, i+1, m.Path, fmt.Sprintf(format, args...))
		}
		switch m.OS {
		case "linux", "macos", "windows":
		default:
			return bad("os must be linux, macos or windows")
		}
		switch m.Role {
		case ManagedSettings, ManagedMDM, ManagedDeployed:
		default:
			return bad("role must be settings, mdm-profile or mdm-deployed")
		}
		switch m.Format {
		case ManagedJSON, ManagedTOML, ManagedMobileconfig, ManagedPlist:
		default:
			return bad("format must be json, toml, mobileconfig or plist")
		}
		if m.Path == "" || m.Source == "" {
			return bad("a path and a source are required")
		}
		if (m.Role == ManagedSettings) == (m.Format == ManagedMobileconfig || m.Format == ManagedPlist) {
			return bad("a settings file is json or toml, a profile or plist belongs to an mdm role")
		}
		if m.Role != ManagedSettings && m.Key == "" {
			return bad("a profile or plist needs the key that holds the settings")
		}
		id := m.OS + "/" + m.Role
		if seen[id] {
			return bad("two %s entries for %s", m.Role, m.OS)
		}
		seen[id] = true
		if !strings.HasPrefix(m.Source, "http") {
			return bad("source must be an http URL")
		}
	}
	for _, os := range []string{"linux", "macos", "windows"} {
		if len(a.ManagedFor(os)) > 0 {
			if _, ok := a.ManagedSettingsFile(os); !ok {
				return fmt.Errorf("agent %s: managed files for %s need a settings file", a.Name, os)
			}
		}
	}
	return nil
}
