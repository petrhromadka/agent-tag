package telemetry

import (
	"io"
	"strings"
	"time"
)

// InventoryAgent is one profile of an EDR's inventory of the AI agents that
// run on its devices: which agent, for which account, on which device. It is
// not a process: it says what the product discovered, not which process
// started when. Microsoft Defender's AgentsInfo table (Platform
// "LocalAgents") is the source today; see internal/telemetry/agentsinfo.
type InventoryAgent struct {
	// Source names the product ("agentsinfo").
	Source string `json:"source"`
	// Time is when the profile was recorded; of several records of one agent
	// the newest describes it.
	Time time.Time `json:"time,omitzero"`
	// ID is the product's identifier of the profile (AgentId).
	ID string `json:"id,omitempty"`
	// Name is the agent as the product names it ("Claude Code").
	Name    string `json:"name"`
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
	// Lifecycle is the product's state of the profile (Active, Blocked,
	// Uninstalled, Deleted).
	Lifecycle string `json:"lifecycle,omitempty"`
	// Device is the device name as the product records it, DeviceID its id.
	Device   string `json:"device"`
	DeviceID string `json:"device_id,omitempty"`
	// Account is the account the agent runs as.
	Account Account `json:"account,omitzero"`
	// Process is the process name the product relates to the agent.
	Process string `json:"process,omitempty"`
	// TrustedProcess and AutoApprove are what the product records about the
	// agent's settings; nil when the record does not say. AutoApprove means
	// the agent runs actions without asking its user.
	TrustedProcess *bool `json:"trusted_process,omitempty"`
	AutoApprove    *bool `json:"auto_approve,omitempty"`
	// MCPServers are the names of the MCP servers configured for the agent,
	// remote and local, sorted.
	MCPServers []string `json:"mcp_servers,omitempty"`
}

// Inventory lifecycle states that mean the agent is gone.
const (
	LifecycleDeleted     = "Deleted"
	LifecycleUninstalled = "Uninstalled"
)

// Gone reports whether the profile says the agent has been removed.
func (a *InventoryAgent) Gone() bool {
	return strings.EqualFold(a.Lifecycle, LifecycleDeleted) || strings.EqualFold(a.Lifecycle, LifecycleUninstalled)
}

// InventoryReader reads one exported inventory file and calls emit for every
// profile in it, like Reader does for process events.
type InventoryReader func(r io.Reader, emit func(InventoryAgent) error) error

// HostKey is the key by which a device name of an inventory and a device
// name of process telemetry are compared: the first label of the name, in
// lower case. Defender's AgentsInfo may record the short host name where
// DeviceProcessEvents has the FQDN (rules/kql/verdicts/agentsinfo-owners
// does the same).
func HostKey(device string) string {
	device = strings.ToLower(strings.TrimSpace(device))
	if i := strings.IndexByte(device, '.'); i > 0 {
		device = device[:i]
	}
	return device
}

// AccountKey is the key by which account names are compared: the name
// without domain and without user principal name suffix, in lower case.
func AccountKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.IndexByte(name, '@'); i > 0 {
		name = name[:i]
	}
	return name
}
