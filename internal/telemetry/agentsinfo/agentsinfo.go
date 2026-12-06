// Package agentsinfo reads exports of Microsoft Defender's AgentsInfo table,
// the inventory of AI agents Defender discovered on onboarded devices
// (Platform "LocalAgents"), as inventory profiles ("agentsinfo" input format
// of 'agent-tag reconcile'). Where internal/telemetry/defender reads what
// processes started, this package reads what Defender believes is installed
// and how it is set: reconcile joins the two (docs/reconcile.md).
//
// Forms read: those of internal/telemetry/hunting (advanced hunting CSV, the
// Graph runHuntingQuery response, the older API response, a JSON array, one
// object per line). Two layouts of a row are understood, and they can be
// mixed:
//
//   - the table as it is: Timestamp, AgentId, AgentName (or Name), Platform,
//     Version, LifecycleStatus, McpServers and RawAgentInfo, whose
//     localAgentMetadata object holds vendor, relatedProcess, trustedProcess,
//     autoApprove, deviceName, aadDeviceId, accountName, accountDomain,
//     accountSid and localMcps. RawAgentInfo may be a JSON object or the text
//     of one (a CSV saves the dynamic column as text);
//   - the flat columns rules/kql/agentsinfo-export.kql projects from it:
//     Vendor, DeviceName, AadDeviceId, AccountName, AccountDomain,
//     AccountSid, RelatedProcess, TrustedProcess, AutoApprove, McpServers and
//     LocalMcps next to the table's own columns. A flat column wins over the
//     same member of RawAgentInfo.
//
// What AgentsInfo records, and what it does not (read 2026-12-06):
//
//   - The name of the agent is in AgentName in the table reference and in
//     Name in the pages about local agents; both are read, AgentName first.
//   - A profile is one agent for one account on one device, not one launch.
//     Every change of a profile writes a new record, so a table holds many
//     records of one AgentId; the newest describes it. This reader emits every
//     record, and reconcile keeps the newest per AgentId.
//   - autoApprove and trustedProcess are strings ("true" and "false"), not
//     booleans; anything else (or nothing) is read as "not recorded".
//   - Local agents have an empty ObservabilityId: there is no id that joins a
//     profile to the activity of its processes. reconcile joins by device,
//     account and agent name instead.
//   - MCP servers are listed twice: McpServers holds remote servers (name,
//     type, endpoint), localAgentMetadata.localMcps the ones the agent starts
//     itself (name, transportType, commandName). Only the names are kept; no
//     endpoint, command or credential setting is read.
//   - Rows of other platforms (Platform is not LocalAgents) are skipped when
//     the export has a Platform column.
//
// Sources followed (read 2026-12-06):
//
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-agentsinfo-table
//   - https://learn.microsoft.com/en-us/defender-xdr/discover-local-ai-agents (the local agents pages)
//   - https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216
//   - practitioners' queries over RawAgentInfo.localAgentMetadata
//     (https://zerototrust.tech/discover-local-ai-agents-microsoft-defender-endpoint/,
//     https://securesein.com/blog/defender-local-ai-agent-protection/,
//     https://en.ittrip.xyz/windows-defender/defender-ai-agent-discovery): the
//     member names above; Microsoft's reference does not list them.
//
// The fixtures in testdata are synthetic, written from the documented
// columns; the reader has not been tested against a live tenant.
package agentsinfo

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/hunting"
)

// Source is the value of InventoryAgent.Source this package sets.
const Source = "agentsinfo"

// Platform is the value of the Platform column of local agents.
const Platform = "LocalAgents"

var format = hunting.Format{
	Name:     "agentsinfo",
	Table:    "an AgentsInfo export",
	Known:    []string{"agentid", "agentname", "lifecyclestatus", "rawagentinfo", "platform", "localmcps"},
	Expected: "AgentId, AgentName, Platform, LifecycleStatus, RawAgentInfo, ...",
}

// Read reads one export and calls emit for every profile in it.
func Read(rd io.Reader, emit func(telemetry.InventoryAgent) error) error {
	return hunting.Read(rd, format, func(n int, r hunting.Row) error {
		a, ok, err := profile(n, r)
		if err != nil || !ok {
			return err
		}
		return emit(a)
	})
}

// profile turns the n-th record into a profile; ok is false for a record
// that is not a local agent.
func profile(n int, r hunting.Row) (a telemetry.InventoryAgent, ok bool, err error) {
	if p := r.Get("Platform"); p != "" && !strings.EqualFold(p, Platform) {
		return a, false, nil
	}
	raw, err := hunting.Object(r.Get("RawAgentInfo"))
	if err != nil {
		return a, false, fmt.Errorf("agentsinfo: record %d: column RawAgentInfo: not a JSON object", n)
	}
	local, _ := lookup(raw, "localAgentMetadata").(map[string]any)
	// meta reads a member of localAgentMetadata, whatever its case, as text.
	meta := func(name string) string { return strings.TrimSpace(hunting.Text(lookup(local, name))) }
	// pick takes the flat column when the record has it, else the member.
	pick := func(col, member string) string {
		if v := r.Get(col); v != "" {
			return v
		}
		return meta(member)
	}

	a.Source = Source
	if v := r.Get("Timestamp"); v != "" && !strings.EqualFold(v, "null") {
		t, err := telemetry.ParseTime(v)
		if err != nil {
			return a, false, fmt.Errorf("agentsinfo: record %d: column Timestamp: %w", n, err)
		}
		a.Time = t
	}
	a.ID = r.Get("AgentId")
	a.Name = r.Get("AgentName")
	if a.Name == "" {
		a.Name = r.Get("Name")
	}
	a.Vendor = pick("Vendor", "vendor")
	a.Version = r.Get("Version")
	a.Lifecycle = r.Get("LifecycleStatus")
	a.Device = pick("DeviceName", "deviceName")
	if a.Device == "" {
		a.Device = r.Get("Device")
	}
	a.DeviceID = pick("AadDeviceId", "aadDeviceId")
	a.Process = pick("RelatedProcess", "relatedProcess")
	if a.Process == "" {
		a.Process = r.Get("Process")
	}
	name := pick("AccountName", "accountName")
	if name == "" {
		name = r.Get("Account")
	}
	a.Account = account(pick("AccountDomain", "accountDomain"), name, pick("AccountSid", "accountSid"))
	a.TrustedProcess = flag(pick("TrustedProcess", "trustedProcess"))
	a.AutoApprove = flag(pick("AutoApprove", "autoApprove"))

	names := map[string]bool{}
	for _, text := range []string{r.Get("McpServers"), r.Get("LocalMcps")} {
		arr, err := hunting.Array(text)
		if err != nil {
			return a, false, fmt.Errorf("agentsinfo: record %d: an MCP server list is not a JSON array", n)
		}
		if err := collect(names, arr); err != nil {
			return a, false, fmt.Errorf("agentsinfo: record %d: %w", n, err)
		}
	}
	if !r.Has("LocalMcps") {
		if err := collect(names, lookup(local, "localMcps")); err != nil {
			return a, false, fmt.Errorf("agentsinfo: record %d: %w", n, err)
		}
	}
	for s := range names {
		a.MCPServers = append(a.MCPServers, s)
	}
	sort.Strings(a.MCPServers)

	if a.Name == "" {
		return a, false, fmt.Errorf("agentsinfo: record %d: no AgentName (or Name) column; this is not an AgentsInfo export, or the query dropped it (see rules/kql/agentsinfo-export.kql)", n)
	}
	if a.Device == "" {
		return a, false, fmt.Errorf("agentsinfo: record %d (%s): no device: RawAgentInfo.localAgentMetadata.deviceName is empty and there is no DeviceName column; the query dropped RawAgentInfo (see rules/kql/agentsinfo-export.kql)", n, a.Name)
	}
	return a, true, nil
}

// collect adds the server names of a list (a JSON array of objects with a
// name member, or of strings) to names.
func collect(names map[string]bool, v any) error {
	if v == nil {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return errors.New("an MCP server list is not a JSON array")
	}
	for _, e := range arr {
		switch x := e.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				names[s] = true
			}
		case map[string]any:
			if s := strings.TrimSpace(hunting.Text(lookup(x, "name"))); s != "" {
				names[s] = true
			}
		}
	}
	return nil
}

// lookup reads a member of a decoded JSON object, whatever its case.
func lookup(m map[string]any, name string) any {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// account builds the account from the three columns. A name that already
// has a domain ("EXAMPLE\builder") or is a user principal name keeps it.
func account(domain, name, sid string) telemetry.Account {
	a := telemetry.Account{ID: sid}
	switch {
	case name == "":
	case strings.ContainsAny(name, `\@`) || domain == "":
		a.Name = name
	default:
		a.Name = domain + `\` + name
	}
	if strings.Contains(name, "@") {
		a.UPN = name
	}
	return a
}

// flag reads a "true" or "false" string; anything else is not recorded.
func flag(s string) *bool {
	var v bool
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true":
		v = true
	case "false":
		v = false
	default:
		return nil
	}
	return &v
}
