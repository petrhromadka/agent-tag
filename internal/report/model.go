// Package report turns the outputs of scan, reconcile and the gateway into
// one fleet report: a self-contained HTML page and a Markdown version.
//
// The inputs are reconcile.json files (what 'agent-tag scan --json' and
// 'agent-tag reconcile --format json' write; the LLM member of a reconcile
// run with --gateway-log carries the gateway's per-launch usage) and gateway
// logs (the JSON lines of 'agent-tag gateway --log'). The package reads no
// telemetry and decides no verdicts: it groups and presents the verdicts the
// reconciler already decided.
package report

import (
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Group is a verdict as the report shows it: the four verdicts of the
// reconciler, ordered worst first.
type Group int

const (
	GroupInvalid  Group = iota // claim-invalid
	GroupUntagged              // untagged
	GroupOther                 // other-owner
	GroupVerified              // verified
)

var groupNames = [...]string{"Claim invalid", "Untagged", "Other owner", "Verified"}

// Name is the label of the group.
func (g Group) Name() string { return groupNames[g] }

// Attention reports whether agents of the group need a person to look.
func (g Group) Attention() bool { return g == GroupInvalid || g == GroupUntagged || g == GroupOther }

func groupOf(r *reconcile.Row) Group {
	switch r.Verdict {
	case reconcile.ClaimInvalid:
		return GroupInvalid
	case reconcile.Untagged:
		return GroupUntagged
	case reconcile.OtherOwner:
		return GroupOther
	}
	return GroupVerified
}

// Agent is one agent process of the report.
type Agent struct {
	Row   reconcile.Row
	Group Group
	// Host is the name the agent's host is shown under: the host's newest
	// name when reports of one host (told by its device id) used several.
	Host string
}

// Tally counts agents per group.
type Tally struct {
	Total    int
	Invalid  int
	Untagged int
	Other    int
	Verified int
}

func (t *Tally) add(g Group) {
	t.Total++
	switch g {
	case GroupInvalid:
		t.Invalid++
	case GroupUntagged:
		t.Untagged++
	case GroupOther:
		t.Other++
	case GroupVerified:
		t.Verified++
	}
}

// Attention is the number of agents that need a look.
func (t Tally) Attention() int { return t.Invalid + t.Untagged + t.Other }

// Count returns the count of one group.
func (t Tally) Count(g Group) int {
	switch g {
	case GroupInvalid:
		return t.Invalid
	case GroupUntagged:
		return t.Untagged
	case GroupOther:
		return t.Other
	}
	return t.Verified
}

// Entity is a row of the per-owner and per-host tables.
type Entity struct {
	Name string
	Tally
	// Requests, Rejected and Bytes are the gateway usage of the launches of
	// the entity; HasLLM is false when no gateway data names it.
	Requests int
	Rejected int
	HasLLM   bool
	// Hosts (for an owner) or Owners (for a host) name the other side, sorted.
	Others []string
	// Aliases are the other names a host went by, when reports under several
	// names carry the same device id.
	Aliases []string
}

// Bucket is one bar of the launch timeline.
type Bucket struct {
	Start time.Time
	Tally
}

// Timeline is the launches over time.
type Timeline struct {
	Bucket  time.Duration
	Buckets []Bucket
	// First and Last are the earliest and the latest launch.
	First, Last time.Time
	// Undated counts agents whose start time did not parse.
	Undated int
}

// Source is one input of the report.
type Source struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // "reconcile", "scan" or "gateway-log"
	Agents int    `json:"agents"`
	Events int    `json:"events"`
}

// Traffic is the gateway section: requests by verdict and per owner.
type Traffic struct {
	Requests  int
	Forwarded int
	Rejected  int
	Bytes     int64
	// Verdicts counts requests per gateway verdict, Reasons per reason.
	Verdicts map[string]int
	// Untagged is the requests that carried no launch id.
	Untagged int
	Owners   []OwnerTraffic
	Launches []reconcile.LLMLaunch
	Findings []reconcile.GatewayFinding
	// FromLog is true when the totals come from raw gateway logs.
	FromLog bool
}

// OwnerTraffic is the gateway usage of one owner.
type OwnerTraffic struct {
	Owner    string `json:"owner"`
	Requests int    `json:"requests"`
	Rejected int    `json:"rejected"`
}

// ToolCalls is the section for the tool calls that the agents' own hooks
// recorded ('agent-tag hook'), joined with the launches by the reconciler
// (reconcile --action-log).
type ToolCalls struct {
	Launches []reconcile.ActionLaunch
	// Calls and Failed add up the launches.
	Calls  int
	Failed int
	// Unattributed counts the records that named no launch.
	Unattributed int
	// Tools are the tools called most often over all launches, at most ten.
	Tools   []reconcile.ToolCount
	Classes map[string]int
	// MCPServers are the MCP servers any launch called.
	MCPServers []string
	Findings   []reconcile.ActionFinding
}

// Configuration is the inventory of the agents' MCP servers, skills, hooks
// and rules files of one input: what 'agent-tag scan --inventory' or
// 'agent-tag inventory --json' found there.
type Configuration struct {
	// Name is the input it came from.
	Name string
	inventory.Summary
}

// BOMs is the state of the agent BOMs ('agent-tag bom') of one input: which
// BOMs still match the configuration read on the same machine and which
// drifted from it.
type BOMs struct {
	// Name is the input it came from.
	Name string
	bom.Summary
}

// Action is one line of the "what to do" list.
type Action struct {
	// Severity orders the list: 1 is most urgent.
	Severity int
	Title    string
	Detail   string
	// Command is a command to run, or "".
	Command string
	// Count is the number of agents or findings the action is about.
	Count int
}

// FrameworkUse is one threat framework id as the report lists it: how many
// agents carry it through their verdict reason, their lapse or a finding, and
// how many findings of the traffic and tool-call sections do.
type FrameworkUse struct {
	ID string
	// Name is the id's name, "Masquerading".
	Name string
	// Framework is the list the id belongs to, as framework.Groups names it.
	Framework string
	// Key is the member of the JSON form the id is in.
	Key      string
	Agents   int
	Findings int
}

// Report is everything the renderers show.
type Report struct {
	Title     string
	Generated time.Time
	Sources   []Source
	// Agents are all agents, worst first, then newest first.
	Agents   []Agent
	Totals   Tally
	Owners   []Entity
	Hosts    []Entity
	Timeline Timeline
	// TimelineNarrow is the same launches in fewer, wider bars, for phones.
	TimelineNarrow Timeline
	Traffic        *Traffic
	ToolCalls      *ToolCalls
	// Cloud is the verdicts of the cloud agents (agents that run on a vendor's
	// servers) that the audit log of a GitHub organisation and the commits of a
	// repository show; nil when no input has any.
	Cloud *reconcile.Cloud
	// Egress is the join of network telemetry with the verdicts and the AI
	// endpoint catalog (docs/reconcile.md, "AI egress attribution"); nil when no
	// input has any.
	Egress *reconcile.Egress
	// Files is the join of file telemetry with the verdicts and the sensitive
	// path list: secret access and agent configuration writes
	// (docs/reconcile.md); nil when no input has any.
	Files *reconcile.Files
	// Timelines are the top agents' activity along a time axis, as static SVG in the HTML report.
	Timelines []AgentTimeline
	// Configs are the inventories of the inputs that carry one, in input
	// order.
	Configs []Configuration
	// BOMs are the agent BOM states of the inputs that carry them.
	BOMs    []BOMs
	Actions []Action
	// Frameworks lists the threat framework ids of the report: MITRE ATLAS
	// techniques and mitigations first, then OWASP Agentic, LLM and NHI, each
	// in id order, with how many agents and findings carry them.
	Frameworks []FrameworkUse
	Problems   []string
	Notes      []string
	// GatewayOnly is true when the inputs hold gateway logs and no process
	// verdicts: the report then has no agent sections.
	GatewayOnly bool
	// Mine counts the verified agents whose key is the reader's.
	Mine int
	// LaunchersWithoutAgent counts launchers whose agent process is not in
	// the telemetry.
	LaunchersWithoutAgent int
	Devices               int
	// Diff is what changed since an earlier report, when the report was built
	// with a comparison; Compared names the earlier report's inputs.
	Diff     *fleet.Diff
	Compared []string
}

// Attention returns the agents of the groups that need a look, worst first.
func (r *Report) Attention() []Agent {
	var out []Agent
	for _, a := range r.Agents {
		if a.Group.Attention() {
			out = append(out, a)
		}
	}
	return out
}

// OK returns the agents that hold.
func (r *Report) OK() []Agent {
	var out []Agent
	for _, a := range r.Agents {
		if !a.Group.Attention() {
			out = append(out, a)
		}
	}
	return out
}

// Hostnames returns the distinct hosts of the agents by the name they are
// shown under.
func (r *Report) Hostnames() []string {
	set := map[string]bool{}
	for _, a := range r.Agents {
		set[a.Host] = true
	}
	return sortedKeys(set)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// OwnerLabel is the owner a row is shown under.
func OwnerLabel(r *reconcile.Row) string {
	switch {
	case r.Owner != "":
		return r.Owner
	case r.Verdict == reconcile.Untagged:
		return "(untagged)"
	}
	return "(unknown owner)"
}

// AgentLabel is the name of the agent a row is shown under: the tag's agent
// name, else the catalog's, else the process name.
func AgentLabel(r *reconcile.Row) string {
	switch {
	case r.Agent != "":
		return r.Agent
	case r.CatalogAgent != "":
		return r.CatalogAgent
	case r.Name != "":
		return r.Name
	}
	return "(unnamed)"
}

// ParseTime parses the RFC 3339 start times of a row.
func ParseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// strip removes control characters, so a process name or a command line
// detail cannot break a Markdown table or a terminal.
// It also drops the bidirectional controls, which can reorder the text
// around them.
func strip(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f:
			return ' '
		case r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			return -1
		}
		return r
	}, s)
}
