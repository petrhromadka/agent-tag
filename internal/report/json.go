package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// SchemaVersion is the "v" member of the JSON form of the report. It changes
// only when a member is removed or changes meaning.
const SchemaVersion = 1

type jsonTally struct {
	Agents       int `json:"agents"`
	ClaimInvalid int `json:"claim_invalid"`
	Untagged     int `json:"untagged"`
	OtherOwner   int `json:"other_owner"`
	Verified     int `json:"verified"`
}

func tallyJSON(t Tally) jsonTally {
	return jsonTally{t.Total, t.Invalid, t.Untagged, t.Other, t.Verified}
}

type jsonAgent struct {
	Group   string `json:"group"`
	Device  string `json:"device"`
	PID     int    `json:"pid"`
	Start   string `json:"start"`
	Process string `json:"process,omitempty"`
	Agent   string `json:"agent"`
	Owner   string `json:"owner"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Launch  string `json:"launch,omitempty"`
	Mine    bool   `json:"mine"`
	// ClaimsMyKey marks a claim that names one of the reader's keys.
	ClaimsMyKey bool `json:"claims_my_key,omitempty"`
	// Findings are what the reconciler found about the process besides its verdict: a permission
	// bypass flag, a package lifecycle script as an ancestor.
	Findings []jsonAgentFinding `json:"findings,omitempty"`
	// Frameworks are the MITRE ATLAS and OWASP ids of the verdict reason, a lapse and the findings.
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

type jsonAgentFinding struct {
	Finding string   `json:"finding"`
	Mode    string   `json:"mode,omitempty"`
	Flags   []string `json:"flags,omitempty"`
	Allowed bool     `json:"allowed,omitempty"`
	Detail  string   `json:"detail"`

	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

func agentFindings(row *reconcile.Row) []jsonAgentFinding {
	var out []jsonAgentFinding
	for _, f := range row.Findings {
		out = append(out, jsonAgentFinding{Finding: f.Finding, Mode: f.Mode, Flags: f.Flags, Allowed: f.Allowed, Detail: strip(oneLine(f.Detail)), Frameworks: f.Frameworks})
	}
	return out
}

type jsonEntity struct {
	Name string `json:"name"`
	jsonTally
	Requests *int     `json:"requests,omitempty"`
	Rejected *int     `json:"rejected,omitempty"`
	Others   []string `json:"others"`
}

type jsonBucket struct {
	Start    string `json:"start"`
	Launches int    `json:"launches"`
	jsonTally
}

type jsonAction struct {
	Severity int    `json:"severity"`
	Count    int    `json:"count"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Command  string `json:"command,omitempty"`
}

type jsonTraffic struct {
	Requests  int            `json:"requests"`
	Forwarded int            `json:"forwarded"`
	Rejected  int            `json:"rejected"`
	Untagged  int            `json:"untagged"`
	Bytes     int64          `json:"bytes"`
	Verdicts  map[string]int `json:"verdicts"`
	Owners    []OwnerTraffic `json:"owners"`
	Findings  []jsonFinding  `json:"findings"`
	FromLog   bool           `json:"from_log"`
}

// jsonConfig is the agent configuration of one input.
type jsonConfig struct {
	Name string `json:"name"`
	inventory.Summary
}

type jsonFinding struct {
	Finding    string          `json:"finding"`
	LaunchID   string          `json:"launch_id"`
	Detail     string          `json:"detail"`
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// jsonFramework is one framework id of the report with the agents and
// findings that carry it.
type jsonFramework struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Framework string `json:"framework"`
	// List is the member of the "frameworks" objects the id is listed in.
	List     string `json:"list"`
	Agents   int    `json:"agents"`
	Findings int    `json:"findings"`
}

type jsonToolLaunch struct {
	LaunchID   string                `json:"launch_id"`
	Device     string                `json:"device"`
	Agent      string                `json:"agent,omitempty"`
	Owner      string                `json:"owner,omitempty"`
	Verdict    string                `json:"verdict,omitempty"`
	TagID      string                `json:"tag_id,omitempty"`
	Sources    []string              `json:"sources"`
	Calls      int                   `json:"calls"`
	Failed     int                   `json:"failed"`
	Tools      []reconcile.ToolCount `json:"tools"`
	MCPServers []string              `json:"mcp_servers"`
	First      string                `json:"first"`
	Last       string                `json:"last"`
}

type jsonToolCalls struct {
	Calls        int                   `json:"calls"`
	Failed       int                   `json:"failed"`
	Unattributed int                   `json:"unattributed"`
	Tools        []reconcile.ToolCount `json:"tools"`
	Classes      map[string]int        `json:"classes"`
	MCPServers   []string              `json:"mcp_servers"`
	Launches     []jsonToolLaunch      `json:"launches"`
	Findings     []jsonFinding         `json:"findings"`
}

// WriteJSON writes the report as JSON: the same numbers, agents and actions
// as the HTML and Markdown, for scripts and dashboards. Agents are listed
// worst first, owners and hosts in the order of the tables.
func (r *Report) WriteJSON(w io.Writer) error {
	doc := struct {
		V         int          `json:"v"`
		Title     string       `json:"title"`
		Generated string       `json:"generated"`
		Totals    jsonTally    `json:"totals"`
		Mine      int          `json:"mine"`
		Hosts     int          `json:"hosts"`
		Agents    []jsonAgent  `json:"agents"`
		Owners    []jsonEntity `json:"owners"`
		HostRows  []jsonEntity `json:"by_host"`
		Timeline  struct {
			BucketSeconds int          `json:"bucket_seconds"`
			Buckets       []jsonBucket `json:"buckets"`
		} `json:"timeline"`
		Traffic   *jsonTraffic   `json:"traffic,omitempty"`
		ToolCalls *jsonToolCalls `json:"tool_calls,omitempty"`
		Timelines []jsonTimeline `json:"timelines,omitempty"`
		// Cloud is the verdicts of the cloud agents (docs/cloud-agents.md).
		Cloud *reconcile.Cloud `json:"cloud,omitempty"`
		// Egress is the join of network telemetry with the verdicts and the AI
		// endpoint catalog (docs/reconcile.md).
		Egress *reconcile.Egress `json:"egress,omitempty"`
		// Files is the join of file telemetry with the verdicts and the sensitive path list.
		Files *reconcile.Files `json:"files,omitempty"`
		// Changes is what changed since the earlier report of --compare.
		Configs  []jsonConfig `json:"configuration"`
		BOMs     []jsonBOM    `json:"bom"`
		Changes  *fleet.Diff  `json:"changes,omitempty"`
		Compared []string     `json:"compared,omitempty"`
		Actions  []jsonAction `json:"actions"`
		// Frameworks lists the MITRE ATLAS and OWASP ids of the report with the agents and findings that carry them.
		Frameworks []jsonFramework `json:"frameworks"`
		Problems   []string        `json:"problems"`
		Sources    []Source        `json:"sources"`
	}{V: SchemaVersion, Title: r.Title, Generated: r.Generated.Format(time.RFC3339), Totals: tallyJSON(r.Totals), Mine: r.Mine, Hosts: r.Devices}
	doc.Agents = []jsonAgent{}
	for _, a := range r.Agents {
		row := &a.Row
		doc.Agents = append(doc.Agents, jsonAgent{
			Group: a.Group.Name(), Device: row.Device, PID: row.PID, Start: row.Start, Process: strip(row.Name),
			Agent: strip(AgentLabel(row)), Owner: strip(OwnerLabel(row)), Verdict: row.Verdict, Reason: row.Reason,
			Detail: oneLine(row.Detail), TagID: row.TagID, Launch: row.Launch, Mine: row.Mine, ClaimsMyKey: row.ClaimsMyKey,
			Findings: agentFindings(row), Frameworks: row.Frameworks,
		})
	}
	entities := func(es []Entity) []jsonEntity {
		out := []jsonEntity{}
		for _, e := range es {
			je := jsonEntity{Name: strip(e.Name), jsonTally: tallyJSON(e.Tally), Others: e.Others}
			if je.Others == nil {
				je.Others = []string{}
			}
			if e.HasLLM {
				req, rej := e.Requests, e.Rejected
				je.Requests, je.Rejected = &req, &rej
			}
			out = append(out, je)
		}
		return out
	}
	doc.Owners, doc.HostRows = entities(r.Owners), entities(r.Hosts)
	doc.Timeline.Buckets = []jsonBucket{}
	if len(r.Timeline.Buckets) > 0 {
		doc.Timeline.BucketSeconds = int(r.Timeline.Bucket / time.Second)
		for _, b := range r.Timeline.Buckets {
			doc.Timeline.Buckets = append(doc.Timeline.Buckets, jsonBucket{Start: b.Start.Format(time.RFC3339), Launches: b.Total, jsonTally: tallyJSON(b.Tally)})
		}
	}
	if t := r.Traffic; t != nil {
		jt := &jsonTraffic{Requests: t.Requests, Forwarded: t.Forwarded, Rejected: t.Rejected, Untagged: t.Untagged,
			Bytes: t.Bytes, Verdicts: t.Verdicts, Owners: t.Owners, FromLog: t.FromLog, Findings: []jsonFinding{}}
		if jt.Owners == nil {
			jt.Owners = []OwnerTraffic{}
		}
		for _, f := range t.Findings {
			jt.Findings = append(jt.Findings, jsonFinding{Finding: f.Finding, LaunchID: f.LaunchID, Detail: oneLine(f.Detail), Frameworks: f.Frameworks})
		}
		doc.Traffic = jt
	}
	doc.Timelines = r.jsonTimelines()
	doc.Cloud = r.Cloud
	doc.Egress = r.Egress
	doc.Files = r.Files
	if t := r.ToolCalls; t != nil {
		jt := &jsonToolCalls{Calls: t.Calls, Failed: t.Failed, Unattributed: t.Unattributed, Tools: t.Tools, Classes: t.Classes,
			MCPServers: t.MCPServers, Launches: []jsonToolLaunch{}, Findings: []jsonFinding{}}
		if jt.Tools == nil {
			jt.Tools = []reconcile.ToolCount{}
		}
		if jt.Classes == nil {
			jt.Classes = map[string]int{}
		}
		if jt.MCPServers == nil {
			jt.MCPServers = []string{}
		}
		for _, l := range t.Launches {
			tools, servers := l.Tools, l.MCPServers
			if tools == nil {
				tools = []reconcile.ToolCount{}
			}
			if servers == nil {
				servers = []string{}
			}
			sources := l.Sources
			if sources == nil {
				sources = []string{}
			}
			jt.Launches = append(jt.Launches, jsonToolLaunch{LaunchID: l.LaunchID, Device: l.Device, Agent: strip(l.Agent), Owner: strip(l.Owner), Verdict: l.Verdict,
				TagID: l.TagID, Sources: sources, Calls: l.Calls, Failed: l.Failed, Tools: tools, MCPServers: servers, First: l.First, Last: l.Last})
		}
		for _, f := range t.Findings {
			jt.Findings = append(jt.Findings, jsonFinding{Finding: f.Finding, LaunchID: f.LaunchID, Detail: oneLine(f.Detail), Frameworks: f.Frameworks})
		}
		doc.ToolCalls = jt
	}
	doc.Changes, doc.Compared = r.Diff, r.Compared
	doc.Configs = []jsonConfig{}
	for _, c := range r.Configs {
		sum := c.Summary
		if sum.Findings == nil {
			sum.Findings = []inventory.Finding{}
		}
		doc.Configs = append(doc.Configs, jsonConfig{Name: strip(c.Name), Summary: sum})
	}
	doc.BOMs = []jsonBOM{}
	for _, in := range r.BOMs {
		sum := in.Summary
		if sum.Entries == nil {
			sum.Entries = []bom.Entry{}
		}
		doc.BOMs = append(doc.BOMs, jsonBOM{Name: strip(in.Name), Summary: sum})
	}
	doc.Frameworks = []jsonFramework{}
	for _, u := range r.Frameworks {
		doc.Frameworks = append(doc.Frameworks, jsonFramework{ID: u.ID, Name: u.Name, Framework: u.Framework, List: u.Key, Agents: u.Agents, Findings: u.Findings})
	}
	doc.Actions = []jsonAction{}
	for _, a := range r.Actions {
		doc.Actions = append(doc.Actions, jsonAction{Severity: a.Severity, Count: a.Count, Title: a.Title, Detail: a.Detail, Command: a.Command})
	}
	doc.Problems = r.Problems
	if doc.Problems == nil {
		doc.Problems = []string{}
	}
	doc.Sources = r.Sources
	if doc.Sources == nil {
		doc.Sources = []Source{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
