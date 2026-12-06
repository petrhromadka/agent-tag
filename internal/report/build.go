package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/scan"
)

// Input is one file to read: its name for the sources table and its bytes.
type Input struct {
	Name string
	Data []byte
}

// Options configure Build.
type Options struct {
	Title string
	// Generated is the time shown in the header; zero means now.
	Generated time.Time
	// Problems are input problems found while reading the files.
	Problems []string
	// Compare, when set, adds the section of what changed since an earlier
	// report.
	Compare *Comparison
	// Inventories are the inventories read from 'agent-tag inventory --json'
	// files; the inventories inside reconcile reports are found by Build.
	Inventories []InventoryInput
}

// InventoryInput is one 'agent-tag inventory --json' file.
type InventoryInput struct {
	Name    string
	Summary inventory.Summary
}

// ReadInventory decodes an 'agent-tag inventory --json' document and returns
// its summary.
func ReadInventory(name string, data []byte) (*inventory.Summary, error) {
	var doc struct {
		V       int                `json:"v"`
		Summary *inventory.Summary `json:"summary"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Summary == nil {
		return nil, fmt.Errorf("%s: not an inventory (agent-tag inventory --json)", name)
	}
	if doc.V != inventory.SchemaVersion {
		return nil, fmt.Errorf("%s: not an inventory of this version (v is %d, want %d)", name, doc.V, inventory.SchemaVersion)
	}
	return doc.Summary, nil
}

// Comparison is the earlier report a report is compared with: its reconcile
// reports and their names. OldAt and NewAt are the times of the two sides for
// reports that do not say when they were taken (the files' modification
// times).
type Comparison struct {
	Old          []*reconcile.Report
	OldNames     []string
	OldAt, NewAt time.Time
}

// ReadReconcile decodes a reconcile.json (or 'scan --json', or snapshot)
// document.
func ReadReconcile(name string, data []byte) (*reconcile.Report, error) {
	return fleet.ReadReconcile(name, data)
}

// ReadGatewayLog decodes the JSON lines of a gateway log. Lines that do not
// parse are returned as problems, so one torn line does not lose the log.
func ReadGatewayLog(name string, data []byte) ([]gateway.LogRecord, []string) {
	return fleet.ReadGatewayLog(name, data)
}

// Sniff tells which kind of file data is: "reconcile" for a JSON document
// with a "processes" member, "gateway-log" for JSON lines with a "decision"
// member, "inventory" for the output of 'agent-tag inventory --json', "" for
// anything else.
func Sniff(data []byte) string {
	if kind := fleet.Sniff(data); kind != "" {
		return kind
	}
	var doc struct {
		Artifacts json.RawMessage `json:"artifacts"`
		Summary   json.RawMessage `json:"summary"`
	}
	if json.Unmarshal(bytes.TrimSpace(data), &doc) == nil && doc.Artifacts != nil && doc.Summary != nil {
		return "inventory"
	}
	return ""
}

// Build merges the reconcile reports and gateway logs into a Report. reports
// and logs are matched with names by index.
func Build(opt Options, reports []*reconcile.Report, reportNames []string, logs [][]gateway.LogRecord, logNames []string) *Report {
	r := &Report{Title: opt.Title, Generated: opt.Generated.UTC()}
	for _, p := range opt.Problems {
		r.Problems = append(r.Problems, strip(p))
	}
	if r.Title == "" {
		r.Title = "Fleet report"
	}
	if opt.Generated.IsZero() {
		r.Generated = time.Now().UTC()
	}

	rows := map[string]*reconcile.Row{}
	var llm []reconcile.LLMLaunch
	seenLaunch := map[string]bool{}
	seenFinding := map[string]bool{}
	var findings []reconcile.GatewayFinding
	var untaggedGW []reconcile.GatewayUntagged
	launcherOnly := 0
	var acts []reconcile.ActionLaunch
	var actFindings []reconcile.ActionFinding
	seenAct, seenActFinding := map[string]bool{}, map[string]bool{}
	actUnattributed := 0
	actGiven := false
	for i, rep := range reports {
		src := Source{Name: reportNames[i], Kind: "reconcile"}
		for _, in := range rep.Inputs {
			src.Events += in.Events
			if in.Format == scan.Source {
				src.Kind = "scan"
			}
		}
		for j := range rep.Processes {
			p := rep.Processes[j]
			if p.Role != reconcile.RoleAgent {
				continue
			}
			src.Agents++
			if p.Frameworks == nil {
				p.Frameworks = reconcile.FrameworksOf(&p) // a reconcile.json from before the mapping
			}
			k := fmt.Sprintf("%s\x00%d\x00%s", p.Device, p.PID, p.Start)
			if old, ok := rows[k]; ok && groupOf(old) <= groupOf(&p) {
				continue
			}
			rows[k] = &p
		}
		launcherOnly += rep.Counts.LaunchersWithoutAgent
		for _, p := range rep.Problems {
			r.Problems = append(r.Problems, strip(p))
		}
		if rep.LLM != nil {
			for _, l := range rep.LLM.Launches {
				if !seenLaunch[l.LaunchID] {
					seenLaunch[l.LaunchID] = true
					llm = append(llm, l)
				}
			}
			untaggedGW = append(untaggedGW, rep.LLM.Untagged...)
			for _, f := range rep.LLM.Findings {
				key := f.Finding + "\x00" + f.LaunchID + "\x00" + f.Detail
				if !seenFinding[key] {
					seenFinding[key] = true
					findings = append(findings, f)
				}
			}
		}
		if rep.Actions != nil {
			actGiven = true
			actUnattributed += rep.Actions.Unattributed
			for _, l := range rep.Actions.Launches {
				if !seenAct[l.LaunchID] {
					seenAct[l.LaunchID] = true
					acts = append(acts, l)
				}
			}
			for _, f := range rep.Actions.Findings {
				key := f.Finding + "\x00" + f.LaunchID + "\x00" + f.Detail
				if !seenActFinding[key] {
					seenActFinding[key] = true
					actFindings = append(actFindings, f)
				}
			}
		}
		r.Sources = append(r.Sources, src)
		if rep.Configuration != nil {
			r.Configs = append(r.Configs, Configuration{Name: src.Name, Summary: *rep.Configuration})
		}
		if rep.BOM != nil {
			r.BOMs = append(r.BOMs, BOMs{Name: src.Name, Summary: *rep.BOM})
		}
	}
	for _, in := range opt.Inventories {
		r.Sources = append(r.Sources, Source{Name: in.Name, Kind: "inventory"})
		r.Configs = append(r.Configs, Configuration{Name: in.Name, Summary: in.Summary})
	}
	if actGiven {
		r.ToolCalls = buildToolCalls(acts, actFindings, actUnattributed)
	}
	r.LaunchersWithoutAgent = launcherOnly
	r.GatewayOnly = len(reports) == 0 && len(logs) > 0

	hostNames, aliases := hostLabels(rows)
	for _, p := range rows {
		a := Agent{Row: *p, Group: groupOf(p), Host: hostNames[fleet.HostKey(p.Device, p.DeviceID)]}
		r.Agents = append(r.Agents, a)
		r.Totals.add(a.Group)
		if p.Mine {
			r.Mine++
		}
	}
	sort.Slice(r.Agents, func(i, j int) bool {
		a, b := &r.Agents[i], &r.Agents[j]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		if a.Row.Start != b.Row.Start {
			return a.Row.Start > b.Row.Start
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Row.PID < b.Row.PID
	})
	r.Devices = len(r.Hostnames())

	var gwRecords []gateway.LogRecord
	for i, l := range logs {
		r.Sources = append(r.Sources, Source{Name: logNames[i], Kind: "gateway-log", Events: len(l)})
		gwRecords = append(gwRecords, l...)
	}
	r.Traffic = buildTraffic(llm, untaggedGW, findings, gwRecords)

	r.Owners = entities(r, func(a *Agent) string { return OwnerLabel(&a.Row) }, func(a *Agent) string { return a.Host })
	r.Hosts = entities(r, func(a *Agent) string { return a.Host }, func(a *Agent) string { return OwnerLabel(&a.Row) })
	for i := range r.Hosts {
		r.Hosts[i].Aliases = aliases[r.Hosts[i].Name]
	}
	r.attachTraffic()
	r.buildCloud(reports)
	r.buildEgress(reports)
	r.buildFiles(reports)
	r.buildFrameworks()
	r.buildTimelines()
	r.Timeline = buildTimeline(r.Agents, maxBuckets)
	r.TimelineNarrow = buildTimeline(r.Agents, maxBucketsNarrow)
	r.Actions = actions(r)
	if opt.Compare != nil {
		r.compare(opt.Compare, reports, reportNames)
	}
	return r
}

// hostLabels names each host by the name of its newest process (a host
// renamed between two reports is shown under its new name), and lists the
// other names it went by.
func hostLabels(rows map[string]*reconcile.Row) (names map[string]string, aliases map[string][]string) {
	type seen struct {
		name  string
		start string
		all   map[string]bool
	}
	byKey := map[string]*seen{}
	for _, p := range rows {
		k := fleet.HostKey(p.Device, p.DeviceID)
		s := byKey[k]
		if s == nil {
			s = &seen{all: map[string]bool{}}
			byKey[k] = s
		}
		s.all[p.Device] = true
		if p.Start > s.start || (p.Start == s.start && p.Device > s.name) {
			s.start, s.name = p.Start, p.Device
		}
	}
	names, aliases = map[string]string{}, map[string][]string{}
	for k, s := range byKey {
		names[k] = s.name
		delete(s.all, s.name)
		if len(s.all) > 0 {
			aliases[s.name] = sortedKeys(s.all)
		}
	}
	return names, aliases
}

// entities groups the agents by key. other names the other axis, listed in
// Others.
func entities(r *Report, key, other func(*Agent) string) []Entity {
	byName := map[string]*Entity{}
	others := map[string]map[string]bool{}
	for i := range r.Agents {
		a := &r.Agents[i]
		k := key(a)
		e := byName[k]
		if e == nil {
			e = &Entity{Name: k}
			byName[k] = e
			others[k] = map[string]bool{}
		}
		e.add(a.Group)
		others[k][other(a)] = true
	}
	out := make([]Entity, 0, len(byName))
	for k, e := range byName {
		e.Others = sortedKeys(others[k])
		out = append(out, *e)
	}
	// Invalid claims first, then the rest that needs a look, then by size
	// and name.
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Invalid != b.Invalid {
			return a.Invalid > b.Invalid
		}
		if a.Attention() != b.Attention() {
			return a.Attention() > b.Attention()
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Name < b.Name
	})
	return out
}

// buildToolCalls adds up the action section of the reconciler: the launches
// with the most calls first, the tools called most often overall, the MCP
// servers and the findings.
func buildToolCalls(launches []reconcile.ActionLaunch, findings []reconcile.ActionFinding, unattributed int) *ToolCalls {
	t := &ToolCalls{Launches: launches, Findings: findings, Unattributed: unattributed, Classes: map[string]int{}}
	sort.SliceStable(t.Launches, func(i, j int) bool {
		a, b := t.Launches[i], t.Launches[j]
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		return a.LaunchID < b.LaunchID
	})
	tools := map[string]int{}
	servers := map[string]bool{}
	for _, l := range t.Launches {
		t.Calls += l.Calls
		t.Failed += l.Failed
		for _, tc := range l.Tools {
			tools[tc.Tool] += tc.Count
		}
		for c, n := range l.Classes {
			t.Classes[c] += n
		}
		for _, s := range l.MCPServers {
			servers[s] = true
		}
	}
	for tool, n := range tools {
		t.Tools = append(t.Tools, reconcile.ToolCount{Tool: tool, Count: n})
	}
	sort.Slice(t.Tools, func(i, j int) bool {
		if t.Tools[i].Count != t.Tools[j].Count {
			return t.Tools[i].Count > t.Tools[j].Count
		}
		return t.Tools[i].Tool < t.Tools[j].Tool
	})
	if len(t.Tools) > 10 {
		t.Tools = t.Tools[:10]
	}
	t.MCPServers = sortedKeys(servers)
	return t
}

// buildTraffic builds the gateway section from the reconciler's LLM blocks
// and raw gateway logs. Raw logs give the totals when they are present: the
// reconciler's per-launch counts only cover the launches it could join.
func buildTraffic(llm []reconcile.LLMLaunch, untagged []reconcile.GatewayUntagged, findings []reconcile.GatewayFinding, recs []gateway.LogRecord) *Traffic {
	if len(llm) == 0 && len(untagged) == 0 && len(findings) == 0 && len(recs) == 0 {
		return nil
	}
	t := &Traffic{Verdicts: map[string]int{}, Launches: llm, Findings: findings}
	sort.Slice(t.Launches, func(i, j int) bool {
		a, b := t.Launches[i], t.Launches[j]
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.First != b.First {
			return a.First < b.First
		}
		return a.LaunchID < b.LaunchID
	})
	owners := map[string]*OwnerTraffic{}
	own := func(name string) *OwnerTraffic {
		if name == "" {
			name = "(untagged)"
		}
		o := owners[name]
		if o == nil {
			o = &OwnerTraffic{Owner: name}
			owners[name] = o
		}
		return o
	}
	if len(recs) > 0 {
		t.FromLog = true
		for _, rec := range recs {
			t.Requests++
			t.Bytes += rec.RequestBytes + rec.ResponseBytes
			switch rec.Decision {
			case gateway.DecisionForwarded, gateway.DecisionAllowed:
				t.Forwarded++
			case gateway.DecisionRejected, gateway.DecisionDenied:
				t.Rejected++
			}
			v := rec.Verdict
			if v == "" {
				v = "no verdict"
			}
			t.Verdicts[v]++
			if rec.Verdict == gateway.VerdictUntagged || rec.LaunchID == "" {
				t.Untagged++
			}
			o := own(rec.Owner)
			o.Requests++
			if rec.Decision == gateway.DecisionRejected || rec.Decision == gateway.DecisionDenied {
				o.Rejected++
			}
		}
	} else {
		for _, l := range llm {
			t.Requests += l.Requests
			t.Forwarded += l.Forwarded
			t.Rejected += l.Rejected
			t.Bytes += l.RequestBytes + l.ResponseBytes
			for v, n := range l.Verdicts {
				t.Verdicts[v] += n
			}
			o := own(l.Owner)
			o.Requests += l.Requests
			o.Rejected += l.Rejected
		}
		for _, u := range untagged {
			t.Requests += u.Requests
			t.Untagged += u.Requests
			t.Verdicts[u.Verdict] += u.Requests
			own("").Requests += u.Requests
		}
	}
	for _, o := range owners {
		t.Owners = append(t.Owners, *o)
	}
	sort.Slice(t.Owners, func(i, j int) bool {
		a, b := t.Owners[i], t.Owners[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Owner < b.Owner
	})
	return t
}

// attachTraffic adds the per-launch gateway usage to the owner and host
// rows. Only launches the reconciler joined carry a device, so a report from
// raw logs alone has traffic per owner (in the gateway section) but not per
// host.
func (r *Report) attachTraffic() {
	if r.Traffic == nil {
		return
	}
	owners := map[string]int{}
	for i := range r.Owners {
		owners[r.Owners[i].Name] = i
	}
	hosts := map[string]int{}
	for i := range r.Hosts {
		hosts[r.Hosts[i].Name] = i
	}
	for _, l := range r.Traffic.Launches {
		name := l.Owner
		if name == "" {
			name = "(untagged)"
		}
		if i, ok := owners[name]; ok {
			e := &r.Owners[i]
			e.Requests += l.Requests
			e.Rejected += l.Rejected
			e.HasLLM = true
		}
		if i, ok := hosts[l.Device]; ok {
			e := &r.Hosts[i]
			e.Requests += l.Requests
			e.Rejected += l.Rejected
			e.HasLLM = true
		}
	}
}

// bucketSizes are the widths the timeline chooses from, the narrowest that
// gives at most maxBuckets bars.
var bucketSizes = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour,
	6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour,
}

const (
	maxBuckets       = 36
	maxBucketsNarrow = 16
)

func buildTimeline(agents []Agent, limit int) Timeline {
	var tl Timeline
	type dated struct {
		t time.Time
		g Group
	}
	var ds []dated
	for _, a := range agents {
		t, ok := ParseTime(a.Row.Start)
		if !ok {
			tl.Undated++
			continue
		}
		ds = append(ds, dated{t, a.Group})
	}
	if len(ds) == 0 {
		return tl
	}
	tl.First, tl.Last = ds[0].t, ds[0].t
	for _, d := range ds {
		if d.t.Before(tl.First) {
			tl.First = d.t
		}
		if d.t.After(tl.Last) {
			tl.Last = d.t
		}
	}
	span := tl.Last.Sub(tl.First)
	tl.Bucket = bucketSizes[len(bucketSizes)-1]
	for _, b := range bucketSizes {
		if int(span/b)+1 <= limit {
			tl.Bucket = b
			break
		}
	}
	start := tl.First.Truncate(tl.Bucket)
	n := int(tl.Last.Sub(start)/tl.Bucket) + 1
	tl.Buckets = make([]Bucket, n)
	for i := range tl.Buckets {
		tl.Buckets[i].Start = start.Add(time.Duration(i) * tl.Bucket)
	}
	for _, d := range ds {
		tl.Buckets[int(d.t.Sub(start)/tl.Bucket)].add(d.g)
	}
	return tl
}

// buildFrameworks counts the framework ids of the agents and of the findings
// of the traffic and tool-call sections. A finding of an older reconcile.json
// that has no ids gets them from the mapping.
func (r *Report) buildFrameworks() {
	d := framework.Default()
	agents := map[string]int{}
	findings := map[string]int{}
	for _, a := range r.Agents {
		if a.Row.Frameworks != nil {
			for _, id := range a.Row.Frameworks.IDs() {
				agents[id]++
			}
		}
	}
	count := func(name string, have *framework.Refs) {
		refs := d.Finding(name)
		if have != nil {
			refs = *have
		}
		for _, id := range refs.IDs() {
			findings[id]++
		}
	}
	if t := r.Traffic; t != nil {
		for i := range t.Findings {
			if t.Findings[i].Frameworks == nil {
				f := d.Finding(t.Findings[i].Finding)
				t.Findings[i].Frameworks = &f
			}
			count(t.Findings[i].Finding, t.Findings[i].Frameworks)
		}
	}
	if t := r.ToolCalls; t != nil {
		for i := range t.Findings {
			if t.Findings[i].Frameworks == nil {
				f := d.Finding(t.Findings[i].Finding)
				t.Findings[i].Frameworks = &f
			}
			count(t.Findings[i].Finding, t.Findings[i].Frameworks)
		}
	}
	r.cloudFrameworks(agents, findings)
	r.egressFrameworks(findings)
	r.filesFrameworks(findings)
	var all []string
	seen := map[string]bool{}
	for _, m := range []map[string]int{agents, findings} {
		for id := range m {
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	// Group the ids by framework, in the order of framework.Groups.
	var u framework.Refs
	for _, id := range all {
		switch {
		case strings.HasPrefix(id, "AML.T"):
			u.ATLAS = append(u.ATLAS, id)
		case strings.HasPrefix(id, "AML.M"):
			u.Mitigations = append(u.Mitigations, id)
		case strings.HasPrefix(id, "ASI"):
			u.Agentic = append(u.Agentic, id)
		case strings.HasPrefix(id, "LLM"):
			u.LLM = append(u.LLM, id)
		case strings.HasPrefix(id, "NHI"):
			u.NHI = append(u.NHI, id)
		}
	}
	for _, g := range framework.Groups(framework.Union(u)) {
		for _, id := range g.IDs {
			r.Frameworks = append(r.Frameworks, FrameworkUse{ID: id, Name: d.Name(id), Framework: g.Name, Key: g.Key, Agents: agents[id], Findings: findings[id]})
		}
	}
}
