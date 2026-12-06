package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/enforce"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Limits of what one response carries, so a huge log cannot make the
// browser or the server stall.
const (
	defaultLaunches  = 500
	maxLaunches      = 5000
	gatewayRecords   = 1000
	gatewayLaunchMax = 200
	maxReportBytes   = 256 << 20
)

// ScanResult is one verification of the agents running on this machine.
type ScanResult struct {
	Time   time.Time
	Device string
	Report *reconcile.Report
	// PPID maps a process id to its parent's, to show the processes an agent
	// started as a tree. Nil lists them flat.
	PPID  map[int]int
	Notes []string
	// Enforced is the newest enforced launch log record of each agent that
	// still runs, by process id: what 'agent-tag watch --enforce' did about
	// it.
	Enforced map[int]launchlog.Record
}

// Tag is a tag known on this machine with its status here and now. The
// members are those of 'agent-tag list --tags --json'.
type Tag struct {
	ID      string   `json:"id"`
	KID     string   `json:"kid"`
	Owner   string   `json:"owner"`
	Agent   string   `json:"agent"`
	Kind    string   `json:"kind,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Issued  string   `json:"issued"`
	Expires string   `json:"expires"`
	Hosts   []string `json:"hosts,omitempty"`
	// Users, Exe and Launch are the bindings of the tag: the accounts,
	// executables and launch modes it allows.
	Users  []string `json:"users,omitempty"`
	Exe    []string `json:"exe,omitempty"`
	Launch []string `json:"launch,omitempty"`
	// Modes are the permission modes the tag lets the agent run in (empty:
	// interactive only).
	Modes []string `json:"modes,omitempty"`
	// Listen is the listen binding of the tag: "loopback" or "any" (empty:
	// not bound).
	Listen string `json:"listen,omitempty"`
	// Identities, Repos and Requesters are the cloud claims of the tag: the
	// GitHub identities it vouches for, the repositories they may work in and
	// the people who may ask them (docs/cloud-agents.md).
	Identities []string `json:"identities,omitempty"`
	Repos      []string `json:"repos,omitempty"`
	Requesters []string `json:"requesters,omitempty"`
	// Scope is the tool scope the owner signed in the tag: what the agent may
	// do ('agent-tag hook' enforces it, docs/approvals.md).
	Scope *tag.ToolScope `json:"scope,omitempty"`
	// Config is "approved" when the tag makes the launch gate refuse a
	// configuration that no trusted allow-list approves.
	Config string `json:"config,omitempty"`
	// Identity is "required" for a tag that run and attach start only with an
	// identity token that verified against its spiffe_id or entra_agent_id link.
	Identity string            `json:"identity,omitempty"`
	Links    map[string]string `json:"links,omitempty"`
	Status   string            `json:"status"`
	Source   string            `json:"source"`
}

// Revoked is a revoked tag id; the members are those of
// 'agent-tag list --revoked --json'.
type Revoked struct {
	ID        string `json:"id"`
	KID       string `json:"kid"`
	RevokedAt string `json:"revoked_at"`
	Reason    string `json:"reason,omitempty"`
}

// Agent is an agent row of a report with the processes it started.
type Agent struct {
	reconcile.Row
	Children []Child `json:"children,omitempty"`
	// Enforce is set on an agent whose tag no longer holds while it runs
	// (revoked, expired, not yet valid, a binding that does not match) or
	// that 'watch --enforce' has recorded something about.
	Enforce *Enforcement `json:"enforce,omitempty"`
}

// Enforcement is the enforcement state of an agent: why its tag no longer
// holds and, when a watch with --enforce has acted, what it did. Action,
// Outcome and Time are empty while no watch has.
type Enforcement struct {
	// Reason is revoked, expired, not-yet-valid or binding-mismatch:<kind>.
	Reason string `json:"reason"`
	// Action is report or stop, Outcome one of reported, terminated, killed,
	// denied, failed, gone and skipped.
	Action  string `json:"action,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Time    string `json:"time,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// annotateEnforcement sets Enforce on the agents whose tag no longer holds
// or that have an enforced record (recs, by process id). The agents of a
// report file have no live process and no records.
func annotateEnforcement(agents []Agent, recs map[int]launchlog.Record) {
	for i := range agents {
		a := &agents[i]
		f, failing := enforce.Decide(&a.Row, false)
		rec, acted := recs[a.PID]
		switch {
		case acted:
			a.Enforce = &Enforcement{Reason: rec.Reason, Action: rec.Action, Outcome: rec.Outcome, Time: rec.Time, Detail: rec.Detail}
		case failing:
			a.Enforce = &Enforcement{Reason: f.Reason, Detail: f.Detail}
		}
	}
}

// Child is a process an agent started; Depth is its level below the agent.
type Child struct {
	PID   int    `json:"pid"`
	Name  string `json:"name,omitempty"`
	Start string `json:"start,omitempty"`
	Depth int    `json:"depth"`
}

// Group returns the agents of a report, each with the processes below it,
// and the launchers whose launched process the telemetry does not show. ppid
// (optional) orders the processes of an agent as a tree.
func Group(rep *reconcile.Report, ppid map[int]int) (agents []Agent, launchers []reconcile.Row) {
	agents, launchers = []Agent{}, []reconcile.Row{}
	index := map[procID]int{}
	for i := range rep.Processes {
		r := rep.Processes[i]
		switch {
		case r.Role == reconcile.RoleAgent:
			index[procKey(r.Device, r.PID, r.Start)] = len(agents)
			agents = append(agents, Agent{Row: r})
		case r.Role == reconcile.RoleLauncher && r.AgentProcess == nil:
			launchers = append(launchers, r)
		}
	}
	below := make([]map[int][]Child, len(agents))
	for i := range rep.Processes {
		d := rep.Processes[i]
		if d.Role != reconcile.RoleDescendant || d.AgentProcess == nil {
			continue
		}
		at, ok := index[procKey(d.Device, d.AgentProcess.PID, d.AgentProcess.Start)]
		if !ok {
			continue
		}
		if below[at] == nil {
			below[at] = map[int][]Child{}
		}
		parent := ppid[d.PID]
		below[at][parent] = append(below[at][parent], Child{PID: d.PID, Name: d.Name, Start: d.Start})
	}
	for i := range agents {
		if below[i] == nil {
			continue
		}
		byParent := below[i]
		var walk func(pid, depth int)
		walk = func(pid, depth int) {
			kids := byParent[pid]
			sort.Slice(kids, func(a, b int) bool { return kids[a].PID < kids[b].PID })
			delete(byParent, pid)
			for _, k := range kids {
				k.Depth = depth
				agents[i].Children = append(agents[i].Children, k)
				if depth < 32 {
					walk(k.PID, depth+1)
				}
			}
		}
		walk(agents[i].PID, 0)
		// Processes whose parent the snapshot does not know are listed flat.
		var rest []Child
		for _, ks := range byParent {
			rest = append(rest, ks...)
		}
		sort.Slice(rest, func(a, b int) bool { return rest[a].PID < rest[b].PID })
		agents[i].Children = append(agents[i].Children, rest...)
	}
	return agents, launchers
}

// procID identifies a process: its id is reused, so with its start time.
type procID struct {
	device string
	pid    int
	start  string
}

func procKey(device string, pid int, start string) procID { return procID{device, pid, start} }

// LaunchesPayload is the tail of the launch log, newest record first.
type LaunchesPayload struct {
	Path string `json:"path"`
	// Total counts the records read; Skipped the lines that were not
	// records.
	Total   int                `json:"total"`
	Skipped int                `json:"skipped"`
	Records []launchlog.Record `json:"records"`
}

// readLaunches reads the rotated launch log and the current one, and
// returns the newest limit records, newest first. A missing log is an empty
// one.
func readLaunches(path string, limit int) (*LaunchesPayload, error) {
	out := &LaunchesPayload{Path: path, Records: []launchlog.Record{}}
	// A ring of the newest limit records: the log can be far longer than
	// what is shown, and only the count of the rest is needed.
	ring := make([]launchlog.Record, 0, min(limit, 1024))
	next := 0
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		err = telemetry.EachLine(f, func(_ int, line []byte) error {
			if chain.IsCheckpoint(line) {
				return nil // a checkpoint describes the log, not a launch
			}
			var rec launchlog.Record
			if json.Unmarshal(line, &rec) != nil || rec.V != launchlog.Version || rec.Event == "" {
				out.Skipped++
				return nil //nolint:nilerr // a line that is not a launch record is counted as skipped, never fatal
			}
			out.Total++
			if len(ring) < limit {
				ring = append(ring, rec)
			} else {
				ring[next] = rec
				next = (next + 1) % limit
			}
			return nil
		})
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	// ring[next:] then ring[:next] is oldest first; the payload is newest first.
	for i := len(ring) - 1; i >= 0; i-- {
		out.Records = append(out.Records, ring[(next+i)%len(ring)])
	}
	return out, nil
}

// ReportPayload is a reconcile report loaded from a file, with the agents
// grouped for display.
type ReportPayload struct {
	File      string            `json:"file"`
	Modified  string            `json:"modified"`
	Counts    reconcile.Counts  `json:"counts"`
	Inputs    []reconcile.Input `json:"inputs"`
	Agents    []Agent           `json:"agents"`
	Launchers []reconcile.Row   `json:"launchers"`
	LLM       *reconcile.LLM    `json:"llm,omitempty"`
	// Egress is the AI egress join of the report (network telemetry with the
	// verdicts and the AI endpoint catalog), when it has one.
	Egress   *reconcile.Egress `json:"egress,omitempty"`
	Problems []string          `json:"problems,omitempty"`
}

// loadReport reads a report written by 'agent-tag reconcile --format json'
// (or --out, or 'scan --json').
func loadReport(path string) (*ReportPayload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportBytes {
		return nil, fmt.Errorf("%s is larger than %d MiB", path, maxReportBytes>>20)
	}
	var rep reconcile.Report
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("%s is not a reconcile report: %w", path, err)
	}
	if rep.V != reconcile.SchemaVersion {
		return nil, fmt.Errorf("%s is a report of schema version %d, this agent-tag reads version %d", path, rep.V, reconcile.SchemaVersion)
	}
	agents, launchers := Group(&rep, nil)
	if rep.Inputs == nil {
		rep.Inputs = []reconcile.Input{}
	}
	return &ReportPayload{
		File: path, Modified: fi.ModTime().UTC().Format(time.RFC3339),
		Counts: rep.Counts, Inputs: rep.Inputs, Agents: agents, Launchers: launchers, LLM: rep.LLM, Egress: rep.Egress, Problems: rep.Problems,
	}, nil
}

// GatewayPayload is a gateway log loaded from a file: what it adds up to,
// and its newest records.
type GatewayPayload struct {
	File     string `json:"file"`
	Modified string `json:"modified"`

	Requests      int            `json:"requests"`
	Skipped       int            `json:"skipped"`
	Decisions     map[string]int `json:"decisions"`
	Verdicts      map[string]int `json:"verdicts"`
	Reasons       map[string]int `json:"reasons"`
	RequestBytes  int64          `json:"request_bytes"`
	ResponseBytes int64          `json:"response_bytes"`
	First         string         `json:"first,omitempty"`
	Last          string         `json:"last,omitempty"`
	// Launches are the launch ids the log names, newest first. Requests
	// that carry none are one entry with an empty launch id.
	Launches []GatewayLaunch `json:"launches"`
	// LaunchCount is how many launch ids the log names: Launches stops at
	// gatewayLaunchMax, this does not.
	LaunchCount int `json:"launch_count"`
	// Records are the newest requests, newest first.
	Records []gateway.LogRecord `json:"records"`
	// Summary is what the whole log says about refusals by reason and rule
	// and about quota use by tag.
	Summary gateway.Summary `json:"summary"`
	// Ahead is set when the log has requests dated after the moment it was
	// read: the clock that wrote them ran ahead of this machine's, or the log
	// was edited. It is read once per change of the file, so the page checks
	// the newest time (Last) against its own clock before it shows the mark.
	Ahead *ClockAhead `json:"ahead,omitempty"`
}

// GatewayTotals is what the whole log adds up to, without a single request
// or launch: the Overview and the counts in the navigation read this (served
// as /api/gateway?summary=1) instead of the newest thousand requests, which
// only the Gateway page shows.
type GatewayTotals struct {
	File          string         `json:"file"`
	Modified      string         `json:"modified"`
	Requests      int            `json:"requests"`
	Skipped       int            `json:"skipped"`
	Decisions     map[string]int `json:"decisions"`
	Verdicts      map[string]int `json:"verdicts"`
	Reasons       map[string]int `json:"reasons"`
	RequestBytes  int64          `json:"request_bytes"`
	ResponseBytes int64          `json:"response_bytes"`
	First         string         `json:"first,omitempty"`
	Last          string         `json:"last,omitempty"`
	LaunchCount   int            `json:"launch_count"`
	Ahead         *ClockAhead    `json:"ahead,omitempty"`
}

// Totals is the payload without its requests, launches and per-rule tables.
func (p *GatewayPayload) Totals() *GatewayTotals {
	return &GatewayTotals{
		File: p.File, Modified: p.Modified, Requests: p.Requests, Skipped: p.Skipped,
		Decisions: p.Decisions, Verdicts: p.Verdicts, Reasons: p.Reasons,
		RequestBytes: p.RequestBytes, ResponseBytes: p.ResponseBytes,
		First: p.First, Last: p.Last, LaunchCount: p.LaunchCount, Ahead: p.Ahead,
	}
}

// ClockTolerance is how far ahead of the clock a time may be before the
// dashboard calls it ahead: some skew between two machines is normal. The page
// has the same number (core.js, SKEW_MS).
const ClockTolerance = 5 * time.Minute

// ClockAhead counts the requests of a log that are dated in the future.
type ClockAhead struct {
	Requests int `json:"requests"`
	// Seconds is how far ahead the newest request was when the log was read.
	Seconds int64 `json:"seconds"`
}

// GatewayLaunch is the traffic of one launch id.
type GatewayLaunch struct {
	LaunchID      string         `json:"launch_id"`
	TagID         string         `json:"tag_id,omitempty"`
	Owner         string         `json:"owner,omitempty"`
	Agent         string         `json:"agent,omitempty"`
	Host          string         `json:"host,omitempty"`
	Requests      int            `json:"requests"`
	Forwarded     int            `json:"forwarded"`
	Rejected      int            `json:"rejected"`
	Errors        int            `json:"errors"`
	Verdicts      map[string]int `json:"verdicts"`
	RequestBytes  int64          `json:"request_bytes"`
	ResponseBytes int64          `json:"response_bytes"`
	First         string         `json:"first"`
	Last          string         `json:"last"`
	first, last   time.Time
	named, hostAt time.Time
}

// loadGateway reads a gateway log (JSON lines of 'agent-tag gateway --log').
func loadGateway(path string) (*GatewayPayload, error) { return loadGatewayAt(path, time.Now()) }

// loadGatewayAt reads a gateway log and compares its times with now.
func loadGatewayAt(path string, now time.Time) (*GatewayPayload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	p := &GatewayPayload{
		File: path, Modified: fi.ModTime().UTC().Format(time.RFC3339),
		Decisions: map[string]int{}, Verdicts: map[string]int{}, Reasons: map[string]int{},
		Launches: []GatewayLaunch{}, Records: []gateway.LogRecord{},
	}
	byLaunch := map[string]*GatewayLaunch{}
	agg := gateway.NewAggregator()
	var first, last time.Time
	var tail []gateway.LogRecord // a ring of the newest gatewayRecords
	next := 0
	err = telemetry.EachLine(f, func(_ int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a request
		}
		var rec gateway.LogRecord
		if json.Unmarshal(line, &rec) != nil || rec.V != gateway.LogVersion || rec.Time.IsZero() || rec.Decision == "" {
			p.Skipped++
			return nil //nolint:nilerr // a line that is not a gateway record is counted as skipped, never fatal
		}
		p.Requests++
		if ahead := rec.Time.Sub(now); ahead > ClockTolerance {
			if p.Ahead == nil {
				p.Ahead = &ClockAhead{}
			}
			p.Ahead.Requests++
			p.Ahead.Seconds = max(p.Ahead.Seconds, int64(ahead/time.Second))
		}
		agg.Add(rec)
		p.Decisions[rec.Decision]++
		verdict := rec.Verdict
		if verdict == "" {
			verdict = "none"
		}
		p.Verdicts[verdict]++
		if rec.Reason != "" {
			p.Reasons[rec.Reason]++
		}
		p.RequestBytes += rec.RequestBytes
		p.ResponseBytes += rec.ResponseBytes
		if first.IsZero() || rec.Time.Before(first) {
			first = rec.Time
		}
		if rec.Time.After(last) {
			last = rec.Time
		}
		g := byLaunch[rec.LaunchID]
		if g == nil {
			g = &GatewayLaunch{LaunchID: rec.LaunchID, Verdicts: map[string]int{}, first: rec.Time}
			byLaunch[rec.LaunchID] = g
		}
		g.Requests++
		switch rec.Decision {
		case "forwarded", "allowed":
			g.Forwarded++
		case "rejected", "denied":
			g.Rejected++
		default:
			g.Errors++
		}
		g.Verdicts[verdict]++
		g.RequestBytes += rec.RequestBytes
		g.ResponseBytes += rec.ResponseBytes
		if rec.Time.Before(g.first) {
			g.first = rec.Time
		}
		if !rec.Time.Before(g.last) {
			g.last = rec.Time
		}
		// The newest request that names them gives the tag, owner, agent and host.
		if rec.TagID != "" && (g.TagID == "" || !rec.Time.Before(g.named)) {
			g.named = rec.Time
			g.TagID, g.Owner, g.Agent = rec.TagID, rec.Owner, rec.Agent
		}
		if rec.Host != "" && !rec.Time.Before(g.hostAt) {
			g.hostAt, g.Host = rec.Time, rec.Host
		}
		if len(tail) < gatewayRecords {
			tail = append(tail, rec)
		} else {
			tail[next] = rec
			next = (next + 1) % gatewayRecords
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.Summary = agg.Summary()
	p.LaunchCount = len(byLaunch)
	if !first.IsZero() {
		p.First, p.Last = first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339)
	}
	// Oldest first from the ring, then newest first.
	ordered := append(append([]gateway.LogRecord{}, tail[next:]...), tail[:next]...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Time.Before(ordered[j].Time) })
	for i := len(ordered) - 1; i >= 0; i-- {
		p.Records = append(p.Records, ordered[i])
	}
	for _, g := range byLaunch {
		g.First, g.Last = g.first.UTC().Format(time.RFC3339), g.last.UTC().Format(time.RFC3339)
		p.Launches = append(p.Launches, *g)
	}
	sort.Slice(p.Launches, func(i, j int) bool {
		if !p.Launches[i].last.Equal(p.Launches[j].last) {
			return p.Launches[i].last.After(p.Launches[j].last)
		}
		return p.Launches[i].LaunchID < p.Launches[j].LaunchID
	})
	if len(p.Launches) > gatewayLaunchMax {
		p.Launches = p.Launches[:gatewayLaunchMax]
	}
	return p, nil
}
