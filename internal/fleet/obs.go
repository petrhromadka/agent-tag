package fleet

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// liteRow is the part of a reconcile row the fleet view reads. Decoding only
// these members is much cheaper than decoding the whole row, and a fleet
// directory holds thousands of reports.
type liteRow struct {
	Device       string             `json:"device"`
	DeviceID     string             `json:"device_id"`
	PID          int                `json:"pid"`
	Start        string             `json:"start"`
	Role         string             `json:"role"`
	Verdict      string             `json:"verdict"`
	Reason       string             `json:"reason"`
	TagID        string             `json:"tag_id"`
	Owner        string             `json:"owner"`
	Agent        string             `json:"agent"`
	Name         string             `json:"name"`
	CatalogAgent string             `json:"catalog_agent"`
	Mine         bool               `json:"mine"`
	Account      *telemetry.Account `json:"account"`
}

// lite is a reconcile report as the fleet view reads it.
type lite struct {
	V         int                     `json:"v"`
	Snapshot  *reconcile.SnapshotInfo `json:"snapshot"`
	Problems  []string                `json:"problems"`
	Processes []liteRow               `json:"processes"`
	// Cloud is the section of cloud agents, which belong to no host.
	Cloud *reconcile.Cloud `json:"cloud"`
}

// liteOf reduces a full report to what the fleet view reads.
func liteOf(rep *reconcile.Report) *lite {
	l := &lite{V: rep.V, Snapshot: rep.Snapshot, Problems: rep.Problems, Cloud: rep.Cloud, Processes: make([]liteRow, len(rep.Processes))}
	for i := range rep.Processes {
		r := &rep.Processes[i]
		l.Processes[i] = liteRow{Device: r.Device, DeviceID: r.DeviceID, PID: r.PID, Start: r.Start, Role: r.Role, Verdict: r.Verdict,
			Reason: r.Reason, TagID: r.TagID, Owner: r.Owner, Agent: r.Agent, Name: r.Name, CatalogAgent: r.CatalogAgent, Mine: r.Mine, Account: r.Account}
	}
	return l
}

// readLite decodes a reconcile report for the fleet view.
func readLite(name string, data []byte) (*lite, error) {
	var l lite
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("%s: not a reconcile report: %w", name, err)
	}
	if l.V != reconcile.SchemaVersion {
		return nil, fmt.Errorf("%s: not a reconcile report (v is %d, want %d)", name, l.V, reconcile.SchemaVersion)
	}
	return &l, nil
}

// ClassOf is the class a reconcile row is shown in.
func ClassOf(r *reconcile.Row) Class { return classOf(r.Verdict, r.Mine) }

func classOf(verdict string, mine bool) Class {
	switch verdict {
	case reconcile.ClaimInvalid:
		return Invalid
	case reconcile.Untagged:
		return Untagged
	case reconcile.OtherOwner:
		return Other
	}
	if mine {
		return Mine
	}
	return Verified
}

// agentOf summarizes an agent row. Free text is bounded and cleaned of
// control characters.
func agentOf(r *liteRow) Agent {
	c := classOf(r.Verdict, r.Mine)
	a := Agent{
		Key: strconv.Itoa(r.PID) + "\x00" + r.Start, PID: r.PID, Start: r.Start, Class: c, Verdict: c.Key(),
		Reason: clip(r.Reason), TagID: clip(r.TagID), Owner: clip(r.Owner), Process: clip(r.Name),
	}
	switch {
	case r.Agent != "":
		a.Agent = clip(r.Agent)
	case r.CatalogAgent != "":
		a.Agent = clip(r.CatalogAgent)
	case r.Name != "":
		a.Agent = clip(r.Name)
	default:
		a.Agent = "(unnamed)"
	}
	if r.Account != nil {
		a.Account = clip(firstNonEmpty(r.Account.Name, r.Account.UPN, r.Account.ID))
	}
	return a
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// device is one host of one report.
type device struct {
	name, id string
	agents   []Agent
}

// devicesOf groups the agents of a report by host. A report from 'agent-tag
// snapshot' names its host even when no agent runs on it, so that a quiet
// host is still a host that reported.
func devicesOf(rep *lite) []*device {
	byKey := map[string]*device{}
	var order []string
	get := func(name, id string) *device {
		name = clip(name)
		k := HostKey(name, id)
		d := byKey[k]
		if d == nil {
			d = &device{name: name, id: clip(id)}
			byKey[k] = d
			order = append(order, k)
		}
		return d
	}
	if s := rep.Snapshot; s != nil && s.Host != "" {
		get(s.Host, s.DeviceID)
	}
	for i := range rep.Processes {
		r := &rep.Processes[i]
		// A snapshot's rows carry the snapshot host's device id only if the
		// writer set it; rows of other devices in the same file keep theirs.
		d := get(r.Device, r.DeviceID)
		if r.Role == reconcile.RoleAgent {
			d.agents = append(d.agents, agentOf(r))
		}
	}
	out := make([]*device, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	// A name-only device in a snapshot that carries an id is the same host:
	// the snapshot says so.
	if s := rep.Snapshot; s != nil && s.DeviceID != "" {
		var keep []*device
		var main *device
		for _, d := range out {
			if d.id == s.DeviceID {
				main = d
			}
		}
		for _, d := range out {
			if main != nil && d != main && d.id == "" && strings.EqualFold(d.name, clip(s.Host)) {
				main.agents = append(main.agents, d.agents...)
				continue
			}
			keep = append(keep, d)
		}
		out = keep
	}
	return out
}

// newObs makes the observation of one device of a report.
func newObs(d *device, at time.Time, file string, problems int) *Obs {
	o := &Obs{Time: at, Host: d.name, DeviceID: d.id, File: file, Problems: problems}
	sortAgents(d.agents)
	o.agents = d.agents
	for _, a := range d.agents {
		o.Tally.Add(a.Class)
	}
	return o
}

func sortAgents(as []Agent) {
	sort.SliceStable(as, func(i, j int) bool {
		a, b := &as[i], &as[j]
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		if a.Start != b.Start {
			return a.Start > b.Start
		}
		return a.PID < b.PID
	})
}

// Observe turns a reconcile report into one observation per host in it. at is
// the time of the report when it does not say so itself; file names it.
func Observe(full *reconcile.Report, at time.Time, file string) []*Obs {
	return observe(liteOf(full), at, file)
}

func observe(rep *lite, at time.Time, file string) []*Obs {
	if s := rep.Snapshot; s != nil {
		if t, err := time.Parse(time.RFC3339, s.Time); err == nil {
			at = t.UTC()
		}
	}
	var out []*Obs
	for _, d := range devicesOf(rep) {
		out = append(out, newObs(d, at, file, len(rep.Problems)))
	}
	return out
}

var unsafeName = regexp.MustCompile(`[^a-z0-9._-]+`)

// HostDir is the name of the directory a host's snapshots go into: its name
// reduced to letters, digits, dots, dashes and underscores.
func HostDir(host string) string {
	d := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(host), "-"), ".-")
	if d == "" {
		d = "host"
	}
	if len(d) > 100 {
		d = d[:100]
	}
	return d
}

// SnapshotFileName is the name 'agent-tag snapshot' gives a snapshot: the host
// and the UTC time, which sorts as time does and which the fleet view reads
// the time from when a report does not say it.
func SnapshotFileName(host string, at time.Time) string {
	return HostDir(host) + "." + at.UTC().Format("20060102T150405Z") + ".json"
}
