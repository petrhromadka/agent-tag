// Package synth writes synthetic fleet directories: reports in the form
// 'agent-tag snapshot' writes, for tests, the performance check and the
// screenshots of the fleet dashboard. The data is made up and deterministic
// for a seed.
package synth

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Spec is one agent process on a host.
type Spec struct {
	Name   string // the agent's name
	Class  fleet.Class
	Owner  string
	TagID  string
	Reason string
	PID    int
	Start  time.Time
}

// Snap is one snapshot of one host.
type Snap struct {
	Host     string
	DeviceID string
	At       time.Time
	Agents   []Spec
	// NoMeta leaves out the snapshot member, as a report written by
	// 'reconcile' or 'scan --json' has none; the time then comes from the file
	// name.
	NoMeta bool
	// RowDeviceID puts the device id on the rows even when NoMeta is set, as an
	// EDR export with host ids has.
	RowDeviceID bool
}

// FileName is the name 'agent-tag snapshot' gives a snapshot.
func FileName(host string, at time.Time) string { return fleet.SnapshotFileName(host, at) }

// Report builds the reconcile report of a snapshot.
func Report(s Snap) *reconcile.Report {
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Inputs: []reconcile.Input{{Format: "scan", File: "process table of " + s.Host, Events: 40 + len(s.Agents)*3}}}
	if !s.NoMeta {
		rep.Snapshot = &reconcile.SnapshotInfo{Time: s.At.UTC().Format(time.RFC3339), Host: s.Host, DeviceID: s.DeviceID, DeviceIDSource: "machine", Version: "test"}
	}
	rowID := ""
	if !s.NoMeta || s.RowDeviceID {
		rowID = s.DeviceID
	}
	for _, a := range s.Agents {
		start := a.Start
		if start.IsZero() {
			start = s.At.Add(-6 * time.Hour)
		}
		row := reconcile.Row{
			Device: s.Host, DeviceID: rowID, PID: a.PID, Start: start.UTC().Format(time.RFC3339Nano), Role: reconcile.RoleAgent,
			Name: a.Name, CatalogAgent: a.Name, Sources: []string{"scan"},
			Account: &telemetry.Account{ID: "1000", Name: "dev"},
		}
		switch a.Class {
		case fleet.Invalid:
			row.Verdict, row.Reason, row.TagID, row.Owner, row.Detail = reconcile.ClaimInvalid, a.Reason, a.TagID, a.Owner, "the claim does not hold"
			row.Launch = "run"
		case fleet.Untagged:
			row.Verdict = reconcile.Untagged
		case fleet.Other:
			row.Verdict, row.TagID, row.Owner, row.Agent, row.Launch = reconcile.OtherOwner, a.TagID, a.Owner, a.Name, "run"
		default:
			row.Verdict, row.TagID, row.Owner, row.Agent, row.Launch = reconcile.Verified, a.TagID, a.Owner, a.Name, "run"
			row.Mine = a.Class == fleet.Mine
		}
		rep.Processes = append(rep.Processes, row)
		// A process the agent started, as a real snapshot has.
		rep.Processes = append(rep.Processes, reconcile.Row{
			Device: s.Host, DeviceID: rowID, PID: a.PID + 1, Start: start.Add(time.Second).UTC().Format(time.RFC3339Nano), Role: reconcile.RoleDescendant,
			Verdict: row.Verdict, Name: "node", Sources: []string{"scan"},
			AgentProcess: &reconcile.ProcRef{PID: a.PID, Start: start.UTC().Format(time.RFC3339Nano), Name: a.Name},
		})
		c := &rep.Counts
		c.Agents++
		switch a.Class {
		case fleet.Invalid:
			c.ClaimInvalid++
		case fleet.Untagged:
			c.Untagged++
		case fleet.Other:
			c.OtherOwner++
		case fleet.Mine:
			c.Verified++
			c.Mine++
		default:
			c.Verified++
		}
	}
	rep.Counts.Events, rep.Counts.Processes, rep.Counts.Devices = rep.Inputs[0].Events, len(rep.Processes), 1
	return rep
}

// WriteSnapshot writes the snapshot into dir/<host>/ and returns the path.
func WriteSnapshot(dir string, s Snap) (string, error) {
	sub := filepath.Join(dir, fleet.HostDir(s.Host))
	if err := os.MkdirAll(sub, 0o755); err != nil { //nolint:gosec // synthetic test data in a directory the caller made
		return "", err
	}
	path := filepath.Join(sub, FileName(s.Host, s.At))
	return path, writeJSON(path, Report(s), s.At)
}

func writeJSON(path string, v any, at time.Time) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // synthetic test data
		return err
	}
	return os.Chtimes(path, at, at)
}

// Config describes a generated fleet.
type Config struct {
	Hosts int
	Days  int
	// End is the end of the last day (UTC, default now).
	End  time.Time
	Seed uint64
	// Gateway also writes a gateway log with requests over the days.
	Gateway bool
	// Hourly makes the snapshots arrive every 6 hours, not every day.
	Hourly bool
}

// products are the agents the generator runs, with how often a host runs
// each.
var products = []struct {
	name string
	pct  int
}{
	{"claude-code", 70}, {"cursor", 45}, {"codex-cli", 30}, {"gemini-cli", 20}, {"copilot-cli", 25}, {"aider", 10}, {"goose", 6}, {"opencode", 8},
}

var owners = []string{"acme", "partner-co", "contractor-llc", "vendor-labs"}

var failReasons = []string{"binding-mismatch:exe", "expired", "unknown-tag", "binding-mismatch:user", "revoked"}

type host struct {
	name, id string
	renameAt int // day index at which it gets a new name, -1 for never
	newName  string
	firstDay int // first day it reports
	lastDay  int // last day it reports (-1: to the end)
	agents   []Spec
	nextPID  int
	// today is the start of the day being generated: new processes start
	// shortly before it.
	today time.Time
}

// Generate writes a fleet: Hosts hosts reporting for Days days, one
// snapshot per host and day (four per day with Hourly), in a directory of
// their own each. Some hosts are renamed on the way, some stop reporting,
// agents appear and tags fail over time.
func Generate(dir string, c Config) error {
	if c.End.IsZero() {
		c.End = time.Now().UTC()
	}
	rng := rand.New(rand.NewPCG(c.Seed, c.Seed^0x9e3779b97f4a7c15)) //nolint:gosec // a seeded generator: the same seed must give the same synthetic fleet
	day0 := c.End.UTC().Truncate(24*time.Hour).AddDate(0, 0, -(c.Days - 1))
	hosts := make([]*host, c.Hosts)
	for i := range hosts {
		h := &host{
			name: fmt.Sprintf("host-%04d.corp.example", i+1), id: fmt.Sprintf("ht1:%032x", uint64(i+1)*0x9e3779b97f4a7c15+c.Seed),
			renameAt: -1, lastDay: -1, nextPID: 2000 + rng.IntN(20000), today: day0,
		}
		if rng.IntN(100) < 4 {
			h.renameAt = 1 + rng.IntN(max(c.Days-1, 1))
			h.newName = fmt.Sprintf("ws-%04d.corp.example", i+1)
		}
		switch r := rng.IntN(100); {
		case r < 3: // stops reporting
			h.lastDay = c.Days/2 + rng.IntN(max(c.Days/2-1, 1))
		case r < 8: // joins later
			h.firstDay = 1 + rng.IntN(max(c.Days-1, 1))
		}
		for _, p := range products {
			if rng.IntN(100) < p.pct {
				h.agents = append(h.agents, spec(rng, h, p.name, mostlyMine(rng)))
			}
		}
		hosts[i] = h
	}

	perDay := 1
	if c.Hourly {
		perDay = 4
	}
	var gw *os.File
	if c.Gateway {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // synthetic test data in a directory the caller made
			return err
		}
		f, err := os.Create(filepath.Join(dir, "gateway.jsonl"))
		if err != nil {
			return err
		}
		defer f.Close()
		gw = f
	}
	for d := range c.Days {
		for _, h := range hosts {
			h.today = day0.AddDate(0, 0, d)
			h.evolve(rng)
			if d < h.firstDay || (h.lastDay >= 0 && d > h.lastDay) {
				continue
			}
			name := h.name
			if h.renameAt >= 0 && d >= h.renameAt {
				name = h.newName
			}
			for k := range perDay {
				at := day0.AddDate(0, 0, d).Add(time.Duration(2+rng.IntN(6)+k*6)*time.Hour + time.Duration(rng.IntN(3600))*time.Second)
				if at.After(c.End) {
					continue
				}
				if _, err := WriteSnapshot(dir, Snap{Host: name, DeviceID: h.id, At: at, Agents: h.agents}); err != nil {
					return err
				}
			}
			if gw != nil {
				enc := json.NewEncoder(gw)
				for range 3 + rng.IntN(4) {
					dec := gateway.DecisionForwarded
					if rng.IntN(25) == 0 {
						dec = gateway.DecisionRejected
					}
					at := day0.AddDate(0, 0, d).Add(time.Duration(8+rng.IntN(10))*time.Hour + time.Duration(rng.IntN(3600))*time.Second)
					if err := enc.Encode(gateway.LogRecord{V: gateway.LogVersion, Time: at, Decision: dec, Status: 200, Host: name, Owner: owners[0], RequestBytes: 900, ResponseBytes: 4000}); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func mostlyMine(rng *rand.Rand) fleet.Class {
	switch r := rng.IntN(100); {
	case r < 76:
		return fleet.Mine
	case r < 84:
		return fleet.Verified
	case r < 93:
		return fleet.Other
	case r < 98:
		return fleet.Untagged
	}
	return fleet.Invalid
}

func spec(rng *rand.Rand, h *host, name string, class fleet.Class) Spec {
	h.nextPID += 3 + rng.IntN(40)
	s := Spec{Name: name, Class: class, PID: h.nextPID, Start: h.today.Add(-time.Duration(1+rng.IntN(70)) * time.Hour).Add(time.Duration(rng.IntN(3600)) * time.Second)}
	switch class {
	case fleet.Mine, fleet.Verified:
		s.Owner, s.TagID = owners[0], tagID(rng)
	case fleet.Other:
		s.Owner, s.TagID = owners[1+rng.IntN(len(owners)-1)], tagID(rng)
	case fleet.Invalid:
		s.Owner, s.TagID, s.Reason = owners[0], tagID(rng), failReasons[rng.IntN(len(failReasons))]
	}
	return s
}

func tagID(rng *rand.Rand) string { return fmt.Sprintf("agt2_%016x%08x", rng.Uint64(), rng.Uint32()) }

// evolve changes a host a little for the next day: a process restarts, an
// untagged agent appears or gets tagged, a tag starts to fail or is renewed.
func (h *host) evolve(rng *rand.Rand) {
	for i := range h.agents {
		a := &h.agents[i]
		switch r := rng.IntN(1000); {
		case r < 40: // the agent restarts: a new process
			h.nextPID += 5 + rng.IntN(60)
			a.PID, a.Start = h.nextPID, h.today.Add(time.Duration(rng.IntN(120))*time.Minute)
		case r < 70 && a.Class == fleet.Untagged: // someone tags it
			*a = spec(rng, h, a.Name, fleet.Mine)
		case r < 42 && (a.Class == fleet.Mine || a.Class == fleet.Verified): // its tag fails
			*a = spec(rng, h, a.Name, fleet.Invalid)
		case r < 90 && a.Class == fleet.Invalid: // fixed
			*a = spec(rng, h, a.Name, fleet.Mine)
		}
	}
	if rng.IntN(1000) < 5 { // a new agent nobody tagged
		h.agents = append(h.agents, spec(rng, h, products[rng.IntN(len(products))].name, fleet.Untagged))
	}
	if len(h.agents) > 9 {
		h.agents = h.agents[1:]
	}
}
