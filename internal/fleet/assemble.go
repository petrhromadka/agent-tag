package fleet

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Model is a fleet directory as of one refresh: the hosts with their
// observations over time. It is immutable once made.
type Model struct {
	// Gen counts the refreshes that changed something; it names the state
	// for caches.
	Gen uint64
	Dir string
	// Hosts are sorted by name.
	Hosts []*Host
	// Files is the number of report files and logs read, Reports and Logs
	// the two kinds; Skipped files held neither, Ignored files were not
	// reports (another extension), and Overflow files lay beyond MaxFiles.
	Files, Reports, Logs, Skipped, Ignored, Overflow int
	// Problems name the files that were not used, and the reports that listed
	// problems of their own.
	Problems []string
	// First and Last are the earliest and the latest observation.
	First, Last time.Time
	// Gateway is the gateway traffic of the logs per day, oldest first.
	Gateway []GatewayDay
	// Cloud is the cloud agents (sessions on a vendor's servers, which belong
	// to no host) that the reports' cloud sections show, joined: nil when no
	// report has any.
	Cloud *reconcile.Cloud

	ix    *Index
	byKey map[string]*Host
}

// Host returns the host with a key, nil when there is none.
func (m *Model) Host(key string) *Host { return m.byKey[key] }

// Agents returns the agents of an observation.
func (m *Model) Agents(o *Obs) ([]Agent, error) {
	if m.ix == nil {
		return o.agents, nil
	}
	return m.ix.Agents(o)
}

// LatestFiles returns the files, relative to the directory, that hold the
// newest report of each host: what a comparison of two directories reads.
func (m *Model) LatestFiles() []string {
	set := map[string]bool{}
	for _, h := range m.Hosts {
		set[h.Last().File] = true
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// NewModel makes a model from observations that already hold their agents
// (reports read in memory). Problems name what was not used.
func NewModel(obs []*Obs, problems []string) *Model {
	m := &Model{Problems: problems, Reports: len(obs)}
	m.Hosts = resolve(obs)
	m.finish(nil)
	return m
}

func (ix *Index) assemble(ignored, overflow int) *Model {
	m := &Model{Gen: ix.gen, Dir: ix.dir, Ignored: ignored, Overflow: overflow, ix: ix}
	rels := make([]string, 0, len(ix.files))
	for rel := range ix.files {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	var obs []*Obs
	var gw []*gwFile
	var clouds []*reconcile.Cloud
	var problems, notes []string
	for _, rel := range rels {
		e := ix.files[rel]
		m.Files++
		switch {
		case e.problem != "":
			m.Skipped++
			problems = append(problems, e.problem)
		case e.kind == KindReconcile:
			m.Reports++
			obs = append(obs, e.obs...)
			if e.cloud != nil {
				clouds = append(clouds, e.cloud)
			}
			if e.note != "" {
				notes = append(notes, e.note)
			}
		case e.kind == KindGatewayLog:
			m.Logs++
			gw = append(gw, e.gw)
		}
	}
	problems = append(problems, notes...)
	if len(problems) > maxProblems {
		more := len(problems) - maxProblems
		problems = append(problems[:maxProblems:maxProblems], fmt.Sprintf("... and %d more", more))
	}
	if overflow > 0 {
		problems = append(problems, fmt.Sprintf("%d more files lie beyond the limit of %d and were not read: keep fewer snapshots in the directory", overflow, MaxFiles))
	}
	m.Problems = problems
	m.Hosts = resolve(obs)
	m.Cloud = reconcile.MergeCloud(clouds...)
	m.finish(gw)
	return m
}

// finish fills what is derived from the hosts and the logs.
func (m *Model) finish(gw []*gwFile) {
	m.byKey = make(map[string]*Host, len(m.Hosts))
	byName := map[string]*Host{}
	ambiguous := map[string]bool{}
	for _, h := range m.Hosts {
		m.byKey[h.Key] = h
		for _, n := range append([]string{h.Name}, h.Aliases...) {
			k := strings.ToLower(n)
			if other, ok := byName[k]; ok && other != h {
				ambiguous[k] = true
				continue
			}
			byName[k] = h
		}
		for _, o := range h.Obs {
			if m.First.IsZero() || o.Time.Before(m.First) {
				m.First = o.Time
			}
			if o.Time.After(m.Last) {
				m.Last = o.Time
			}
		}
	}
	days := map[string]*GatewayDay{}
	for _, g := range gw {
		for k, d := range g.days {
			x := days[k]
			if x == nil {
				x = &GatewayDay{Day: k}
				days[k] = x
			}
			x.Requests += d.Requests
			x.Forwarded += d.Forwarded
			x.Rejected += d.Rejected
			x.Errors += d.Errors
		}
		for name, c := range g.hosts {
			if h := byName[name]; h != nil && !ambiguous[name] {
				h.Requests += c.requests
				h.Rejected += c.rejected
				h.HasGateway = true
			}
		}
	}
	for _, d := range days {
		m.Gateway = append(m.Gateway, *d)
	}
	sort.Slice(m.Gateway, func(i, j int) bool { return m.Gateway[i].Day < m.Gateway[j].Day })
}

// resolve groups observations into hosts. A host is told by its device id
// when its reports have one, else by its name; a report without an id whose
// name is the name or an earlier name of exactly one host with an id is that
// host; a short name that is the first label of exactly one fully qualified
// name is the same host as it.
func resolve(obs []*Obs) []*Host {
	sort.SliceStable(obs, func(i, j int) bool {
		if !obs[i].Time.Equal(obs[j].Time) {
			return obs[i].Time.Before(obs[j].Time)
		}
		return obs[i].File < obs[j].File
	})
	byKey := map[string]*Host{}
	var order []*Host
	host := func(key, id string) *Host {
		h := byKey[key]
		if h == nil {
			h = &Host{Key: key, DeviceID: id}
			byKey[key] = h
			order = append(order, h)
		}
		return h
	}
	// Hosts with an id first, and which of them has used which name.
	named := map[string][]*Host{}
	for _, o := range obs {
		if o.DeviceID == "" {
			continue
		}
		h := host(HostKey(o.Host, o.DeviceID), o.DeviceID)
		h.Obs = append(h.Obs, o)
		k := strings.ToLower(o.Host)
		if !hasHost(named[k], h) {
			named[k] = append(named[k], h)
		}
	}
	for _, o := range obs {
		if o.DeviceID != "" {
			continue
		}
		k := strings.ToLower(o.Host)
		var h *Host
		if c := named[k]; len(c) == 1 {
			h = c[0]
		} else {
			h = host(HostKey(o.Host, ""), "")
		}
		h.Obs = append(h.Obs, o)
	}
	order = unifyShortNames(order, byKey)
	for _, h := range order {
		sort.SliceStable(h.Obs, func(i, j int) bool {
			if !h.Obs[i].Time.Equal(h.Obs[j].Time) {
				return h.Obs[i].Time.Before(h.Obs[j].Time)
			}
			return h.Obs[i].File < h.Obs[j].File
		})
		h.Name = h.Last().Host
		seen := map[string]bool{strings.ToLower(h.Name): true}
		for i := len(h.Obs) - 1; i >= 0; i-- {
			n := h.Obs[i].Host
			if k := strings.ToLower(n); !seen[k] {
				seen[k] = true
				h.Aliases = append(h.Aliases, n)
			}
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := strings.ToLower(order[i].Name), strings.ToLower(order[j].Name)
		if a != b {
			return a < b
		}
		return order[i].Key < order[j].Key
	})
	return order
}

func hasHost(list []*Host, h *Host) bool {
	for _, x := range list {
		if x == h {
			return true
		}
	}
	return false
}

// unifyShortNames merges a host known only by a short name into the one host
// without an id whose fully qualified name starts with it, when there is
// exactly one: the launch log and some EDRs record the short name.
func unifyShortNames(order []*Host, byKey map[string]*Host) []*Host {
	var short, long []*Host
	for _, h := range order {
		if h.DeviceID != "" {
			continue
		}
		if strings.Contains(h.Obs[0].Host, ".") {
			long = append(long, h)
		} else {
			short = append(short, h)
		}
	}
	gone := map[*Host]bool{}
	for _, s := range short {
		prefix := strings.ToLower(s.Obs[0].Host) + "."
		var target *Host
		n := 0
		for _, l := range long {
			if strings.HasPrefix(strings.ToLower(l.Obs[0].Host), prefix) {
				target = l
				n++
			}
		}
		if n != 1 {
			continue
		}
		target.Obs = append(target.Obs, s.Obs...)
		gone[s] = true
		delete(byKey, s.Key)
	}
	if len(gone) == 0 {
		return order
	}
	out := order[:0:0]
	for _, h := range order {
		if !gone[h] {
			out = append(out, h)
		}
	}
	return out
}
