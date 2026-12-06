package fleet

import (
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxChanges bounds each list of a diff; the rest is counted in More.
const maxChanges = 1000

// Change is what happened to one kind of agent on one host: Count processes
// that share the host, the agent, the tag and the reason.
type Change struct {
	HostKey string `json:"host_key"`
	Host    string `json:"host"`
	Agent   string `json:"agent"`
	Process string `json:"process,omitempty"`
	Account string `json:"account,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Before says what the process or the tag was in the old state: a class
	// key, or "" when it was not there. OnNewHost marks an agent on a host
	// that the old state did not have.
	Before    string `json:"before,omitempty"`
	OnNewHost bool   `json:"on_new_host,omitempty"`
	// NewOwner is set for a foreign tag whose owner no agent of the old
	// state had.
	NewOwner bool `json:"new_owner,omitempty"`
	Count    int  `json:"count"`
}

// HostChange is a host that appeared, went silent or came back.
type HostChange struct {
	Key      string    `json:"key"`
	Name     string    `json:"name"`
	DeviceID string    `json:"device_id,omitempty"`
	LastSeen time.Time `json:"last_seen"`
	// Attention is how many agents needed a look on the host the last time it
	// reported.
	Attention int `json:"attention"`
	Total     int `json:"total"`
}

// Diff is what changed between two states of the fleet.
type Diff struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Old and New add up the agents of each state, OldHosts and NewHosts count
	// its hosts.
	Old      Tally `json:"old"`
	New      Tally `json:"new"`
	OldHosts int   `json:"old_hosts"`
	NewHosts int   `json:"new_hosts"`

	// NewUntagged are untagged agents that the old state did not have,
	// ResolvedUntagged untagged agents of the old state that are gone or are
	// tagged now.
	NewUntagged      []Change `json:"new_untagged"`
	ResolvedUntagged []Change `json:"resolved_untagged"`
	// RestartedUntagged are untagged agents that ended and started again
	// between the two states: the old state had one on the host with the same
	// product and account, and the new state has one with another process id or
	// start time. They are neither new nor resolved, and Empty ignores them.
	RestartedUntagged []Change `json:"restarted_untagged"`
	// NewForeign are tags of another owner that a host did not show before.
	NewForeign []Change `json:"new_foreign"`
	// NowFailing are tags whose claim fails now and did not on that host
	// before; StoppedFailing the reverse.
	NowFailing     []Change `json:"now_failing"`
	StoppedFailing []Change `json:"stopped_failing"`

	// WentSilent are hosts of the old state that the new one has not heard of
	// within the window; Returned are hosts that were silent and report again;
	// AddedHosts are hosts that reported for the first time.
	WentSilent []HostChange `json:"went_silent"`
	Returned   []HostChange `json:"returned"`
	AddedHosts []HostChange `json:"added_hosts"`

	// More counts the entries cut from each list, by list name.
	More map[string]int `json:"more"`
}

// Empty reports whether nothing changed.
func (d *Diff) Empty() bool {
	return len(d.NewUntagged)+len(d.ResolvedUntagged)+len(d.NewForeign)+len(d.NowFailing)+len(d.StoppedFailing)+
		len(d.WentSilent)+len(d.Returned)+len(d.AddedHosts) == 0
}

// CompareObs compares two sets of observations (the reports of an old and of a
// new snapshot), resolving the hosts of both together so that a host renamed
// in between is the same host.
func CompareObs(old, nw []*Obs) (*Diff, error) {
	for _, o := range old {
		o.side = SideOld
	}
	for _, o := range nw {
		o.side = SideNew
	}
	m := NewModel(append(append([]*Obs{}, old...), nw...), nil)
	return Compare(m.StateOfSide(SideOld), m.StateOfSide(SideNew), m.Agents)
}

// Processes adds up the processes of a list of changes.
func Processes(list []Change) int {
	n := 0
	for _, c := range list {
		n += c.Count
	}
	return n
}

// Compare returns what changed from the old state to the new. agents reads
// the agents of an observation (Model.Agents, or the agents held in memory).
func Compare(old, nw State, read func(*Obs) ([]Agent, error)) (*Diff, error) {
	agents, err := prefetch(read, old, nw)
	if err != nil {
		return nil, err
	}
	d := &Diff{NewUntagged: []Change{}, ResolvedUntagged: []Change{}, RestartedUntagged: []Change{}, NewForeign: []Change{}, NowFailing: []Change{}, StoppedFailing: []Change{},
		WentSilent: []HostChange{}, Returned: []HostChange{}, AddedHosts: []HostChange{}, From: old.At, To: nw.At, Old: old.Tally(), New: nw.Tally(), OldHosts: len(old.Hosts), NewHosts: len(nw.Hosts), More: map[string]int{}}

	keys := map[string]bool{}
	for k := range old.Hosts {
		keys[k] = true
	}
	for k := range nw.Hosts {
		keys[k] = true
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := hostName(old, nw, ordered[i]), hostName(old, nw, ordered[j])
		if a != b {
			return a < b
		}
		return ordered[i] < ordered[j]
	})

	// Owners the old state knew, to tell a new owner from a new tag.
	oldOwners := map[string]bool{}
	oldAgents := map[string][]Agent{}
	for k, h := range old.Hosts {
		as, err := agents(h.Obs)
		if err != nil {
			return nil, err
		}
		oldAgents[k] = as
		for _, a := range as {
			if a.Owner != "" {
				oldOwners[strings.ToLower(a.Owner)] = true
			}
		}
	}

	var lists struct{ newUntagged, resolved, restarted, foreign, failing, stopped changeSet }
	for _, k := range ordered {
		o, hadOld := old.Hosts[k]
		n, hasNew := nw.Hosts[k]
		switch {
		case hadOld && !hasNew:
			d.WentSilent = append(d.WentSilent, hostChange(o))
			continue
		case !hadOld && hasNew:
			if _, ok := old.Quiet[k]; ok {
				d.Returned = append(d.Returned, hostChange(n))
			} else {
				d.AddedHosts = append(d.AddedHosts, hostChange(n))
			}
		}
		newAs, err := agents(n.Obs)
		if err != nil {
			return nil, err
		}
		before := map[string]Agent{}
		beforeTag := map[string]Class{} // class of a tag on this host, best of its processes
		for _, a := range oldAgents[k] {
			before[a.Key] = a
			if a.TagID != "" {
				if c, ok := beforeTag[a.TagID]; !ok || a.Class > c {
					beforeTag[a.TagID] = a.Class
				}
			}
		}
		after := map[string]Agent{}
		afterTag := map[string]bool{}
		for _, a := range newAs {
			after[a.Key] = a
			if a.TagID != "" && a.Class == Invalid {
				afterTag[a.TagID] = true
			}
		}
		fresh := !hadOld
		skipNew, skipOld := pairRestarts(oldAgents[k], newAs, before, after, func(a Agent) {
			lists.restarted.add(change(n.Host, a, false))
		})
		for _, a := range newAs {
			prev, existed := before[a.Key]
			switch a.Class {
			case Untagged:
				if (existed && prev.Class == Untagged) || skipNew[a.Key] {
					continue
				}
				c := change(n.Host, a, fresh)
				if existed {
					c.Before = prev.Class.Key()
				}
				lists.newUntagged.add(c)
			case Other:
				if c, ok := beforeTag[a.TagID]; ok && c == Other && a.TagID != "" {
					continue
				}
				if existed && prev.Class == Other && a.TagID == "" {
					continue
				}
				c := change(n.Host, a, fresh)
				c.NewOwner = a.Owner != "" && !oldOwners[strings.ToLower(a.Owner)]
				if existed {
					c.Before = prev.Class.Key()
				}
				lists.foreign.add(c)
			case Invalid:
				if !tagStartedFailing(a, before, beforeTag) {
					continue
				}
				c := change(n.Host, a, fresh)
				if a.TagID != "" {
					if bc, ok := beforeTag[a.TagID]; ok {
						c.Before = bc.Key()
					}
				} else if existed {
					c.Before = prev.Class.Key()
				}
				lists.failing.add(c)
			}
		}
		for _, a := range oldAgents[k] {
			cur, still := after[a.Key]
			switch a.Class {
			case Untagged:
				if (still && cur.Class == Untagged) || skipOld[a.Key] {
					continue
				}
				c := change(n.Host, a, false)
				if still {
					c.Before = cur.Class.Key() // for a resolved entry: what it is now
				}
				lists.resolved.add(c)
			case Invalid:
				if a.TagID != "" && afterTag[a.TagID] {
					continue
				}
				if still && cur.Class == Invalid {
					continue
				}
				c := change(n.Host, a, false)
				if still {
					c.Before = cur.Class.Key()
				}
				lists.stopped.add(c)
			}
		}
	}
	// Hosts that stopped reporting still count in the old state; nothing more
	// to add. Quiet hosts that came back are in Returned above.
	d.NewUntagged, d.More["new_untagged"] = lists.newUntagged.sorted()
	d.ResolvedUntagged, d.More["resolved_untagged"] = lists.resolved.sorted()
	d.RestartedUntagged, d.More["restarted_untagged"] = lists.restarted.sorted()
	d.NewForeign, d.More["new_foreign"] = lists.foreign.sorted()
	d.NowFailing, d.More["now_failing"] = lists.failing.sorted()
	d.StoppedFailing, d.More["stopped_failing"] = lists.stopped.sorted()
	for _, l := range []*[]Change{&d.NewUntagged, &d.ResolvedUntagged, &d.RestartedUntagged, &d.NewForeign, &d.NowFailing, &d.StoppedFailing} {
		if *l == nil {
			*l = []Change{}
		}
	}
	d.WentSilent, d.More["went_silent"] = capHosts(d.WentSilent)
	d.Returned, d.More["returned"] = capHosts(d.Returned)
	d.AddedHosts, d.More["added_hosts"] = capHosts(d.AddedHosts)
	for _, l := range []*[]HostChange{&d.WentSilent, &d.Returned, &d.AddedHosts} {
		if *l == nil {
			*l = []HostChange{}
		}
	}
	for k, v := range d.More {
		if v == 0 {
			delete(d.More, k)
		}
	}
	return d, nil
}

// prefetch reads the agents of every observation of the two states, several
// at a time (each is a file), and returns a function that answers from them.
func prefetch(read func(*Obs) ([]Agent, error), states ...State) (func(*Obs) ([]Agent, error), error) {
	type result struct {
		as  []Agent
		err error
	}
	var todo []*Obs
	for _, st := range states {
		for _, h := range st.Hosts {
			todo = append(todo, h.Obs)
		}
	}
	results := make(map[*Obs]*result, len(todo))
	for _, o := range todo {
		results[o] = &result{}
	}
	next := make(chan *Obs)
	var wg sync.WaitGroup
	for range min(max(runtime.GOMAXPROCS(0), 2), 16) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for o := range next {
				r := results[o]
				r.as, r.err = read(o)
			}
		}()
	}
	for _, o := range todo {
		next <- o
	}
	close(next)
	wg.Wait()
	for _, o := range todo {
		if err := results[o].err; err != nil {
			return nil, err
		}
	}
	return func(o *Obs) ([]Agent, error) { return results[o].as, nil }, nil
}

// pairRestarts finds the untagged agents of one host that only restarted. An
// untagged process of the old state that is gone (no process of the new state
// has its id and start time) and an untagged process of the new state that the
// old state did not have are the same agent when they run the same product for
// the same account: pairing them keeps a restart out of both "new" and
// "resolved". An old untagged process that is still there and has been tagged
// since is not paired, and one extra untagged process stays new. It returns the
// keys of the new and the old processes that were paired, and calls restarted
// once per pair with the new process.
func pairRestarts(old, nw []Agent, before, after map[string]Agent, restarted func(Agent)) (skipNew, skipOld map[string]bool) {
	group := func(a Agent) string { return a.Agent + "\x00" + a.Account }
	gone := map[string][]Agent{}
	for _, a := range old {
		if _, still := after[a.Key]; a.Class == Untagged && !still {
			gone[group(a)] = append(gone[group(a)], a)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	skipNew, skipOld = map[string]bool{}, map[string]bool{}
	for _, a := range nw {
		if _, existed := before[a.Key]; a.Class != Untagged || existed {
			continue
		}
		g := group(a)
		if len(gone[g]) == 0 {
			continue
		}
		skipOld[gone[g][0].Key] = true
		gone[g] = gone[g][1:]
		skipNew[a.Key] = true
		restarted(a)
	}
	return skipNew, skipOld
}

// tagStartedFailing reports whether an invalid agent is news: its tag did
// not fail on the host before, or, without a tag id, its process was not
// invalid before.
func tagStartedFailing(a Agent, before map[string]Agent, beforeTag map[string]Class) bool {
	if a.TagID != "" {
		c, ok := beforeTag[a.TagID]
		return !ok || c != Invalid
	}
	p, ok := before[a.Key]
	return !ok || p.Class != Invalid
}

func hostName(old, nw State, key string) string {
	if h, ok := nw.Hosts[key]; ok {
		return strings.ToLower(h.Host.Name)
	}
	return strings.ToLower(old.Hosts[key].Host.Name)
}

func hostChange(h HostState) HostChange {
	return HostChange{
		Key: h.Host.Key, Name: h.Host.Name, DeviceID: h.Host.DeviceID, LastSeen: h.Obs.Time,
		Attention: h.Obs.Tally.Attention(), Total: h.Obs.Tally.Total,
	}
}

func change(h *Host, a Agent, onNew bool) Change {
	return Change{HostKey: h.Key, Host: h.Name, Agent: a.Agent, Process: a.Process, Account: a.Account, TagID: a.TagID, Owner: a.Owner, Reason: a.Reason, OnNewHost: onNew, Count: 1}
}

// changeSet collects changes, merging those that are the same thing on the
// same host.
type changeSet struct {
	list  []Change
	index map[string]int
}

func (s *changeSet) add(c Change) {
	if s.index == nil {
		s.index = map[string]int{}
	}
	key := strings.Join([]string{c.HostKey, c.Agent, c.Account, c.TagID, c.Owner, c.Reason, c.Before}, "\x00")
	if i, ok := s.index[key]; ok {
		s.list[i].Count++
		return
	}
	s.index[key] = len(s.list)
	s.list = append(s.list, c)
}

// sorted returns the changes ordered by host and agent, cut to maxChanges,
// and how many were cut.
func (s *changeSet) sorted() ([]Change, int) {
	sort.SliceStable(s.list, func(i, j int) bool {
		a, b := s.list[i], s.list[j]
		if a.Host != b.Host {
			return strings.ToLower(a.Host) < strings.ToLower(b.Host)
		}
		if a.Agent != b.Agent {
			return a.Agent < b.Agent
		}
		return a.TagID < b.TagID
	})
	if len(s.list) > maxChanges {
		return s.list[:maxChanges], len(s.list) - maxChanges
	}
	return s.list, 0
}

func capHosts(list []HostChange) ([]HostChange, int) {
	sort.SliceStable(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	if len(list) > maxChanges {
		return list[:maxChanges], len(list) - maxChanges
	}
	return list, 0
}
