package fleet

import (
	"sort"
	"time"
)

// DefaultWindow is how long a host may stay quiet before the fleet view
// calls it silent.
const DefaultWindow = 48 * time.Hour

// Staleness of a host: how long ago it last reported, against the window.
const (
	Current = "current" // reported within half the window
	Late    = "late"    // within the window
	Silent  = "silent"  // not within the window
)

// StaleOf names the staleness of a host that last reported age ago.
func StaleOf(age, window time.Duration) string {
	switch {
	case age <= window/2:
		return Current
	case age <= window:
		return Late
	}
	return Silent
}

// HostState is one host at one moment: its newest observation then.
type HostState struct {
	Host *Host
	Obs  *Obs
}

// State is the fleet at one moment: for each host that had reported within
// the window, the report it had last.
type State struct {
	At     time.Time
	Window time.Duration
	// Hosts reported within the window, by host key.
	Hosts map[string]HostState
	// Quiet are the hosts that had reported before, but not within the window.
	Quiet map[string]HostState
}

// Tally adds up the agents of the hosts of the state.
func (s *State) Tally() Tally {
	var t Tally
	for _, h := range s.Hosts {
		t.Plus(h.Obs.Tally)
	}
	return t
}

// StateAt returns the fleet at time t: each host as of its newest
// observation at or before t. A window of zero or less takes every host that
// had ever reported.
func (m *Model) StateAt(t time.Time, window time.Duration) State {
	s := State{At: t, Window: window, Hosts: make(map[string]HostState, len(m.Hosts)), Quiet: map[string]HostState{}}
	for _, h := range m.Hosts {
		o := h.at(t)
		if o == nil {
			continue
		}
		if window > 0 && t.Sub(o.Time) > window {
			s.Quiet[h.Key] = HostState{h, o}
			continue
		}
		s.Hosts[h.Key] = HostState{h, o}
	}
	return s
}

// Side marks which of two sets of reports an observation came from, for
// comparing two files rather than two moments.
type Side int

// Sides of a comparison.
const (
	SideOld Side = iota + 1
	SideNew
)

// StateOfSide returns the fleet as the reports of one side show it: each host
// as of its newest observation of that side. Hosts with none are left out.
func (m *Model) StateOfSide(side Side) State {
	s := State{Hosts: map[string]HostState{}, Quiet: map[string]HostState{}}
	for _, h := range m.Hosts {
		var best *Obs
		for _, o := range h.Obs {
			if o.side == side {
				best = o
			}
		}
		if best != nil {
			s.Hosts[h.Key] = HostState{h, best}
			if best.Time.After(s.At) {
				s.At = best.Time
			}
		}
	}
	return s
}

// Day is the calendar day (UTC) of t, as "2006-01-02".
func Day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// TrendDay is the fleet at the end of one day.
type TrendDay struct {
	Day   string `json:"day"`
	Hosts int    `json:"hosts"`
	Tally
	// Quiet counts the hosts that had reported before but not within the
	// window.
	Quiet int `json:"quiet"`
	// Reports is the number of reports that arrived on the day.
	Reports int `json:"reports"`
}

// Trend returns the fleet at the end of each of the last days days up to
// now (the last entry is as of now, the others as of the end of their day).
// Days before the first report are left out.
func (m *Model) Trend(now time.Time, window time.Duration, days int) []TrendDay {
	if days < 1 || m.First.IsZero() {
		return nil
	}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, -(days - 1))
	if f := m.First.UTC().Truncate(24 * time.Hour); f.After(first) {
		first = f
	}
	reports := map[string]int{}
	for _, h := range m.Hosts {
		for _, o := range h.Obs {
			reports[Day(o.Time)]++
		}
	}
	var out []TrendDay
	for d := first; !d.After(today); d = d.AddDate(0, 0, 1) {
		at := d.Add(24*time.Hour - time.Nanosecond)
		if d.Equal(today) {
			at = now.UTC()
		}
		td := TrendDay{Day: Day(d), Reports: reports[Day(d)]}
		for _, h := range m.Hosts {
			o := h.at(at)
			switch {
			case o == nil:
			case window > 0 && at.Sub(o.Time) > window:
				td.Quiet++
			default:
				td.Hosts++
				td.Plus(o.Tally)
			}
		}
		out = append(out, td)
	}
	return out
}

// Days returns the days (UTC) on which any report arrived, newest first.
func (m *Model) Days() []string {
	set := map[string]bool{}
	for _, h := range m.Hosts {
		for _, o := range h.Obs {
			set[Day(o.Time)] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}
