package fleet

import (
	"sort"
	"strings"
	"time"
)

// Sizes of the lists the overview carries.
const (
	worstHosts    = 8
	silentHosts   = 8
	spreadRows    = 8
	sparkDays     = 14
	maxHistory    = 200
	maxDayChoices = 400
)

// HostRow is one row of the hosts page: a host as of its newest report.
type HostRow struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	DeviceID string   `json:"device_id,omitempty"`
	Aliases  []string `json:"aliases,omitempty"`
	// LastSeen and FirstSeen are the times of its newest and oldest report;
	// Age is the time since LastSeen, in seconds.
	LastSeen  time.Time `json:"last_seen"`
	FirstSeen time.Time `json:"first_seen"`
	Age       int64     `json:"age"`
	Snapshots int       `json:"snapshots"`
	Stale     string    `json:"stale"`
	Tally
	// Spark is the number of agents that needed a look at the end of each of
	// the last days, oldest first; days before the first report are 0.
	Spark []int `json:"spark"`
	// Requests and Rejected are the gateway usage the logs name for the host.
	Requests   int    `json:"requests,omitempty"`
	Rejected   int    `json:"rejected,omitempty"`
	HasGateway bool   `json:"has_gateway,omitempty"`
	File       string `json:"file,omitempty"`
}

// rowOf describes a host as of now.
func rowOf(h *Host, now time.Time, window time.Duration) HostRow {
	last := h.Last()
	age := now.Sub(last.Time)
	if age < 0 {
		age = 0
	}
	r := HostRow{
		Key: h.Key, Name: h.Name, DeviceID: h.DeviceID, Aliases: h.Aliases,
		LastSeen: last.Time, FirstSeen: h.Obs[0].Time, Age: int64(age / time.Second), Snapshots: len(h.Obs),
		Stale: StaleOf(age, window), Tally: last.Tally, Requests: h.Requests, Rejected: h.Rejected, HasGateway: h.HasGateway, File: last.File,
	}
	today := now.UTC().Truncate(24 * time.Hour)
	r.Spark = make([]int, sparkDays)
	for i := range r.Spark {
		end := today.AddDate(0, 0, i-(sparkDays-1)).Add(24*time.Hour - time.Nanosecond)
		if i == sparkDays-1 {
			end = now.UTC()
		}
		if o := h.at(end); o != nil {
			r.Spark[i] = o.Tally.Attention()
		}
	}
	return r
}

// HostRows returns every host as of now, worst first.
func (m *Model) HostRows(now time.Time, window time.Duration) []HostRow {
	out := make([]HostRow, 0, len(m.Hosts))
	for _, h := range m.Hosts {
		out = append(out, rowOf(h, now, window))
	}
	sortWorst(out)
	return out
}

// sortWorst orders hosts with invalid claims first, then by what needs a
// look, then by size and name; silent hosts come after the ones that report.
func sortWorst(rows []HostRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if (a.Stale == Silent) != (b.Stale == Silent) {
			return b.Stale == Silent
		}
		if a.Invalid != b.Invalid {
			return a.Invalid > b.Invalid
		}
		if a.Attention() != b.Attention() {
			return a.Attention() > b.Attention()
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}

// Spread is one kind of agent and how widely it shows up.
type Spread struct {
	// Name is the agent (for untagged agents) or the owner (for foreign tags).
	Name   string `json:"name"`
	Hosts  int    `json:"hosts"`
	Agents int    `json:"agents"`
	// Sample are the names of some of the hosts.
	Sample []string `json:"sample"`
}

// Overview is the fleet page: totals, the worst hosts, what spreads.
type Overview struct {
	Now    time.Time `json:"now"`
	Window int64     `json:"window"` // seconds
	Dir    string    `json:"dir"`

	Files    int       `json:"files"`
	Reports  int       `json:"reports"`
	Logs     int       `json:"logs"`
	Skipped  int       `json:"skipped"`
	Problems []string  `json:"problems"`
	First    time.Time `json:"first,omitzero"`
	Last     time.Time `json:"last,omitzero"`

	Hosts struct {
		Total   int `json:"total"`
		Current int `json:"current"`
		Late    int `json:"late"`
		Silent  int `json:"silent"`
		// Attention counts hosts that report and have an agent that needs a
		// look; Clean the ones that report and have none.
		Attention int `json:"attention"`
		Clean     int `json:"clean"`
	} `json:"hosts"`
	// Totals add up the agents of the hosts that report within the window;
	// HostsWith counts those hosts that have at least one agent of each class
	// (its Total is the number of hosts that report).
	Totals    Tally `json:"totals"`
	HostsWith Tally `json:"hosts_with"`

	Worst    []HostRow `json:"worst"`
	Silent   []HostRow `json:"silent"`
	Untagged []Spread  `json:"untagged"`
	Foreign  []Spread  `json:"foreign"`

	Trend   []TrendDay   `json:"trend"`
	Gateway *GatewayView `json:"gateway,omitempty"`
	// Cloud is the cloud agents (docs/cloud-agents.md), absent when no report
	// has any.
	Cloud *CloudView `json:"cloud,omitempty"`
	// Days are the days a report arrived on, newest first: the moments the
	// 'what changed' page can compare.
	Days []string `json:"days"`
}

// GatewayView is the gateway traffic of the logs in the directory.
type GatewayView struct {
	Requests int          `json:"requests"`
	Rejected int          `json:"rejected"`
	Days     []GatewayDay `json:"days"`
}

// Overview builds the fleet page as of now; trendDays is how many days of
// trend it carries.
func (m *Model) Overview(now time.Time, window time.Duration, trendDays int, dir string) (*Overview, error) {
	o := &Overview{
		Now: now, Window: int64(window / time.Second), Dir: dir,
		Files: m.Files, Reports: m.Reports, Logs: m.Logs, Skipped: m.Skipped, Problems: m.Problems,
		First: m.First, Last: m.Last, Cloud: cloudView(m.Cloud),
		Worst: []HostRow{}, Silent: []HostRow{}, Untagged: []Spread{}, Foreign: []Spread{}, Days: []string{},
	}
	if o.Problems == nil {
		o.Problems = []string{}
	}
	rows := m.HostRows(now, window)
	o.Hosts.Total = len(rows)
	untagged := map[string]*spreadAcc{}
	foreign := map[string]*spreadAcc{}
	for _, r := range rows {
		switch r.Stale {
		case Current:
			o.Hosts.Current++
		case Late:
			o.Hosts.Late++
		default:
			o.Hosts.Silent++
		}
		if r.Stale == Silent {
			if len(o.Silent) < silentHosts {
				o.Silent = append(o.Silent, r)
			}
			continue
		}
		o.Totals.Plus(r.Tally)
		o.HostsWith.addHost(r.Tally)
		if r.Attention() > 0 {
			o.Hosts.Attention++
			if len(o.Worst) < worstHosts {
				o.Worst = append(o.Worst, r)
			}
		} else {
			o.Hosts.Clean++
		}
		if r.Untagged == 0 && r.Other == 0 {
			continue
		}
		h := m.Host(r.Key)
		as, err := m.Agents(h.Last())
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			switch a.Class {
			case Untagged:
				addSpread(untagged, a.Agent, h.Name)
			case Other:
				addSpread(foreign, a.Owner, h.Name)
			}
		}
	}
	// Silent hosts are listed oldest report first: the ones lost longest.
	sort.SliceStable(o.Silent, func(i, j int) bool { return o.Silent[i].LastSeen.Before(o.Silent[j].LastSeen) })
	o.Untagged = spreads(untagged)
	o.Foreign = spreads(foreign)
	o.Trend = m.Trend(now, window, trendDays)
	if len(m.Gateway) > 0 {
		gv := &GatewayView{}
		for _, d := range m.Gateway {
			gv.Requests += d.Requests
			gv.Rejected += d.Rejected
		}
		gv.Days = m.Gateway
		if len(gv.Days) > trendDays {
			gv.Days = gv.Days[len(gv.Days)-trendDays:]
		}
		o.Gateway = gv
	}
	o.Days = m.Days()
	if len(o.Days) > maxDayChoices {
		o.Days = o.Days[:maxDayChoices]
	}
	return o, nil
}

// addHost counts one host in t: its total, and each class it has an agent of.
func (t *Tally) addHost(h Tally) {
	t.Total++
	for _, c := range []struct {
		n   int
		sum *int
	}{{h.Invalid, &t.Invalid}, {h.Untagged, &t.Untagged}, {h.Other, &t.Other}, {h.Verified, &t.Verified}, {h.Mine, &t.Mine}} {
		if c.n > 0 {
			*c.sum++
		}
	}
}

type spreadAcc struct {
	name   string
	hosts  map[string]bool
	agents int
	sample []string
}

func addSpread(m map[string]*spreadAcc, name, host string) {
	if name == "" {
		name = "(unknown)"
	}
	k := strings.ToLower(name)
	s := m[k]
	if s == nil {
		s = &spreadAcc{name: name, hosts: map[string]bool{}}
		m[k] = s
	}
	s.agents++
	if !s.hosts[host] {
		s.hosts[host] = true
		if len(s.sample) < 3 {
			s.sample = append(s.sample, host)
		}
	}
}

func spreads(m map[string]*spreadAcc) []Spread {
	out := make([]Spread, 0, len(m))
	for _, s := range m {
		out = append(out, Spread{Name: s.name, Hosts: len(s.hosts), Agents: s.agents, Sample: s.sample})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hosts != out[j].Hosts {
			return out[i].Hosts > out[j].Hosts
		}
		if out[i].Agents != out[j].Agents {
			return out[i].Agents > out[j].Agents
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	if len(out) > spreadRows {
		out = out[:spreadRows]
	}
	return out
}

// ObsRow is one report of a host in its history.
type ObsRow struct {
	Time time.Time `json:"time"`
	Name string    `json:"name"`
	File string    `json:"file"`
	Tally
}

// HostDetail is one host: its row, the agents of its newest report and its
// history.
type HostDetail struct {
	HostRow
	Agents  []Agent  `json:"agents"`
	History []ObsRow `json:"history"`
	// HistoryMore counts the older reports left out of History.
	HistoryMore int `json:"history_more,omitempty"`
}

// Detail describes the host with a key as of now, nil when there is none.
func (m *Model) Detail(key string, now time.Time, window time.Duration) (*HostDetail, error) {
	h := m.Host(key)
	if h == nil {
		return nil, nil
	}
	as, err := m.Agents(h.Last())
	if err != nil {
		return nil, err
	}
	d := &HostDetail{HostRow: rowOf(h, now, window), Agents: as, History: []ObsRow{}}
	if d.Agents == nil {
		d.Agents = []Agent{}
	}
	for i := len(h.Obs) - 1; i >= 0; i-- {
		if len(d.History) >= maxHistory {
			d.HistoryMore = i + 1
			break
		}
		o := h.Obs[i]
		d.History = append(d.History, ObsRow{Time: o.Time, Name: o.Host, File: o.File, Tally: o.Tally})
	}
	return d, nil
}
