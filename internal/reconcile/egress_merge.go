package reconcile

import (
	"sort"
	"strconv"
)

// MergeEgress joins the egress sections of several reports into one, for the
// report and the fleet view. The counts are summed, the hosts are summed by
// host and endpoint, and a finding that two reports both have (same finding,
// subject, process and host) is listed once, with the events of both.
func MergeEgress(egresses ...*Egress) *Egress {
	var in []*Egress
	for _, e := range egresses {
		if e != nil {
			in = append(in, e)
		}
	}
	if len(in) == 0 {
		return nil
	}
	if len(in) == 1 {
		return in[0]
	}
	out := &Egress{Hosts: []EgressHost{}}
	hosts := map[string]int{}
	findings := map[string]int{}
	for _, e := range in {
		c := &out.Counts
		c.Events += e.Counts.Events
		c.Matched += e.Counts.Matched
		c.Shared += e.Counts.Shared
		c.Excluded += e.Counts.Excluded
		c.Attributed += e.Counts.Attributed
		c.ByProcess += e.Counts.ByProcess
		c.Unmatched += e.Counts.Unmatched
		for _, h := range e.Hosts {
			key := h.Endpoint + "\x00" + h.Host
			i, ok := hosts[key]
			if !ok {
				hosts[key] = len(out.Hosts)
				out.Hosts = append(out.Hosts, h)
				continue
			}
			o := &out.Hosts[i]
			o.Events += h.Events
			o.Attributed += h.Attributed
			o.Unattributed += h.Unattributed
			o.OutsideScope += h.OutsideScope
			for _, s := range h.Sources {
				o.Sources = addSorted(o.Sources, s)
			}
		}
		for _, f := range e.Findings {
			key := f.Finding + "\x00" + f.Via + "\x00" + f.Device + "\x00" + f.Client + "\x00" + f.Account + "\x00" + f.Start + "\x00" + f.Host + "\x00" + f.Variable + "\x00" + strconv.Itoa(f.PID) + "\x00" + f.Process
			if i, ok := findings[key]; ok {
				o := &out.Findings[i]
				o.Events += f.Events
				if f.First != "" && (o.First == "" || f.First < o.First) {
					o.First = f.First
				}
				if f.Last > o.Last {
					o.Last = f.Last
				}
				continue
			}
			findings[key] = len(out.Findings)
			out.Findings = append(out.Findings, f)
		}
	}
	for _, f := range out.Findings {
		switch f.Finding {
		case FindingEgressUnattributed:
			out.Counts.Unattributed++
		case FindingEgressOutsideScope:
			out.Counts.OutsideScope++
		case FindingRelayCandidate:
			out.Counts.Relay++
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := &out.Findings[i], &out.Findings[j]
		if a.Finding != b.Finding {
			return a.Finding < b.Finding
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		return a.Host < b.Host
	})
	sort.SliceStable(out.Hosts, func(i, j int) bool {
		a, b := &out.Hosts[i], &out.Hosts[j]
		if ka, kb := a.Unattributed+a.OutsideScope, b.Unattributed+b.OutsideScope; ka != kb {
			return ka > kb
		}
		if a.Events != b.Events {
			return a.Events > b.Events
		}
		return a.Host < b.Host
	})
	return out
}
