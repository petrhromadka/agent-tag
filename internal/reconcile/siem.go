package reconcile

import (
	"io"
	"strconv"
	"time"

	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Events returns the report as SIEM events (internal/siemfmt): one verdict for
// every agent, one finding for every finding of an agent row, and one finding
// for every finding of the gateway, action and inventory correlations. now is
// the time of the events (a finding is made when it is found); zero takes the
// start time of the process an event is about, which keeps a replay of the
// same input byte for byte the same.
func (rep *Report) Events(now time.Time) []siemfmt.Event {
	var out []siemfmt.Event
	// a finding about the run as a whole has no process: it takes the latest
	// process start when no time was given
	runTime := now
	if runTime.IsZero() {
		for i := range rep.Processes {
			if t, err := time.Parse(time.RFC3339Nano, rep.Processes[i].Start); err == nil && t.After(runTime) {
				runTime = t
			}
		}
	}
	for i := range rep.Processes {
		if r := &rep.Processes[i]; r.Role == RoleAgent {
			out = append(out, r.Events(now)...)
		}
	}
	if rep.LLM != nil {
		for _, f := range rep.LLM.Findings {
			out = append(out, f.Event(runTime))
		}
	}
	if rep.Actions != nil {
		for _, f := range rep.Actions.Findings {
			out = append(out, f.Event(runTime))
		}
	}
	if rep.Inventory != nil {
		for _, f := range rep.Inventory.Findings {
			out = append(out, f.Event(runTime))
		}
	}
	if rep.Egress != nil {
		for _, f := range rep.Egress.Findings {
			out = append(out, f.Event(runTime))
		}
	}
	if rep.Files != nil {
		for _, f := range rep.Files.Findings {
			out = append(out, f.Event(runTime))
		}
	}
	return out
}

// Events returns the events of an agent row: its verdict, and a finding for
// every finding of the row.
func (r *Row) Events(now time.Time) []siemfmt.Event {
	base := r.event(now)
	v := base
	v.Kind = siemfmt.KindVerdict
	v.Key = base.Key + "|verdict"
	v.Verdict, v.Reason, v.Detail, v.Mine = r.Verdict, r.Reason, r.Detail, r.Mine
	v.Frameworks = r.Frameworks
	out := []siemfmt.Event{v}
	for _, f := range r.Findings {
		fe := base
		fe.Kind = siemfmt.KindFinding
		fe.Key = base.Key + "|finding|" + f.Finding
		fe.Verdict, fe.Reason, fe.Mine = r.Verdict, r.Reason, r.Mine
		fe.Finding, fe.Mode, fe.Flags, fe.Allowed, fe.Detail = f.Finding, f.Mode, f.Flags, f.Allowed, f.Detail
		fe.Frameworks = f.Frameworks
		out = append(out, fe)
	}
	return out
}

// Event returns the finding of the gateway correlation as an event.
func (f GatewayFinding) Event(now time.Time) siemfmt.Event {
	return siemfmt.Event{Kind: siemfmt.KindFinding, Source: "reconcile", Time: now, Device: f.Device, TagID: f.TagID,
		LaunchID: f.LaunchID, Finding: f.Finding, Detail: f.Detail, Frameworks: f.Frameworks,
		Key: "gateway|" + f.Finding + "|" + f.LaunchID + "|" + f.Device}
}

// Event returns the finding of the action correlation as an event.
func (f ActionFinding) Event(now time.Time) siemfmt.Event {
	return siemfmt.Event{Kind: siemfmt.KindFinding, Source: "reconcile", Time: now, Device: f.Device, TagID: f.TagID,
		LaunchID: f.LaunchID, Finding: f.Finding, Detail: f.Detail, Frameworks: f.Frameworks,
		Key: "actions|" + f.Finding + "|" + f.LaunchID + "|" + f.Device}
}

// Event returns the finding of the inventory join as an event.
func (f InventoryFinding) Event(now time.Time) siemfmt.Event {
	return siemfmt.Event{Kind: siemfmt.KindFinding, Source: "reconcile", Time: now, Device: f.Device, TagID: f.TagID,
		Owner: f.Owner, Agent: f.Agent, Account: f.Account, Reason: f.Reason, Finding: f.Finding, Detail: f.Detail,
		Frameworks: f.Frameworks, Key: "inventory|" + f.Finding + "|" + f.Device + "|" + f.Account + "|" + f.Agent + "|" + f.AgentID}
}

// Event returns the finding of the AI egress join as an event. The host that
// was reached is in the detail.
func (f EgressFinding) Event(now time.Time) siemfmt.Event {
	return siemfmt.Event{Kind: siemfmt.KindFinding, Source: "reconcile", Time: now, Device: nz(f.Device, f.Client), PID: f.PID, Start: f.Start, ProcessName: f.Process,
		TagID: f.TagID, Owner: f.Owner, Agent: f.Agent, Account: f.Account, Verdict: f.Verdict, Reason: f.Reason, Finding: f.Finding, Detail: f.Detail,
		Frameworks: f.Frameworks, Key: "egress|" + f.Finding + "|" + f.Via + "|" + nz(f.Device, f.Client) + "|" + f.Account + "|" + strconv.Itoa(f.PID) + "|" + f.Start + "|" + f.Host + "|" + f.Variable}
}

// Event returns the finding of the file join as an event. The file is in the
// detail.
func (f FileFinding) Event(now time.Time) siemfmt.Event {
	return siemfmt.Event{Kind: siemfmt.KindFinding, Source: "reconcile", Time: now, Device: f.Device, PID: f.PID, Start: f.Start, ProcessName: f.Process, Image: f.Image,
		TagID: f.TagID, Account: f.Account, Verdict: f.Verdict, Reason: f.Reason, Finding: f.Finding, Detail: f.Detail,
		Frameworks: f.Frameworks, Key: "files|" + f.Finding + "|" + f.Reason + "|" + f.Device + "|" + strconv.Itoa(f.PID) + "|" + f.Start + "|" + f.Path}
}

// event returns the facts of an agent row that every event about it has.
func (r *Row) event(now time.Time) siemfmt.Event {
	e := siemfmt.Event{
		Source: "reconcile", Time: now, Device: r.Device, PID: r.PID, Start: r.Start,
		ProcessName: r.Name, Image: r.Image, SHA256: r.SHA256, Signer: r.Signer,
		TagID: r.TagID, LaunchID: r.LaunchID, Agent: r.Agent, AgentKind: r.Kind,
		Owner: r.Owner, Purpose: r.Purpose, Launch: r.Launch,
		Receipt: r.Receipt, Chain: r.Chain, ChainDepth: r.ChainDepth, SubAgent: r.SubAgent,
		Key: r.Device + "|" + strconv.Itoa(r.PID) + "|" + r.Start,
	}
	if e.Agent == "" {
		e.Agent = r.CatalogAgent
	}
	if r.Account != nil {
		e.Account = r.Account.Name
		if e.Account == "" {
			e.Account = r.Account.UPN
		}
	}
	if e.Time.IsZero() {
		if t, err := time.Parse(time.RFC3339Nano, r.Start); err == nil {
			e.Time = t
		}
	}
	return e
}

// WriteSIEM writes the report as SIEM events in the format (reconcile
// --format ocsf, cef or leef).
func (rep *Report) WriteSIEM(w io.Writer, f siemfmt.Format, now time.Time, version string) error {
	return siemfmt.Write(w, f, rep.Events(now), siemfmt.Options{Version: version})
}
