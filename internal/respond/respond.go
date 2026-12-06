// Package respond acts on a verdict about a running agent: it records that the agent was flagged, or
// stops it. It is what 'agent-tag respond' does for a SIEM active response (Wazuh's, see
// docs/connectors/wazuh.md): the SIEM names a process by an alert, and this package makes sure that
// the process on this machine is the one the alert is about before it does anything to it.
//
// The alert is the record an endpoint wrote about itself (the launch log of 'agent-tag watch', the
// verdicts of 'scan' and 'reconcile'), so it is evidence, not an order. An account that can write
// that file can write a record about any process, and an active response runs with more rights than
// that account. Act therefore acts only when
//
//   - the record is about this machine and names a verdict the policy selects;
//   - a process with that id exists, started when the record says, and runs the executable (SHA-256)
//     the record says, so a reused process id or a made-up record names nothing;
//   - the agent catalog knows the program as an agent, so the response cannot be pointed at sshd.
//
// Everything else is reported as skipped, with the reason.
package respond

import (
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

// Actions.
const (
	Flag = "flag" // record that the agent was found, touch nothing
	Kill = "kill" // stop the agent
)

// Results of Act.
const (
	Flagged = "flagged"
	Killed  = "killed"
	Skipped = "skipped"
	Failed  = "failed"
)

// Request is what an alert says about one agent process.
type Request struct {
	Event     string // agent-start, agent-change or agent-verdict
	Host      string
	Verdict   string
	PID       int
	Start     time.Time
	ExePath   string
	ExeSHA256 string
	TagID     string
	Rule      string // the rule that raised the alert, for the log
}

// Policy is what the administrator allows.
type Policy struct {
	Action   string        // Flag or Kill
	Verdicts []string      // the verdicts to act on; default untagged
	Grace    time.Duration // how long a killed agent gets to exit before it is killed forcibly
}

// System is what Act needs from the machine; Real returns the operating system's.
type System struct {
	Host      string
	Self      []int // process ids that are never touched: this process and its parent
	Inspect   func(pid int) (proc.Info, error)
	Hash      func(path string) (string, error)
	Alive     func(pid int) bool
	Terminate func(pid int, force bool) error
	Catalog   *catalog.Catalog
	Sleep     func(time.Duration)
}

// Result is what happened, as one line for the log.
type Result struct {
	Action  string `json:"ar_action"`
	Result  string `json:"ar_result"`
	Reason  string `json:"ar_reason,omitempty"`
	Host    string `json:"host,omitempty"`
	PID     int    `json:"agent_pid,omitempty"`
	Start   string `json:"agent_start,omitempty"`
	Exe     string `json:"exe_path,omitempty"`
	Hash    string `json:"exe_sha256,omitempty"`
	Agent   string `json:"catalog_agent,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Rule    string `json:"rule_id,omitempty"`
}

// Act applies the policy to the process the request names.
func Act(req Request, pol Policy, sys System) Result {
	r := Result{Action: pol.Action, Host: req.Host, PID: req.PID, Exe: req.ExePath, Hash: req.ExeSHA256, Verdict: req.Verdict, TagID: req.TagID, Rule: req.Rule}
	if !req.Start.IsZero() {
		r.Start = req.Start.UTC().Format("2006-01-02T15:04:05.00Z")
	}
	skip := func(reason string, args ...any) Result {
		r.Result, r.Reason = Skipped, fmt.Sprintf(reason, args...)
		return r
	}
	verdicts := pol.Verdicts
	if len(verdicts) == 0 {
		verdicts = []string{"untagged"}
	}
	switch {
	case pol.Action != Flag && pol.Action != Kill:
		r.Result, r.Reason = Failed, "the action must be flag or kill"
		return r
	case req.Event != "agent-start" && req.Event != "agent-change" && req.Event != "agent-verdict":
		return skip("the alert is not a verdict about an agent process (event %q)", req.Event)
	case !contains(verdicts, req.Verdict):
		return skip("the verdict %q is not one of %s", req.Verdict, strings.Join(verdicts, ", "))
	case req.PID <= 1 || req.Start.IsZero() || len(req.ExeSHA256) != 64:
		return skip("the alert does not name a process (pid, start time and executable hash)")
	case !sameHost(req.Host, sys.Host):
		return skip("the alert is about %q, this machine is %q", req.Host, sys.Host)
	}
	for _, p := range sys.Self {
		if p == req.PID {
			return skip("process %d is this response or its parent", req.PID)
		}
	}
	in, err := sys.Inspect(req.PID)
	if err != nil {
		return skip("no process %d: %v", req.PID, err)
	}
	if !proc.SameStart(in.Start, req.Start) {
		return skip("process %d started at %s, the alert says %s (the id was reused, or the record is not true)", req.PID, in.Start.UTC().Format(time.RFC3339), req.Start.UTC().Format(time.RFC3339))
	}
	if in.Exe == "" {
		return skip("the executable of process %d cannot be read (the response needs the privilege to inspect other accounts' processes)", req.PID)
	}
	sum, err := sys.Hash(in.Exe)
	if err != nil {
		return skip("the executable of process %d cannot be read: %v (the response needs the privilege to inspect other accounts' processes)", req.PID, err)
	}
	if sum != strings.ToLower(req.ExeSHA256) {
		return skip("process %d runs %s with SHA-256 %s, the alert says %s", req.PID, in.Exe, sum, req.ExeSHA256)
	}
	agent, _ := sys.Catalog.Match(in.Name, "", in.CommandLine)
	if agent == nil {
		return skip("%s is not a program of the agent catalog", in.Name)
	}
	r.Agent = agent.Name
	r.Exe = in.Exe
	if pol.Action == Flag {
		r.Result = Flagged
		return r
	}
	if err := sys.Terminate(req.PID, false); err != nil {
		if !sys.Alive(req.PID) {
			r.Result = Killed
			return r
		}
		r.Result, r.Reason = Failed, err.Error()
		return r
	}
	grace := pol.Grace
	if grace <= 0 {
		grace = 5 * time.Second
	}
	for waited := time.Duration(0); waited < grace; waited += 100 * time.Millisecond {
		if !sys.Alive(req.PID) {
			r.Result = Killed
			return r
		}
		sys.Sleep(100 * time.Millisecond)
	}
	if err := sys.Terminate(req.PID, true); err != nil && sys.Alive(req.PID) {
		r.Result, r.Reason = Failed, err.Error()
		return r
	}
	r.Result, r.Reason = Killed, fmt.Sprintf("still running after %s, killed forcibly", grace)
	return r
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// sameHost compares host names the way the reconciler does: ignoring case, and a short name matches the
// fully qualified one that starts with it.
func sameHost(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}
