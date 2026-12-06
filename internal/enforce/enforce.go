// Package enforce makes a revocation reach the agents that already run.
// Verification at launch cannot: a tag revoked or expired after the agent
// started changes nothing for it. 'agent-tag watch --enforce' and 'agent-tag
// enforce' judge the verdicts of a scan with Decide, find the processes below
// each agent that fails with Tree, and, when told to stop, end them with
// Stop: SIGTERM (Windows: TerminateProcess), then SIGKILL once the grace
// period has passed.
//
// Nothing here signals a process unless the caller asked for ModeStop, and
// nothing signals a process that is not the one that was verified: the
// process id and its start time are checked again at the moment of the
// signal.
package enforce

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Mode is what the enforcer does about an agent that fails.
type Mode string

// Modes, from the weakest. ModeOff judges nothing.
const (
	ModeOff    Mode = ""
	ModeReport Mode = "report"
	ModeStop   Mode = "stop"
)

// ParseMode reads --enforce and the policy's enforce: "report" or "stop".
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeReport, ModeStop:
		return m, nil
	}
	return ModeOff, fmt.Errorf("want report or stop, not %q", s)
}

// Strongest returns the stronger of two modes.
func Strongest(a, b Mode) Mode {
	if rank(a) >= rank(b) {
		return a
	}
	return b
}

func rank(m Mode) int {
	switch m {
	case ModeStop:
		return 2
	case ModeReport:
		return 1
	}
	return 0
}

// Action is the word an enforced record carries for the mode.
func (m Mode) Action() string {
	if m == ModeStop {
		return launchlog.ActionStop
	}
	return launchlog.ActionReport
}

// ReasonUntagged is the reason of an untagged agent that the machine policy
// puts in scope (untagged: stop).
const ReasonUntagged = "untagged"

// ReasonHalted is the reason of a tagged agent that an emergency halt order
// covers (docs/halt.md): the person who halted wants it stopped, whatever its
// tag says.
const ReasonHalted = "halted"

// ReasonSSFPrefix starts the reason of a tagged agent that a Shared Signals
// event revokes (docs/shared-signals.md): "ssf:" and the event's name, for
// example ssf:session-revoked. The Detail names the transmitter ("SSF:
// session-revoked from https://idp.example.com/").
const ReasonSSFPrefix = "ssf:"

// IsSSF reports whether a reason is that of a Shared Signals event.
func IsSSF(reason string) bool { return strings.HasPrefix(reason, ReasonSSFPrefix) }

// Finding is an agent the enforcer acts on.
type Finding struct {
	// Reason is why: revoked, expired, not-yet-valid, binding-mismatch:<kind>
	// or untagged.
	Reason string
	// Detail says it in words.
	Detail string
	Row    *reconcile.Row
}

// Decide says whether an agent row fails in a way that is enforced. Only a
// tag that no longer holds counts: revoked (before the launch, or since),
// expired (before the launch, or since), not yet valid, or a binding that
// does not match. A claim that fails for another reason (the launcher is not
// a genuine agent-tag build, the tag is unknown here, the signature does not
// verify) is reported by the scan but never enforced: those say that this
// machine cannot tell, or that someone copied a tag id, not that the owner
// withdrew the agent's right to run. Untagged agents are in scope only when
// untagged is set (the machine policy's untagged: stop).
func Decide(row *reconcile.Row, untagged bool) (Finding, bool) {
	if row.Role != reconcile.RoleAgent {
		return Finding{}, false
	}
	switch row.Verdict {
	case reconcile.ClaimInvalid:
		switch r := row.Reason; {
		case r == reconcile.ReasonRevoked, r == reconcile.ReasonExpired, r == reconcile.ReasonNotYetValid,
			strings.HasPrefix(r, reconcile.ReasonBinding):
			return Finding{Reason: r, Detail: row.Detail, Row: row}, true
		}
	case reconcile.Verified, reconcile.OtherOwner:
		switch row.Lapse {
		case reconcile.ReasonRevoked:
			return Finding{Reason: row.Lapse, Detail: fmt.Sprintf("the tag was revoked at %s, while the agent runs", row.LapseAt), Row: row}, true
		case reconcile.ReasonExpired:
			return Finding{Reason: row.Lapse, Detail: fmt.Sprintf("the tag expired at %s, while the agent runs", row.LapseAt), Row: row}, true
		}
	case reconcile.Untagged:
		if untagged {
			return Finding{Reason: ReasonUntagged, Detail: "a known agent runs without a tag, and the machine policy says untagged agents are stopped", Row: row}, true
		}
	}
	return Finding{}, false
}

// Tree returns the process root and the processes below it, root first, then
// each level by process id. A process counts as a child only when it did not
// start before its parent: on Windows an exited parent's id stays in its
// children, and ids are reused.
func Tree(procs []proc.Info, root proc.Info) []proc.Info {
	kids := map[int][]proc.Info{}
	for _, p := range procs {
		if p.PID != p.PPID {
			kids[p.PPID] = append(kids[p.PPID], p)
		}
	}
	out := []proc.Info{root}
	seen := map[int]bool{root.PID: true}
	for i := 0; i < len(out) && len(out) < maxTree; i++ {
		cur := out[i]
		next := kids[cur.PID]
		sort.Slice(next, func(a, b int) bool { return next[a].PID < next[b].PID })
		for _, k := range next {
			if seen[k.PID] || k.Start.IsZero() || k.Start.Before(cur.Start.Add(-proc.StartTolerance)) {
				continue
			}
			seen[k.PID] = true
			out = append(out, k)
		}
	}
	return out
}

// maxTree bounds the processes one agent can drag into a stop.
const maxTree = 4096

// IDs returns the process ids of a tree.
func IDs(tree []proc.Info) []int {
	out := make([]int, len(tree))
	for i, p := range tree {
		out[i] = p.PID
	}
	return out
}

// Result is what happened to one agent.
type Result struct {
	// Outcome is one of the launchlog.Outcome* words.
	Outcome string
	// Detail says what was signalled, and why a process was not ended.
	Detail string
}

// System is the part of the operating system the enforcer uses; tests
// replace it.
type System interface {
	// Processes reads the process table.
	Processes() ([]proc.Info, error)
	// Terminate asks the process to exit (Windows: ends it), Kill ends it
	// at once. Both return proc.ErrGone or proc.ErrDenied as proc does.
	Terminate(pid int, start time.Time) error
	Kill(pid int, start time.Time) error
	// Running reports whether the process still runs.
	Running(pid int, start time.Time) bool
	// Graceful reports whether Terminate leaves the process time to exit.
	Graceful() bool
	// Self is the process id of the enforcer, which is never signalled.
	Self() int
}

// Stopper ends the process trees of agents.
type Stopper struct {
	Sys System
	// Grace is how long a process has to exit after the request before it
	// is killed.
	Grace time.Duration
	// Poll is how often the processes are checked while waiting.
	Poll time.Duration
	// Sleep waits; time.Sleep when nil.
	Sleep func(time.Duration)
}

// Job is one agent to stop: its process tree as read in the scan.
type Job struct {
	Tree []proc.Info
	// User is the account of the agent, for the report.
	User proc.User

	pids      map[int]proc.Info
	denied    map[int]bool
	errs      map[int]error
	signalled bool
	forced    bool
	self      bool
}

// Stop ends the trees of jobs together, so that the grace period is spent
// once however many agents fail, and returns one result per job. Each job's
// processes get the request to exit; after the grace period (or as soon as
// all have exited) the ones that remain are killed, along with the processes
// they started in the meantime. A tree that holds the enforcer's own process
// is left alone.
func (s *Stopper) Stop(jobs []*Job) []Result {
	poll := s.Poll
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}
	sleep := s.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	self := s.Sys.Self()
	for _, j := range jobs {
		j.pids, j.denied, j.errs = map[int]proc.Info{}, map[int]bool{}, map[int]error{}
		for _, p := range j.Tree {
			if p.PID == self {
				j.self = true
			}
			j.pids[p.PID] = p
		}
	}
	// Ask: the agent first, then what it started.
	for _, j := range jobs {
		if j.self {
			continue
		}
		for _, p := range j.Tree {
			s.send(j, p, false)
		}
	}
	// Wait out the grace, with the Windows case (no polite request) having
	// ended everything already.
	deadline := time.Now().Add(s.Grace)
	for s.anyRunning(jobs) && time.Now().Before(deadline) {
		sleep(poll)
	}
	// Kill what is left, including processes the tree started after the scan
	// and ones that outlived their parent.
	if s.anyRunning(jobs) {
		s.adopt(jobs)
		for _, j := range jobs {
			if j.self {
				continue
			}
			for _, p := range sortedProcs(j.pids) {
				if !j.denied[p.PID] && s.Sys.Running(p.PID, p.Start) {
					s.send(j, p, true)
				}
			}
		}
		// A killed process is gone within moments.
		end := time.Now().Add(2 * time.Second)
		for s.anyRunning(jobs) && time.Now().Before(end) {
			sleep(poll)
		}
	}
	out := make([]Result, len(jobs))
	for i, j := range jobs {
		out[i] = s.result(j)
	}
	return out
}

// send signals one process of a job and notes what came of it.
func (s *Stopper) send(j *Job, p proc.Info, force bool) {
	if p.PID == s.Sys.Self() {
		return
	}
	var err error
	if force || !s.Sys.Graceful() {
		err = s.Sys.Kill(p.PID, p.Start)
		if err == nil {
			j.forced = true
		}
	} else {
		err = s.Sys.Terminate(p.PID, p.Start)
	}
	switch {
	case err == nil:
		j.signalled = true
	case errors.Is(err, proc.ErrGone):
	case errors.Is(err, proc.ErrDenied):
		j.denied[p.PID] = true
	default:
		j.errs[p.PID] = err
	}
}

func (s *Stopper) anyRunning(jobs []*Job) bool {
	for _, j := range jobs {
		if j.self {
			continue
		}
		for _, p := range j.pids {
			if !j.denied[p.PID] && s.Sys.Running(p.PID, p.Start) {
				return true
			}
		}
	}
	return false
}

// adopt adds to each job the processes that started below its processes
// since the scan: children of a process that still runs.
func (s *Stopper) adopt(jobs []*Job) {
	procs, err := s.Sys.Processes()
	if err != nil {
		return
	}
	for _, j := range jobs {
		for {
			added := false
			for _, p := range procs {
				if _, ok := j.pids[p.PID]; ok || p.Start.IsZero() {
					continue
				}
				parent, ok := j.pids[p.PPID]
				if !ok || p.Start.Before(parent.Start.Add(-proc.StartTolerance)) {
					continue
				}
				j.pids[p.PID] = p
				added = true
			}
			if !added || len(j.pids) >= maxTree {
				break
			}
		}
	}
}

func sortedProcs(m map[int]proc.Info) []proc.Info {
	out := make([]proc.Info, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].PID < out[b].PID })
	return out
}

// result summarizes what happened to a job.
func (s *Stopper) result(j *Job) Result {
	if j.self {
		return Result{Outcome: launchlog.OutcomeSkipped, Detail: "this agent-tag process runs inside the agent, so it was not stopped"}
	}
	var left, denied []int
	for _, p := range sortedProcs(j.pids) {
		if s.Sys.Running(p.PID, p.Start) {
			left = append(left, p.PID)
			if j.denied[p.PID] {
				denied = append(denied, p.PID)
			}
		}
	}
	who := ""
	if j.User.Name != "" || j.User.ID != "" {
		who = j.User.Name
		if who == "" {
			who = j.User.ID
		}
	}
	switch {
	case len(denied) > 0:
		d := "not permitted to end process " + pidList(denied)
		if who != "" {
			d += ", which runs as " + who
		}
		return Result{Outcome: launchlog.OutcomeDenied, Detail: d + "; run agent-tag as root or administrator to stop other accounts' agents"}
	case len(left) > 0:
		d := "process " + pidList(left) + " still runs after it was killed"
		if i := slices.IndexFunc(left, func(pid int) bool { return j.errs[pid] != nil }); i >= 0 {
			d += ": " + j.errs[left[i]].Error()
		}
		return Result{Outcome: launchlog.OutcomeFailed, Detail: d}
	case !j.signalled:
		return Result{Outcome: launchlog.OutcomeGone, Detail: "the agent exited before it was signalled"}
	case j.forced:
		if s.Sys.Graceful() {
			return Result{Outcome: launchlog.OutcomeKilled, Detail: fmt.Sprintf("%d processes ended; some had to be killed after the %s grace period", len(j.pids), s.Grace)}
		}
		return Result{Outcome: launchlog.OutcomeKilled, Detail: fmt.Sprintf("%d processes ended", len(j.pids))}
	}
	return Result{Outcome: launchlog.OutcomeTerminated, Detail: fmt.Sprintf("%d processes ended after the request to exit", len(j.pids))}
}

func pidList(pids []int) string {
	parts := make([]string, 0, len(pids))
	for i, p := range pids {
		if i == 10 {
			parts = append(parts, "...")
			break
		}
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

// Real is the System of this machine.
type Real struct{}

// Processes reads the process table.
func (Real) Processes() ([]proc.Info, error) { return proc.Processes() }

// Terminate asks the process to exit.
func (Real) Terminate(pid int, start time.Time) error { return proc.Terminate(pid, start) }

// Kill ends the process.
func (Real) Kill(pid int, start time.Time) error { return proc.Kill(pid, start) }

// Running reports whether the process still runs.
func (Real) Running(pid int, start time.Time) bool { return proc.Running(pid, start) }

// Graceful reports whether Terminate asks politely.
func (Real) Graceful() bool { return proc.Graceful }

// Self is this process.
func (Real) Self() int { return os.Getpid() }
