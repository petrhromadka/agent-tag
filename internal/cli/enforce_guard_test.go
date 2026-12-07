package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/enforce"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/scan"
)

// guardSystem is a process table of agents that end when asked to.
type guardSystem struct {
	procs   []proc.Info
	running map[int]bool
}

func (g *guardSystem) Processes() ([]proc.Info, error) { return g.procs, nil }
func (g *guardSystem) Terminate(pid int, _ time.Time) error {
	if !g.running[pid] {
		return proc.ErrGone
	}
	g.running[pid] = false
	return nil
}
func (g *guardSystem) Kill(pid int, s time.Time) error   { return g.Terminate(pid, s) }
func (g *guardSystem) Running(pid int, _ time.Time) bool { return g.running[pid] }
func (g *guardSystem) Graceful() bool                    { return true }
func (g *guardSystem) Self() int                         { return 1 }
func (g *guardSystem) stopped() (n int)                  { return len(g.procs) - g.alive() }
func (g *guardSystem) alive() (n int) {
	for _, r := range g.running {
		if r {
			n++
		}
	}
	return n
}

// guardFleet is n tagged agents on a machine, and the scan of the ones that
// still run.
type guardFleet struct {
	sys   *guardSystem
	start time.Time
	lapse string
	at    string
}

func newGuardFleet(n int, lapse string, lapseAt time.Time) *guardFleet {
	f := &guardFleet{sys: &guardSystem{running: map[int]bool{}}, start: time.Now().Add(-time.Hour).UTC().Truncate(time.Second), lapse: lapse, at: lapseAt.UTC().Format(time.RFC3339)}
	for i := range n {
		pid := 1000 + i
		f.sys.procs = append(f.sys.procs, proc.Info{PID: pid, PPID: 1, Start: f.start})
		f.sys.running[pid] = true
	}
	return f
}

// scan is what a pass reads: the agents that still run, each a verified
// agent whose tag has lapsed.
func (f *guardFleet) scan() *scanResult {
	res := &scanResult{rep: &reconcile.Report{}, snap: &scan.Snapshot{}}
	for _, p := range f.sys.procs {
		if !f.sys.running[p.PID] {
			continue
		}
		res.snap.Procs = append(res.snap.Procs, p)
		res.rep.Processes = append(res.rep.Processes, reconcile.Row{
			PID: p.PID, Start: p.Start.Format(time.RFC3339Nano), Role: reconcile.RoleAgent, Verdict: reconcile.Verified,
			TagID: fmt.Sprintf("agt2_%032d_0000000000000000", p.PID), Lapse: f.lapse, LapseAt: f.at,
		})
	}
	return res
}

func (f *guardFleet) enforcer(guard enforce.Guard, dedupe bool) *enforcer {
	return &enforcer{mode: enforce.ModeStop, guard: guard, seen: map[watchKey]seenEnforce{}, dedupe: dedupe,
		stopper: &enforce.Stopper{Sys: f.sys, Grace: time.Millisecond, Poll: time.Millisecond}}
}

func count(recs []launchlog.Record, event string) (n int) {
	for _, r := range recs {
		if r.Event == event {
			n++
		}
	}
	return n
}

// A clock 10 years ahead makes every tag expire in one pass: nothing is
// stopped, and one enforce-suspended record says why.
func TestEnforceStopsNothingWhenTheClockJumps(t *testing.T) {
	f := newGuardFleet(20, reconcile.ReasonExpired, time.Now().AddDate(10, 0, 0))
	e := f.enforcer(enforce.Guard{MaxStops: enforce.DefaultMaxStops}, true)

	recs := e.apply(f.scan(), "host-1")
	if f.sys.stopped() != 0 || f.sys.alive() != 20 {
		t.Fatalf("%d agents were stopped by a pass with a clock 10 years ahead", f.sys.stopped())
	}
	if len(recs) != 1 || recs[0].Event != launchlog.EnforceSuspended || recs[0].Reason != enforce.ReasonClockJump ||
		recs[0].Outcome != launchlog.OutcomeSuspended || recs[0].Action != launchlog.ActionStop || recs[0].Host != "host-1" {
		t.Fatalf("records: %+v", recs)
	}
	if !strings.Contains(recs[0].Detail, "20 of 20 verified agents") || !strings.Contains(recs[0].Detail, "--no-clock-guard") {
		t.Errorf("detail: %q", recs[0].Detail)
	}
	// A watch says it once while it goes on, and enforces nothing in the meantime.
	if again := e.apply(f.scan(), "host-1"); len(again) != 0 || f.sys.stopped() != 0 {
		t.Errorf("the second pass wrote %+v and stopped %d", again, f.sys.stopped())
	}
	// A one-shot command has no memory: it says it every time.
	once := f.enforcer(enforce.Guard{MaxStops: enforce.DefaultMaxStops}, false)
	if recs := once.apply(f.scan(), "host-1"); len(recs) != 1 || recs[0].Event != launchlog.EnforceSuspended {
		t.Errorf("a second command wrote %+v", recs)
	}
	// With the guard off the cap still holds.
	off := f.enforcer(enforce.Guard{MaxStops: enforce.DefaultMaxStops, NoClockGuard: true}, true)
	recs = off.apply(f.scan(), "host-1")
	if count(recs, launchlog.Enforced) != 10 || f.sys.stopped() != 10 || recs[len(recs)-1].Reason != enforce.ReasonMaxStops {
		t.Errorf("--no-clock-guard: %d enforced records, %d stopped", count(recs, launchlog.Enforced), f.sys.stopped())
	}
}

// With 20 revoked agents and --max-stops 5, exactly 5 are stopped per pass.
func TestEnforceStopsAtMostMaxStopsPerPass(t *testing.T) {
	f := newGuardFleet(20, reconcile.ReasonRevoked, time.Now().Add(-time.Minute))
	e := f.enforcer(enforce.Guard{MaxStops: 5}, true)
	for pass, wantLeft := range []int{15, 10, 5, 0} {
		recs := e.apply(f.scan(), "host-1")
		if f.sys.alive() != wantLeft {
			t.Fatalf("pass %d: %d agents run, want %d", pass+1, f.sys.alive(), wantLeft)
		}
		if n := count(recs, launchlog.Enforced); n != 5 {
			t.Errorf("pass %d: %d enforced records, want 5", pass+1, n)
		}
		wantSuspended := 1
		if wantLeft == 0 {
			wantSuspended = 0 // the last five fit the cap
		}
		if n := count(recs, launchlog.EnforceSuspended); n != wantSuspended {
			t.Errorf("pass %d: %d enforce-suspended records, want %d: %+v", pass+1, n, wantSuspended, recs)
		}
		if wantSuspended == 1 {
			r := recs[len(recs)-1]
			if r.Reason != enforce.ReasonMaxStops || r.Outcome != launchlog.OutcomeLimited || len(r.Pids) != wantLeft {
				t.Errorf("pass %d: %+v", pass+1, r)
			}
		}
	}
}

// Report mode stops nothing and so has nothing to hold back.
func TestEnforceReportModeIsNotLimited(t *testing.T) {
	f := newGuardFleet(20, reconcile.ReasonExpired, time.Now().AddDate(10, 0, 0))
	e := f.enforcer(enforce.Guard{MaxStops: 5}, false)
	e.mode, e.stopper = enforce.ModeReport, nil
	recs := e.apply(f.scan(), "host-1")
	if len(recs) != 20 || count(recs, launchlog.EnforceSuspended) != 0 || f.sys.stopped() != 0 {
		t.Errorf("%d records, %d suspended", len(recs), count(recs, launchlog.EnforceSuspended))
	}
}
