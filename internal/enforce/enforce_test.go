package enforce

import (
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// fakeSystem is a process table whose signals the test controls: the
// processes of other accounts refuse them, as the kernel does without
// privileges.
type fakeSystem struct {
	procs   map[int]proc.Info
	running map[int]bool
	other   map[int]bool // accounts of other users: EPERM
	ignore  map[int]bool // ignore the request to exit
	termed  []int
	killed  []int
}

func (f *fakeSystem) Processes() ([]proc.Info, error) {
	var out []proc.Info
	for _, p := range f.procs {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeSystem) Terminate(pid int, _ time.Time) error {
	if !f.running[pid] {
		return proc.ErrGone
	}
	if f.other[pid] {
		return proc.ErrDenied
	}
	f.termed = append(f.termed, pid)
	if !f.ignore[pid] {
		f.running[pid] = false
	}
	return nil
}

func (f *fakeSystem) Kill(pid int, _ time.Time) error {
	if !f.running[pid] {
		return proc.ErrGone
	}
	if f.other[pid] {
		return proc.ErrDenied
	}
	f.killed = append(f.killed, pid)
	f.running[pid] = false
	return nil
}

func (f *fakeSystem) Running(pid int, _ time.Time) bool { return f.running[pid] }
func (f *fakeSystem) Graceful() bool                    { return true }
func (f *fakeSystem) Self() int                         { return 1 }

// newFake makes a process table of trees: each pair is a process id and its
// parent's (0 for an agent).
func newFake(pairs ...int) *fakeSystem {
	f := &fakeSystem{procs: map[int]proc.Info{}, running: map[int]bool{}, other: map[int]bool{}, ignore: map[int]bool{}}
	start := time.Now().Add(-time.Hour)
	for i := 0; i+1 < len(pairs); i += 2 {
		pid := pairs[i]
		f.procs[pid] = proc.Info{PID: pid, PPID: pairs[i+1], Start: start.Add(time.Duration(i) * time.Second)}
		f.running[pid] = true
	}
	return f
}

func job(f *fakeSystem, root int, user proc.User) *Job {
	var all []proc.Info
	for _, p := range f.procs {
		all = append(all, p)
	}
	return &Job{Tree: Tree(all, f.procs[root]), User: user}
}

// An agent of another user is not signalled without privileges, and the
// result says so; the agent of the enforcer's own user next to it is ended.
func TestStopDoesNotSignalOtherUsersAgents(t *testing.T) {
	f := newFake(100, 0, 101, 100, 200, 0, 201, 200)
	f.other[200], f.other[201] = true, true
	s := &Stopper{Sys: f, Grace: 20 * time.Millisecond, Poll: time.Millisecond}
	mine := job(f, 100, proc.User{ID: "1000", Name: "me"})
	theirs := job(f, 200, proc.User{ID: "1001", Name: "other"})
	res := s.Stop([]*Job{mine, theirs})
	if res[0].Outcome != launchlog.OutcomeTerminated {
		t.Errorf("own agent: %+v", res[0])
	}
	if res[1].Outcome != launchlog.OutcomeDenied || !strings.Contains(res[1].Detail, "other") || !strings.Contains(res[1].Detail, "root or administrator") {
		t.Errorf("other user's agent: %+v, want denied naming the account and the privilege that is needed", res[1])
	}
	if !f.running[200] || !f.running[201] {
		t.Error("the processes of the other user were ended")
	}
	if len(f.killed) != 0 {
		t.Errorf("killed %v although every process that runs belongs to someone else", f.killed)
	}
}

// An agent that ignores the request to exit is killed after the grace
// period, with its child; one that exited before the signal is "gone".
func TestStopKillsAfterGrace(t *testing.T) {
	f := newFake(100, 0, 101, 100)
	f.ignore[100] = true
	s := &Stopper{Sys: f, Grace: 20 * time.Millisecond, Poll: time.Millisecond}
	res := s.Stop([]*Job{job(f, 100, proc.User{})})
	if res[0].Outcome != launchlog.OutcomeKilled || f.running[100] || f.running[101] {
		t.Errorf("%+v, running %v", res[0], f.running)
	}
	if len(f.termed) != 2 || len(f.killed) != 1 || f.killed[0] != 100 {
		t.Errorf("asked %v, killed %v: want both asked, only the one that ignored it killed", f.termed, f.killed)
	}

	g := newFake(300, 0)
	j := job(g, 300, proc.User{})
	g.running[300] = false
	if res := (&Stopper{Sys: g, Grace: time.Millisecond, Poll: time.Millisecond}).Stop([]*Job{j}); res[0].Outcome != launchlog.OutcomeGone {
		t.Errorf("an agent that exited first: %+v", res[0])
	}
}

// Only a tag that no longer holds is enforced; untagged agents only when
// the machine policy says so.
func TestDecide(t *testing.T) {
	agent := func(verdict, reason, lapse string) *reconcile.Row {
		return &reconcile.Row{Role: reconcile.RoleAgent, Verdict: verdict, Reason: reason, Lapse: lapse}
	}
	for _, c := range []struct {
		row      *reconcile.Row
		untagged bool
		want     string
	}{
		{agent(reconcile.Verified, "", ""), false, ""},
		{agent(reconcile.Verified, "", "revoked"), false, "revoked"},
		{agent(reconcile.OtherOwner, "", "expired"), false, "expired"},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonRevoked, ""), false, "revoked"},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonExpired, ""), false, "expired"},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonNotYetValid, ""), false, "not-yet-valid"},
		{agent(reconcile.ClaimInvalid, "binding-mismatch:exe", ""), false, "binding-mismatch:exe"},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonUnknownTag, ""), false, ""},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonLauncher, ""), false, ""},
		{agent(reconcile.ClaimInvalid, reconcile.ReasonBadSignature, ""), false, ""},
		{agent(reconcile.Untagged, "", ""), false, ""},
		{agent(reconcile.Untagged, "", ""), true, ReasonUntagged},
		{&reconcile.Row{Role: reconcile.RoleDescendant, Verdict: reconcile.ClaimInvalid, Reason: reconcile.ReasonRevoked}, false, ""},
	} {
		f, ok := Decide(c.row, c.untagged)
		if got := f.Reason; (c.want == "") == ok || got != c.want {
			t.Errorf("%s %q lapse %q untagged=%v: reason %q (%v), want %q", c.row.Verdict, c.row.Reason, c.row.Lapse, c.untagged, got, ok, c.want)
		}
	}
}
