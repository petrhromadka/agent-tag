package scan

import (
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func logWith(recs ...launchlog.Record) *LaunchLog {
	l := &LaunchLog{}
	for _, r := range recs {
		l.keepStart(r)
	}
	return l
}

// A process whose parent exited, or whose parent is a service manager, left its tree; one below a
// live parent that is not a manager did not, and neither did one whose parent id was reused later.
func TestReparented(t *testing.T) {
	snap := New("host", t0.Add(time.Hour), []proc.Info{
		{PID: 1, PPID: 0, Start: t0, Name: "systemd"},
		{PID: 50, PPID: 1, Start: t0, Name: "bash"},
		{PID: 100, PPID: 50, Start: t0.Add(time.Minute), Name: "claude"},
		{PID: 101, PPID: 1, Start: t0.Add(time.Minute), Name: "codex"},
		{PID: 102, PPID: 900, Start: t0.Add(time.Minute), Name: "codex"},
		{PID: 103, PPID: 1000, Start: t0.Add(time.Minute), Name: "codex"},
		{PID: 1000, PPID: 50, Start: t0.Add(time.Minute + 30*time.Second), Name: "bash"},
		{PID: 104, PPID: 105, Start: t0.Add(time.Minute), Name: "codex"},
		{PID: 105, PPID: 1, Start: t0, Name: "systemd"},
	})
	for _, c := range []struct {
		pid  int
		want bool
	}{{100, false}, {101, true}, {102, true}, {103, true}, {104, true}, {1, false}} {
		var p proc.Info
		for _, q := range snap.Procs {
			if q.PID == c.pid {
				p = q
			}
		}
		if got := snap.reparented(p); got != c.want {
			t.Errorf("reparented(%d) = %v, want %v", c.pid, got, c.want)
		}
	}
}

// The join needs the launch in the log, on this host, for this account, started before the process;
// the launched process and the launcher are not their own daemons.
func TestDetachedFrom(t *testing.T) {
	rec := launchlog.Record{
		Event: launchlog.Start, LaunchID: "0f3a9c5e17d24b68", Host: "host", Time: t0.Format(time.RFC3339Nano),
		User: &proc.User{ID: "1001"}, TagID: "agt2_x", Owner: "Platform team", Agent: "release-bot",
		LauncherPID: 40, LauncherStart: t0.Add(-time.Second).Format(time.RFC3339Nano),
		ChildPID: 41, ChildStart: t0.Format(time.RFC3339Nano),
	}
	snap := New("host", t0.Add(time.Hour), nil)
	daemon := proc.Info{PID: 77, PPID: 1, Start: t0.Add(time.Second), User: proc.User{ID: "1001"}}
	log := logWith(rec)

	if d := snap.detachedFrom(daemon, rec.LaunchID, log); d == nil || d.LaunchID != rec.LaunchID || d.TagID != "agt2_x" || d.Owner != "Platform team" {
		t.Fatalf("a daemon of the launch is not joined: %+v", d)
	}
	if d := snap.detachedFrom(daemon, "ffffffffffffffff", log); d != nil {
		t.Errorf("a launch id the log does not know joined: %+v", d)
	}
	other := daemon
	other.User = proc.User{ID: "1002"}
	if d := snap.detachedFrom(other, rec.LaunchID, log); d != nil {
		t.Errorf("another account joined: %+v", d)
	}
	early := daemon
	early.Start = t0.Add(-time.Hour)
	if d := snap.detachedFrom(early, rec.LaunchID, log); d != nil {
		t.Errorf("a process older than the launch joined: %+v", d)
	}
	if d := New("other-host", t0, nil).detachedFrom(daemon, rec.LaunchID, log); d != nil {
		t.Errorf("a launch of another host joined: %+v", d)
	}
	child := proc.Info{PID: 41, PPID: 40, Start: t0, User: proc.User{ID: "1001"}}
	if d := snap.detachedFrom(child, rec.LaunchID, log); d != nil {
		t.Errorf("the launched process is its own daemon: %+v", d)
	}
}

// The start records are bounded: the oldest launch goes first.
func TestStartRecordsAreBounded(t *testing.T) {
	l := &LaunchLog{}
	for i := range maxStarts + 5 {
		l.keepStart(launchlog.Record{LaunchID: time.Duration(i).String(), Time: t0.Add(time.Duration(i) * time.Second).Format(time.RFC3339)})
	}
	if len(l.starts) != maxStarts {
		t.Errorf("%d start records kept, want %d", len(l.starts), maxStarts)
	}
	if _, ok := l.Start(time.Duration(0).String()); ok {
		t.Error("the oldest start record is still there")
	}
	if _, ok := l.Start(time.Duration(maxStarts + 4).String()); !ok {
		t.Error("the newest start record is gone")
	}
}
