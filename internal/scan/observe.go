package scan

import (
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// LaunchEnv is the environment variable 'agent-tag run' and 'wrap' set in the
// agent's environment, which every process the agent starts inherits, a
// daemon that leaves the process tree included.
const LaunchEnv = "AGENT_TAG_LAUNCH_ID"

type procKey struct {
	pid   int
	start int64
}

// Observer reads what a snapshot's processes do on the network and which
// launch a process that left its tree belongs to. It keeps the launch
// markers it read, once per process, so that a long running watch reads each
// process's environment once.
type Observer struct {
	markers map[procKey]string
	used    map[procKey]bool
}

// Observation is what Observe found; the notes say what could not be read.
type Observation struct {
	// Listens are the listening TCP sockets by process id.
	Listens map[int][]proc.Listener
	// Detached are the launches that processes outside their tree belong to,
	// by process id.
	Detached map[int]*telemetry.Detached
	// Reparented are the processes whose parent is a service manager or is
	// gone: a daemon, or the process of a launch that left its tree.
	Reparented map[int]bool
	Notes      []string
}

// Observe reads the listening sockets of the processes whose verdict can
// depend on them (the agents, runners, daemons and launched processes of the
// catalog and the launch log, and the processes below them) and finds the
// processes that left their launch's tree and carry its marker.
func (o *Observer) Observe(s *Snapshot, cat *catalog.Catalog, named map[int]bool, log *LaunchLog) *Observation {
	ob := &Observation{Listens: map[int][]proc.Listener{}, Detached: map[int]*telemetry.Detached{}, Reparented: map[int]bool{}}
	if o.markers == nil {
		o.markers = map[procKey]string{}
	}
	o.used = map[procKey]bool{}
	for i, p := range s.Procs {
		if s.reparented(p) {
			ob.Reparented[p.PID] = true
			if m := o.marker(s, i); m != "" && log != nil {
				if d := s.detachedFrom(p, m, log); d != nil {
					ob.Detached[p.PID] = d
				}
			}
		}
	}
	for k := range o.markers {
		if !o.used[k] {
			delete(o.markers, k)
		}
	}
	// The listening sockets of the processes a verdict can depend on, and of
	// the processes joined to a launch.
	var pids []int
	for i := range s.relevant(cat, named, ob.Detached) {
		pids = append(pids, s.Procs[i].PID)
	}
	if len(pids) > 0 {
		ls, err := proc.Listeners(pids)
		if err != nil {
			ob.Notes = append(ob.Notes, "the listening sockets could not be read ("+err.Error()+"): the exposed-listener finding is not reported")
		}
		for _, l := range ls {
			ob.Listens[l.PID] = append(ob.Listens[l.PID], l)
		}
	}
	return ob
}

// marker returns the launch id in the environment of process i, "" when it has
// none or the environment cannot be read (another account's process).
func (o *Observer) marker(s *Snapshot, i int) string {
	p := s.Procs[i]
	k := procKey{p.PID, p.Start.UnixNano()}
	o.used[k] = true
	if m, ok := o.markers[k]; ok {
		return m
	}
	m, _ := proc.EnvValue(p.PID, LaunchEnv)
	if len(m) > 128 || strings.ContainsAny(m, "\x00\r\n") {
		m = ""
	}
	o.markers[k] = m
	return m
}

// reparented reports whether p left the tree of whatever started it: its
// parent is gone (or is another process that reused the id), or is a service
// manager that adopted it.
func (s *Snapshot) reparented(p proc.Info) bool {
	if p.PPID <= 1 {
		return p.PPID == 1 && p.PID != 1
	}
	j, ok := s.byPID[p.PPID]
	if !ok {
		return true
	}
	parent := s.Procs[j]
	if !parent.Start.IsZero() && parent.Start.After(p.Start.Add(proc.StartTolerance)) {
		return true // the parent id was reused after the real parent exited
	}
	return proc.IsServiceManager(parent.Name)
}

// detachedFrom joins a process that left its launch's tree to the launch whose
// marker it carries: the launch log has a start record of that id on this
// host, for this account, and the process started after the launched process
// did. A marker alone proves nothing (anyone can set it), which is why the
// start time and the account must fit too, and why the join attributes the
// process and does not verify it.
func (s *Snapshot) detachedFrom(p proc.Info, id string, log *LaunchLog) *telemetry.Detached {
	rec, ok := log.Start(id)
	if !ok || rec.Host != s.Device {
		return nil
	}
	if rec.User != nil && rec.User.ID != "" && p.User.ID != "" && rec.User.ID != p.User.ID {
		return nil
	}
	started, ok := parseTime(rec.ChildStart)
	if !ok {
		started, ok = parseTime(rec.Time)
	}
	if !ok || p.Start.Before(started.Add(-proc.StartTolerance)) {
		return nil
	}
	if p.PID == rec.ChildPID || p.PID == rec.LauncherPID {
		// The launched process or the launcher itself, not a daemon of it.
		if t, ok := parseTime(rec.ChildStart); ok && p.PID == rec.ChildPID && proc.SameStart(p.Start, t) {
			return nil
		}
		if t, ok := parseTime(rec.LauncherStart); ok && p.PID == rec.LauncherPID && proc.SameStart(p.Start, t) {
			return nil
		}
	}
	launch := rec.Launch
	if launch == "" {
		launch = launchlog.LaunchRun
	}
	return &telemetry.Detached{
		LaunchID: id, Marker: "environment", TagID: rec.TagID, Owner: rec.Owner, Agent: rec.Agent,
		Launch: launch, Started: rec.Time, LauncherPID: rec.LauncherPID, LauncherStart: rec.LauncherStart, ChildPID: rec.ChildPID,
	}
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := telemetry.ParseTime(s)
	return t, err == nil && !t.IsZero()
}
