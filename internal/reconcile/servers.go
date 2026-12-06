package reconcile

import (
	"net"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The long-lived servers of docs/runners.md: an agent or a local model
// runner that listens on a socket, and a daemon that outlives the process
// that started it. The facts come from a scan of the machine (an EDR export
// records neither the sockets a process listens on nor its environment).

// exposedAddrs returns the non-loopback sockets of a process, as
// "address:port".
func exposedAddrs(n *node) []string {
	if n == nil {
		return nil
	}
	var out []string
	for _, l := range n.listens {
		if !proc.LoopbackAddr(l.Addr) {
			out = append(out, net.JoinHostPort(l.Addr, strconv.Itoa(l.Port)))
		}
	}
	return out
}

// rowListens renders the listening sockets of an agent process.
func rowListens(n *node) []RowListen {
	if len(n.listens) == 0 {
		return nil
	}
	out := make([]RowListen, 0, len(n.listens))
	for _, l := range n.listens {
		out = append(out, RowListen{Addr: l.Addr, Port: l.Port, Exposed: !proc.LoopbackAddr(l.Addr)})
	}
	return out
}

// rowDetached renders the launch an agent process that left its tree was
// joined to.
func rowDetached(n *node) *RowDetached {
	d := n.detached
	if d == nil || (n.group != nil && n.group.detached == nil) {
		return nil
	}
	rd := &RowDetached{LaunchID: d.LaunchID, TagID: d.TagID, Owner: d.Owner, Agent: d.Agent, Launch: d.Launch, Started: d.Started}
	if d.LauncherPID > 0 {
		rd.Launcher = &ProcRef{PID: d.LauncherPID, Start: d.LauncherStart}
	}
	return rd
}

// reparented reports whether a process left the tree of whatever started it:
// its parent is gone from the telemetry, or is the service manager that adopts
// orphans (init, systemd, launchd, the Windows service control manager).
func reparented(n *node) bool {
	if n.parent == nil {
		return n.ppid > 0 || n.parentEnt != ""
	}
	return proc.IsServiceManager(n.parent.name())
}

// serverFindings returns the findings about how an agent process serves: a
// listener on a non-loopback address, an untagged local model runner, a
// documented daemon that no launch accounts for.
func (r *Reconciler) serverFindings(n *node) []RowFinding {
	g := n.group
	v := g.verdict
	var out []RowFinding
	if ex := exposedAddrs(n); len(ex) > 0 {
		f := RowFinding{Finding: FindingExposedListener}
		for _, l := range n.listens {
			if !proc.LoopbackAddr(l.Addr) {
				f.Listens = append(f.Listens, RowListen{Addr: l.Addr, Port: l.Port, Exposed: true})
			}
		}
		name := n.name()
		switch {
		case valid(v) && v.tag != nil && v.tag.Listen == tag.ListenAny:
			f.Allowed = true
			f.Detail = sprintf("%s listens on %s, reachable from other machines; the tag allows any address (listen: any)", name, strings.Join(ex, ", "))
		case v.tag != nil && v.tag.Listen == tag.ListenLoopback:
			f.Detail = sprintf("%s listens on %s, reachable from other machines; the tag allows loopback only", name, strings.Join(ex, ", "))
		default:
			f.Detail = sprintf("%s listens on %s, reachable from other machines, and no valid tag allows it (a listen binding of any)", name, strings.Join(ex, ", "))
		}
		out = append(out, f)
	}
	if v.verdict == Untagged && g.catalog != nil && g.catalog.IsRunner() {
		out = append(out, RowFinding{Finding: FindingRunnerUntagged,
			Detail: sprintf("%s, a local model runner, runs with no agent-tag launch behind it", g.catalog.Name)})
	}
	if v.verdict == Untagged && g.detached == nil && n.observed && reparented(n) {
		if a, d := r.cat.MatchDaemon(n.img.name, n.img.cmdline); a != nil {
			out = append(out, RowFinding{Finding: FindingDetachedAgent,
				Detail: sprintf("%s is the %s daemon of %s, running below the service manager, and no launch's marker accounts for it", n.name(), d.Name, a.Name)})
		}
	}
	return out
}
