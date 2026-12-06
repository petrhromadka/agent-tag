// Package scan verifies the agents that run on this machine without an EDR:
// it reads the operating system's process table and turns it into the
// normalized process events that package reconcile verifies, the same way it
// verifies exported EDR telemetry. It backs 'agent-tag scan' and 'agent-tag
// watch'.
package scan

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/codesign"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Source is the source name of the events of a snapshot.
const Source = "scan"

// attachDepth is how far above an attach process its agent can be, as far
// as 'agent-tag attach' and the reconciler look.
const attachDepth = 16

// Snapshot is the process table at one moment.
type Snapshot struct {
	Time   time.Time
	Device string
	// Procs are the processes whose creation time could be read.
	Procs []proc.Info
	// Unreadable counts the processes whose creation time could not be
	// read (protected processes, and on Windows other accounts' processes
	// without administrator rights). They cannot be placed in a process
	// tree and are left out.
	Unreadable int
	// NoImage counts the processes whose executable image could not be
	// read (other accounts' processes, without root or administrator
	// rights): they have a name but no path and no hash.
	NoImage int
	// Unhashed lists the agents, launchers and launched processes whose
	// image Events could not hash, so that their verdict cannot hold.
	Unhashed []int
	byPID    map[int]int
}

// Take reads the process table of this machine.
func Take(device string) (*Snapshot, error) {
	procs, err := proc.Processes()
	if err != nil {
		return nil, fmt.Errorf("cannot read the process table: %w", err)
	}
	return New(device, time.Now(), procs), nil
}

// New makes a snapshot of the processes procs, read at now.
func New(device string, now time.Time, procs []proc.Info) *Snapshot {
	s := &Snapshot{Time: now, Device: device, byPID: map[int]int{}}
	for _, p := range procs {
		if p.Start.IsZero() {
			s.Unreadable++
			continue
		}
		if p.Exe == "" {
			s.NoImage++
		}
		s.byPID[p.PID] = len(s.Procs)
		s.Procs = append(s.Procs, p)
	}
	return s
}

// Live reports whether the process with this id that started at start is
// in the snapshot.
func (s *Snapshot) Live(pid int, start time.Time) bool {
	i, ok := s.byPID[pid]
	return ok && !start.IsZero() && proc.SameStart(s.Procs[i].Start, start)
}

// Events returns one normalized event per process. Image hashes and code
// signatures are read only for the processes a verdict can depend on: a
// process whose command line claims a tag, the processes a run or wrap
// claim started, the processes above an attach claim (among which is its
// agent), the agents the catalog recognizes, and the processes in named
// (which the launch log names).
func (s *Snapshot) Events(files *Files, cat *catalog.Catalog, named map[int]bool, ob *Observation) []telemetry.ProcessEvent {
	var detached map[int]*telemetry.Detached
	if ob != nil {
		detached = ob.Detached
	}
	want := s.relevant(cat, named, detached)
	files.begin()
	s.Unhashed = nil
	out := make([]telemetry.ProcessEvent, 0, len(s.Procs))
	for i, p := range s.Procs {
		e := telemetry.ProcessEvent{
			Source: Source, Time: s.Time, Device: s.Device, PID: p.PID, Start: p.Start, PPID: p.PPID,
			Image: p.Exe, Name: p.Name, CommandLine: p.CommandLine,
		}
		if p.User.ID != "" {
			e.Account = &telemetry.Account{ID: p.User.ID, Name: p.User.Name}
		}
		if ob != nil {
			for _, l := range ob.Listens[p.PID] {
				e.Listens = append(e.Listens, telemetry.Listen{Addr: l.Addr, Port: l.Port})
			}
			e.Detached = ob.Detached[p.PID]
		}
		if report, ok := want[i]; ok {
			var f *fileFacts
			if p.Exe != "" {
				f = files.facts(p)
			}
			if f != nil {
				e.SHA256, e.Signature = f.sha256, f.sig
			} else if report {
				s.Unhashed = append(s.Unhashed, p.PID)
			}
		}
		out = append(out, e)
	}
	files.end()
	return out
}

// relevant returns the indexes of the processes whose image matters to a
// verdict. The value is false for the processes above an attach, which are
// candidates for its agent: one of them that cannot be read (a terminal or
// sshd of another account) is no problem worth reporting. The processes of a
// documented daemon and those joined to a launch by its marker count too.
func (s *Snapshot) relevant(cat *catalog.Catalog, named map[int]bool, detached map[int]*telemetry.Detached) map[int]bool {
	want := map[int]bool{}
	children := map[int][]int{}
	for i, p := range s.Procs {
		children[p.PPID] = append(children[p.PPID], i)
	}
	for i, p := range s.Procs {
		if named[p.PID] {
			want[i] = true
		}
		if a, _ := cat.Match(p.Name, "", p.CommandLine); a != nil {
			want[i] = true
		}
		if a, _ := cat.MatchDaemon(p.Name, p.CommandLine); a != nil || detached[p.PID] != nil {
			want[i] = true
		}
		mode, ok := reconcile.ClaimMode(p.CommandLine)
		if !ok {
			continue
		}
		want[i] = true
		if mode != "attach" {
			for _, j := range children[p.PID] {
				if !s.Procs[j].Start.Before(p.Start.Add(-proc.StartTolerance)) {
					want[j] = true
				}
			}
			continue
		}
		cur := p
		for range attachDepth {
			j, ok := s.byPID[cur.PPID]
			if !ok || cur.PPID == cur.PID || s.Procs[j].Start.After(cur.Start.Add(proc.StartTolerance)) {
				break
			}
			if _, set := want[j]; !set {
				want[j] = false
			}
			cur = s.Procs[j]
		}
	}
	return want
}

// Files reads the SHA-256 and code signature of executable images, once per
// version of a file: a file is read again when its size or modification
// time changes. Entries no snapshot used are dropped, so that a long
// running watch keeps only what runs.
type Files struct {
	// Signatures says whether code signatures are read (macOS and Windows;
	// Linux has none).
	Signatures bool
	cache      map[fileKey]*fileFacts
	used       map[fileKey]bool
}

type fileKey struct {
	path      string
	size, mod int64
}

type fileFacts struct {
	sha256 string
	sig    *telemetry.Signature
}

func (f *Files) begin() {
	if f.cache == nil {
		f.cache = map[fileKey]*fileFacts{}
	}
	f.used = map[fileKey]bool{}
}

func (f *Files) end() {
	for k := range f.cache {
		if !f.used[k] {
			delete(f.cache, k)
		}
	}
	f.used = nil
}

// facts returns the hash and signature of the image p runs, or nil when it
// cannot be read. On Linux the image is read through /proc/<pid>/exe, which
// is the file the process runs even when its path was replaced since.
func (f *Files) facts(p proc.Info) *fileFacts {
	path := p.Exe
	if runtime.GOOS == "linux" {
		path = fmt.Sprintf("/proc/%d/exe", p.PID)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	k := fileKey{path: p.Exe, size: fi.Size(), mod: fi.ModTime().UnixNano()}
	f.used[k] = true
	if c := f.cache[k]; c != nil {
		return c
	}
	sha, err := proc.FileSHA256(path)
	if err != nil {
		return nil
	}
	c := &fileFacts{sha256: sha}
	if f.Signatures {
		c.sig = signature(p.Exe)
	}
	f.cache[k] = c
	return c
}

// signature reads the code signature of a file as the OS verifies it, or
// nil ("not recorded") where the OS has none or it cannot be read.
func signature(path string) *telemetry.Signature {
	info, err := codesign.Inspect(path)
	switch {
	case err != nil:
		return nil
	case !info.Signed:
		return &telemetry.Signature{Status: telemetry.SigUnsigned}
	case !info.Valid:
		return &telemetry.Signature{Status: telemetry.SigInvalid, Publisher: info.Signer, TeamID: info.TeamID}
	}
	return &telemetry.Signature{Status: telemetry.SigValid, Publisher: info.Signer, TeamID: info.TeamID}
}
