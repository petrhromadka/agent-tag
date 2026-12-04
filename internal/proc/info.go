package proc

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// Info is what the operating system says about a running process: the
// facts 'agent-tag attach' needs to find the agent it runs under.
type Info struct {
	PID  int
	PPID int
	// Start is the creation time of the process.
	Start time.Time
	// Exe is the full path of the executable image, "" when it cannot be
	// read.
	Exe string
	// Name is the file name of the image.
	Name string
	// CommandLine is the command line, its arguments joined by spaces, ""
	// when it cannot be read.
	CommandLine string
}

// ErrNoParent is returned by WalkAncestors when a process has no live
// parent.
var ErrNoParent = errors.New("no parent process")

// WalkAncestors calls visit for the processes above pid, nearest first, at
// most max of them, until visit returns true. It stops at the first parent
// that is gone, that cannot be read, or that started after its child: then
// the parent id was reused by another process, which happens on Windows,
// where an exited parent's id stays in its children.
func WalkAncestors(pid, max int, visit func(Info) bool) error {
	cur, err := Inspect(pid)
	if err != nil {
		return err
	}
	for n := 0; n < max && cur.PPID > 0 && cur.PPID != cur.PID; n++ {
		p, err := Inspect(cur.PPID)
		if err != nil || (!p.Start.IsZero() && !cur.Start.IsZero() && p.Start.After(cur.Start.Add(StartTolerance))) {
			if n == 0 {
				return ErrNoParent
			}
			return nil
		}
		if visit(p) {
			return nil
		}
		cur = p
	}
	return nil
}

// baseName returns the last element of a Windows or Unix path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return filepath.Base(p)
}
