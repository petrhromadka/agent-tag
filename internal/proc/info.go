package proc

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// Info is what the operating system says about a running process: the
// facts 'agent-tag attach' needs to find the agent it runs under, and that
// 'agent-tag scan' verifies running agents against.
type Info struct {
	PID  int
	PPID int
	// Start is the creation time of the process; zero when Processes cannot
	// read it.
	Start time.Time
	// Exe is the full path of the executable image, "" when it cannot be
	// read.
	Exe string
	// Name is the file name of the image.
	Name string
	// CommandLine is the command line, its arguments joined by spaces, ""
	// when it cannot be read.
	CommandLine string
	// User is the account the process runs as (the real uid on Unix, the
	// token's SID on Windows). Only Processes fills it; its ID is "" when it
	// cannot be read.
	User User
}

// joinArgs joins the arguments of a process into one command line that
// keeps their boundaries: an argument that is empty or holds white space, a
// quote or a backslash is put in double quotes, with its double quotes
// escaped as \", which the reconciler's command line splitter reads back
// (Windows command lines carry their own quoting). Joined with plain spaces,
// a shell's 'sh -c "agent-tag run --tag ..."' would read as a launcher claim
// of the shell itself.
func joinArgs(args []string) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if a != "" && !strings.ContainsAny(a, " \t\n\r\v\f\"'\\") {
			b.WriteString(a)
			continue
		}
		b.WriteByte('"')
		b.WriteString(strings.ReplaceAll(a, `"`, `\"`))
		b.WriteByte('"')
	}
	return b.String()
}

// userCache resolves account names once per account id.
type userCache map[string]User

// lookup returns the account with id, its name resolved by resolve once.
func (c userCache) lookup(id string, resolve func(string) string) User {
	if u, ok := c[id]; ok {
		return u
	}
	u := User{ID: id, Name: resolve(id)}
	c[id] = u
	return u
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
