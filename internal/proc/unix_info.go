//go:build linux || darwin

package proc

import (
	"os/user"
	"strings"
)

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

// unixUserName returns the name of the account with the numeric id uid, or
// "" when it has none.
func unixUserName(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return ""
}
