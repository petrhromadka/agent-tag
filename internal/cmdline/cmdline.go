// Package cmdline splits the command line an EDR recorded into arguments.
package cmdline

import "strings"

// Split splits a command line into arguments the way both a POSIX shell and
// the Windows argument parser would for the arguments that matter here:
// whitespace separates, double quotes group (a backslash escapes a double
// quote), single quotes group on Unix command lines. Windows paths keep
// their backslashes.
func Split(s string) []string {
	var (
		args    []string
		cur     strings.Builder
		inArg   bool
		quote   byte
		windows = strings.Contains(s, `:\`) || strings.Contains(s, `.exe`)
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			switch {
			case c == quote:
				quote = 0
			case c == '\\' && quote == '"' && i+1 < len(s) && s[i+1] == '"':
				cur.WriteByte('"')
				i++
			default:
				cur.WriteByte(c)
			}
		case c == '"' || (c == '\'' && !windows):
			quote, inArg = c, true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteByte(c)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}
