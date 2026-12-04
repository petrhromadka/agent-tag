package reconcile

import (
	"strings"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// claim is the tag a launcher process claims to launch under.
type claim struct {
	id    string // tag id, when known
	token string // the signed tag, when the command line carries it
	ref   string // the --tag value as written
	from  string // "command line" or "launch log"
	notes []string
}

// launchRef returns the --tag value of a launcher command line: an argument
// "run" followed, before "--", by --tag <ref>, -tag <ref>, --tag=<ref> or
// -tag=<ref>. The image name does not matter: whatever process shows this
// command line claims to launch under the tag.
func launchRef(cmdline string) (string, bool) {
	if !strings.Contains(cmdline, "run") || !strings.Contains(cmdline, "tag") {
		return "", false
	}
	args := splitCommandLine(cmdline)
	for i := 1; i < len(args); i++ {
		if args[i] != "run" {
			continue
		}
		for j := i + 1; j < len(args); j++ {
			a := args[j]
			switch {
			case a == "--":
				return "", false
			case a == "--tag" || a == "-tag":
				if j+1 < len(args) && args[j+1] != "" {
					return args[j+1], true
				}
				return "", false
			case strings.HasPrefix(a, "--tag="):
				return strings.TrimPrefix(a, "--tag="), true
			case strings.HasPrefix(a, "-tag="):
				return strings.TrimPrefix(a, "-tag="), true
			}
		}
		return "", false
	}
	return "", false
}

// splitCommandLine splits a command line into arguments the way both a
// POSIX shell and the Windows argument parser would for the arguments that
// matter here: whitespace separates, double quotes group (a backslash
// escapes a double quote), single quotes group on Unix command lines.
// Windows paths keep their backslashes.
func splitCommandLine(s string) []string {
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

// claimOf returns what a launcher process claims. The command line, which
// the EDR records, comes first; the launch log fills in the tag id when the
// command line names a tag file. A disagreement between the two is noted.
func claimOf(n *node) (claim, bool) {
	ref, onCmd := "", false
	if n.observed {
		ref, onCmd = launchRef(n.img.cmdline)
	}
	if !onCmd && n.tagID == "" {
		return claim{}, false
	}
	c := claim{ref: ref, from: "command line"}
	switch {
	case !onCmd:
		c.from = "launch log"
	case tag.IsID(ref):
		c.id = ref
	case tag.IsToken(ref):
		c.token = strings.TrimSpace(ref)
		if t, err := tag.Parse(c.token); err == nil {
			c.id = t.ID
		}
		c.notes = append(c.notes, "the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it")
	}
	if n.tagID != "" {
		switch {
		case c.id == "" && c.token == "":
			c.id = n.tagID
			if onCmd {
				c.notes = append(c.notes, "the command line names a tag file; the tag id comes from the launch log")
			}
		case c.id != "" && c.id != n.tagID:
			c.notes = append(c.notes, "the launch log names tag "+n.tagID+", the command line "+c.id+"; the command line counts")
		}
	}
	return c, true
}

// kid returns the key id a claim names, from its tag id.
func (c claim) kid() string {
	kid, _ := tag.KeyIDFromTagID(c.id)
	return kid
}
