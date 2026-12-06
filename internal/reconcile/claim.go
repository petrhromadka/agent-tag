package reconcile

import (
	"strings"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Launch modes of a claim.
const (
	modeRun    = "run"
	modeWrap   = "wrap"
	modeAttach = "attach"
)

// claim is the tag a launcher process claims to launch or attach under.
type claim struct {
	mode  string // modeRun, modeWrap or modeAttach
	kind  string // for an attach, the agent kind it names (--agent or the launch log)
	id    string // tag id, when known
	token string // the signed tag, when the command line carries it
	ref   string // the --tag value as written
	from  string // "command line" or "launch log"
	notes []string

	// receipt is the --receipt value of the command line, receipts the ids
	// of the delegation receipts the launch log says the launch runs under,
	// root to leaf (self-reported; the reconciler checks them against the
	// revocation lists only).
	receipt    string
	receipts   []string
	chain      string // the chain hash the launch log says (self-reported)
	chainDepth int
	subAgent   string
}

// launchMode is the claim's launch mode as tags' launch bindings name it,
// for an attach with the kind of the agent it attached to.
func (c claim) launchMode(kind string) string {
	if c.mode != modeAttach {
		return c.mode
	}
	if kind == "" {
		return modeAttach
	}
	return modeAttach + ":" + kind
}

// cmdClaim is what a launcher command line says.
type cmdClaim struct {
	mode    string
	ref     string // the --tag value
	hasRef  bool
	kind    string // attach --agent value
	receipt string // the --receipt value: a launch under a delegation receipt needs no --tag
}

// parseClaim reads a launcher command line: the first argument "run",
// "wrap" or "attach" that is not the first argument, followed among the
// launcher's flags by --tag <ref>, -tag <ref>, --tag=<ref> or -tag=<ref>
// (for attach also --agent <kind>). The image name does not matter:
// whatever process shows this command line claims the tag. A wrap or
// attach without --tag (a default tag of the machine policy) is returned
// with hasRef false; the caller decides whether it counts.
func parseClaim(cmdline string) (cmdClaim, bool) {
	hasTag := strings.Contains(cmdline, "tag") || strings.Contains(cmdline, "receipt")
	if !hasTag && !strings.Contains(cmdline, "attach") && !strings.Contains(cmdline, "wrap") {
		return cmdClaim{}, false
	}
	if hasTag && !strings.Contains(cmdline, "run") && !strings.Contains(cmdline, "wrap") && !strings.Contains(cmdline, "attach") {
		return cmdClaim{}, false
	}
	args := splitCommandLine(cmdline)
	for i := 1; i < len(args); i++ {
		mode := args[i]
		if mode != modeRun && mode != modeWrap && mode != modeAttach {
			continue
		}
		c := cmdClaim{mode: mode}
		// The launcher's flags end, as Go's flag parsing ends them, at "--"
		// or at the first argument that is not a flag: what follows is the
		// agent's own command line, whose --tag is not the launcher's.
		for j := i + 1; j < len(args); j++ {
			a := args[j]
			if a == "--" || len(a) < 2 || a[0] != '-' {
				break
			}
			name, val, hasVal := strings.Cut(strings.TrimPrefix(a[1:], "-"), "=")
			if !hasVal && launcherValueFlags[name] {
				if j+1 >= len(args) {
					break
				}
				j++
				val = args[j]
			}
			switch {
			case name == "tag":
				if !hasVal && val == "" {
					return cmdClaim{}, false
				}
				c.ref, c.hasRef = val, true
			case name == "receipt" && mode != modeAttach:
				if !hasVal && val == "" {
					return cmdClaim{}, false
				}
				c.receipt = val
			case name == "agent" && mode == modeAttach:
				c.kind = val
			}
		}
		// Only run requires --tag: wrap and attach take a default tag from
		// the machine policy.
		return c, c.hasRef || c.receipt != "" || mode != modeRun
	}
	return cmdClaim{}, false
}

// ClaimMode reports whether a command line claims a tag the way a
// launcher's does (spec section 13.2), and the mode it claims: "run",
// "wrap" or "attach". A wrap or attach without --tag counts here; the
// reconciler counts it only for an image named like agent-tag, or with a
// launch log record of the process.
func ClaimMode(cmdline string) (mode string, ok bool) {
	c, ok := parseClaim(cmdline)
	return c.mode, ok
}

// launcherValueFlags are the flags of run, wrap and attach that take a
// value; the others are booleans.
var launcherValueFlags = map[string]bool{
	"tag": true, "receipt": true, "agent": true, "pub": true, "revocations": true, "header-env": true, "home": true,
	"proxy": true, "proxy-ca": true, "proxy-cert-ttl": true, "proxy-listen": true, "proxy-max-body": true,
}

// splitLaunch splits a self-reported launch mode ("run", "wrap",
// "attach:<kind>") into a claim mode and an agent kind. Records without one
// are runs.
func splitLaunch(launch string) (mode, kind string) {
	mode, kind, _ = strings.Cut(launch, ":")
	switch mode {
	case modeWrap, modeAttach:
		return mode, kind
	}
	return modeRun, ""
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
// command line names a tag file or, for an attach, no tag. A disagreement
// between the two is noted. An attach command line without a tag counts
// only when the image is named like agent-tag: other programs have attach
// subcommands too.
func (r *Reconciler) claimOf(n *node) (claim, bool) {
	var cc cmdClaim
	onCmd := false
	if n.observed {
		cc, onCmd = parseClaim(n.img.cmdline)
		if onCmd && !cc.hasRef && !r.cat.IsLauncher(n.img.name) && n.tagID == "" {
			onCmd = false
		}
	}
	if !onCmd && n.tagID == "" {
		return claim{}, false
	}
	c := claim{mode: cc.mode, kind: cc.kind, ref: cc.ref, from: "command line", receipt: cc.receipt, receipts: n.receipts}
	if c.receipt == "" {
		c.receipt = n.receipt
	}
	c.chain, c.chainDepth, c.subAgent = n.chain, n.chainDepth, n.subAgent
	logMode, logKind := splitLaunch(n.launch)
	switch {
	case !onCmd:
		c.from, c.mode, c.kind = "launch log", logMode, logKind
	case c.mode == modeAttach && c.kind == "" && logMode == modeAttach:
		c.kind = logKind
	}
	switch {
	case !cc.hasRef:
	case tag.IsID(c.ref):
		c.id = c.ref
	case tag.IsToken(c.ref):
		c.token = strings.TrimSpace(c.ref)
		if t, err := tag.Parse(c.token); err == nil {
			c.id = t.ID
		}
		c.notes = append(c.notes, "the launcher's command line carries the signed tag itself, where any local user and the EDR can read and replay it")
	}
	if n.tagID != "" {
		switch {
		case c.id == "" && c.token == "":
			c.id = n.tagID
			switch {
			case onCmd && cc.receipt != "" && !cc.hasRef:
				c.notes = append(c.notes, "the command line names a delegation receipt, not a tag; the tag id comes from the launch log")
			case onCmd && cc.hasRef:
				c.notes = append(c.notes, "the command line names a tag file; the tag id comes from the launch log")
			case onCmd:
				c.notes = append(c.notes, "the command line names no tag (a default tag of the machine policy); the tag id comes from the launch log")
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
