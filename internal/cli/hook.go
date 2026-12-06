package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

// hook records one tool call of an agent: the agent's own PreToolUse or
// PostToolUse hook (or the vendor's equivalent) runs it with the hook input
// on stdin, and it appends one record to the action log (actions.jsonl, next
// to the launch log). It observes and never blocks: whatever goes wrong, it
// exits 0 and writes nothing to stdout, because an agent reads a hook's exit
// status 2 as "block this tool call" and its stdout as an answer.
func (a *App) hook(args []string) int {
	fs := a.bareFlags("hook")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag hook <pre|post|event> [--agent <kind>] [--tag <id>] [--record-args]\n\n"+
			"Run from an agent's tool hooks ('agent-tag integrate <agent> --audit' prints the configuration).\n"+
			"Reads the hook input on stdin and appends one record per tool call to the action log. It never\n"+
			"blocks a tool call, writes nothing to stdout and always exits 0.\n\nFlags:\n")
		a.endUsage(fs)
	}
	kind := fs.String("agent", "", "the agent the hook belongs to, as a catalog kind (claude-code, codex, cursor, ...): selects how its hook input is read")
	ref := fs.String("tag", "", "the tag id to record when the agent's environment and the attach marker name none")
	recordArgs := fs.Bool("record-args", false, "also record the tool arguments in clear (default: a SHA-256 digest and a short summary only)")
	// The event comes first and the flags after it, as the generated hook
	// commands write them; flags before it work too.
	var pos []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return exitOK
			}
			a.errorf("note: hook: %v (no record written)", err)
			return exitOK
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) != 1 {
		a.errorf("note: hook takes one event name (pre or post), got %d arguments (no record written)", len(pos))
		return exitOK
	}
	phase, ok := audit.PhaseOf(pos[0])
	if !ok {
		a.errorf("note: hook: %q is not a tool event; use pre or post (no record written)", pos[0])
		return exitOK
	}
	if *kind != "" && !kindRe.MatchString(*kind) {
		a.errorf("note: hook: --agent %q is not an agent kind (no record written)", *kind)
		return exitOK
	}
	if err := a.doHook(audit.Options{Kind: *kind, Phase: phase, Event: pos[0], RecordArgs: *recordArgs}, *ref); err != nil {
		a.errorf("note: hook: no action record written: %v", err)
	}
	return exitOK
}

func (a *App) doHook(o audit.Options, ref string) error {
	raw, ok := audit.ReadInput(stdinOf(a.Stdin))
	call := audit.Parse(o, raw, ok)
	rec := call.Record(o)
	rec.Time = marker.Precise(time.Now())
	rec.Host, _ = os.Hostname()
	dir, err := marker.Dir()
	if err != nil {
		return fmt.Errorf("cannot locate marker directory: %w", err)
	}
	rec.TagID, rec.LaunchID = hookLaunch(dir, o.Kind, rec.SessionID)
	if rec.TagID == "" && audit.ValidTagID(ref) {
		rec.TagID = ref
	}
	return audit.Append(audit.Path(dir), rec)
}

// stdinOf returns r, or nil for a terminal: a hook run by hand must not wait
// for typed input.
func stdinOf(r io.Reader) io.Reader {
	if f, ok := r.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return nil
		}
	}
	return r
}

// hookLaunch says which launch a tool call belongs to: the one in the
// agent's environment ('run' and 'wrap' put AGENT_TAG_ID and
// AGENT_TAG_LAUNCH_ID there), else the live attach marker of the agent's
// session, else the live attach marker of an agent above the hook. Both ids
// are empty when nothing says; they are claims until reconcile checks them.
func hookLaunch(dir, kind, session string) (tagID, launchID string) {
	tagID, launchID = os.Getenv("AGENT_TAG_ID"), os.Getenv("AGENT_TAG_LAUNCH_ID")
	if audit.ValidLaunchID(launchID) && audit.ValidTagID(tagID) {
		return tagID, launchID
	}
	entries, err := marker.Scan(dir)
	if err != nil {
		return "", ""
	}
	var attached []marker.Entry
	for _, e := range entries {
		if marker.IsAttach(e.Launch) && e.Alive && audit.ValidLaunchID(e.LaunchID) && audit.ValidTagID(e.TagID) &&
			(kind == "" || strings.HasSuffix(e.Launch, ":"+kind) || e.Launch == marker.LaunchAttach) {
			attached = append(attached, e)
		}
	}
	newest := func(match func(marker.Entry) bool) *marker.Entry {
		var best *marker.Entry
		for i := range attached {
			if match(attached[i]) && (best == nil || attached[i].Started > best.Started) {
				best = &attached[i]
			}
		}
		return best
	}
	if session != "" {
		if m := newest(func(e marker.Entry) bool { return e.SessionID == session }); m != nil {
			return m.TagID, m.LaunchID
		}
	}
	above := map[int]bool{}
	_ = proc.WalkAncestors(os.Getpid(), attachDepth, func(p proc.Info) bool {
		above[p.PID] = true
		return false
	})
	if m := newest(func(e marker.Entry) bool { return above[e.AgentPID] }); m != nil {
		return m.TagID, m.LaunchID
	}
	return "", ""
}
