package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// hook records one tool call of an agent: the agent's own PreToolUse or
// PostToolUse hook (or the vendor's equivalent) runs it with the hook input
// on stdin, and it appends one record to the action log (actions.jsonl, next
// to the launch log). It observes: whatever goes wrong, it exits 0 and writes
// nothing to stdout, because an agent reads a hook's exit status 2 as "block
// this tool call" and its stdout as an answer. The one exception is a
// require_approval rule of the hook policy in enforce mode (docs/approvals.md):
// a gated call without a valid human approval is refused with the message on
// stderr and exit status 2.
func (a *App) hook(args []string) int {
	fs := a.bareFlags("hook")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag hook <pre|post|event> [--agent <kind>] [--tag <id>] [--record-args]\n\n"+
			"Run from an agent's tool hooks ('agent-tag integrate <agent> --audit' prints the configuration).\n"+
			"Reads the hook input on stdin and appends one record per tool call to the action log. Without a\n"+
			"hook policy it never blocks a tool call, writes nothing to stdout and always exits 0. With a\n"+
			"require_approval rule in enforce mode (hook-policy.json) it refuses a gated call that no person\n"+
			"approved: the message goes to stderr, the exit status is 2.\n\nFlags:\n")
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
	refusal, err := a.doHook(audit.Options{Kind: *kind, Phase: phase, Event: pos[0], RecordArgs: *recordArgs}, *ref)
	if err != nil {
		a.errorf("note: hook: no action record written: %v", err)
	}
	if refusal != "" {
		fmt.Fprint(a.Stderr, refusal)
		return exitHookBlock
	}
	return exitOK
}

// exitHookBlock is the exit status that agents read as "do not run this tool
// call" (Claude Code, Codex, Gemini CLI, Cursor, Copilot CLI document it). It
// is the same status as exitUsage; a hook never has a usage error to report
// that way.
const exitHookBlock = 2

// doHook writes the record of one tool call. A call that a require_approval
// rule holds is recorded as denied, and the text to refuse it with is
// returned.
func (a *App) doHook(o audit.Options, ref string) (refusal string, err error) {
	raw, ok := audit.ReadInput(stdinOf(a.Stdin))
	call := audit.Parse(o, raw, ok)
	rec := call.Record(o)
	rec.Time = marker.Precise(time.Now())
	rec.Host, _ = os.Hostname()
	dir, err := marker.Dir()
	if err != nil {
		return "", fmt.Errorf("cannot locate marker directory: %w", err)
	}
	rec.TagID, rec.LaunchID = hookLaunch(dir, o.Kind, rec.SessionID)
	if rec.TagID == "" && audit.ValidTagID(ref) {
		rec.TagID = ref
	}
	markSecretAccess(call, &rec)
	if o.Phase == audit.Pre {
		if refusal = a.haltCall(&rec); refusal == "" {
			refusal = a.gateCall(call, &rec, approval.DirFor(dir), filepath.Dir(dir))
		}
	}
	return refusal, audit.Append(audit.Path(dir), rec)
}

// markSecretAccess sets the secret-access finding of a record: the call
// touches a credential file of the sensitive path classifier, by the path a
// file tool names or by a path read from the shell command. The agent's own
// login files do not count. It looks at what the call says, so it makes no
// claim about whether the file was read; the finding is set on the pre and
// the post record alike.
func markSecretAccess(call audit.Call, rec *audit.Record) {
	if len(call.Args) == 0 {
		return
	}
	classes := approval.FactsOf(call, approval.WorkspaceOf(call)).SecretAccess(rec.Kind)
	if len(classes) == 0 {
		return
	}
	rec.Finding, rec.Sensitive = audit.FindingSecretAccess, classes
}

// haltCall refuses a tool call while an emergency halt order covers the agent's tag
// (docs/halt.md), before any policy, scope or approval is looked at: nothing
// lets a call through a halt. It records the decision and returns the text
// to refuse the call with, or "" when nothing is halted.
func (a *App) haltCall(rec *audit.Record) string {
	e := haltStateOf("").For(rec.TagID)
	if e == nil {
		return ""
	}
	rec.Decision, rec.Halt = audit.DeniedHalt, e.ID()
	return haltMessage(e)
}

// hookPolicy loads the hook policy: the machine policy directory's
// hook-policy.json (administrator-owned) and the user's. nil when neither
// exists. When the files together cannot be read (the user's file is broken,
// or reuses a rule id of the machine's), the machine policy alone is returned
// together with the error, so that a user's file cannot switch the machine's
// rules off.
func hookPolicy() (*approval.HookPolicy, error) {
	var sources, machine []approval.Source
	if dir, err := policy.Dir(); err == nil {
		src := approval.Source{Path: filepath.Join(dir, approval.PolicyFileName), Check: policy.CheckFile}
		sources, machine = append(sources, src), append(machine, src)
	}
	if root, err := store.DefaultRoot(); err == nil {
		sources = append(sources, approval.Source{Path: filepath.Join(root, approval.PolicyFileName)})
	}
	pol, err := approval.LoadPolicy(sources...)
	if err != nil && len(machine) > 0 && len(sources) > len(machine) {
		if mp, merr := approval.LoadPolicy(machine...); merr == nil && mp != nil {
			return mp, fmt.Errorf("the user's hook policy was not applied, the machine's was: %w", err)
		}
	}
	return pol, err
}

// gateCall applies the deny rules and the tool scope, then the
// require_approval rules of the hook policy, to a tool call that is about to
// run, fills the record's scope and approval members and returns the text to
// refuse the call with, or "" to let it run. A policy that cannot be read
// lets the call run (the hook is fail-open) and says so on stderr; a call
// that a rule holds whose approvals cannot be checked is refused.
func (a *App) gateCall(call audit.Call, rec *audit.Record, dir, stateDir string) string {
	pol, err := hookPolicy()
	if err != nil {
		a.errorf("note: hook: the hook policy was not applied: %v", err)
	}
	h := loadHookTag(rec.TagID)
	scopes := a.toolScopes(h)
	if pol == nil && len(scopes) == 0 {
		return ""
	}
	facts := pol.Facts(call, approval.WorkspaceOf(call))
	if text := a.checkScope(pol, scopes, call, rec, facts); text != "" {
		return text
	}
	if text := a.authzenCall(pol, h, len(scopes) > 0, call, rec, stateDir); text != "" {
		return text
	}
	if pol == nil || len(pol.Rules) == 0 {
		return ""
	}
	gate := approval.Gate{Policy: pol, Facts: facts, Dir: dir, Approvers: func() (tag.TrustSet, error) {
		s, err := store.Open("")
		if err != nil {
			return nil, err
		}
		return approverTrust(s)
	}, Now: a.clock}
	out, err := gate.Check(call, *rec, approval.Who{TagID: rec.TagID, LaunchID: rec.LaunchID, SessionID: rec.SessionID, Kind: rec.Kind, Host: rec.Host})
	if err != nil {
		a.errorf("note: hook: %v", err)
	}
	if !out.Matched {
		return ""
	}
	rec.ApprovalRule = out.Rule
	switch {
	case out.Granted != nil:
		rec.Approval, rec.ApprovalRequest = audit.ApprovalGranted, out.Granted.Request
		rec.ApprovalID, rec.ApprovedBy = out.Granted.ID, tag.ShortKeyID(out.Granted.KID)
	case out.Deny:
		rec.Approval, rec.Decision, rec.ApprovalRequest = audit.ApprovalRequired, audit.Deny, out.Request.ID
		return out.Message
	default: // report mode: the call runs, the record says a rule would have held it
		rec.Approval = audit.ApprovalRequired
		if out.Request.ID == "" {
			rec.ApprovalRequest = tag.RequestID(approval.CallDigest(rec.TagID, approval.CallFacts{Tool: rec.Tool, MCPServer: rec.MCPServer, MCPTool: rec.MCPTool, ArgsSHA256: rec.ArgsSHA256}))
		}
	}
	return ""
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
