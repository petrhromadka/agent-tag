package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/codesign"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const (
	// attachDepth is how many processes above the hook attach looks at.
	attachDepth = 16
	// hookInputLimit caps the hook input attach reads.
	hookInputLimit = 1 << 20
	// hookInputWait is how long attach waits for the hook input to end.
	hookInputWait = 2 * time.Second
	// exitAttachFailed is attach's status for a failure under fail-closed:
	// the status that Claude Code, Codex, Gemini CLI and Cursor treat as
	// "block" where an event can be blocked.
	exitAttachFailed = 2
)

// attach binds a tag to an agent that was not started through 'run': the
// agent's own hook runs it (Claude Code and Codex SessionStart, and the
// like), so attach is a descendant of the agent process, which is what EDR
// records. It finds the agent among its ancestors, verifies the tag and its
// bindings against that process (launch mode "attach:<kind>"), and records
// the attachment in a marker and the launch log. A failure is reported on
// stderr and, unless fail-closed is asked for, does not fail the hook.
func (a *App) attach(args []string) int {
	fs, home := a.flags("attach")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag attach [--tag <id|file>] [--agent <kind>] [--fail-closed]\n\n"+
			"Run from an agent's session-start hook ('agent-tag integrate <agent>' prints the configuration).\n"+
			"Reads the hook input on stdin, finds the agent among the processes above the hook, verifies the\n"+
			"tag against it and records the attachment in a marker file and the launch log.\n\nFlags:\n")
		a.endUsage(fs)
	}
	ref := fs.String("tag", "", "tag to attach: a tag id (default: the machine policy's default_tags for the agent kind and this account)")
	kind := fs.String("agent", "", "the agent the hook belongs to, as a catalog kind (claude-code, codex, gemini-cli, copilot-cli, opencode, ...) or another name such as cursor (default: the nearest catalog agent)")
	gateValue := addGateFlag(fs)
	idf := addIdentityFlags(fs)
	failClosed := fs.Bool("fail-closed", false, "on failure exit with status 2, which agents that can block the hooked event treat as a block (default: the machine policy's attach_fail_closed)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("attach takes no arguments")
		return exitUsage
	}
	if err := idf.check(); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *kind != "" && !kindRe.MatchString(*kind) {
		a.errorf("--agent %q is not an agent kind (lowercase letters, digits and '-')", *kind)
		return exitUsage
	}
	if err := checkGateFlag(*gateValue); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	in := readHookInput(a.Stdin)
	err := a.doAttach(*home, *ref, *kind, in, *gateValue, idf)
	if err == nil {
		return exitOK
	}
	// A gate that was asked to refuse always fails the hook: it was asked
	// for, so it does not depend on fail-closed.
	var gr *gateRefusalError
	if errors.As(err, &gr) {
		a.failf(gr.fix, "not attached: %s", gr.msg)
		return exitAttachFailed
	}
	closed := *failClosed
	if !closed {
		pol, perr := policy.Load()
		closed = perr != nil || (pol != nil && pol.AttachFailClosed)
	}
	if closed {
		a.errorf("not attached: %v", err)
		return exitAttachFailed
	}
	a.errorf("note: not attached, the session goes on untagged: %v", err)
	return exitOK
}

func (a *App) doAttach(home, ref, kind string, in hookInput, gateFlag string, idf *identityFlags) error {
	session := in.Session
	s, err := store.Open(home)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	user := proc.CurrentUser()
	selfStart, _ := proc.StartTime(os.Getpid())
	agent, kind, err := findAgent(kind)
	if err != nil {
		return err
	}
	mode := marker.LaunchAttach + ":" + kind
	rec := launchlog.Record{
		Host: host, User: &user, LauncherPID: os.Getpid(), LauncherStart: preciseOrEmpty(selfStart), Launch: mode,
		AgentPID: agent.PID, AgentStart: marker.Precise(agent.Start), SessionID: session,
		Command: agent.Name, ExePath: agent.Exe,
	}
	if ref == "" {
		if ref, err = defaultTag(kind, user); err != nil {
			return err
		}
	}
	t, v, _, err := a.verifyRef(s, ref, nil, nil, host)
	if err != nil {
		a.logRefusal(rec, ref, t, err)
		return err
	}
	if note := v.registryNote(t, time.Now()); note != "" {
		a.errorf("note: %s", note)
	}
	dir, err := marker.Dir()
	if err != nil {
		return fmt.Errorf("cannot locate marker directory: %w", err)
	}
	prev := attachedMarker(dir, t.ID, agent)
	x, err := agentExe(t, agent, prev)
	if err != nil {
		err = fmt.Errorf("cannot check the tag's executable binding: %w", err)
		a.logRefusal(rec, ref, t, err)
		return err
	}
	if binding.NeedsUPN(t) {
		user.UPN = proc.CurrentUPN()
	}
	// The agent's own command line says what permission mode it runs in.
	var hits []catalog.UnsafeHit
	if ag, _ := catalog.Default().Match(agent.Name, "", agent.CommandLine); ag != nil {
		hits = ag.UnsafeOnCommandLine(agent.CommandLine)
	} else if ag := catalog.Default().Kind(kind); ag != nil {
		hits = ag.UnsafeOnCommandLine(agent.CommandLine)
	}
	permMode, why := binding.ModeFacts(hits)
	link := idf.run(t, time.Now())
	linkState, linkWhy := link.facts()
	if err := binding.Check(t, binding.Facts{User: &user, Exe: x, Launch: mode, Mode: permMode, Why: why, Link: linkState, LinkWhy: linkWhy}); err != nil {
		a.logRefusal(rec, ref, t, err)
		return err
	}
	if link != nil && (prev == nil || prev.SessionID != session) {
		a.errorf("note: %s", link.note())
	}
	if permMode != catalog.ModeInteractive && (prev == nil || prev.SessionID != session) {
		a.errorf("note: the agent runs in %s mode (%s), which the tag allows", permMode, why)
	}
	if prev != nil && prev.SessionID == session {
		return nil // attached already: a resumed session or a later hook of the same one
	}
	// The configuration gate: a session that is not attached yet is checked
	// before it gets a tag. A hook cannot stop every agent from starting (the
	// session goes on after a SessionStart hook fails), so refusing means no
	// tag and no marker, the refused record and the failure status.
	cat := catalog.Default()
	gate, err := a.runGate(s, t, gateFlag, cat, gateKind(cat, []string{kind}, t.Kind), agent.Name, in.CWD)
	if err != nil {
		var gr *gateRefusalError
		if errors.As(err, &gr) {
			a.logGateRefusal(rec, ref, t, gr)
		}
		return err
	}
	// attach is silent when it goes on (agents read hook output): the
	// config-findings record is where a report-mode gate says what it found.
	launchID, err := newLaunchID()
	if err != nil {
		return err
	}
	now := time.Now()
	m := marker.Marker{
		TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose, Hosts: t.Hosts,
		LaunchID: launchID, Command: agent.Name, ExePath: agent.Exe, ExeSHA256: x.SHA256,
		Host: host, User: user, LauncherPID: os.Getpid(), LauncherStart: rec.LauncherStart,
		Started: marker.Now(now), Expires: marker.Now(t.Expires()),
		Launch: mode, AgentPID: agent.PID, AgentStart: rec.AgentStart, SessionID: session,
	}
	pruneAttachMarkers(dir)
	if _, err := marker.Write(dir, m); err != nil {
		return fmt.Errorf("cannot write marker file: %w", err)
	}
	rec.LaunchID = launchID
	rec.TagID, rec.KID, rec.Owner, rec.Agent, rec.Kind = t.ID, t.KID, t.Owner, t.Agent, t.Kind
	a.logGateFindings(launchlog.Path(dir), rec, gate)
	rec.Event, rec.Time = launchlog.Attach, marker.Precise(now)
	rec.ExeSHA256, rec.ExeSigner = x.SHA256, x.Signer()
	link.record(&rec)
	a.appendLog(launchlog.Path(dir), rec)
	return nil
}

// findAgent returns the agent process the hook runs under and its kind:
//
//   - for a kind in the agent catalog, or no kind, the nearest process
//     above the hook that the catalog recognizes as that kind (any kind);
//   - for another kind (an editor's built-in agent such as Cursor's), the
//     nearest process above the hook that is not a shell; when the catalog
//     recognizes it, its catalog kind counts (cursor-agent for Cursor's
//     command line agent).
func findAgent(kind string) (proc.Info, string, error) {
	cat := catalog.Default()
	known := cat.Kind(kind)
	var above []proc.Info
	var agent proc.Info
	found := ""
	err := proc.WalkAncestors(os.Getpid(), attachDepth, func(p proc.Info) bool {
		above = append(above, p)
		ag, _ := cat.Match(p.Name, "", p.CommandLine)
		switch {
		case ag != nil && (kind == "" || ag.Kind == kind):
			agent, found = p, ag.Kind
		case kind != "" && known == nil && !cat.IsShell(p.Name):
			agent, found = p, kind
			if ag != nil {
				found = ag.Kind
			}
		}
		return found != ""
	})
	switch {
	case err != nil:
		return proc.Info{}, "", fmt.Errorf("cannot read the processes above this hook: %w", err)
	case found != "":
		return agent, found, nil
	case known != nil:
		return proc.Info{}, "", fmt.Errorf("no %s process among the processes above this hook (%s)", known.Name, describeChain(above))
	case kind == "":
		return proc.Info{}, "", fmt.Errorf("no agent the catalog knows among the processes above this hook (%s)", describeChain(above))
	}
	return proc.Info{}, "", fmt.Errorf("only shells above this hook (%s)", describeChain(above))
}

func describeChain(ps []proc.Info) string {
	parts := make([]string, 0, len(ps))
	for _, p := range ps {
		name := p.Name
		if name == "" {
			name = "?"
		}
		parts = append(parts, fmt.Sprintf("%s %d", name, p.PID))
	}
	return strings.Join(parts, " < ")
}

// agentExe gathers the facts about the agent's image that the tag's exe
// bindings need, and no more: hashing a large agent binary takes longer than
// a hook should. A marker of an earlier attach to the same process supplies
// the hash.
func agentExe(t *tag.Tag, agent proc.Info, prev *marker.Marker) (*binding.Exe, error) {
	x := &binding.Exe{Path: agent.Exe, SignErr: binding.ErrSignatureNotRead}
	needHash := false
	for _, e := range t.Exe {
		if strings.HasPrefix(e, "sha256:") {
			needHash = true
		}
	}
	if needHash {
		if prev != nil && prev.ExeSHA256 != "" && prev.ExePath == agent.Exe {
			x.SHA256 = prev.ExeSHA256
		} else {
			h, err := proc.ExeSHA256(agent.PID)
			if err != nil {
				return nil, err
			}
			x.SHA256 = h
		}
	}
	if binding.NeedsSignature(t) {
		if agent.Exe == "" {
			return nil, fmt.Errorf("cannot read the executable path of process %d", agent.PID)
		}
		x.Sign, x.SignErr = codesign.Inspect(agent.Exe)
	}
	return x, nil
}

// attachedMarker returns the marker of an earlier attach of the tag to the
// same agent process, if there is one.
func attachedMarker(dir, tagID string, agent proc.Info) *marker.Marker {
	data, err := os.ReadFile(filepath.Join(dir, marker.FileName(tagID, agent.PID)))
	if err != nil {
		return nil
	}
	var m marker.Marker
	if json.Unmarshal(data, &m) != nil || m.TagID != tagID || !marker.IsAttach(m.Launch) || m.AgentPID != agent.PID {
		return nil
	}
	start, err := time.Parse(time.RFC3339Nano, m.AgentStart)
	if err != nil || !proc.SameStart(start, agent.Start) {
		return nil
	}
	return &m
}

// pruneAttachMarkers removes attach markers whose agent has exited: no
// process removes them when the agent ends.
func pruneAttachMarkers(dir string) {
	entries, err := marker.Scan(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if marker.IsAttach(e.Launch) && (!e.Alive || agentReplaced(e)) {
			_ = marker.Remove(e.Path)
		}
	}
}

// agentReplaced reports whether the process id an attach marker names now
// belongs to another process: the agent exited and its pid was reused.
func agentReplaced(e marker.Entry) bool {
	recorded, err := time.Parse(time.RFC3339Nano, e.AgentStart)
	if err != nil {
		return false
	}
	started, err := proc.StartTime(e.AgentPID)
	return err == nil && !proc.SameStart(started, recorded)
}

// hookInput is what attach uses of the JSON an agent writes to a hook's
// stdin.
type hookInput struct {
	// Session is the agent's own session id, "" when the input has none.
	Session string
	// CWD is the agent's working directory when it says one, as an absolute
	// path, else "".
	CWD string
}

// readHookInput reads the JSON an agent writes to a hook's stdin and
// returns the agent's session id and working directory from it. It stops at
// the end of the first JSON value, so an agent that keeps stdin open does not
// delay it, waits at most hookInputWait for a value that does not come, and
// does not read a terminal.
func readHookInput(r io.Reader) hookInput {
	if r == nil {
		return hookInput{}
	}
	if f, ok := r.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return hookInput{}
		}
	}
	ch := make(chan map[string]any, 1)
	go func() {
		var in map[string]any
		if json.NewDecoder(io.LimitReader(r, hookInputLimit)).Decode(&in) != nil {
			in = nil
		}
		ch <- in
	}()
	var in map[string]any
	select {
	case in = <-ch:
	case <-time.After(hookInputWait):
		return hookInput{}
	}
	var out hookInput
	// Most agents (Claude Code, Codex, Gemini CLI, Cursor, Copilot CLI's
	// PascalCase events, Goose, Crush, Kiro, Qwen Code, Droid, Kimi Code,
	// Mistral Vibe) write session_id; Copilot CLI's camelCase events
	// sessionId; Antigravity conversationId; Cline taskId.
	for _, k := range []string{"session_id", "sessionId", "sessionID", "conversationId", "taskId"} {
		if v, ok := in[k].(string); ok && v != "" {
			out.Session = cleanSession(v)
			break
		}
	}
	// Claude Code, Codex and Gemini CLI name the working directory cwd (a
	// common input field of every Claude Code hook event).
	if v, ok := in["cwd"].(string); ok && filepath.IsAbs(v) && !strings.ContainsRune(v, 0) {
		out.CWD = filepath.Clean(v)
	}
	return out
}

// maxSession bounds a session id, in bytes.
const maxSession = 256

// cleanSession keeps a session id printable and short: it comes from the
// agent and ends up in files that people and log shippers read.
func cleanSession(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxSession {
		cut := maxSession
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// kindRe matches agent kinds, as tags and the catalog name them.
var kindRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
