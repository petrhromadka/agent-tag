package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/enforce"
	"github.com/petrhromadka/agent-tag/internal/halt"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// defaultGrace is how long an agent has to exit after the request before it
// is killed.
const defaultGrace = 10 * time.Second

// alertTimeout bounds one --alert-exec command.
const alertTimeout = 10 * time.Second

// enforceFlag is --enforce: a bare --enforce means report, --enforce=report
// and --enforce=stop say it.
type enforceFlag struct{ mode enforce.Mode }

func (f *enforceFlag) String() string { return string(f.mode) }

func (f *enforceFlag) Set(v string) error {
	switch strings.ToLower(v) {
	case "true":
		f.mode = enforce.ModeReport
	case "false":
		f.mode = enforce.ModeOff
	default:
		m, err := enforce.ParseMode(v)
		if err != nil {
			return err
		}
		f.mode = m
	}
	return nil
}

func (f *enforceFlag) IsBoolFlag() bool { return true }

// enforceFlags are the flags 'watch --enforce' and 'enforce' share.
type enforceFlags struct {
	mode      *enforceFlag // watch
	stop      *bool        // enforce
	grace     *time.Duration
	alertExec *string
	notify    *bool
	// maxStops and noClockGuard are the circuit breaker of stop mode.
	maxStops     *int
	noClockGuard *bool
}

func addEnforceFlags(fs *flag.FlagSet, oneShot bool) *enforceFlags {
	f := &enforceFlags{}
	if oneShot {
		f.stop = fs.Bool("stop", false, "end the agents that fail (SIGTERM to the process tree, SIGKILL after --grace; Windows: TerminateProcess); without it only report them")
	} else {
		f.mode = &enforceFlag{}
		fs.Var(f.mode, "enforce", "check the running agents against the current revocations and expiry: --enforce (or =report) logs and alerts, --enforce=stop also ends the agents whose tag no longer holds")
	}
	f.grace = fs.Duration("grace", defaultGrace, "with stop: how long an agent has to exit after SIGTERM before it is killed (no effect on Windows)")
	f.alertExec = fs.String("alert-exec", "", "run this program for every enforced record, with the record as one JSON line on stdin (no shell; 10 s limit)")
	f.maxStops = fs.Int("max-stops", enforce.DefaultMaxStops, "with stop: the most agents one pass ends (the rest wait for the next pass, and an enforce-suspended record says so); 0 for no limit")
	f.noClockGuard = fs.Bool("no-clock-guard", false, "with stop: do not refuse to stop anything when more than half of the verified agents turn expired in one pass (what a clock that jumped ahead looks like)")
	f.notify = fs.Bool("notify", false, "show a desktop notification for every enforced record (notify-send, osascript or PowerShell; needs the desktop user's session)")
	return f
}

// enforcer judges the agents of every scan and, in stop mode, ends the ones
// whose tag no longer holds.
type enforcer struct {
	a        *App
	mode     enforce.Mode
	untagged bool
	stopper  *enforce.Stopper
	// halted reads the emergency halt orders in force (docs/halt.md), on
	// every pass, so that a halt and its clearing take effect without a
	// restart; nil reads none.
	halted func() halt.State
	// signals reads the Shared Signals events this machine received, on every
	// pass (docs/shared-signals.md); nil reads none.
	signals func() ssf.State
	alert   string
	notify  bool
	// guard is the circuit breaker of stop mode; suspended is the key of the
	// last suspension a watch recorded, so that one that goes on is recorded
	// once.
	guard     enforce.Guard
	suspended string
	// seen is the last (reason, outcome) recorded per agent, so that a watch
	// records an agent once.
	seen       map[watchKey]seenEnforce
	notifyNote bool
	dedupe     bool
}

type seenEnforce struct{ reason, outcome string }

// parseStart reads the start time of a record or a report row.
func parseStart(s string) (time.Time, bool) {
	t, err := telemetry.ParseTime(s)
	return t, err == nil && !t.IsZero()
}

// newEnforcer reads the flags and the machine policy. asked is what the
// command line asks for; the policy can only raise it. A one-shot command
// (not dedupe) reports at least. It returns nil, with ok, when nothing asks
// for enforcement.
func (a *App) newEnforcer(asked enforce.Mode, f *enforceFlags, dedupe bool) (*enforcer, int, bool) {
	mode := asked
	if !dedupe && mode == enforce.ModeOff {
		mode = enforce.ModeReport
	}
	pol, err := policy.Load()
	if err != nil {
		a.errorf("%v", err)
		return nil, exitInvalid, false
	}
	e := &enforcer{a: a, mode: mode, alert: *f.alertExec, notify: *f.notify, seen: map[watchKey]seenEnforce{}, dedupe: dedupe}
	if pol != nil {
		if pm, _ := enforce.ParseMode(pol.Enforce); enforce.Strongest(pm, mode) != mode {
			if asked != enforce.ModeOff {
				a.errorf("note: the machine policy sets enforce: %s, which the command line cannot lower", pol.Enforce)
			}
			e.mode = pm
		}
		e.untagged = pol.UntaggedStop
	}
	if e.mode == enforce.ModeOff {
		if e.alert != "" || e.notify {
			a.errorf("--alert-exec and --notify need --enforce")
			return nil, exitUsage, false
		}
		return nil, exitOK, true
	}
	if *f.grace < 0 {
		a.errorf("--grace must not be negative")
		return nil, exitUsage, false
	}
	if *f.maxStops < 0 {
		a.errorf("--max-stops must not be negative (0 is no limit)")
		return nil, exitUsage, false
	}
	e.guard = enforce.Guard{MaxStops: *f.maxStops, NoClockGuard: *f.noClockGuard}
	if e.alert != "" {
		if _, err := exec.LookPath(e.alert); err != nil {
			a.errorf("--alert-exec: %v", err)
			return nil, exitUsage, false
		}
	}
	e.stopper = &enforce.Stopper{Sys: enforce.Real{}, Grace: *f.grace}
	return e, exitOK, true
}

// seed remembers what an earlier run recorded, from the launch log records
// read at the start, so that a restarted watch does not record an agent that
// is already recorded for the same reason.
func (e *enforcer) seed(recs []launchlog.Record, device string) {
	for _, r := range recs {
		if r.Event != launchlog.Enforced || r.Host != device || r.AgentPID <= 0 {
			continue
		}
		start, ok := parseStart(r.AgentStart)
		if !ok {
			continue
		}
		e.seen[watchKey{r.AgentPID, start}] = seenEnforce{r.Reason, r.Outcome}
	}
}

// enforceItem is one agent the enforcer acts on in a pass.
type enforceItem struct {
	f   enforce.Finding
	key watchKey
	job *enforce.Job
	res enforce.Result
}

// apply judges the agents of a scan and returns the enforced records, which
// it has already acted on (stopped the agents, in stop mode) but not
// written. A watch records an agent once for each reason and outcome.
func (e *enforcer) apply(res *scanResult, device string) []launchlog.Record {
	type item = enforceItem
	byPID := map[int]proc.Info{}
	for _, p := range res.snap.Procs {
		byPID[p.PID] = p
	}
	live := map[watchKey]bool{}
	var halted halt.State
	if e.halted != nil {
		halted = e.halted()
	}
	var signals ssf.State
	if e.signals != nil {
		signals = e.signals()
	}
	var items []*item
	for i := range res.rep.Processes {
		row := &res.rep.Processes[i]
		if row.Role != reconcile.RoleAgent {
			continue
		}
		start, ok := parseStart(row.Start)
		if !ok {
			continue
		}
		k := watchKey{row.PID, start}
		live[k] = true
		f, ok := enforce.Decide(row, e.untagged)
		if !ok {
			f, ok = haltFinding(row, halted)
		}
		if !ok {
			f, ok = ssfFinding(row, signals)
		}
		if !ok {
			continue
		}
		prev, had := e.seen[k]
		if e.dedupe && had && prev.reason == f.Reason {
			if e.mode == enforce.ModeReport || prev.outcome == launchlog.OutcomeDenied || prev.outcome == launchlog.OutcomeSkipped {
				continue
			}
		}
		items = append(items, &item{f: f, key: k})
	}
	for k := range e.seen {
		if !live[k] {
			delete(e.seen, k)
		}
	}
	if len(items) == 0 {
		e.suspended = ""
		return nil
	}
	var suspension *launchlog.Record
	if e.mode == enforce.ModeStop {
		items, suspension = e.guardPass(res, items, device)
	}
	if len(items) == 0 {
		return e.suspensionRecords(suspension)
	}
	var jobs []*enforce.Job
	for _, it := range items {
		root, ok := byPID[it.key.pid]
		if !ok {
			root = proc.Info{PID: it.key.pid, Start: it.key.start}
		}
		it.job = &enforce.Job{Tree: enforce.Tree(res.snap.Procs, root), User: root.User}
		if it.f.Row.Account != nil {
			it.job.User = proc.User{ID: it.f.Row.Account.ID, Name: it.f.Row.Account.Name}
		}
		if e.mode == enforce.ModeStop {
			jobs = append(jobs, it.job)
		}
	}
	if len(jobs) > 0 {
		for i, r := range e.stopper.Stop(jobs) {
			for _, it := range items {
				if it.job == jobs[i] {
					it.res = r
				}
			}
		}
	}
	var out []launchlog.Record
	for _, it := range items {
		rec := watchRecord(it.f.Row, device, time.Now())
		rec.Event, rec.Reason = launchlog.Enforced, it.f.Reason
		rec.Action, rec.Pids = e.mode.Action(), enforce.IDs(it.job.Tree)
		rec.Time = marker.Precise(time.Now())
		rec.Detail = it.f.Detail
		if e.mode == enforce.ModeReport {
			rec.Outcome = launchlog.OutcomeReported
			rec.Detail += "; report mode: the agent was not stopped"
		} else {
			rec.Outcome = it.res.Outcome
			rec.Detail += "; " + it.res.Detail
		}
		e.seen[it.key] = seenEnforce{rec.Reason, rec.Outcome}
		out = append(out, rec)
	}
	return append(out, e.suspensionRecords(suspension)...)
}

// guardPass applies the circuit breaker to the findings of a pass in stop
// mode: it returns the items that may be stopped and, when some are held
// back, the enforce-suspended record that says so.
func (e *enforcer) guardPass(res *scanResult, items []*enforceItem, device string) ([]*enforceItem, *launchlog.Record) {
	verified := 0
	for i := range res.rep.Processes {
		if enforce.Verified(&res.rep.Processes[i]) {
			verified++
		}
	}
	findings := make([]enforce.Finding, len(items))
	for i, it := range items {
		findings[i] = it.f
	}
	_, s := e.guard.Check(findings, verified)
	if s == nil {
		e.suspended = ""
		return items, nil
	}
	held := map[*reconcile.Row]bool{}
	for _, f := range s.Held {
		held[f.Row] = true
	}
	var keep []*enforceItem
	var pids []int
	for _, it := range items {
		if held[it.f.Row] {
			pids = append(pids, it.f.Row.PID)
			continue
		}
		keep = append(keep, it)
	}
	key := fmt.Sprintf("%s|%d", s.Reason, len(s.Held))
	if e.dedupe && key == e.suspended {
		return keep, nil // a suspension that goes on was recorded when it began
	}
	e.suspended = key
	rec := launchlog.Record{
		Time: marker.Precise(time.Now()), Host: device, Event: launchlog.EnforceSuspended,
		Reason: s.Reason, Action: launchlog.ActionStop, Pids: pids, Detail: s.Detail,
	}
	if s.Reason == enforce.ReasonClockJump {
		rec.Outcome = launchlog.OutcomeSuspended
	} else {
		rec.Outcome = launchlog.OutcomeLimited
	}
	return keep, &rec
}

// suspensionRecords is the record of a suspension as a list of records.
func (e *enforcer) suspensionRecords(r *launchlog.Record) []launchlog.Record {
	if r == nil {
		return nil
	}
	return []launchlog.Record{*r}
}

// haltFinding is the finding for a tagged agent that an emergency halt order
// covers: every tagged agent for an order without an owner, else the agents
// whose tag names the owner's key. Untagged agents are not the halt's to stop.
func haltFinding(row *reconcile.Row, st halt.State) (enforce.Finding, bool) {
	if len(st) == 0 || row.TagID == "" {
		return enforce.Finding{}, false
	}
	e := st.For(row.TagID)
	if e == nil {
		return enforce.Finding{}, false
	}
	detail := "an emergency halt is in force (" + e.ID() + ")"
	if r := e.Reason(); r != "" {
		detail += ": " + r
	}
	return enforce.Finding{Reason: enforce.ReasonHalted, Detail: detail, Row: row}, true
}

// alerts runs --alert-exec and --notify for the records, together, and
// waits for them.
func (e *enforcer) alerts(recs []launchlog.Record) {
	if e.alert == "" && !e.notify {
		return
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	problem := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		e.a.errorf(format, args...)
	}
	for _, rec := range recs {
		if e.alert != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := runAlert(e.alert, rec); err != nil {
					problem("--alert-exec %s: %v", e.alert, err)
				}
			}()
		}
		if e.notify {
			wg.Add(1)
			go func() {
				defer wg.Done()
				title, body := notifyText(rec)
				if err := enforce.Notify(title, body); err != nil {
					mu.Lock()
					first := !e.notifyNote
					e.notifyNote = true
					mu.Unlock()
					if first {
						problem("--notify: %v", err)
					}
				}
			}()
		}
	}
	wg.Wait()
}

// runAlert runs the program with the record as a JSON line on its stdin.
func runAlert(program string, rec launchlog.Record) error {
	rec.V = launchlog.Version
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), alertTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, program)
	c.Stdin = bytes.NewReader(append(line, '\n'))
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("did not finish in %s", alertTimeout)
		}
		msg := strings.TrimSpace(out.String())
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, oneLine(msg))
		}
		return err
	}
	return nil
}

// notifyText is the title and body of the desktop notification of a record.
func notifyText(r launchlog.Record) (title, body string) {
	if r.Event == launchlog.EnforceSuspended {
		return "agent-tag held back from stopping agents", oneLine(r.Detail)
	}
	switch r.Outcome {
	case launchlog.OutcomeTerminated, launchlog.OutcomeKilled:
		title = "agent-tag stopped an agent"
	case launchlog.OutcomeReported:
		title = "agent-tag: an agent runs without a valid tag"
	case launchlog.OutcomeDenied:
		title = "agent-tag could not stop an agent"
	default:
		title = "agent-tag: " + r.Outcome
	}
	body = fmt.Sprintf("%s (pid %d): %s", enforcedName(r), r.AgentPID, r.Reason)
	if r.Owner != "" {
		body += ", tag of " + oneLine(r.Owner)
	}
	return title, body
}

func enforcedName(r launchlog.Record) string {
	if r.ExePath == "" {
		return "agent"
	}
	return filepath.Base(strings.ReplaceAll(r.ExePath, `\`, "/"))
}

// describeEnforced is the line watch and enforce print for an enforced
// record, for example "2026-12-06T10:00:05Z enforced claude (pid 4243):
// revoked, terminated (stop), tag agt2_... of Platform team".
func describeEnforced(r launchlog.Record) string {
	when := r.Time
	if t, err := time.Parse(time.RFC3339Nano, r.Time); err == nil {
		when = t.UTC().Format(time.RFC3339)
	}
	if r.Event == launchlog.EnforceSuspended {
		return fmt.Sprintf("%s %s: %s, %s (%s)", when, r.Event, r.Reason, r.Outcome, r.Action)
	}
	s := fmt.Sprintf("%s %s %s (pid %d): %s, %s (%s)", when, r.Event, enforcedName(r), r.AgentPID, r.Reason, r.Outcome, r.Action)
	if r.TagID != "" {
		s += ", tag " + r.TagID
		if r.Owner != "" {
			s += " of " + oneLine(r.Owner)
		}
	}
	return s
}

func (a *App) enforceCmd(args []string) int {
	fs, home := a.flags("enforce")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag enforce [--stop] [--grace 10s] [flags]\n\n"+
			"Checks the agents that run now against this machine's current revocations and tag expiry, once.\n"+
			"An agent whose tag was revoked, expired, is not yet valid or fails a binding is reported (and\n"+
			"appended to the launch log as an 'enforced' record). Nothing is stopped unless --stop is given, or\n"+
			"the machine policy says enforce: stop. With --stop, the agent and the processes it started get\n"+
			"SIGTERM, and SIGKILL after --grace (Windows: TerminateProcess). Untagged agents are never touched\n"+
			"unless the machine policy says untagged: stop. A pass ends at most --max-stops agents and none when\n"+
			"most of the verified agents turned expired at once (a clock that jumped ahead). Pull the registries\n"+
			"first ('agent-tag pull') so that the revocations are current.\n\nFlags:\n")
		a.endUsage(fs)
	}
	asJSON := a.jsonFlag(fs)
	ef := addEnforceFlags(fs, true)
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	asked := enforce.ModeOff
	if *ef.stop {
		asked = enforce.ModeStop
	}
	e, code, ok := a.newEnforcer(asked, ef, false)
	if !ok {
		return code
	}
	t, code, ok := a.newTracker(tf)
	if !ok {
		return code
	}
	e.halted = func() halt.State { return haltState(t.store) }
	e.signals = ssfState(t.store)
	res, err := t.scan(time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, n := range res.notes {
		a.errorf("note: %s", n)
	}
	recs := e.apply(res, t.device)
	for _, r := range recs {
		if err := launchlog.Append(t.log.Path, r); err != nil {
			a.errorf("cannot write launch log %s: %v", t.log.Path, err)
		}
	}
	e.alerts(recs)
	a.newSSFWatch(t.store).emit(res, nil, recs)
	code = exitOK
	for _, r := range recs {
		if r.Outcome == launchlog.OutcomeDenied || r.Outcome == launchlog.OutcomeFailed || r.Event == launchlog.EnforceSuspended {
			code = exitInvalid
		}
	}
	if *asJSON {
		out := recs
		if out == nil {
			out = []launchlog.Record{}
		}
		for i := range out {
			out[i].V = launchlog.Version
		}
		if rc := a.printJSON(out); rc != exitOK {
			return rc
		}
		return code
	}
	if len(recs) == 0 {
		fmt.Fprintf(a.Stdout, "%d agents on %s: none fails its tag\n", res.rep.Counts.Agents, t.device)
	}
	for _, r := range recs {
		fmt.Fprintln(a.Stdout, describeEnforced(r))
		fmt.Fprintf(a.Stdout, "    %s\n", oneLine(r.Detail))
	}
	if e.mode == enforce.ModeReport && len(recs) > 0 {
		fmt.Fprintln(a.Stdout, "\nNothing was stopped. Run it with --stop to end these agents.")
	}
	return code
}
