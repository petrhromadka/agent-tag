package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/enforce"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/tui"
)

// gatewayRefresh is how long a gateway log is not read again when it did
// not change: the correlation also follows the launches, so it is redone
// now and then.
const gatewayRefresh = 30 * time.Second

// topSource feeds the interface: the same scan as 'agent-tag scan' and
// 'watch', reshaped for the screen.
type topSource struct {
	t        *tracker
	gateways []string
	// gwStamp and gwRead remember the gateway log files as last read.
	gwStamp string
	gwRead  time.Time
	gw      *tui.Gateway
	// gwNotes are the problems of the last read of the gateway logs, kept
	// for the scans that do not read them again.
	gwNotes []string
	// feed follows the action logs and OpenTelemetry files of the Activity
	// tab; named are the paths the user gave, whose absence is worth a note.
	feed  *activityFeed
	named map[string]bool
	// approvalDir is the approvals directory the Pending tab reads, and
	// approvers the keys whose approvals count (nil: none do).
	approvalDir string
	approvers   func() (tag.TrustSet, error)
	// fwdRoot is the state directory whose forward/ cursors the notes of a
	// lagging sink are made from; fwdAt and fwdNote cache the last look, which
	// reads the logs after each cursor.
	fwdRoot string
	fwdAt   time.Time
	fwdNote []string
}

// Fetch scans once. The launch log records it returns are only those
// appended since the last call.
func (s *topSource) Fetch(now time.Time) (tui.Data, error) {
	s.t.gateways = nil
	if len(s.gateways) > 0 {
		if stamp := gatewayStamp(s.gateways); stamp != s.gwStamp || now.Sub(s.gwRead) >= gatewayRefresh || s.gw == nil {
			s.t.gateways, s.gwStamp, s.gwRead = s.gateways, stamp, now
		}
	}
	res, err := s.t.scan(now)
	if err != nil {
		return tui.Data{}, err
	}
	d := topData(res, s.t.device, s.t.log.Path)
	if s.t.gateways != nil {
		s.gw = topGateway(res, s.gateways)
		addGatewayUse(s.gw, s.gateways)
	}
	if s.t.gateways != nil {
		s.gwNotes = s.gwNotes[:0]
		for _, n := range d.Notes {
			if strings.HasPrefix(n, reconcile.GatewayFormat+" ") || strings.HasPrefix(n, "gateway log ") {
				s.gwNotes = append(s.gwNotes, n)
			}
		}
	} else {
		d.Notes = append(d.Notes, s.gwNotes...)
	}
	d.Gateway = s.gw
	if s.feed != nil {
		var notes []string
		d.NewActivity, notes = s.feed.poll(s.named)
		d.ActivityFiles = s.feed.names
		d.Notes = append(d.Notes, notes...)
	}
	d.Notes = append(d.Notes, s.forwardNotes(now)...)
	d.ApprovalDir = s.approvalDir
	if s.approvalDir != "" {
		var trust tag.TrustSet
		if s.approvers != nil {
			var terr error
			if trust, terr = s.approvers(); terr != nil {
				d.Notes = append(d.Notes, "approver keys: "+terr.Error()+" (no approval counts as in force)")
			}
		}
		entries, err := approval.Scan(s.approvalDir, now, trust)
		if err != nil {
			d.Notes = append(d.Notes, "approvals: "+err.Error())
		}
		d.Approvals = topApprovals(entries)
	}
	return d, nil
}

// forwardRefresh is how long the state of the event sinks is not read again.
const forwardRefresh = 15 * time.Second

// forwardNotes says which sinks of 'agent-tag forward' lag ("forwarding: 12
// behind (hec)") or stopped at a chain break, for the notes of the screen. A
// machine that forwards nothing has none.
func (s *topSource) forwardNotes(now time.Time) []string {
	if s.fwdRoot == "" {
		return nil
	}
	if !s.fwdAt.IsZero() && now.Sub(s.fwdAt) < forwardRefresh {
		return s.fwdNote
	}
	s.fwdAt, s.fwdNote = now, nil
	sinks, _, _ := sinkStates(s.fwdRoot)
	for _, k := range sinks {
		switch {
		case k.Break != nil && !k.Break.Accepted:
			s.fwdNote = append(s.fwdNote, "forwarding: "+k.Name+" stopped at a chain break in the "+k.Break.Log+" log ('agent-tag doctor')")
		case len(k.Lost) > 0:
			s.fwdNote = append(s.fwdNote, "forwarding: "+k.Name+" lost its place in the "+strings.Join(k.Lost, ", ")+" log ('agent-tag doctor')")
		case k.lagging(now):
			s.fwdNote = append(s.fwdNote, "forwarding: "+k.behindText()+" behind ("+k.Name+")")
		}
	}
	return s.fwdNote
}

// topApprovals reshapes the requests of the approvals directory for the
// Pending tab.
func topApprovals(entries []approval.Entry) []tui.Approval {
	out := make([]tui.Approval, 0, len(entries))
	for _, e := range entries {
		r := e.Request
		created, _ := time.Parse(time.RFC3339Nano, r.Created)
		a := tui.Approval{Request: r.ID, Surface: r.Surface, State: e.State, Tool: r.Tool, Detail: r.Detail, Rule: r.Rule, Message: r.Message,
			TagID: r.Tag, Kind: r.Kind, Host: r.Host, Launch: r.Launch, Session: r.Session, Count: r.Count,
			Created: created, Last: r.LastTime(), Previous: e.Previous, Command: r.Command()}
		if e.Approval != nil {
			a.Expires, a.Once, a.ApprovedBy = e.Approval.Expires(), e.Approval.Once, tag.ShortKeyID(e.Approval.KID)
		}
		out = append(out, a)
	}
	return out
}

// gatewayStamp identifies the state of the gateway log files.
func gatewayStamp(files []string) string {
	var b strings.Builder
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", f, fi.Size(), fi.ModTime().UnixNano())
		} else {
			b.WriteString(f + ":missing;")
		}
	}
	return b.String()
}

// classOf maps a verdict to the class 'top' shows.
func classOf(verdict string, mine bool) tui.Class {
	switch verdict {
	case reconcile.Verified:
		if mine {
			return tui.ClassMine
		}
		return tui.ClassVerified
	case reconcile.OtherOwner:
		return tui.ClassOther
	case reconcile.ClaimInvalid:
		return tui.ClassInvalid
	}
	return tui.ClassUntagged
}

// topData reshapes a scan for the screen.
func topData(res *scanResult, device, logPath string) tui.Data {
	rep := res.rep
	d := tui.Data{Time: res.snap.Time, Device: device, LogPath: logPath}
	ppid := map[int]int{}
	names := map[int]string{}
	for _, p := range res.snap.Procs {
		ppid[p.PID] = p.PPID
		names[p.PID] = p.Name
	}
	for i := range rep.Processes {
		r := &rep.Processes[i]
		if r.Role != reconcile.RoleAgent {
			continue
		}
		start, _ := telemetry.ParseTime(r.Start)
		a := tui.Agent{
			Device: r.Device, PID: r.PID, Start: start,
			Class: classOf(r.Verdict, r.Mine), Verdict: r.Verdict, Reason: r.Reason, Detail: r.Detail,
			Name: r.Name, CatalogAgent: r.CatalogAgent, Agent: r.Agent, Owner: r.Owner, Purpose: r.Purpose,
			TagID: r.TagID, KID: r.KID, Launch: r.Launch, TagSource: r.TagSource, ClaimsMyKey: r.ClaimsMyKey,
			Image: r.Image, SHA256: r.SHA256, Signer: r.Signer, Notes: r.Notes,
			ToolScope: r.ToolScope.Lines(),
			Tree:      agentTree(rep, r, ppid),
		}
		if r.Frameworks != nil {
			a.Frameworks = *r.Frameworks
		}
		for _, l := range r.Listens {
			a.Listens = append(a.Listens, tui.Listen{Addr: l.Addr, Port: l.Port, Exposed: l.Exposed})
		}
		for _, f := range r.Findings {
			switch f.Finding {
			case reconcile.FindingExposedListener, reconcile.FindingRunnerUntagged, reconcile.FindingDetachedAgent:
				a.Findings = append(a.Findings, f.Finding+": "+f.Detail)
			}
		}
		if d := r.Detached; d != nil {
			a.Detached = "attributed to launch " + d.LaunchID + " of tag " + d.TagID + " by the launch marker in its environment; the launcher has exited, so nothing verifies it"
		}
		for _, l := range r.Identities() {
			a.Identities = append(a.Identities, tui.Identity{Label: l.Label, Value: l.Value, State: l.State})
		}
		if f, ok := enforce.Decide(r, false); ok {
			a.Lapse = f.Reason
		}
		if rec, ok := res.enforced[watchKey{r.PID, start}]; ok {
			when, _ := telemetry.ParseTime(rec.Time)
			a.Enforce = &tui.Enforced{Time: when, Action: rec.Action, Outcome: rec.Outcome, Reason: rec.Reason, Detail: rec.Detail}
		}
		if r.Account != nil {
			a.Account = accountText(r.Account)
		}
		if r.Launcher != nil {
			a.Launcher = "pid " + strconv.Itoa(r.Launcher.PID)
			name := r.Launcher.Name
			if name == "" {
				name = names[r.Launcher.PID]
			}
			if name != "" {
				a.Launcher += " " + name
			}
		}
		d.Agents = append(d.Agents, a)
	}
	for _, rec := range res.recs {
		d.NewEvents = append(d.NewEvents, topEvent(rec))
	}
	d.Notes = append(d.Notes, res.notes...)
	d.Notes = append(d.Notes, rep.Problems...)
	return d
}

// agentTree lists the processes below an agent, depth first, as scan prints
// them: by parent process id, those whose parent the snapshot lacks flat
// at the end.
func agentTree(rep *reconcile.Report, r *reconcile.Row, ppid map[int]int) []tui.TreeNode {
	below := map[int][]*reconcile.Row{}
	for i := range rep.Processes {
		d := &rep.Processes[i]
		if d.Role != reconcile.RoleDescendant || d.AgentProcess == nil || d.AgentProcess.PID != r.PID || d.AgentProcess.Start != r.Start || d.Device != r.Device {
			continue
		}
		below[ppid[d.PID]] = append(below[ppid[d.PID]], d)
	}
	var out []tui.TreeNode
	var walk func(pid, depth int)
	walk = func(pid, depth int) {
		kids := below[pid]
		sort.Slice(kids, func(i, j int) bool { return kids[i].PID < kids[j].PID })
		delete(below, pid)
		for _, d := range kids {
			out = append(out, tui.TreeNode{Depth: depth, Name: oneLine(d.Name), PID: d.PID})
			if depth < 32 {
				walk(d.PID, depth+1)
			}
		}
	}
	walk(r.PID, 0)
	var rest []*reconcile.Row
	for _, ds := range below {
		rest = append(rest, ds...)
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].PID < rest[j].PID })
	for _, d := range rest {
		out = append(out, tui.TreeNode{Name: oneLine(d.Name), PID: d.PID})
	}
	return out
}

// topEvent reshapes a launch log record.
func topEvent(r launchlog.Record) tui.Event {
	t, _ := telemetry.ParseTime(r.Time)
	e := tui.Event{
		Time: t, Kind: r.Event, Host: r.Host, PID: r.ChildPID, TagID: r.TagID, Owner: r.Owner, Launch: r.Launch,
		Verdict: r.Verdict, Reason: r.Reason, Detail: r.Detail, Mine: r.Mine, Exe: r.ExePath, LaunchID: r.LaunchID,
		Action: r.Action, Outcome: r.Outcome,
	}
	if r.AgentPID > 0 {
		e.PID = r.AgentPID
	}
	switch rest, isConfig := strings.CutPrefix(r.Reason, launchlog.ReasonConfig+": "); {
	case r.Event == launchlog.ConfigFindings:
		// The gate went ahead and recorded what no allow-list approves.
		e.Kind, e.Reason = "config", launchlog.ReasonConfig
		e.Detail = fmt.Sprintf("%d on no allow-list, gate %s", max(r.ConfigTotal, len(r.Config)), r.Gate)
	case r.Event == launchlog.Refused && isConfig:
		// The gate refused: the reason is "config", the rest says what.
		e.Reason, e.Detail = launchlog.ReasonConfig, rest
	}
	if r.Verdict != "" {
		e.Class = classOf(r.Verdict, r.Mine)
	}
	switch {
	case r.ExePath != "":
		e.Name = filepath.Base(strings.ReplaceAll(r.ExePath, `\`, "/"))
	case r.CatalogAgent != "":
		e.Name = r.CatalogAgent
	default:
		e.Name = r.Agent
	}
	if r.CatalogAgent != "" && r.Event != launchlog.Start && r.Event != launchlog.Stop {
		e.Name = r.CatalogAgent
	}
	if r.User != nil {
		e.User = r.User.Name
		if e.User == "" {
			e.User = r.User.ID
		}
	}
	if r.ExitCode != nil {
		e.Exit, e.HasExit = *r.ExitCode, true
	}
	return e
}

// topGateway reshapes the gateway correlation of a scan.
func topGateway(res *scanResult, files []string) *tui.Gateway {
	gw := &tui.Gateway{Files: files}
	why := map[string]int{}
	for _, in := range res.rep.Inputs {
		if in.Format == reconcile.GatewayFormat && in.Skipped > 0 {
			gw.Skipped += in.Skipped
			why[in.SkippedWhy] += in.Skipped
		}
	}
	for w, n := range why {
		if n > why[gw.SkippedWhy] || (n == why[gw.SkippedWhy] && w < gw.SkippedWhy) {
			gw.SkippedWhy = w
		}
	}
	llm := res.rep.LLM
	if llm == nil {
		return gw
	}
	mine := map[string]bool{}
	for i := range res.rep.Processes {
		r := &res.rep.Processes[i]
		if r.LaunchID != "" && r.Role == reconcile.RoleAgent {
			mine[r.LaunchID] = r.Mine
		}
	}
	for _, l := range llm.Launches {
		first, _ := telemetry.ParseTime(l.First)
		last, _ := telemetry.ParseTime(l.Last)
		g := tui.GWLaunch{
			LaunchID: l.LaunchID, Device: l.Device, Agent: l.Agent, Owner: l.Owner, TagID: l.TagID, Verdict: l.Verdict,
			Reason: l.Reason, Hosts: l.Hosts, Requests: l.Requests, Forwarded: l.Forwarded, Rejected: l.Rejected,
			Errors: l.Errors, First: first, Last: last, Findings: l.Findings, Bytes: [2]int64{l.RequestBytes, l.ResponseBytes},
		}
		if l.Verdict != "" {
			g.Class, g.HasClass = classOf(l.Verdict, mine[l.LaunchID]), true
		}
		gw.Launches = append(gw.Launches, g)
	}
	for _, f := range llm.Findings {
		gw.Findings = append(gw.Findings, tui.GWFinding{Finding: f.Finding, LaunchID: f.LaunchID, Device: f.Device, Detail: f.Detail, Requests: f.Requests})
	}
	for _, u := range llm.Untagged {
		gw.Untagged += u.Requests
	}
	return gw
}

// addGatewayUse adds the quota use and the refusals by rule that the gateway
// logs hold. A log that cannot be read is left out here; the correlation of
// the same logs has already put it in the notes.
func addGatewayUse(gw *tui.Gateway, files []string) {
	agg := gateway.NewAggregator()
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		_, _ = gateway.SummarizeLog(fh, agg)
		fh.Close()
	}
	sum := agg.Summary()
	gw.TokensIn, gw.TokensOut, gw.Unknown = sum.TokensIn, sum.TokensOut, sum.Unknown
	for _, d := range sum.Denials {
		last, _ := telemetry.ParseTime(d.Last)
		gw.Denials = append(gw.Denials, tui.GWDenial{Reason: d.Reason, Rule: d.Rule, Refused: d.Refused, Observed: d.Observed, Status: d.Status, Last: last})
	}
	for _, q := range sum.Quotas {
		last, _ := telemetry.ParseTime(q.Last)
		g := tui.GWQuota{Rule: q.Rule, TagID: q.TagID, Owner: q.Owner, Agent: q.Agent, Requests: q.Requests, Refused: q.Refused, Observed: q.Observed,
			RPM: q.RPM, TokensUsed: q.TokensUsed, TokensLimit: q.TokensLimit, TokensIn: q.TokensIn, TokensOut: q.TokensOut, Unknown: q.Unknown, Last: last}
		if q.RequestsLeft != nil && q.RPM > 0 {
			g.HasRate, g.RequestsLeft = true, *q.RequestsLeft
		}
		gw.Quotas = append(gw.Quotas, g)
	}
}

// useASCII decides whether to draw with plain ASCII: on a console that
// cannot be trusted with box drawing and symbols (the Linux console, a
// terminal without a UTF-8 locale, an old Windows console host).
func useASCII(charset string) bool {
	switch charset {
	case "ascii":
		return true
	case "unicode":
		return false
	}
	if os.Getenv("TERM") == "linux" || os.Getenv("TERM") == "dumb" {
		return true
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") == "" && os.Getenv("TERM_PROGRAM") == "" && os.Getenv("ConEmuANSI") == ""
	}
	for _, v := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if s := strings.ToLower(os.Getenv(v)); s != "" {
			return !strings.Contains(s, "utf-8") && !strings.Contains(s, "utf8")
		}
	}
	return true
}

func (a *App) top(args []string) int {
	fs, home := a.flags("top")
	interval := fs.Duration("interval", 3*time.Second, "time between scans (at least 1s)")
	theme := fs.String("theme", "", "color theme: auto, "+strings.Join(tui.ThemeNames, ", ")+" (default auto: your terminal's colors, none with NO_COLOR; t cycles in the interface)")
	charset := fs.String("charset", "auto", "symbols and lines: auto, unicode or ascii")
	once := fs.Bool("once", false, "print one plain table and exit, also on a terminal")
	a.jsonFlag(fs)
	launchLog := fs.String("launch-log", "", "launch log to show in tab 2 (default: launches.jsonl next to the marker directory, or $AGENT_TAG_LAUNCH_LOG)")
	var gateways multi
	fs.Var(&gateways, "gateway-log", "also read this gateway log (JSON lines of 'agent-tag gateway --log') and show its launches and findings in the gateway view of tab 2 (repeatable)")
	var actionLogs, otelLogs multi
	fs.Var(&actionLogs, "action-log", "action log ('agent-tag hook') shown in tab 3 (repeatable; default: actions.jsonl next to the launch log, or $AGENT_TAG_ACTION_LOG)")
	fs.Var(&otelLogs, "otel-log", "also show in tab 3 the tool calls in this OTLP JSON logs file of an agent's own OpenTelemetry export (Claude Code, Codex; repeatable)")
	approvals := fs.String("approvals", "", "approvals directory to show in tab 4 (default $AGENT_TAG_APPROVALS or approvals/ next to the action log)")
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	if *interval < time.Second {
		a.errorf("--interval must be at least 1s")
		return exitUsage
	}
	switch *charset {
	case "auto", "unicode", "ascii":
	default:
		a.errorf("--charset %s: want auto, unicode or ascii", *charset)
		return exitUsage
	}
	th, themeErr := tui.ResolveTheme(*theme)
	if themeErr != "" {
		a.errorf("%s", themeErr)
		return exitUsage
	}
	for _, g := range gateways {
		if g == "-" || g == "" {
			a.errorf("--gateway-log needs a file")
			return exitUsage
		}
	}
	for _, f := range append(append([]string(nil), actionLogs...), otelLogs...) {
		if f == "-" || f == "" {
			a.errorf("--action-log and --otel-log need a file")
			return exitUsage
		}
	}
	in, inFile := a.Stdin.(*os.File)
	out, outFile := a.Stdout.(*os.File)
	interactive := !*once && !a.jsonMode() && inFile && outFile && tui.IsTerminal(in) && tui.IsTerminal(out)

	t, code, ok := a.newTracker(tf)
	if !ok {
		return code
	}
	if *launchLog != "" {
		t.log.Path = *launchLog
	}
	src := &topSource{t: t, gateways: gateways, named: map[string]bool{}}
	for _, f := range append(append([]string(nil), actionLogs...), otelLogs...) {
		src.named[f] = true
	}
	if len(actionLogs) == 0 {
		if dir, err := marker.Dir(); err == nil {
			actionLogs = multi{audit.Path(dir)}
		}
	}
	src.feed = newActivityFeed(actionLogs, otelLogs)
	if st, err := store.Open(*home); err == nil {
		src.fwdRoot = st.Root
	}
	if dir, err := approvalDir(*approvals); err == nil {
		src.approvalDir = dir
		if st, err := store.Open(*home); err == nil {
			src.approvers = cachedApprovers(st)
		}
	}
	if a.jsonMode() {
		return a.topJSON(t)
	}
	if !interactive {
		return a.topPlain(src)
	}
	tty, err := tui.OpenTTY(in, out)
	if err != nil {
		a.errorf("cannot use the terminal: %v", err)
		return exitInvalid
	}
	defer tty.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	opt := tui.Options{Interval: *interval, Theme: th, ASCII: useASCII(*charset), Gateway: len(gateways) > 0}
	if err := tui.Run(ctx, tty, src, opt, nil); err != nil {
		tty.Close()
		a.errorf("%v", err)
		return exitInvalid
	}
	return exitOK
}

// topJSON prints the report of one scan, as 'scan --json' does.
func (a *App) topJSON(t *tracker) int {
	res, err := t.scan(time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, n := range res.notes {
		a.errorf("note: %s", n)
	}
	if err := res.rep.WriteJSON(a.Stdout); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	return exitOK
}

// topPlain prints one plain table: the fallback without a terminal.
func (a *App) topPlain(src *topSource) int {
	d, err := src.Fetch(time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	width := 0
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil {
		width = c
	}
	if err := tui.WritePlain(a.Stdout, d, time.Now(), tui.PlainOptions{Width: width, ASCII: useASCII("auto")}); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, n := range d.Notes {
		a.errorf("note: %s", n)
	}
	return exitOK
}
