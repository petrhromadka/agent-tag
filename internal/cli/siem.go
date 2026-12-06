package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// siemInputs are the logs a SIEM export reads.
type siemInputs struct {
	launch, action, gateway string
	since, until            time.Time
}

// lineEvents reads the lines of a chained log (rotated files first, checkpoint
// lines skipped) and calls fn with each line and its hash.
func lineEvents(path string, fn func(line []byte, id string)) error {
	for _, file := range chain.Discover(path) {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || chain.IsCheckpoint(line) {
				continue
			}
			sum := sha256.Sum256(line)
			fn(line, hex.EncodeToString(sum[:8]))
		}
	}
	return nil
}

// inWindow reports whether t is inside [since, until]; a zero bound is open.
func (in siemInputs) inWindow(t time.Time) bool {
	return (in.since.IsZero() || !t.Before(in.since)) && (in.until.IsZero() || !t.After(in.until))
}

// lineID is the id of a log line in the key of its events: the first 8 bytes of
// its SHA-256, in hex.
func lineID(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:8])
}

// decodeLaunchLine turns a line of the launch log into events. ok is false for a
// line that is no record; a record that makes no event (a start or a stop) is
// ok with none.
func decodeLaunchLine(line []byte) (events []siemfmt.Event, ok bool) {
	var r launchlog.Record
	if json.Unmarshal(line, &r) != nil || r.Event == "" {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339Nano, r.Time)
	if err != nil {
		return nil, false
	}
	return launchEvents(r, t, lineID(line)), true
}

// decodeActionLine turns a line of the action log into its event.
func decodeActionLine(line []byte) (events []siemfmt.Event, ok bool) {
	r, t, err := audit.Decode(line)
	if err != nil {
		return nil, false
	}
	return []siemfmt.Event{actionEvent(r, t, lineID(line))}, true
}

// decodeGatewayLine turns a line of a gateway log into its event.
func decodeGatewayLine(line []byte) (events []siemfmt.Event, ok bool) {
	var r gateway.LogRecord
	if json.Unmarshal(line, &r) != nil || r.V != gateway.LogVersion || r.Decision == "" {
		return nil, false
	}
	return []siemfmt.Event{gatewayEvent(r, lineID(line))}, true
}

// siemEvents reads the logs and returns their events, ordered by time. skipped
// counts the lines that were no records.
func (a *App) siemEvents(in siemInputs, entries []approval.Entry) (events []siemfmt.Event, skipped int, err error) {
	read := func(path string, decode func([]byte) ([]siemfmt.Event, bool)) error {
		if path == "" {
			return nil
		}
		return lineEvents(path, func(line []byte, _ string) {
			evs, ok := decode(line)
			if !ok {
				skipped++
				return
			}
			for _, e := range evs {
				if in.inWindow(e.Time) {
					events = append(events, e)
				}
			}
		})
	}
	if err = read(in.launch, decodeLaunchLine); err != nil {
		return nil, 0, err
	}
	if err = read(in.action, decodeActionLine); err != nil {
		return nil, 0, err
	}
	if err = read(in.gateway, decodeGatewayLine); err != nil {
		return nil, 0, err
	}
	for _, e := range entries {
		t := e.Request.LastTime()
		if in.inWindow(t) {
			events = append(events, approvalEvent(e))
		}
	}
	sortEvents(events)
	return events, skipped, nil
}

// sortEvents orders events by time, keeping the order of the logs for equal
// times.
func sortEvents(events []siemfmt.Event) {
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
}

// launchEvents turns a record of the launch log into events: the verdict of an
// agent-start, agent-change or agent-verdict record with a finding event for
// each of its findings, and the enforcement of an enforced record. The other
// records (start, stop, refused, attach) are the launch's life, not what a
// SIEM correlates on; docs/siem-formats.md says so.
func launchEvents(r launchlog.Record, t time.Time, id string) []siemfmt.Event {
	d := framework.Default()
	base := siemfmt.Event{
		Source: "launchlog", Time: t, Seq: r.Seq, Device: r.Host, PID: r.AgentPID, Start: r.AgentStart,
		ProcessName: filepath.Base(strings.ReplaceAll(r.ExePath, `\`, "/")), Image: r.ExePath, SHA256: r.ExeSHA256, Signer: r.ExeSigner,
		TagID: r.TagID, LaunchID: r.LaunchID, SessionID: r.SessionID, Agent: r.Agent, AgentKind: r.Kind,
		Owner: r.Owner, Purpose: r.Purpose, Launch: r.Launch, Verdict: r.Verdict, Reason: r.Reason, Mine: r.Mine,
		Receipt: r.Receipt, Chain: r.Chain, ChainDepth: r.ChainDepth, SubAgent: r.SubAgent, Receipts: r.Receipts,
		Key: "launchlog|" + id,
	}
	if r.ExePath == "" {
		base.ProcessName = ""
	}
	if base.Agent == "" {
		base.Agent = r.CatalogAgent
	}
	if r.User != nil {
		base.Account = r.User.Name
	}
	switch r.Event {
	case launchlog.AgentStart, launchlog.AgentChange, launchlog.AgentVerdict:
		v := base
		v.Kind, v.Detail = siemfmt.KindVerdict, r.Detail
		if refs := d.Verdict(r.Verdict, r.Reason); !refs.IsZero() {
			v.Frameworks = &refs
		}
		out := []siemfmt.Event{v}
		for _, name := range r.Findings {
			f := base
			f.Kind, f.Key = siemfmt.KindFinding, base.Key+"|"+name
			f.Finding = name
			if name == reconcile.FindingUnsafeMode {
				f.Mode = r.Mode
			}
			if refs := d.Finding(name); !refs.IsZero() {
				f.Frameworks = &refs
			}
			out = append(out, f)
		}
		return out
	case launchlog.Enforced:
		e := base
		e.Kind, e.Detail = siemfmt.KindEnforcement, r.Detail
		e.EnforceAction, e.Outcome, e.PIDs = r.Action, r.Outcome, r.Pids
		if refs := d.Reason(r.Reason); !refs.IsZero() {
			e.Frameworks = &refs
		}
		return []siemfmt.Event{e}
	}
	return nil
}

// actionEvent turns a record of the action log into an event.
func actionEvent(r audit.Record, t time.Time, id string) siemfmt.Event {
	return siemfmt.Event{
		Kind: siemfmt.KindAction, Source: "actionlog", Time: t, Seq: r.Seq, Key: "actionlog|" + id,
		Device: r.Host, AgentKind: r.Kind, TagID: r.TagID, LaunchID: r.LaunchID, SessionID: r.SessionID,
		Phase: r.Phase, Tool: r.Tool, ToolClass: r.Class, MCPServer: r.MCPServer, MCPTool: r.MCPTool,
		Summary: r.Summary, Decision: r.Decision, Status: r.Status, ExitCode: r.ExitCode, ArgsSHA256: r.ArgsSHA256, CallID: r.CallID,
		Approval: r.Approval, ApprovalRule: r.ApprovalRule, ApprovalRequest: r.ApprovalRequest, ApprovalID: r.ApprovalID, ApprovedBy: r.ApprovedBy,
		Scope: r.Scope, ScopeBy: r.ScopeBy, ScopeMatcher: r.ScopeMatcher, ScopeDetail: r.ScopeDetail,
	}
}

// gatewayEvent turns a record of the gateway log into an event.
func gatewayEvent(r gateway.LogRecord, id string) siemfmt.Event {
	e := siemfmt.Event{
		Kind: siemfmt.KindGateway, Source: "gatewaylog", Time: r.Time, Seq: r.Seq, Key: "gatewaylog|" + id,
		Gateway: r.Gateway, GWMode: r.Mode, GWDecision: r.Decision, HTTPStatus: r.Status, Method: r.Method, Path: r.Path,
		Route: r.Route, Upstream: r.Upstream, Remote: r.Remote, Verdict: r.Verdict, Reason: r.Reason, Detail: r.Detail,
		Policy: r.Policy, PolicyRule: r.PolicyRule, DenyReason: r.DenyReason, DenyRule: r.DenyRule, Quota: r.Quota,
		TokensIn: r.TokensIn, TokensOut: r.TokensOut, ReqBytes: r.RequestBytes, RespBytes: r.ResponseBytes, DurationMS: r.DurationMS,
		TagID: r.TagID, LaunchID: r.LaunchID, SessionID: r.SessionID, Owner: r.Owner, Agent: r.Agent, AgentKind: r.Kind, Purpose: r.Purpose,
		Launch: r.Launch, Device: firstNonEmptyString(r.Device, r.Host),
		Approval: r.Approval, ApprovalRule: r.ApprovalRule, ApprovalRequest: r.ApprovalRequest, ApprovalID: r.ApprovalID, ApprovedBy: r.ApprovedBy,
		Receipt: r.Receipt, Chain: r.Chain, ChainDepth: r.ChainDepth, SubAgent: r.SubAgent,
	}
	if refs := framework.Default().Reason(firstNonEmptyString(r.DenyReason, r.Reason)); !refs.IsZero() {
		e.Frameworks = &refs
	}
	return e
}

func firstNonEmptyString(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// approvalEvent turns a request of the approvals directory, with what has
// become of it, into an event: pending or approved.
func approvalEvent(en approval.Entry) siemfmt.Event {
	r := en.Request
	e := siemfmt.Event{
		Kind: siemfmt.KindApproval, Source: "approvals", Time: r.LastTime(), Key: "approvals|" + r.ID,
		Device: r.Host, AgentKind: r.Kind, TagID: r.Tag, LaunchID: r.Launch, SessionID: r.Session,
		Tool: r.Tool, ToolClass: r.Class, Detail: r.Detail, Approval: en.State,
		ApprovalRule: r.Rule, ApprovalRequest: r.ID, Surface: r.Surface, Count: r.Count,
	}
	if en.Approval != nil {
		e.ApprovalID, e.ApprovedBy = en.Approval.ID, tag.ShortKeyID(en.Approval.KID)
		e.Time = time.Unix(en.Approval.IssuedAt, 0).UTC()
	}
	return e
}

// auditExport runs 'agent-tag audit export'.
func (a *App) auditExport(args []string) int {
	fs, home := a.flags("audit export")
	fs.Usage = a.usageOf(fs, "audit export")
	format := fs.String("format", "ocsf", "the event format: "+siemfmt.Formats)
	launch := fs.String("launch-log", "", "the launch log (default: launches.jsonl in the state directory)")
	action := fs.String("action-log", "", "the action log (default: actions.jsonl next to the launch log)")
	gw := fs.String("gateway-log", "", "a gateway log to include (a gateway has no default location)")
	approvals := fs.String("approvals", "", "the approvals directory (default: approvals next to the action log, when it exists)")
	since := fs.String("since", "", "only records from this time on (RFC 3339)")
	until := fs.String("until", "", "only records up to this time (RFC 3339)")
	out := fs.String("out", "", "write the events to this file instead of standard output")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	f, err := siemfmt.ParseFormat(*format)
	if err != nil {
		a.errorf("--format: %v", err)
		return exitUsage
	}
	var in siemInputs
	if *since != "" {
		if in.since, err = parseInstant(*since); err != nil {
			a.errorf("--since: %v", err)
			return exitUsage
		}
	}
	if *until != "" {
		if in.until, err = parseInstant(*until); err != nil {
			a.errorf("--until: %v", err)
			return exitUsage
		}
	}
	if !in.since.IsZero() && !in.until.IsZero() && !in.since.Before(in.until) {
		a.errorf("--since must be before --until")
		return exitUsage
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	in.launch, in.action, in.gateway = launchlog.Path(dir), audit.Path(dir), *gw
	if *launch != "" {
		in.launch = *launch
	}
	if *action != "" {
		in.action = *action
	}
	var entries []approval.Entry
	approvalsDir := *approvals
	if approvalsDir == "" {
		if d := approval.DirFor(dir); isDir(d) {
			approvalsDir = d
		}
	}
	if approvalsDir != "" {
		s, ok := a.open(*home)
		if !ok {
			return exitInvalid
		}
		trust, terr := approverTrust(s)
		if terr != nil {
			a.errorf("note: %v (no approval counts as in force)", terr)
			trust = tag.TrustSet{}
		}
		if entries, err = approval.Scan(approvalsDir, time.Now(), trust); err != nil {
			a.errorf("--approvals: %v", err)
			return exitInvalid
		}
	}
	events, skipped, err := a.siemEvents(in, entries)
	if err != nil {
		a.errorf("audit export: %v", err)
		return exitInvalid
	}
	if skipped > 0 {
		a.errorf("note: %d lines were no records of their log and were skipped", skipped)
	}
	w := a.Stdout
	if *out != "" {
		file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		defer file.Close()
		w = file
	}
	if err := siemfmt.Write(w, f, events, siemfmt.Options{Version: a.Version}); err != nil {
		a.errorf("audit export: %v", err)
		return exitInvalid
	}
	if *out != "" {
		fmt.Fprintf(a.Stdout, "wrote %d %s events to %s\n", len(events), f, *out)
	}
	return exitOK
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
