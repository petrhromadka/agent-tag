package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

const (
	tlLaunch = "3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b"
	tlOther  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tlTag    = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
)

// rlo is the right-to-left override, which a hostile log line can use to reorder the text around it. It is built
// at run time so that it is not a character in this source file.
var rlo = string(rune(0x202e))

var tlStart = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func tlAt(d time.Duration) string { return tlStart.Add(d).Format(time.RFC3339Nano) }

func writeJSONL(t *testing.T, path string, rows ...any) {
	t.Helper()
	var sb strings.Builder
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tlFixture is the logs of one session: a launch that ran 5 minutes, 50 tool calls (each a pre and a post
// record), 3 minutes of gateway traffic and one artifact that drifted from the baseline, with the records of
// another launch mixed in.
type tlFixture struct {
	Dir                                string
	Launch, Actions, Gateway, Baseline string
	Calls                              int
}

func newTimelineFixture(t *testing.T, calls int) tlFixture {
	t.Helper()
	dir := t.TempDir()
	f := tlFixture{Dir: dir, Launch: filepath.Join(dir, "launches.jsonl"), Actions: filepath.Join(dir, "actions.jsonl"),
		Gateway: filepath.Join(dir, "gateway.jsonl"), Baseline: filepath.Join(dir, "baseline.json"), Calls: calls}
	exit := 0
	writeJSONL(t, f.Launch,
		launchlog.Record{V: 1, Event: launchlog.Start, Time: tlAt(0), LaunchID: tlLaunch, TagID: tlTag, Owner: "Platform team", Agent: "release-bot", Kind: "claude-code",
			Host: "build-07", Launch: "run", Command: "claude --print", Gateway: "http://127.0.0.1:8787",
			SubAgent: "reviewer", Receipts: []string{"rcpt_aa", "rcpt_bb"}},
		launchlog.Record{V: 1, Event: launchlog.AgentStart, Time: tlAt(time.Second), LaunchID: tlLaunch, TagID: tlTag, Verdict: "verified", Mine: true, AgentPID: 4243, AgentStart: tlAt(0), Host: "build-07"},
		launchlog.Record{V: 1, Event: launchlog.Start, Time: tlAt(0), LaunchID: tlOther, Agent: "other"},
		launchlog.Record{V: 1, Event: launchlog.AgentChange, Time: tlAt(3 * time.Minute), LaunchID: tlLaunch, TagID: tlTag, Verdict: "claim-invalid", Reason: "revoked", AgentPID: 4243, AgentStart: tlAt(0), Host: "build-07"},
		launchlog.Record{V: 1, Event: launchlog.Enforced, Time: tlAt(3*time.Minute + 5*time.Second), LaunchID: tlLaunch, TagID: tlTag, Reason: "revoked", Action: "report", Outcome: "reported", Pids: []int{4243}, Detail: "the tag was revoked while the agent runs"},
		launchlog.Record{V: 1, Event: launchlog.Stop, Time: tlAt(5 * time.Minute), LaunchID: tlLaunch, ExitCode: &exit},
	)

	var acts []any
	for i := range calls {
		tool, class, sum := "Bash", audit.ClassShell, fmt.Sprintf("cmd-%d", i)
		decision, status := audit.Allow, audit.StatusOK
		switch {
		case i == 7:
			sum = "<img src=x onerror=alert(1)>\x1b[31m" + rlo + "evil"
		case i == 11:
			tool, class, sum = "Read", audit.ClassFile, "/etc/shadow"
			decision = audit.Deny
		case i == 13:
			status = audit.StatusError
		case i == 17:
			tool, class, sum = "Read", audit.ClassFile, "/home/b/.secrets/key"
			decision = audit.DeniedScope
		case i == 19:
			tool, class, sum = "WebFetch", audit.ClassWeb, "evil.example"
		case i%5 == 0:
			tool, class, sum = "mcp__memory__create_entities", audit.ClassMCP, "memory/create_entities"
		}
		at := time.Duration(5+i*5) * time.Second
		base := audit.Record{V: 1, Event: "PreToolUse", Kind: "claude-code", TagID: tlTag, LaunchID: tlLaunch, SessionID: "abc", CallID: fmt.Sprintf("toolu_%03d", i),
			Tool: tool, Class: class, Summary: sum, Decision: decision, ArgsSHA256: strings.Repeat("a", 64), ArgsBytes: 22}
		if class == audit.ClassMCP {
			base.MCPServer, base.MCPTool = "memory", "create_entities"
		}
		switch i {
		case 17:
			base.Scope, base.ScopeBy, base.ScopeMatcher, base.ScopeDetail = audit.ScopeDenied, "tag", "paths.deny", "/home/b/.secrets/key matches the deny entry \"~/.secrets/*\""
		case 19:
			base.Scope, base.ScopeBy, base.ScopeMatcher, base.ScopeDetail = audit.ScopeWouldDeny, "tag", "tools.deny", "WebFetch matches the deny entry \"WebFetch\""
		}
		pre, post := base, base
		pre.Time, pre.Phase = tlAt(at), audit.Pre
		post.Time, post.Phase, post.Event, post.Status = tlAt(at+800*time.Millisecond), audit.Post, "PostToolUse", status
		acts = append(acts, pre, post)
	}
	// Another launch's calls, and a line that is no record, sit in the same file.
	acts = append(acts, audit.Record{V: 1, Time: tlAt(time.Second), Phase: audit.Pre, Tool: "Bash", Class: audit.ClassShell, LaunchID: tlOther, Decision: audit.Allow, Summary: "not-mine"})
	writeJSONL(t, f.Actions, acts...)
	if err := appendLine(f.Actions, "this is not json "+tlLaunch); err != nil {
		t.Fatal(err)
	}

	gw := func(at time.Duration, decision, reason string) gateway.LogRecord {
		return gateway.LogRecord{V: gateway.LogVersion, Time: tlStart.Add(at), Decision: decision, Status: 200, Verdict: "verified", Reason: reason, LaunchID: tlLaunch, TagID: tlTag, RequestBytes: 100, ResponseBytes: 400}
	}
	writeJSONL(t, f.Gateway,
		gw(10*time.Second, "forwarded", ""), gw(20*time.Second, "forwarded", ""),
		gw(70*time.Second, "forwarded", ""), gw(80*time.Second, "rejected", "policy-deny"), gw(90*time.Second, "rejected", "policy-deny"),
		gw(130*time.Second, "forwarded", ""),
		gateway.LogRecord{V: gateway.LogVersion, Time: tlStart.Add(15 * time.Second), Decision: "forwarded", LaunchID: tlOther},
	)

	base := &inventory.Inventory{V: inventory.SchemaVersion, Time: tlStart.Add(-time.Minute), Device: "build-07", Agents: []string{"claude-code"}, Artifacts: tlArtifacts("sha256:aaaa")}
	var sb strings.Builder
	if err := base.WriteJSON(&sb); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Baseline, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func tlArtifacts(mcpHash string) []inventory.Artifact {
	return []inventory.Artifact{
		{Kind: inventory.KindMCP, Agent: "claude-code", Scope: inventory.ScopeUser, Name: "memory", Source: "~/.claude.json", Hash: mcpHash, Command: "npx"},
		{Kind: inventory.KindSkill, Agent: "claude-code", Scope: inventory.ScopeUser, Name: "review", Source: "~/.claude/skills/review", Hash: "sha256:bbbb", Files: 3},
		{Kind: inventory.KindSkill, Agent: "claude-code", Scope: inventory.ScopeUser, Name: "deploy", Source: "~/.claude/skills/deploy", Hash: "sha256:cccc", Files: 1},
		{Kind: inventory.KindMCP, Agent: "codex", Scope: inventory.ScopeUser, Name: "unrelated", Source: "~/.codex/config.toml", Hash: "sha256:dddd"},
	}
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line + "\n")
	return err
}

func (f tlFixture) source(scan *ScanResult) Source {
	cur := &inventory.Inventory{V: inventory.SchemaVersion, Time: tlStart.Add(10 * time.Minute), Device: "build-07", Artifacts: tlArtifacts("sha256:eeee")}
	src := Source{Device: "build-07", LaunchLog: f.Launch, ActionLog: f.Actions, GatewayLog: f.Gateway, InventoryBaseline: f.Baseline,
		Inventory: func() (*inventory.Inventory, error) { return cur, nil }}
	if scan != nil {
		src.Scan = func(context.Context) (*ScanResult, error) { return scan, nil }
	}
	return src
}

// getTimeline returns the timeline of a launch and the ETag it was answered with.
func getTimeline(t *testing.T, h http.Handler, launch string) (*TimelinePayload, string) {
	t.Helper()
	w := get(t, h, "/api/timeline?launch="+launch, bearer)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/timeline = %d: %s", w.Code, w.Body.String())
	}
	var p TimelinePayload
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return &p, w.Header().Get("ETag")
}

func kinds(p *TimelinePayload, kind string) []TimelineEvent {
	var out []TimelineEvent
	for _, e := range p.Events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestTimelineJoinsOneSessionInOrder(t *testing.T) {
	f := newTimelineFixture(t, 50)
	h := newServer(t, f.source(nil))
	p, _ := getTimeline(t, h, tlLaunch)

	if !sort.SliceIsSorted(p.Events, func(i, j int) bool { return p.Events[i].Time < p.Events[j].Time }) {
		t.Error("the events are not in time order")
	}
	// Every event of the session, once: the launch and stop, two verdicts, the 50 calls (a pre and a post record are
	// one event), the 3 gateway minutes, the configuration that was read and the one artifact that drifted, and the
	// enforcement record.
	want := map[string]int{kindLaunch: 2, kindVerdict: 2, kindTool: 50, kindGateway: 3, kindConfig: 2, kindEnforce: 1}
	for k, n := range want {
		if got := len(kinds(p, k)); got != n {
			t.Errorf("%d %s events, want %d", got, k, n)
		}
		if p.Counts[k] != n {
			t.Errorf("Counts[%s] = %d, want %d", k, p.Counts[k], n)
		}
	}
	if len(p.Events) != 60 {
		t.Errorf("%d events, want 60", len(p.Events))
	}
	// The tool calls are the fifty of this launch in the order they were made.
	tools := kinds(p, kindTool)
	for i, e := range tools {
		if want := fmt.Sprintf("toolu_%03d", i); e.CallID != want {
			t.Fatalf("tool call %d is %s, want %s: the calls are out of order", i, e.CallID, want)
		}
		if e.Status == "" || e.DurationMS != 800 {
			t.Fatalf("tool call %d: status %q after %d ms: the post record was not joined to the pre record", i, e.Status, e.DurationMS)
		}
	}
	if tools[11].Decision != audit.Deny || tools[11].Tone != "bad" {
		t.Errorf("the refused call is %+v", tools[11])
	}
	// A call outside the tool scope is refused and marked with the matcher; one that would be refused in report mode is flagged.
	if e := tools[17]; e.Decision != audit.DeniedScope || e.Tone != "bad" || e.Scope != audit.ScopeDenied || e.ScopeMatcher != "paths.deny" || e.ScopeBy != "tag" || !strings.Contains(e.ScopeDetail, "~/.secrets/*") {
		t.Errorf("the call outside the scope is %+v", e)
	}
	if e := tools[19]; e.Decision != audit.Allow || e.Tone != "warn" || e.Scope != audit.ScopeWouldDeny || e.ScopeMatcher != "tools.deny" {
		t.Errorf("the call that would be refused is %+v", e)
	}
	if tools[13].Status != audit.StatusError || tools[13].Tone != "warn" {
		t.Errorf("the failed call is %+v", tools[13])
	}
	for _, e := range p.Events {
		if strings.Contains(e.Summary, "not-mine") || e.ID == "" {
			t.Errorf("event %+v does not belong here", e)
		}
	}
	// Gateway minutes: 2, 3 (two refused) and 1 request.
	gw := kinds(p, kindGateway)
	if gw[0].Requests != 2 || gw[1].Requests != 3 || gw[1].Rejected != 2 || gw[1].Tone != "bad" || gw[2].Requests != 1 {
		t.Errorf("gateway minutes %+v", gw)
	}
	if gw[1].Reasons["policy-deny"] != 2 {
		t.Errorf("gateway reasons %v", gw[1].Reasons)
	}
	// Configuration: what the baseline holds for this agent only, and the one drift.
	cfg := kinds(p, kindConfig)
	if len(cfg[0].Items) != 3 || cfg[0].Event != "loaded" {
		t.Errorf("loaded configuration %+v", cfg[0])
	}
	if cfg[1].Event != inventory.ChangeChanged || cfg[1].Tone != "bad" || cfg[1].Items[0].Name != "memory" || cfg[1].Items[0].OldHash != "sha256:aaaa" {
		t.Errorf("drift %+v", cfg[1])
	}
	// The card and the span.
	c := p.Card
	if c.Owner != "Platform team" || c.Agent != "release-bot" || c.TagID != tlTag || c.Launch != "run" || c.State != "ended" || c.ExitCode == nil || c.Verdict != "claim-invalid" || len(c.Frameworks) == 0 || c.Frameworks[0] != "AML.T0012" {
		t.Errorf("card %+v", c)
	}
	if c.SubAgent != "reviewer" || strings.Join(c.Chain, ",") != "rcpt_aa,rcpt_bb" {
		t.Errorf("card chain %v, sub-agent %q, want the receipts of the start record", c.Chain, c.SubAgent)
	}
	if p.First != tlAt(0) || p.Last != tlAt(10*time.Minute) && p.Last != tlAt(5*time.Minute) {
		t.Errorf("span %s to %s", p.First, p.Last)
	}
	for _, s := range p.Sources {
		if s.Kind != kindProcess && s.State != stateRecorded {
			t.Errorf("source %s is %s: %s", s.Kind, s.State, s.Why)
		}
	}
}

func TestTimelineHostileTextStaysText(t *testing.T) {
	f := newTimelineFixture(t, 20)
	h := newServer(t, f.source(nil))
	w := get(t, h, "/api/timeline?launch="+tlLaunch, bearer)
	body := w.Body.String()
	// The JSON never carries a raw angle bracket, an escape or a bidirectional override.
	for _, bad := range []string{"<img", "\x1b", rlo} {
		if strings.Contains(body, bad) {
			t.Errorf("the payload contains %q", bad)
		}
	}
	var p TimelinePayload
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if got := kinds(&p, kindTool)[7].Summary; got != "<img src=x onerror=alert(1)>[31mevil" {
		t.Errorf("the hostile summary came out as %q", got)
	}
}

func TestTimelineMissingSourcesSayWhatEnablesThem(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "launches.jsonl")
	writeJSONL(t, log, launchlog.Record{V: 1, Event: launchlog.Start, Time: tlAt(0), LaunchID: tlLaunch, TagID: tlTag, Agent: "release-bot", Kind: "claude-code", Launch: "run"})
	h := newServer(t, Source{LaunchLog: log})
	p, _ := getTimeline(t, h, tlLaunch)
	by := map[string]TimelineSource{}
	for _, s := range p.Sources {
		by[s.Kind] = s
	}
	for kind, command := range map[string]string{
		kindTool:    "agent-tag integrate claude-code --tag " + tlTag + " --managed --audit",
		kindGateway: "agent-tag dashboard --gateway-log",
		kindConfig:  "agent-tag inventory baseline",
		kindVerdict: "agent-tag watch",
		kindEnforce: "agent-tag watch --enforce=report",
	} {
		s := by[kind]
		if s.State != stateNotRecorded || s.Why == "" || !strings.Contains(s.Command, command) {
			t.Errorf("source %s: state %q, why %q, command %q; want not recorded with %q", kind, s.State, s.Why, s.Command, command)
		}
	}
	if by[kindProcess].State != stateNotRecorded || by[kindProcess].Command != "" {
		t.Errorf("processes: %+v", by[kindProcess])
	}
	if by[kindLaunch].State != stateRecorded {
		t.Errorf("launch: %+v", by[kindLaunch])
	}

	// An action log that exists but holds nothing of this launch is told apart from a missing one.
	actions := filepath.Join(dir, "actions.jsonl")
	writeJSONL(t, actions, audit.Record{V: 1, Time: tlAt(0), Phase: audit.Pre, Tool: "Bash", LaunchID: tlOther, Decision: audit.Allow})
	h = newServer(t, Source{LaunchLog: log, ActionLog: actions})
	p, _ = getTimeline(t, h, tlLaunch)
	for _, s := range p.Sources {
		if s.Kind == kindTool && (!strings.Contains(s.Why, "no tool call of this launch") || s.Command == "") {
			t.Errorf("tool source with an empty log: %+v", s)
		}
	}
}

func TestTimelineRequestChecks(t *testing.T) {
	f := newTimelineFixture(t, 3)
	h := newServer(t, f.source(nil))
	for _, c := range []struct {
		path string
		code int
	}{
		{"/api/timeline", http.StatusBadRequest},
		{"/api/timeline?launch=nope", http.StatusBadRequest},
		{"/api/timeline?launch=../../etc/passwd", http.StatusBadRequest},
		{"/api/timeline?launch=" + strings.ToUpper(tlLaunch), http.StatusBadRequest},
		{"/api/timeline?launch=" + strings.Repeat("b", 32), http.StatusNotFound},
		{"/api/timeline?launch=" + tlLaunch, http.StatusOK},
	} {
		if w := get(t, h, c.path, bearer); w.Code != c.code {
			t.Errorf("GET %s = %d, want %d", c.path, w.Code, c.code)
		}
	}
	if w := get(t, h, "/api/timeline?launch="+tlLaunch, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without the token: %d", w.Code)
	}
}

func TestTimelineAddsTheProcessesOfARunningAgent(t *testing.T) {
	f := newTimelineFixture(t, 4)
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Processes: []reconcile.Row{
		{Device: "build-07", PID: 4243, Start: tlAt(0), Role: reconcile.RoleAgent, Verdict: reconcile.Untagged, Name: "claude", LaunchID: tlLaunch, Owner: "Platform team"},
		{Device: "build-07", PID: 4250, Start: tlAt(30 * time.Second), Role: reconcile.RoleDescendant, Name: "npx", AgentProcess: &reconcile.ProcRef{PID: 4243, Start: tlAt(0)}},
		{Device: "build-07", PID: 4251, Start: tlAt(31 * time.Second), Role: reconcile.RoleDescendant, Name: "node", AgentProcess: &reconcile.ProcRef{PID: 4243, Start: tlAt(0)}},
	}}
	scan := &ScanResult{Time: tlStart, Device: "build-07", Report: rep, PPID: map[int]int{4250: 4243, 4251: 4250}}
	h := newServer(t, f.source(scan))
	p, _ := getTimeline(t, h, tlLaunch)
	procs := kinds(p, kindProcess)
	if len(procs) != 3 || procs[0].Event != "agent" || procs[1].PID != 4250 || procs[2].Depth != 1 {
		t.Errorf("processes %+v", procs)
	}
	if p.Card.State != "running" || p.Card.Running == nil || p.Card.Running.PID != 4243 {
		t.Errorf("card %+v", p.Card)
	}
	for _, s := range p.Sources {
		if s.Kind == kindProcess && s.State != stateRecorded {
			t.Errorf("process source %+v", s)
		}
	}
}

func TestTimelineNeedsNoLogAtAllForARunningAgent(t *testing.T) {
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Processes: []reconcile.Row{
		{Device: "d", PID: 10, Start: tlAt(0), Role: reconcile.RoleAgent, Verdict: reconcile.Untagged, Name: "claude", LaunchID: tlLaunch},
	}}
	h := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		return &ScanResult{Time: tlStart, Device: "d", Report: rep}, nil
	}})
	p, _ := getTimeline(t, h, tlLaunch)
	if len(p.Events) != 1 || p.Card.State != "running" {
		t.Errorf("%+v", p)
	}
}

func TestTimelineStaysResponsiveAtTenThousandEvents(t *testing.T) {
	f := newTimelineFixture(t, 10000)
	h := newServer(t, f.source(nil))
	start := time.Now()
	p, etag := getTimeline(t, h, tlLaunch)
	took := time.Since(start)
	if n := len(kinds(p, kindTool)); n != 10000 {
		t.Fatalf("%d tool events, want 10000", n)
	}
	if took > 5*time.Second {
		t.Errorf("10,000 calls took %s to build", took)
	}
	// The next request is answered from the cache, and a conditional one with a 304 and no body.
	start = time.Now()
	w := get(t, h, "/api/timeline?launch="+tlLaunch, func(r *http.Request) { bearer(r); r.Header.Set("If-None-Match", etag) })
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("conditional request: %d with %d bytes", w.Code, w.Body.Len())
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("the cached timeline took %s", d)
	}
}

func TestTimelineCutsAVeryLongSessionAndSaysSo(t *testing.T) {
	cut := map[string]int{}
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.jsonl")
	var rows []any
	for i := range maxTimelineTools + 5 {
		rows = append(rows, audit.Record{V: 1, Time: tlAt(time.Duration(i) * time.Millisecond), Phase: audit.Pre, Tool: "Bash", LaunchID: tlLaunch, Decision: audit.Allow, CallID: fmt.Sprint("c", i)})
	}
	writeJSONL(t, path, rows...)
	events, ok, err := readTools(path, tlLaunch, cut)
	if err != nil || !ok || len(events) != maxTimelineTools || cut[kindTool] != 5 {
		t.Errorf("%d events, ok %v, err %v, cut %v", len(events), ok, err, cut)
	}
	// The newest are kept.
	if events[len(events)-1].CallID != fmt.Sprint("c", maxTimelineTools+4) {
		t.Errorf("last kept call %s", events[len(events)-1].CallID)
	}
}

func TestTimelineAnswersChangeWithTheLogs(t *testing.T) {
	f := newTimelineFixture(t, 5)
	h := newServer(t, f.source(nil))
	p, _ := getTimeline(t, h, tlLaunch)
	if n := len(kinds(p, kindTool)); n != 5 {
		t.Fatalf("%d calls", n)
	}
	rec := audit.Record{V: 1, Time: tlAt(4 * time.Minute), Phase: audit.Pre, Tool: "Bash", Class: audit.ClassShell, LaunchID: tlLaunch, Decision: audit.Allow, CallID: "late", Summary: "late"}
	line, _ := json.Marshal(rec)
	if err := appendLine(f.Actions, string(line)); err != nil {
		t.Fatal(err)
	}
	// A file that changed in size is read again, even inside the cache's lifetime.
	p, _ = getTimeline(t, h, tlLaunch)
	if n := len(kinds(p, kindTool)); n != 6 {
		t.Errorf("%d calls after one more was logged, want 6", n)
	}
}

// TestTimelineShowsTheConfigurationGate: the gate's config-findings record
// (the launch went ahead) is an event of the launch with the artifacts, and a
// launch it refused is "refused" with the reason config.
func TestTimelineShowsTheConfigurationGate(t *testing.T) {
	artifact := launchlog.ConfigArtifact{Kind: "hook", Agent: "claude-code", Scope: "project", Name: "SessionStart: sh .claude/setup.sh", Source: ".claude/settings.json", Hash: "sha256:" + strings.Repeat("ab", 32)}
	var card TimelineCard
	evs := launchEvents([]launchlog.Record{
		{Event: launchlog.ConfigFindings, Time: tlAt(0), LaunchID: tlLaunch, TagID: tlTag, Gate: launchlog.GateReport, Config: []launchlog.ConfigArtifact{artifact}, ConfigTotal: 3},
		{Event: launchlog.Start, Time: tlAt(time.Second), LaunchID: tlLaunch, TagID: tlTag, Command: "claude"},
	}, &card)
	if len(evs) != 2 || evs[0].Event != launchlog.ConfigFindings || evs[0].Kind != kindLaunch || evs[0].Tone != "warn" || evs[0].Reason != "config" ||
		evs[0].Title != "Configuration gate: 3 on no allow-list" ||
		!strings.Contains(evs[0].Summary, "project hook SessionStart: sh .claude/setup.sh (.claude/settings.json)") || !strings.Contains(evs[0].Summary, "and 2 more") {
		t.Errorf("config-findings event %+v", evs[0])
	}
	if card.State != "running" {
		t.Errorf("a config-findings record changed the state of the launch to %q", card.State)
	}

	card = TimelineCard{}
	refused := launchEvents([]launchlog.Record{
		{Event: launchlog.Refused, Time: tlAt(0), TagID: tlTag, Gate: launchlog.GateRefuse, Reason: "config: the project hook is on no allow-list", Config: []launchlog.ConfigArtifact{artifact}, ConfigTotal: 1},
	}, &card)
	if len(refused) != 1 || refused[0].Reason != "config" || refused[0].Tone != "bad" || card.State != "refused" ||
		refused[0].Title != "Launch refused by the configuration gate" || !strings.Contains(refused[0].Summary, ".claude/settings.json") {
		t.Errorf("refused event %+v, state %q", refused, card.State)
	}
}
