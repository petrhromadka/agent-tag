package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// The activity timeline of one launch (#/agent/<launch id>): everything the
// logs on this machine say about it, in one list ordered by time. It joins
// the launch log (the launch, the verdicts of 'watch', enforcement), the
// action log of 'agent-tag hook' (tool calls), the gateway log (requests per
// minute), the configuration inventory (what the agent was configured with and
// what drifted) and the live scan (the processes it started). A source that
// is missing is not a gap in the list: the payload says so, and says what
// switches it on.

// Limits of one timeline, so that a very long session cannot make the browser
// or the server stall. What is cut is counted in Truncated.
const (
	maxTimelineTools   = 20000
	maxTimelineMinutes = 20000
	maxTimelineLaunch  = 5000
	maxTimelineText    = 256
	maxTimelineArgs    = 4096
	timelineCacheSize  = 12
	// timelineTTL is how long a built timeline answers requests before the
	// inventory and the tags are read again.
	timelineTTL = 20 * time.Second
	// inventoryTTL is how long the machine's current inventory is reused.
	inventoryTTL = 60 * time.Second
)

// Kinds of timeline events.
const (
	kindLaunch  = "launch"
	kindVerdict = "verdict"
	kindTool    = "tool"
	kindConfig  = "config"
	kindGateway = "gateway"
	kindProcess = "process"
	kindEnforce = "enforce"
)

// kindRank orders events of the same time: the launch first, then what
// followed from it.
var kindRank = map[string]int{kindLaunch: 0, kindVerdict: 1, kindConfig: 2, kindProcess: 3, kindTool: 4, kindGateway: 5, kindEnforce: 6}

// TimelineEvent is one entry of the timeline. Which members are set depends
// on Kind.
type TimelineEvent struct {
	// ID is stable across refreshes as long as the events before it are.
	ID   string `json:"id"`
	Time string `json:"t"`
	Kind string `json:"kind"`
	// Event is the log's own name for it: start, stop, refused, attach,
	// agent-start, agent-change, agent-stop, enforced, loaded, new, changed,
	// removed.
	Event   string `json:"event,omitempty"`
	Title   string `json:"title"`
	Summary string `json:"summary,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Tone is bad, warn or good for what needs a look, empty otherwise.
	Tone string `json:"tone,omitempty"`

	// Tool calls.
	Tool     string `json:"tool,omitempty"`
	Class    string `json:"class,omitempty"`
	Decision string `json:"decision,omitempty"`
	// Scope is denied or would-deny when the tool scope of the tag, or a deny
	// rule of the hook policy, found the call outside what is allowed;
	// ScopeBy, ScopeMatcher and ScopeDetail say whose, which matcher and the
	// value (docs/approvals.md#scope-and-deny-rules).
	Scope        string `json:"scope,omitempty"`
	ScopeBy      string `json:"scope_by,omitempty"`
	ScopeMatcher string `json:"scope_matcher,omitempty"`
	ScopeDetail  string `json:"scope_detail,omitempty"`
	// Finding is "secret-access" when the call touched a path of the sensitive
	// path classifier, and Sensitive the class ids (docs/audit.md).
	Finding   string   `json:"finding,omitempty"`
	Sensitive []string `json:"sensitive,omitempty"`
	// AuthZEN is what the AuthZEN policy decision point answered (allow, deny,
	// would-deny or error) and AuthZENReason its reason (docs/authzen.md).
	AuthZEN       string `json:"authzen,omitempty"`
	AuthZENReason string `json:"authzen_reason,omitempty"`
	// Approval is set on a call that a require_approval rule matched: what
	// the rule did and what has become of the request since.
	Approval   *TimelineApproval `json:"approval,omitempty"`
	Status     string            `json:"status,omitempty"`
	ExitCode   *int              `json:"exit_code,omitempty"`
	MCPServer  string            `json:"mcp_server,omitempty"`
	MCPTool    string            `json:"mcp_tool,omitempty"`
	CallID     string            `json:"call_id,omitempty"`
	DurationMS int64             `json:"ms,omitempty"`
	ArgsSHA256 string            `json:"args_sha256,omitempty"`
	ArgsBytes  int               `json:"args_bytes,omitempty"`
	Args       string            `json:"args,omitempty"`
	Cut        []string          `json:"truncated,omitempty"`

	// Verdicts and launches.
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Mine    bool   `json:"mine,omitempty"`
	TagID   string `json:"tag_id,omitempty"`

	// Gateway minutes.
	Requests  int            `json:"requests,omitempty"`
	Forwarded int            `json:"forwarded,omitempty"`
	Rejected  int            `json:"rejected,omitempty"`
	Errors    int            `json:"errors,omitempty"`
	Would     int            `json:"would_deny,omitempty"`
	Reasons   map[string]int `json:"reasons,omitempty"`
	Bytes     int64          `json:"bytes,omitempty"`
	// Minute is the minute a gateway event adds up (its time is the first
	// request of it).
	Minute string `json:"minute,omitempty"`

	// Enforcement and processes.
	Action  string `json:"action,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Pids    []int  `json:"pids,omitempty"`
	PID     int    `json:"pid,omitempty"`
	Depth   int    `json:"depth,omitempty"`

	// Configuration.
	Items []ConfigItem `json:"items,omitempty"`
	What  []string     `json:"what,omitempty"`
	Note  string       `json:"note,omitempty"`

	seq int
	at  time.Time
}

// ConfigItem is an MCP server, skill, hook or rules file of the agent.
type ConfigItem struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Scope    string `json:"scope,omitempty"`
	Source   string `json:"source,omitempty"`
	Hash     string `json:"hash,omitempty"`
	OldHash  string `json:"old_hash,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Source states of a timeline.
const (
	stateRecorded    = "recorded"
	stateNotRecorded = "not-recorded"
)

// States of a call that a require_approval rule matched. They are the states
// of the Approvals page, plus approvalWouldHold (report mode: the call ran) and
// approvalUnlisted (the request is not in the approvals directory any more).
const (
	approvalWaiting   = "waiting"
	approvalApproved  = "approved"
	approvalExpired   = "expired"
	approvalUsed      = "used"
	approvalWouldHold = "would-hold"
	approvalUnlisted  = "unlisted"
)

// TimelineApproval joins a tool call of the action log to its request in the
// approvals directory (docs/approvals.md). The rule and the request id come
// from the action record; the state, the call as a person would read it, the
// rule's message and the command that approves come from the request, and are
// read again on every request, since a person can approve at any time.
type TimelineApproval struct {
	// Gate is what the record says: required (a rule held the call, or in
	// report mode would have) or granted (an approval let it through).
	Gate string `json:"gate"`
	// State is waiting, approved, expired, used, would-hold or unlisted.
	State   string `json:"state"`
	Request string `json:"request,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message,omitempty"`
	// Call is the tool and what it was asked to do, with secret-looking
	// values replaced: the text 'agent-tag approve' prints.
	Call string `json:"call,omitempty"`
	// Until is when the approval ends (RFC 3339), Once says it is good for one
	// use, ApprovedBy is the short id of the approver key.
	Until      string `json:"until,omitempty"`
	Once       bool   `json:"once,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	// Command is what a person runs to approve the request.
	Command string `json:"command,omitempty"`
}

// TimelineSource says whether a kind of event has data for this launch and,
// when it has none, why and what turns it on.
type TimelineSource struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	State string `json:"state"`
	Count int    `json:"count"`
	// Where is the file it is read from, "" when none is known.
	Where string `json:"where,omitempty"`
	// Why says what is missing; Command is the command that enables it.
	Why     string `json:"why,omitempty"`
	Command string `json:"command,omitempty"`
}

// TimelineCard is the header of the page: who the launch belongs to and how
// it started.
type TimelineCard struct {
	Agent   string `json:"agent,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	KID     string `json:"kid,omitempty"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	// Launch is the launch mode: run, wrap or attach:<kind>.
	Launch  string `json:"launch,omitempty"`
	Command string `json:"command,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Mine    bool   `json:"mine,omitempty"`
	// State is running, ended, refused or unknown.
	State    string `json:"state"`
	Started  string `json:"started,omitempty"`
	Ended    string `json:"ended,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
	// Chain is the ids of the delegation receipts the launch says it ran
	// under (root to leaf) and SubAgent the sub-agent's name, from the start
	// record: self-reported, not checked here. Frameworks are the MITRE ATLAS
	// and OWASP ids of the verdict and its reason (rules/frameworks.json); a
	// verified launch has none.
	Chain      []string `json:"chain,omitempty"`
	SubAgent   string   `json:"sub_agent,omitempty"`
	Frameworks []string `json:"frameworks,omitempty"`
	// ToolScope is the tool scope the tag signs (spec 6.8), from the tag in the store.
	ToolScope *tag.ToolScope `json:"tool_scope,omitempty"`
	// Running names the process, when the agent runs now.
	Running *TimelineRunning `json:"running,omitempty"`
}

// TimelineRunning identifies the live process of a launch.
type TimelineRunning struct {
	Device string `json:"device"`
	PID    int    `json:"pid"`
	Start  string `json:"start"`
}

// TimelinePayload is the answer of /api/timeline.
type TimelinePayload struct {
	LaunchID string           `json:"launch_id"`
	Device   string           `json:"device"`
	Time     string           `json:"time"`
	Card     TimelineCard     `json:"card"`
	Sources  []TimelineSource `json:"sources"`
	// First and Last bound the events that belong to the session itself
	// (configuration read before or after it is left out).
	First string `json:"first,omitempty"`
	Last  string `json:"last,omitempty"`
	// Counts are the events per kind; Truncated the events that were cut.
	Counts    map[string]int  `json:"counts"`
	Truncated map[string]int  `json:"truncated,omitempty"`
	Events    []TimelineEvent `json:"events"`
}

// timelineBase is what is built from the files; the live part (processes and
// whether the agent runs) is added on every request.
type timelineBase struct {
	sig     string
	built   time.Time
	card    TimelineCard
	sources []TimelineSource
	events  []TimelineEvent
	cut     map[string]int
	found   bool
	// approvals says that a tool call matched a require_approval rule, so the
	// answer depends on the approvals directory.
	approvals bool
}

type timelineCache struct {
	mu    sync.Mutex
	bases map[string]*timelineBase
	order []string
	// final holds the marshaled answers by launch, valid for the sig it was
	// made from.
	final map[string]*finalAnswer
	inv   invMemo
}

type finalAnswer struct {
	sig  string
	blob *blob
}

// invMemo holds the machine's current inventory for inventoryTTL.
type invMemo struct {
	mu  sync.Mutex
	at  time.Time
	inv *inventory.Inventory
	err error
}

func (c *timelineCache) get(launch string) *timelineBase {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bases[launch]
}

func (c *timelineCache) put(launch string, b *timelineBase) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bases == nil {
		c.bases, c.final = map[string]*timelineBase{}, map[string]*finalAnswer{}
	}
	if _, ok := c.bases[launch]; !ok {
		c.order = append(c.order, launch)
		if len(c.order) > timelineCacheSize {
			old := c.order[0]
			c.order = c.order[1:]
			delete(c.bases, old)
			delete(c.final, old)
		}
	}
	c.bases[launch] = b
}

// serveTimeline answers with the timeline of the launch named by ?launch=.
func (s *Server) serveTimeline(w http.ResponseWriter, r *http.Request) {
	launch := r.URL.Query().Get("launch")
	if !audit.ValidLaunchID(launch) {
		fail(w, http.StatusBadRequest, errors.New("launch must be a launch id: 32 lowercase hex digits"))
		return
	}
	base, err := s.timelineBase(launch)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	live := s.liveAgents(r.Context(), launch)
	if !base.found && len(live) == 0 {
		fail(w, http.StatusNotFound, errors.New("no record of this launch in the launch log, the action log or the gateway log, and no agent runs under it"))
		return
	}
	var aps *ApprovalsPayload
	if base.approvals {
		aps = s.approvalsPayload(r.Context())
	}
	sig := base.sig + "|" + strconv.FormatInt(base.built.UnixNano(), 10) + "|" + liveSig(live) + "|" + approvalsSig(aps)
	s.tl.mu.Lock()
	if f := s.tl.final[launch]; f != nil && f.sig == sig {
		b := f.blob
		s.tl.mu.Unlock()
		s.send(w, r, jsonType, b, "")
		return
	}
	s.tl.mu.Unlock()
	p := s.assembleTimeline(launch, base, live, aps)
	body, err := json.Marshal(p)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	b := newBlob(body)
	s.tl.mu.Lock()
	if s.tl.final != nil {
		s.tl.final[launch] = &finalAnswer{sig: sig, blob: b}
	}
	s.tl.mu.Unlock()
	s.send(w, r, jsonType, b, "")
}

func liveSig(as []Agent) string {
	var sb strings.Builder
	for _, a := range as {
		fmt.Fprintf(&sb, "%s/%d/%s:", a.Device, a.PID, a.Start)
		for _, c := range a.Children {
			fmt.Fprintf(&sb, "%d,%s,%s,%d;", c.PID, c.Name, c.Start, c.Depth)
		}
		if a.Enforce != nil {
			fmt.Fprintf(&sb, "e%s%s%s", a.Enforce.Reason, a.Enforce.Outcome, a.Enforce.Time)
		}
		sb.WriteByte('|')
	}
	return sb.String()
}

// liveAgents returns the running agents of the launch from the newest scan,
// starting one when the newest is old; nil when the dashboard cannot scan.
func (s *Server) liveAgents(ctx context.Context, launch string) []Agent {
	if s.src.Scan == nil {
		return nil
	}
	seen := s.scanSeen.Load()
	if seen == nil || s.now().Sub(seen.at) > scanTTL {
		// The scan is shared with every other request; wait for it no longer
		// than the page waits for any scan.
		_, _, _ = s.scanMemo.get(ctx, s.now, memoOptions{TTL: scanTTL, Grace: scanGrace, MaxAge: scanReuse}, s.computeScan)
		seen = s.scanSeen.Load()
	}
	if seen == nil {
		return nil
	}
	var out []Agent
	for _, a := range seen.p.Agents {
		if a.LaunchID == launch {
			out = append(out, a)
		}
	}
	return out
}

// timelineBase returns the part of the timeline that comes from files, built
// again when a file changed or after timelineTTL.
func (s *Server) timelineBase(launch string) (*timelineBase, error) {
	sig := fileSig(s.src.LaunchLog, s.src.LaunchLog+".1", s.src.ActionLog, s.src.ActionLog+".1", s.src.GatewayLog, s.src.InventoryBaseline)
	if old := s.tl.get(launch); old != nil && old.sig == sig && s.now().Sub(old.built) < timelineTTL {
		return old, nil
	}
	b, err := s.buildTimeline(launch, sig)
	if err != nil {
		return nil, err
	}
	s.tl.put(launch, b)
	return b, nil
}

// buildTimeline reads the files for one launch.
func (s *Server) buildTimeline(launch, sig string) (*timelineBase, error) {
	b := &timelineBase{sig: sig, built: s.now(), cut: map[string]int{}}
	recs, err := readLaunchRecords(s.src.LaunchLog, launch)
	if err != nil {
		return nil, err
	}
	b.events = append(b.events, launchEvents(recs, &b.card)...)
	nLaunch := len(b.events)

	s.fillCardFromTags(&b.card)
	tools, toolsOK, toolErr := readTools(s.src.ActionLog, launch, b.cut)
	b.events = append(b.events, tools...)
	for i := range tools {
		if tools[i].Approval != nil {
			b.approvals = true
			break
		}
	}
	mins, gwOK, gwErr := readGatewayMinutes(s.src.GatewayLog, launch, b.cut)
	b.events = append(b.events, mins...)
	cfg, cfgSrc := s.configEvents(b.card.Kind)
	b.events = append(b.events, cfg...)

	nVerdict, nEnforce := 0, 0
	for _, e := range b.events[:nLaunch] {
		switch e.Kind {
		case kindVerdict:
			nVerdict++
		case kindEnforce:
			nEnforce++
		}
	}
	b.found = len(recs) > 0 || len(tools) > 0 || len(mins) > 0
	b.sources = s.timelineSources(&b.card, timelineCounts{
		launch: nLaunch - nVerdict - nEnforce, verdict: nVerdict, enforce: nEnforce, tools: len(tools), gateway: len(mins),
		toolsFile: toolsOK, toolErr: toolErr, gwFile: gwOK, gwErr: gwErr, recs: len(recs),
	}, cfgSrc)
	sortTimeline(b.events)
	return b, nil
}

func sortTimeline(es []TimelineEvent) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := &es[i], &es[j]
		if !a.at.Equal(b.at) {
			return a.at.Before(b.at)
		}
		if kindRank[a.Kind] != kindRank[b.Kind] {
			return kindRank[a.Kind] < kindRank[b.Kind]
		}
		return a.seq < b.seq
	})
}

// clean cuts text from a log to limit bytes without control or format
// characters: it is shown in a page and copied from it.
func clean(s string, limit int) string {
	out, _ := audit.Clean(s, limit)
	return out
}

func parseT(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// ---------- the launch log ----------

// readLaunchRecords returns the records of the launch log (rotated half
// first) that name the launch, oldest first, at most maxTimelineLaunch of the
// newest.
func readLaunchRecords(path, launch string) ([]launchlog.Record, error) {
	if path == "" {
		return nil, nil
	}
	var out []launchlog.Record
	needle := []byte(launch)
	for _, p := range []string{path + ".1", path} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		err = telemetry.EachLine(f, func(_ int, line []byte) error {
			if !bytes.Contains(line, needle) {
				return nil
			}
			var rec launchlog.Record
			if json.Unmarshal(line, &rec) != nil || rec.V != launchlog.Version || rec.Event == "" || rec.LaunchID != launch {
				return nil //nolint:nilerr // a line that is not a launch record of this launch is skipped, never fatal
			}
			out = append(out, rec)
			return nil
		})
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	if len(out) > maxTimelineLaunch {
		out = out[len(out)-maxTimelineLaunch:]
	}
	return out, nil
}

// launchEvents turns the launch log records of one launch into events, and
// fills the card from them.
func launchEvents(recs []launchlog.Record, card *TimelineCard) []TimelineEvent {
	var out []TimelineEvent
	card.State = "unknown"
	for i := range recs {
		r := &recs[i]
		at := parseT(r.Time)
		if at.IsZero() {
			continue
		}
		ev := TimelineEvent{ID: fmt.Sprintf("l%d", i), Time: stamp(at), at: at, seq: i, Event: r.Event, TagID: r.TagID}
		fillCard(card, r)
		switch r.Event {
		case launchlog.Start:
			card.State, card.Started = "running", ev.Time
			ev.Kind, ev.Title = kindLaunch, "Launched"
			ev.Summary = clean(firstNonEmpty(r.Command, r.Launch), maxTimelineText)
			ev.Detail = launchDetail(r)
		case launchlog.Stop:
			card.State, card.Ended, card.ExitCode = "ended", ev.Time, r.ExitCode
			ev.Kind, ev.Title = kindLaunch, "Stopped"
			if r.ExitCode != nil {
				ev.Title = fmt.Sprintf("Stopped, exit code %d", *r.ExitCode)
				if *r.ExitCode != 0 {
					ev.Tone = "warn"
				}
			}
		case launchlog.Refused:
			card.State, card.Started, card.Ended = "refused", ev.Time, ev.Time
			ev.Kind, ev.Title, ev.Tone = kindLaunch, "Launch refused", "bad"
			ev.Summary, ev.Reason = clean(r.Reason, maxTimelineText), clean(r.Reason, maxTimelineText)
			ev.Detail = launchDetail(r)
			if strings.HasPrefix(r.Reason, launchlog.ReasonConfig+":") {
				ev.Title, ev.Reason = "Launch refused by the configuration gate", launchlog.ReasonConfig
				ev.Summary, ev.Detail = firstNonEmpty(configDetail(r), ev.Summary), "gate refuse, the agent was not started"
			}
		case launchlog.ConfigFindings:
			ev.Kind, ev.Tone, ev.Reason = kindLaunch, "warn", launchlog.ReasonConfig
			ev.Title = fmt.Sprintf("Configuration gate: %d on no allow-list", max(r.ConfigTotal, len(r.Config)))
			ev.Summary = configDetail(r)
			ev.Detail = "gate " + r.Gate + ", the launch went ahead"
		case launchlog.Attach:
			if card.State == "unknown" {
				card.State = "running"
			}
			if card.Started == "" {
				card.Started = ev.Time
			}
			ev.Kind, ev.Title = kindLaunch, "Tag attached to a running agent"
			ev.Summary = clean(r.Launch, maxTimelineText)
			ev.Detail = launchDetail(r)
		case launchlog.AgentStart, launchlog.AgentChange, launchlog.AgentStop:
			ev.Kind = kindVerdict
			ev.Verdict, ev.Reason, ev.Mine = r.Verdict, clean(r.Reason, maxTimelineText), r.Mine
			ev.Title = verdictTitle(r)
			ev.Summary = clean(strings.TrimPrefix(r.Reason+": "+r.Detail, ": "), maxTimelineText)
			if r.Event == launchlog.AgentChange {
				ev.Tone = "warn"
			}
			if r.Verdict == "claim-invalid" {
				ev.Tone = "bad"
			}
			if r.Event == launchlog.AgentStop && card.State == "running" && r.AgentPID > 0 {
				card.Ended = ev.Time
			}
			card.Verdict, card.Reason, card.Mine = r.Verdict, r.Reason, r.Mine
		case launchlog.Enforced:
			ev.Kind = kindEnforce
			ev.Action, ev.Outcome, ev.Reason, ev.Pids = r.Action, r.Outcome, clean(r.Reason, maxTimelineText), r.Pids
			ev.Title = enforceTitle(r)
			ev.Summary = clean(r.Detail, maxTimelineText)
			ev.Tone = "warn"
			switch r.Outcome {
			case launchlog.OutcomeTerminated, launchlog.OutcomeKilled, launchlog.OutcomeFailed, launchlog.OutcomeDenied:
				ev.Tone = "bad"
			}
		default:
			continue
		}
		out = append(out, ev)
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// maxTimelineConfig is how many unapproved artifacts a timeline event names.
const maxTimelineConfig = 5

// configDetail names the artifacts of a gate record: scope, kind, name and the
// file they come from, the first few.
func configDetail(r *launchlog.Record) string {
	var parts []string
	for _, c := range r.Config[:min(len(r.Config), maxTimelineConfig)] {
		parts = append(parts, fmt.Sprintf("%s %s %s (%s)", c.Scope, c.Kind, clean(c.Name, 120), clean(c.Source, 120)))
	}
	if more := max(r.ConfigTotal, len(r.Config)) - len(parts); more > 0 && len(parts) > 0 {
		parts = append(parts, fmt.Sprintf("and %d more", more))
	}
	return clean(strings.Join(parts, "; "), maxTimelineText)
}

func launchDetail(r *launchlog.Record) string {
	var parts []string
	if r.Launch != "" {
		parts = append(parts, "mode "+r.Launch)
	}
	if r.ExePath != "" {
		parts = append(parts, "program "+clean(r.ExePath, maxTimelineText))
	}
	if r.Gateway != "" {
		parts = append(parts, "gateway "+clean(r.Gateway, maxTimelineText))
	}
	return strings.Join(parts, ", ")
}

func verdictTitle(r *launchlog.Record) string {
	// The verdict itself is the badge of the row and a member of the event.
	return map[string]string{launchlog.AgentStart: "Seen by watch", launchlog.AgentChange: "Verdict changed", launchlog.AgentStop: "Gone, last verdict"}[r.Event]
}

func enforceTitle(r *launchlog.Record) string {
	out := map[string]string{
		launchlog.OutcomeReported: "reported", launchlog.OutcomeTerminated: "stopped", launchlog.OutcomeKilled: "killed",
		launchlog.OutcomeDenied: "not permitted", launchlog.OutcomeFailed: "still running", launchlog.OutcomeGone: "gone first", launchlog.OutcomeSkipped: "skipped",
	}[r.Outcome]
	if out == "" {
		out = r.Outcome
	}
	return "Enforcement: " + out
}

// maxTimelineChain caps the receipts shown on the card.
const maxTimelineChain = 16

// fillCard takes what a record names; later records win.
func fillCard(c *TimelineCard, r *launchlog.Record) {
	set := func(dst *string, v string, limit int) {
		if v != "" {
			*dst = clean(v, limit)
		}
	}
	set(&c.Agent, r.Agent, 128)
	set(&c.Kind, r.Kind, 64)
	set(&c.Owner, r.Owner, 128)
	set(&c.Purpose, r.Purpose, maxTimelineText)
	set(&c.TagID, r.TagID, 128)
	set(&c.KID, r.KID, 64)
	set(&c.Host, r.Host, 128)
	set(&c.Launch, r.Launch, 64)
	if r.Event == launchlog.Start || r.Event == launchlog.Refused {
		set(&c.Command, r.Command, maxTimelineText)
		set(&c.Gateway, r.Gateway, maxTimelineText)
	}
	if r.Event == launchlog.Start || r.Event == launchlog.Refused {
		set(&c.SubAgent, r.SubAgent, 128)
		if len(r.Receipts) > 0 {
			c.Chain = c.Chain[:0]
			for _, id := range r.Receipts[:min(len(r.Receipts), maxTimelineChain)] {
				c.Chain = append(c.Chain, clean(id, 128))
			}
		}
	}
	if r.User != nil {
		set(&c.User, firstNonEmpty(r.User.Name, r.User.UPN, r.User.ID), 128)
	}
	if c.Agent == "" {
		set(&c.Agent, r.CatalogAgent, 128)
	}
}

// fillCardFromTags adds the purpose of the tag when the log records do not
// have it.
func (s *Server) fillCardFromTags(c *TimelineCard) {
	if c.TagID == "" || s.src.Tags == nil {
		return
	}
	tags, err := s.src.Tags()
	if err != nil {
		return
	}
	for _, t := range tags {
		if t.ID != c.TagID {
			continue
		}
		if c.Purpose == "" {
			c.Purpose = clean(t.Purpose, maxTimelineText)
		}
		if c.Owner == "" {
			c.Owner = clean(t.Owner, 128)
		}
		if c.Agent == "" {
			c.Agent = clean(t.Agent, 128)
		}
		if c.Kind == "" {
			c.Kind = clean(t.Kind, 64)
		}
		if c.KID == "" {
			c.KID = clean(t.KID, 64)
		}
		c.ToolScope = t.Scope
		return
	}
}

// ---------- the action log ----------

// readTools returns the tool calls of the launch: the pre and the post record
// of a call are one event. ok is false when there is no action log file.
func readTools(path, launch string, cut map[string]int) (events []TimelineEvent, ok bool, err error) {
	if path == "" {
		return nil, false, nil
	}
	var recs []audit.Record
	var times []time.Time
	needle := []byte(launch)
	for _, p := range []string{path + ".1", path} {
		f, oerr := os.Open(p)
		if errors.Is(oerr, os.ErrNotExist) {
			continue
		}
		if oerr != nil {
			return nil, ok, oerr
		}
		ok = true
		rerr := telemetry.EachLine(f, func(_ int, line []byte) error {
			if !bytes.Contains(line, needle) {
				return nil
			}
			rec, at, derr := audit.Decode(line)
			if derr != nil || rec.LaunchID != launch {
				return nil //nolint:nilerr // a line that is not an action record of this launch is skipped, never fatal
			}
			recs, times = append(recs, rec), append(times, at.UTC())
			return nil
		})
		f.Close()
		if rerr != nil {
			return nil, ok, fmt.Errorf("%s: %w", p, rerr)
		}
	}
	idx := make([]int, len(recs))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return times[idx[a]].Before(times[idx[b]]) })

	byCall := map[string]int{}    // call id -> event index
	waiting := map[string][]int{} // tool -> events whose post record has not come
	for _, k := range idx {
		r, at := &recs[k], times[k]
		switch r.Phase {
		case audit.Pre:
			ev := toolEvent(r, at, len(events))
			events = append(events, ev)
			i := len(events) - 1
			if r.CallID != "" {
				byCall[r.CallID] = i
			} else {
				waiting[r.Tool] = append(waiting[r.Tool], i)
			}
		case audit.Post:
			i, found := -1, false
			if r.CallID != "" {
				i, found = byCall[r.CallID]
				delete(byCall, r.CallID)
			} else if q := waiting[r.Tool]; len(q) > 0 {
				i, found = q[0], true
				waiting[r.Tool] = q[1:]
			}
			if !found {
				ev := toolEvent(r, at, len(events))
				finishTool(&ev, r, at)
				events = append(events, ev)
				continue
			}
			finishTool(&events[i], r, at)
		}
	}
	if len(events) > maxTimelineTools {
		cut[kindTool] = len(events) - maxTimelineTools
		events = events[len(events)-maxTimelineTools:]
	}
	for i := range events {
		events[i].ID = fmt.Sprintf("t%d", i)
		events[i].seq = i
	}
	return events, ok, nil
}

func toolEvent(r *audit.Record, at time.Time, n int) TimelineEvent {
	ev := TimelineEvent{
		ID: fmt.Sprintf("t%d", n), Time: stamp(at), at: at, seq: n, Kind: kindTool,
		Tool: clean(r.Tool, audit.MaxTool), Class: r.Class, Decision: r.Decision, CallID: clean(r.CallID, 128),
		MCPServer: clean(r.MCPServer, audit.MaxTool), MCPTool: clean(r.MCPTool, audit.MaxTool),
		ArgsSHA256: r.ArgsSHA256, ArgsBytes: r.ArgsBytes, Cut: r.Truncated,
		Summary: clean(r.Summary, maxTimelineText), Args: clean(r.Args, maxTimelineArgs),
	}
	ev.Title = ev.Tool
	ev.Event = r.Phase
	setScope(&ev, r)
	setAuthZEN(&ev, r)
	setApproval(&ev, r)
	setFinding(&ev, r)
	toolTone(&ev)
	return ev
}

// finishTool adds the post record of a call to its event.
func finishTool(ev *TimelineEvent, r *audit.Record, at time.Time) {
	if ev.Event == audit.Post {
		ev.Status, ev.ExitCode = r.Status, r.ExitCode
	}
	if ev.Event == audit.Pre {
		ev.DurationMS = at.Sub(ev.at).Milliseconds()
		ev.Status, ev.ExitCode = r.Status, r.ExitCode
	}
	ev.Event = "call"
	if audit.IsDenied(r.Decision) || r.Decision == audit.Ask {
		ev.Decision = r.Decision
	}
	setScope(ev, r)
	setAuthZEN(ev, r)
	setApproval(ev, r)
	setFinding(ev, r)
	if ev.Summary == "" {
		ev.Summary = clean(r.Summary, maxTimelineText)
	}
	if ev.Args == "" {
		ev.Args = clean(r.Args, maxTimelineArgs)
	}
	toolTone(ev)
}

// setScope copies what the tool scope found in the call, bounded and cleaned.
func setScope(ev *TimelineEvent, r *audit.Record) {
	if r.Scope == "" {
		return
	}
	ev.Scope = r.Scope
	ev.ScopeBy = clean(r.ScopeBy, audit.MaxTool)
	ev.ScopeMatcher = clean(r.ScopeMatcher, audit.MaxTool)
	ev.ScopeDetail = clean(r.ScopeDetail, audit.MaxSummary)
}

// setFinding copies the finding of the call (secret-access) and its class ids,
// bounded and cleaned.
func setFinding(ev *TimelineEvent, r *audit.Record) {
	if r.Finding == "" {
		return
	}
	ev.Finding = r.Finding
	if len(r.Sensitive) > 0 && len(ev.Sensitive) == 0 {
		for i, id := range r.Sensitive {
			if i == audit.MaxSensitive {
				break
			}
			ev.Sensitive = append(ev.Sensitive, clean(id, audit.MaxTool))
		}
	}
}

// setAuthZEN copies the answer of the policy decision point, bounded and cleaned.
func setAuthZEN(ev *TimelineEvent, r *audit.Record) {
	if r.AuthZEN == "" {
		return
	}
	ev.AuthZEN = r.AuthZEN
	ev.AuthZENReason = clean(r.AuthZENReason, audit.MaxSummary)
}

// setApproval notes that a require_approval rule matched the call, with what
// the record says; the state is first what the record implies, and is read
// from the approvals directory when the timeline is assembled
// (resolveApprovals).
func setApproval(ev *TimelineEvent, r *audit.Record) {
	if r.Approval == "" || ev.Approval != nil {
		return
	}
	a := &TimelineApproval{
		Gate: r.Approval, Request: clean(r.ApprovalRequest, 64), Rule: clean(r.ApprovalRule, 128), ApprovedBy: clean(r.ApprovedBy, 64),
	}
	switch {
	case r.Approval == audit.ApprovalGranted:
		a.State = approvalApproved
	case r.Decision == audit.Deny:
		a.State = approvalWaiting
	default:
		a.State = approvalWouldHold
	}
	ev.Approval = a
}

// holds reports whether the call is stuck at a person: the request waits, or
// it is no longer listed, or a rule would have held it.
func (a *TimelineApproval) holds() bool {
	return a.State == approvalWaiting || a.State == approvalUnlisted || a.State == approvalWouldHold
}

func toolTone(ev *TimelineEvent) {
	switch {
	case ev.Approval != nil && ev.Decision == audit.Deny:
		// A call held for an approval is not a denial: a deny rule says "denied".
		ev.Tone = ""
		if ev.Approval.holds() {
			ev.Tone = "warn"
		}
	case audit.IsDenied(ev.Decision):
		ev.Tone = "bad"
	case ev.Decision == audit.Ask, ev.Scope == audit.ScopeWouldDeny, ev.AuthZEN == audit.AuthZENWouldDeny, ev.Approval != nil && ev.Approval.State == approvalWouldHold:
		ev.Tone = "warn"
	case ev.Status == audit.StatusError, ev.Finding != "":
		ev.Tone = "warn"
	default:
		ev.Tone = ""
	}
}

// ---------- the gateway log ----------

// readGatewayMinutes returns the requests of the launch per minute. ok is
// false when no gateway log was given or it cannot be read.
func readGatewayMinutes(path, launch string, cut map[string]int) (events []TimelineEvent, ok bool, err error) {
	if path == "" {
		return nil, false, nil
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return nil, false, oerr
	}
	defer f.Close()
	buckets := map[int64]*TimelineEvent{}
	needle := []byte(launch)
	rerr := telemetry.EachLine(f, func(_ int, line []byte) error {
		if !bytes.Contains(line, needle) {
			return nil
		}
		var rec gateway.LogRecord
		if json.Unmarshal(line, &rec) != nil || rec.V != gateway.LogVersion || rec.Time.IsZero() || rec.Decision == "" || rec.LaunchID != launch {
			return nil //nolint:nilerr // a line that is not a gateway record of this launch is skipped, never fatal
		}
		minute := rec.Time.UTC().Truncate(time.Minute)
		e := buckets[minute.Unix()]
		if e == nil {
			e = &TimelineEvent{Time: stamp(rec.Time), at: rec.Time.UTC(), Minute: stamp(minute), Kind: kindGateway, Reasons: map[string]int{}}
			buckets[minute.Unix()] = e
		}
		if rec.Time.UTC().Before(e.at) {
			e.at, e.Time = rec.Time.UTC(), stamp(rec.Time)
		}
		e.Requests++
		switch rec.Decision {
		case "forwarded", "allowed":
			e.Forwarded++
		case "rejected", "denied":
			e.Rejected++
		default:
			e.Errors++
		}
		if rec.Policy == "deny" || rec.Quota == "exceeded" {
			if rec.Decision == "forwarded" || rec.Decision == "allowed" {
				e.Would++
			}
		}
		if why := firstNonEmpty(rec.DenyReason, rec.PolicyReason, rec.Reason); why != "" && (rec.Decision != "forwarded" && rec.Decision != "allowed" || rec.Policy == "deny" || rec.Quota == "exceeded") {
			if len(e.Reasons) < 8 {
				e.Reasons[clean(why, 64)]++
			}
		}
		e.Bytes += rec.RequestBytes + rec.ResponseBytes
		return nil
	})
	if rerr != nil {
		return nil, true, fmt.Errorf("%s: %w", path, rerr)
	}
	keys := make([]int64, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	if len(keys) > maxTimelineMinutes {
		cut[kindGateway] = len(keys) - maxTimelineMinutes
		keys = keys[len(keys)-maxTimelineMinutes:]
	}
	for i, k := range keys {
		e := *buckets[k]
		e.ID, e.seq = fmt.Sprintf("g%d", i), i
		e.Title = fmt.Sprintf("%d gateway request%s", e.Requests, plural(e.Requests))
		if e.Rejected > 0 {
			e.Tone = "bad"
		} else if e.Errors > 0 || e.Would > 0 {
			e.Tone = "warn"
		}
		if len(e.Reasons) == 0 {
			e.Reasons = nil
		}
		events = append(events, e)
	}
	return events, true, nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ---------- the configuration ----------

// cfgSource says where the configuration events came from.
type cfgSource struct {
	baseline string // the baseline file, "" when none
	problem  string
	has      bool // a baseline was read
	items    int
}

// configEvents returns what the agent was configured with at the baseline and
// what has drifted since. kind is the agent's catalog kind; "" reads every
// agent's files.
func (s *Server) configEvents(kind string) ([]TimelineEvent, cfgSource) {
	src := cfgSource{baseline: s.src.InventoryBaseline}
	if s.src.InventoryBaseline == "" {
		return nil, src
	}
	if kind == "" {
		// Without the agent's kind there is no telling which of the machine's files it read.
		src.problem = "The launch log does not say which agent this launch ran, so its configuration cannot be picked out of the inventory."
		return nil, src
	}
	data, err := os.ReadFile(s.src.InventoryBaseline)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			src.problem = "cannot read the baseline: " + err.Error()
		}
		return nil, src
	}
	base, err := inventory.ParseInventory(data)
	if err != nil {
		src.problem = err.Error()
		return nil, src
	}
	src.has = true
	mine := func(a *inventory.Artifact) bool { return a.Agent == kind }
	var items []ConfigItem
	counts := map[string]int{}
	for i := range base.Artifacts {
		a := &base.Artifacts[i]
		if !mine(a) {
			continue
		}
		items = append(items, configItem(a, ""))
		counts[a.Kind]++
	}
	src.items = len(items)
	at := base.Time.UTC()
	out := []TimelineEvent{{
		ID: "c0", Time: stamp(at), at: at, seq: 0, Kind: kindConfig, Event: "loaded",
		Title: "Configured with " + configTitle(counts), Items: capItems(items, 500),
		Note: "Read when the baseline was taken (" + stamp(at) + "), not when the agent started.",
	}}
	if len(items) > 500 {
		out[0].Detail = fmt.Sprintf("%d more are not listed", len(items)-500)
	}
	cur, cerr := s.currentInventory()
	if cerr != nil || cur == nil {
		return out, src
	}
	d := inventory.Compare(base, cur)
	n := 0
	for _, ch := range d.Changes {
		a := ch.Artifact
		if !mine(&a) {
			continue
		}
		n++
		t := cur.Time.UTC()
		ev := TimelineEvent{
			ID: fmt.Sprintf("c%d", n), Time: stamp(t), at: t, seq: n, Kind: kindConfig, Event: ch.Change, What: ch.What,
			Items: []ConfigItem{configItem(&a, ch.OldHash)},
		}
		ev.Title = driftTitle(ch.Change, &a)
		switch ch.Change {
		case inventory.ChangeChanged:
			ev.Tone = "bad"
		case inventory.ChangeNew:
			ev.Tone = "warn"
		}
		ev.Note = "Seen by comparing the baseline with the files on this machine now; when the file changed is not recorded."
		out = append(out, ev)
	}
	return out, src
}

func capItems(items []ConfigItem, n int) []ConfigItem {
	if len(items) > n {
		return items[:n]
	}
	return items
}

func configItem(a *inventory.Artifact, old string) ConfigItem {
	return ConfigItem{
		Kind: a.Kind, Name: clean(a.Name, maxTimelineText), Scope: a.Scope, Source: clean(a.Source, maxTimelineText),
		Hash: a.Hash, OldHash: old, Disabled: a.Disabled, Note: clean(a.Note, maxTimelineText),
	}
}

func configTitle(c map[string]int) string {
	var parts []string
	for _, k := range []struct{ kind, one, many string }{
		{inventory.KindMCP, "MCP server", "MCP servers"}, {inventory.KindSkill, "skill", "skills"},
		{inventory.KindHook, "hook", "hooks"}, {inventory.KindRules, "rules file", "rules files"},
	} {
		if n := c[k.kind]; n == 1 {
			parts = append(parts, "1 "+k.one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k.many))
		}
	}
	if len(parts) == 0 {
		return "nothing the inventory reads"
	}
	return strings.Join(parts, ", ")
}

func driftTitle(change string, a *inventory.Artifact) string {
	what := map[string]string{inventory.KindMCP: "MCP server", inventory.KindSkill: "skill", inventory.KindHook: "hook", inventory.KindRules: "rules file"}[a.Kind]
	verb := map[string]string{inventory.ChangeNew: "new", inventory.ChangeChanged: "changed", inventory.ChangeRemoved: "removed"}[change]
	return "Drift: " + verb + " " + what + " " + clean(a.Name, 96)
}

// currentInventory reads the files the baseline was read from, at most once
// per inventoryTTL.
func (s *Server) currentInventory() (*inventory.Inventory, error) {
	if s.src.Inventory == nil {
		return nil, nil
	}
	m := &s.tl.inv
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inv != nil && s.now().Sub(m.at) < inventoryTTL {
		return m.inv, m.err
	}
	m.inv, m.err = s.src.Inventory()
	m.at = s.now()
	return m.inv, m.err
}

// ---------- sources ----------

type timelineCounts struct {
	launch, verdict, enforce, tools, gateway int
	toolsFile, gwFile                        bool
	toolErr, gwErr                           error
	recs                                     int
}

func (s *Server) timelineSources(card *TimelineCard, c timelineCounts, cfg cfgSource) []TimelineSource {
	tag := firstNonEmpty(card.TagID, "<tag id>")
	agent := firstNonEmpty(card.Kind, "<agent>")
	src := []TimelineSource{{Kind: kindLaunch, Label: "Launch", Where: s.src.LaunchLog}}
	if c.launch > 0 {
		src[0].State, src[0].Count = stateRecorded, c.launch
	} else {
		src[0].State, src[0].Why = stateNotRecorded, "The launch log has no start, stop or refusal of this launch."
		src[0].Command = "agent-tag run --tag " + tag + " -- <command>"
	}

	v := TimelineSource{Kind: kindVerdict, Label: "Verdicts", Where: s.src.LaunchLog, Count: c.verdict}
	if c.verdict > 0 {
		v.State = stateRecorded
	} else {
		v.State, v.Why = stateNotRecorded, "No verdict of this agent was logged: nothing watched it while it ran."
		v.Command = "agent-tag watch"
	}

	t := TimelineSource{Kind: kindTool, Label: "Tool calls", Where: s.src.ActionLog, Count: c.tools}
	switch {
	case c.tools > 0:
		t.State = stateRecorded
	case c.toolErr != nil:
		t.State, t.Why = stateNotRecorded, "The action log cannot be read: "+c.toolErr.Error()
	case s.src.ActionLog == "":
		t.State, t.Why = stateNotRecorded, "The dashboard was started without an action log."
		t.Command = "agent-tag integrate " + agent + " --tag " + tag + " --managed --audit --out ./hooks"
	case !c.toolsFile:
		t.State, t.Why = stateNotRecorded, "There is no action log yet: the agent's hooks do not run 'agent-tag hook'."
		t.Command = "agent-tag integrate " + agent + " --tag " + tag + " --managed --audit --out ./hooks"
	default:
		t.State, t.Why = stateNotRecorded, "The action log has no tool call of this launch: its hooks are not installed, or the agent ran without the launch id."
		t.Command = "agent-tag integrate " + agent + " --tag " + tag + " --managed --audit --out ./hooks"
	}

	g := TimelineSource{Kind: kindGateway, Label: "Gateway", Where: s.src.GatewayLog, Count: c.gateway}
	switch {
	case c.gateway > 0:
		g.State = stateRecorded
	case c.gwErr != nil:
		g.State, g.Why = stateNotRecorded, "The gateway log cannot be read: "+c.gwErr.Error()
	case s.src.GatewayLog == "":
		g.State, g.Why = stateNotRecorded, "The dashboard was started without a gateway log."
		g.Command = "agent-tag dashboard --gateway-log gateway.jsonl"
	default:
		g.State, g.Why = stateNotRecorded, "The gateway log has no request of this launch: it did not send its model requests through the gateway."
		g.Command = "agent-tag run --proxy <gateway URL> --tag " + tag + " -- " + agent
	}

	k := TimelineSource{Kind: kindConfig, Label: "MCP servers and skills", Where: cfg.baseline, Count: cfg.items}
	switch {
	case cfg.has:
		k.State = stateRecorded
	case cfg.problem != "":
		k.State, k.Why = stateNotRecorded, cfg.problem
	default:
		k.State, k.Why = stateNotRecorded, "No inventory baseline was taken on this machine."
		k.Command = "agent-tag inventory baseline"
	}

	e := TimelineSource{Kind: kindEnforce, Label: "Enforcement", Where: s.src.LaunchLog, Count: c.enforce}
	if c.enforce > 0 {
		e.State = stateRecorded
	} else {
		e.State, e.Why = stateNotRecorded, "No enforcement record: either the tag still holds, or nothing runs 'watch --enforce'."
		e.Command = "agent-tag watch --enforce=report"
	}

	p := TimelineSource{Kind: kindProcess, Label: "Processes"}
	return append(src, v, t, k, g, p, e)
}

// ---------- the live part ----------

// assembleTimeline adds what the running agent knows (its processes) to the
// built part and fills in what no event gives.
func (s *Server) assembleTimeline(launch string, b *timelineBase, live []Agent, aps *ApprovalsPayload) *TimelinePayload {
	p := &TimelinePayload{
		LaunchID: launch, Device: s.src.Device, Time: s.now().UTC().Format(time.RFC3339),
		Card: b.card, Counts: map[string]int{}, Truncated: b.cut,
	}
	p.Sources = append([]TimelineSource(nil), b.sources...)
	events := append([]TimelineEvent(nil), b.events...)
	resolveApprovals(events, aps)
	if len(live) > 0 {
		a := live[0]
		p.Card.State = "running"
		p.Card.Running = &TimelineRunning{Device: a.Device, PID: a.PID, Start: a.Start}
		p.Card.Ended = ""
		fillLiveCard(&p.Card, &a)
		n := 0
		for _, a := range live {
			at := parseT(a.Start)
			if at.IsZero() {
				continue
			}
			events = append(events, TimelineEvent{ID: fmt.Sprintf("p%d", n), Time: stamp(at), at: at, seq: n, Kind: kindProcess, Event: "agent",
				Title: "Agent process started", Summary: clean(a.Name, 96), PID: a.PID, Depth: -1})
			n++
			for _, c := range a.Children {
				cat := parseT(c.Start)
				if cat.IsZero() {
					cat = at
				}
				events = append(events, TimelineEvent{ID: fmt.Sprintf("p%d", n), Time: stamp(cat), at: cat, seq: n, Kind: kindProcess, Event: "child",
					Title: "Process started", Summary: clean(c.Name, 96), PID: c.PID, Depth: c.Depth})
				n++
			}
			if a.Enforce != nil && a.Enforce.Outcome == "" {
				// The tag no longer holds and no enforcement has acted yet.
				at := parseT(p.Time)
				events = append(events, TimelineEvent{ID: "pe", Time: stamp(at), at: at, seq: n, Kind: kindEnforce, Event: "pending",
					Title: "Enforcement: the tag no longer holds", Summary: clean(a.Enforce.Detail, maxTimelineText), Reason: a.Enforce.Reason, Tone: "warn"})
			}
		}
		for i := range p.Sources {
			if p.Sources[i].Kind == kindProcess {
				p.Sources[i].State, p.Sources[i].Count = stateRecorded, n
			}
		}
	} else {
		for i := range p.Sources {
			if p.Sources[i].Kind == kindProcess {
				p.Sources[i].State, p.Sources[i].Why = stateNotRecorded, "Processes are read from the live scan, and no agent runs under this launch now."
			}
		}
	}
	sortTimeline(events)
	for i := range events {
		events[i].ID = fmt.Sprintf("%s%d", events[i].ID[:1], i)
		p.Counts[events[i].Kind]++
	}
	p.Events = events
	var first, last time.Time
	for i := range events {
		e := &events[i]
		if e.Kind == kindConfig {
			continue
		}
		if first.IsZero() || e.at.Before(first) {
			first = e.at
		}
		if e.at.After(last) {
			last = e.at
		}
	}
	if !first.IsZero() {
		p.First, p.Last = stamp(first), stamp(last)
	}
	if p.Card.State == "unknown" && len(events) > 0 && p.Card.Started == "" && !first.IsZero() {
		p.Card.Started = stamp(first)
	}
	if p.Card.Agent == "" {
		p.Card.Agent = firstNonEmpty(p.Card.Kind, "agent")
	}
	if p.Card.Verdict != "" {
		p.Card.Frameworks = framework.Default().Verdict(p.Card.Verdict, p.Card.Reason).IDs()
	}
	return p
}

// approvalsSig says what of the approvals directory the answer depends on.
func approvalsSig(p *ApprovalsPayload) string {
	if p == nil {
		return ""
	}
	var sb strings.Builder
	for _, r := range p.Requests {
		fmt.Fprintf(&sb, "%s/%s/%s/%s;", r.Request, r.State, r.Expires, r.Previous)
	}
	return sb.String()
}

// resolveApprovals sets the state of every call that a require_approval rule
// matched from the request in the approvals directory: waiting, approved (with
// the end of the approval), expired or used. A call whose request is gone from
// the directory (requests nobody answered leave it after a day) keeps what its
// record says. events is a copy of the cached events; the approvals it points
// to are copied before they change.
func resolveApprovals(events []TimelineEvent, p *ApprovalsPayload) {
	byID := map[string]*Approval{}
	if p != nil {
		for i := range p.Requests {
			byID[p.Requests[i].Request] = &p.Requests[i]
		}
	}
	for i := range events {
		ev := &events[i]
		if ev.Approval == nil {
			continue
		}
		a := *ev.Approval
		ev.Approval = &a
		r := byID[a.Request]
		switch {
		case r != nil:
			a.Rule = firstNonEmpty(a.Rule, clean(r.Rule, 128))
			a.Message = clean(r.Message, audit.MaxSummary)
			a.Call = clean(requestCall(r), maxTimelineArgs)
			a.Command = clean(r.Command, 128)
			switch {
			case r.State == "approved":
				a.State, a.Until, a.Once, a.ApprovedBy = approvalApproved, r.Expires, r.Once, firstNonEmpty(r.ApprovedBy, a.ApprovedBy)
			case r.Previous == "expired":
				a.State = approvalExpired
			case r.Previous == "used":
				a.State = approvalUsed
			case a.Gate == audit.ApprovalGranted:
				// Granted once, and the approval is no longer there, for another reason.
				a.State = approvalExpired
			case ev.Decision == audit.Deny:
				a.State = approvalWaiting
			}
		case ev.Decision == audit.Deny && a.Gate == audit.ApprovalRequired:
			a.State = approvalUnlisted
		}
		toolTone(ev)
	}
}

// requestCall is the call of a request as 'agent-tag approve' prints it.
func requestCall(r *Approval) string {
	if r.Detail != "" {
		return r.Tool + ": " + r.Detail
	}
	return r.Tool
}

// fillLiveCard fills what the launch log did not say from the live agent.
func fillLiveCard(c *TimelineCard, a *Agent) {
	if c.Owner == "" {
		c.Owner = clean(a.Owner, 128)
	}
	if c.Agent == "" {
		c.Agent = clean(firstNonEmpty(a.Agent, a.CatalogAgent, a.Name), 128)
	}
	if c.TagID == "" {
		c.TagID = clean(a.TagID, 128)
	}
	if c.Purpose == "" {
		c.Purpose = clean(a.Purpose, maxTimelineText)
	}
	if c.Launch == "" {
		c.Launch = clean(a.Launch, 64)
	}
	if c.Host == "" {
		c.Host = clean(a.Device, 128)
	}
	c.Verdict, c.Reason = a.Verdict, clean(a.Reason, maxTimelineText)
	c.Mine = a.Mine
	if c.Started == "" {
		c.Started = a.Start
	}
}
