package reconcile

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// ActionFormat is the input format name of action logs in the report.
const ActionFormat = "actionlog"

// OTelFormat is the input format name of OTLP JSON log files of the agents'
// own OpenTelemetry export ('--input otel:<file>').
const OTelFormat = "otel"

// maxActionTools caps the distinct tool names listed per launch: the ones
// called most often stay, ties broken by name, so the result never depends on
// the order of the records.
const maxActionTools = 32

// Findings of the action correlation.
const (
	// FindingActionUnknownLaunch: action records name a launch id that no
	// launch log record or telemetry knows.
	FindingActionUnknownLaunch = "unknown-launch"
	// FindingActionTagMismatch: action records name another tag than the
	// launch's verified or claimed one.
	FindingActionTagMismatch = "tag-mismatch"
	// FindingActionHostMismatch: the host of the action records differs from
	// the device the telemetry recorded the launch on.
	FindingActionHostMismatch = "host-mismatch"
	// FindingUnauditedSession: a verified agent ran, and neither an action
	// record nor an OpenTelemetry stream names its launch. Reported only
	// when an action log or an OTel file was given: without one, nothing
	// was looked for.
	FindingUnauditedSession = "unaudited-session"
	// FindingSecretAccess: the action records of a launch say that tool calls
	// touched credential files (the hook's secret-access finding: a file tool
	// that names the path, a shell command that names it). One finding per
	// launch, with the number of calls and the credential classes. The path of
	// a shell command is read from its text, so the finding says what the call
	// named, not that the file was read.
	FindingSecretAccess = "secret-access"
)

// Actions is the correlation of action logs ('agent-tag hook') with the
// launches: what each launch did, as its own agent's tool hooks reported it,
// and what does not add up. It is present when action logs were given. The
// records are self-reported by the endpoint, like the launch log: they show
// what a hook saw, not what the agent could not have done around it.
type Actions struct {
	// Launches are the launches the action logs name, ordered by device,
	// launch start and launch id.
	Launches []ActionLaunch `json:"launches"`
	// Unattributed counts the records that carry no launch id: tool calls of
	// an agent whose launch the hook could not find.
	Unattributed int `json:"unattributed"`
	// Findings are launches unknown to the telemetry, tag and host
	// mismatches, and the launches whose calls touched credential files.
	Findings []ActionFinding `json:"findings,omitempty"`
}

// ToolCount is how often a tool was called.
type ToolCount struct {
	Tool  string `json:"tool"`
	Count int    `json:"count"`
}

// ActionLaunch is the tool calls of one launch known to the reconciler.
type ActionLaunch struct {
	LaunchID string `json:"launch_id"`
	// Device is the device the launcher ran on, as the telemetry or the
	// launch log recorded it.
	Device       string   `json:"device"`
	Launcher     *ProcRef `json:"launcher,omitempty"`
	AgentProcess *ProcRef `json:"agent_process,omitempty"`
	// Verdict and Reason are the verdict of the agent process (or of the
	// launcher, when no agent process was recorded).
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Agent   string `json:"agent,omitempty"`
	// Sources are where the records came from: hook (agent-tag hook) and
	// otel (the agent's OpenTelemetry export), sorted.
	Sources []string `json:"sources"`
	// Calls is the number of tool calls: the larger of the pre and the post
	// records, because an agent can have only one of the two hooks.
	Calls int `json:"calls"`
	Pre   int `json:"pre"`
	Post  int `json:"post"`
	// Failed counts post records whose status is error; Denied the records
	// whose decision is deny.
	Failed int `json:"failed,omitempty"`
	Denied int `json:"denied,omitempty"`
	// Prompts counts the user prompts an OpenTelemetry stream reported; a
	// prompt is not a tool call and is not in Calls.
	Prompts int `json:"prompts,omitempty"`
	// Tools are the tools called, most often first (at most 32); the counts
	// are of the pre records, or of the post records when there are none.
	Tools []ToolCount `json:"tools"`
	// Classes counts calls per tool class (shell, file, mcp, web, other).
	Classes map[string]int `json:"classes,omitempty"`
	// MCPServers are the MCP servers the launch called.
	MCPServers []string `json:"mcp_servers,omitempty"`
	First      string   `json:"first"`
	Last       string   `json:"last"`
	SessionIDs []string `json:"session_ids,omitempty"`
	Findings   []string `json:"findings,omitempty"`
	// SecretAccess counts the tool calls that touched a credential file (the
	// secret-access finding of the records) and SecretClasses the classes of
	// the files (ssh-private-key, aws-credentials, ...), sorted.
	SecretAccess  int      `json:"secret_access,omitempty"`
	SecretClasses []string `json:"secret_classes,omitempty"`
}

// ActionFinding is one thing about the action records that does not add up.
type ActionFinding struct {
	Finding  string   `json:"finding"`
	LaunchID string   `json:"launch_id"`
	Device   string   `json:"device,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	TagID    string   `json:"tag_id,omitempty"`
	Calls    int      `json:"calls,omitempty"`
	Detail   string   `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// actAgg is everything the records of one launch id add up to.
type actAgg struct {
	pre, post, failed, denied int
	prompts                   int
	sources                   map[string]bool
	toolsPre, toolsPost       map[string]int
	classes                   map[string]int
	mcp, sessions, hosts      map[string]bool
	tagIDs                    map[string]bool
	first, last               time.Time
	// secretPre and secretPost count the records with the secret-access
	// finding, secretClasses the classes they name.
	secretPre, secretPost int
	secretClasses         map[string]bool
}

type actionState struct {
	given        bool
	launches     map[string]*actAgg
	unattributed int
	// pending are the OpenTelemetry records and streams that name no launch
	// id: they are joined to a launch by session id, or by tag id when the
	// tag has one launch, once every input is read.
	pending []pendingOTel
	// otel are the launches whose agent exported OpenTelemetry to a file
	// that was read, whether or not it held a tool event.
	otel map[string]bool
}

// pendingOTel is a record (rec set) or a stream (rec nil) of an OTLP file
// whose resource named no launch.
type pendingOTel struct {
	origin otel.Origin
	rec    *audit.Record
	at     time.Time
}

// ReadActionLog reads an action log ('agent-tag hook', docs/audit.md) into
// the reconciler. Lines that are not valid records are listed as problems of
// the report and skipped; an error is returned only for input that cannot be
// read at all.
func (r *Reconciler) ReadActionLog(rd io.Reader, file string) error {
	if r.act.launches == nil {
		r.act.launches = map[string]*actAgg{}
	}
	if r.act.otel == nil {
		r.act.otel = map[string]bool{}
	}
	r.act.given = true
	r.inputs = append(r.inputs, Input{Format: ActionFormat, File: file})
	idx := len(r.inputs) - 1
	return telemetry.EachLine(rd, func(n int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a tool call
		}
		rec, at, err := audit.Decode(line)
		if err != nil {
			r.Problem("%s %s: line %d: skipped: %v", ActionFormat, file, n, err)
			return nil
		}
		r.inputs[idx].Events++
		r.act.add(rec, at)
		return nil
	})
}

// ReadOTel reads an OTLP JSON logs file (the file exporter's format) of the
// agents' own OpenTelemetry export into the reconciler: the tool decisions,
// tool results and prompts of Claude Code and Codex become action records
// (source otel) and join the launches like the records of the hook. Lines
// that are not export requests are listed as problems of the report and
// skipped; an error is returned only for input that cannot be read at all.
func (r *Reconciler) ReadOTel(rd io.Reader, file string) error {
	if r.act.launches == nil {
		r.act.launches = map[string]*actAgg{}
	}
	if r.act.otel == nil {
		r.act.otel = map[string]bool{}
	}
	r.act.given = true
	r.inputs = append(r.inputs, Input{Format: OTelFormat, File: file})
	idx := len(r.inputs) - 1
	st, err := otel.Read(rd, func(n int, err error) {
		r.Problem("%s %s: line %d: skipped: %v", OTelFormat, file, n, err)
	}, func(ev otel.Event) {
		if ev.Rec == nil {
			r.act.stream(ev.Origin)
			return
		}
		r.inputs[idx].Events++
		if ev.Origin.LaunchID != "" {
			r.act.add(*ev.Rec, ev.At)
			return
		}
		rec := *ev.Rec
		r.act.pending = append(r.act.pending, pendingOTel{ev.Origin, &rec, ev.At})
	})
	if st.NoTime > 0 {
		r.Problem("%s %s: %d tool events have no time and were skipped", OTelFormat, file, st.NoTime)
	}
	return err
}

// stream notes that the agent of a launch exported OpenTelemetry.
func (s *actionState) stream(o otel.Origin) {
	if o.LaunchID != "" {
		s.otel[o.LaunchID] = true
		return
	}
	s.pending = append(s.pending, pendingOTel{origin: o})
}

// resolve joins the OpenTelemetry records that name no launch to a launch:
// by the session id of records that do (the hook's, or an OTel stream with the
// launch id), else by tag id when exactly one launch used the tag. What it
// cannot join counts as unattributed.
func (s *actionState) resolve(byID map[string]*node, tagOf func(*node) string) {
	sessions := map[string]string{}
	for id, a := range s.launches {
		for sess := range a.sessions {
			if sess == "" {
				continue
			}
			if prev, ok := sessions[sess]; ok && prev != id {
				sessions[sess] = ""
			} else {
				sessions[sess] = id
			}
		}
	}
	byTag := map[string][]string{}
	for id, n := range byID {
		if t := tagOf(n); t != "" {
			byTag[t] = append(byTag[t], id)
		}
	}
	launchOf := func(o otel.Origin) string {
		if id := sessions[o.SessionID]; id != "" && o.SessionID != "" {
			return id
		}
		if ids := byTag[o.TagID]; o.TagID != "" && len(ids) == 1 {
			return ids[0]
		}
		return ""
	}
	for _, p := range s.pending {
		id := launchOf(p.origin)
		switch {
		case id != "" && p.rec != nil:
			rec := *p.rec
			rec.LaunchID = id
			s.add(rec, p.at)
			s.otel[id] = true
		case id != "":
			s.otel[id] = true
		case p.rec != nil:
			s.unattributed++
		}
	}
	s.pending = nil
}

func (s *actionState) agg(id string) *actAgg {
	a := s.launches[id]
	if a == nil {
		a = &actAgg{toolsPre: map[string]int{}, toolsPost: map[string]int{}, classes: map[string]int{},
			mcp: map[string]bool{}, sessions: map[string]bool{}, hosts: map[string]bool{}, tagIDs: map[string]bool{},
			sources: map[string]bool{}}
		s.launches[id] = a
	}
	return a
}

func (s *actionState) add(rec audit.Record, at time.Time) {
	if rec.LaunchID == "" {
		s.unattributed++
		return
	}
	a := s.agg(rec.LaunchID)
	if rec.Source == audit.SourceOTel {
		a.sources[audit.SourceOTel] = true
		s.otel[rec.LaunchID] = true
	} else {
		a.sources[audit.SourceHook] = true
	}
	if rec.Class == audit.ClassPrompt {
		a.prompts++
		if a.first.IsZero() || at.Before(a.first) {
			a.first = at
		}
		if at.After(a.last) {
			a.last = at
		}
		addCapped(a.sessions, rec.SessionID)
		addCapped(a.hosts, strings.TrimSpace(rec.Host))
		addCapped(a.tagIDs, rec.TagID)
		return
	}
	if rec.Phase == audit.Pre {
		a.pre++
		a.toolsPre[rec.Tool]++
	} else {
		a.post++
		a.toolsPost[rec.Tool]++
		if rec.Status == audit.StatusError {
			a.failed++
		}
	}
	if audit.IsDenied(rec.Decision) {
		a.denied++
	}
	if rec.Finding == audit.FindingSecretAccess {
		if rec.Phase == audit.Pre {
			a.secretPre++
		} else {
			a.secretPost++
		}
		if a.secretClasses == nil {
			a.secretClasses = map[string]bool{}
		}
		for _, c := range rec.Sensitive {
			addCapped(a.secretClasses, c)
		}
	}
	if rec.Class != "" && rec.Phase == audit.Pre {
		a.classes[rec.Class]++
	}
	if rec.MCPServer != "" {
		addCapped(a.mcp, rec.MCPServer)
	}
	if a.first.IsZero() || at.Before(a.first) {
		a.first = at
	}
	if at.After(a.last) {
		a.last = at
	}
	addCapped(a.sessions, rec.SessionID)
	addCapped(a.hosts, strings.TrimSpace(rec.Host))
	addCapped(a.tagIDs, rec.TagID)
}

// calls is the number of tool calls the aggregate stands for.
func (a *actAgg) calls() int {
	if a.pre > a.post {
		return a.pre
	}
	return a.post
}

// tools returns the tools called, most often first.
func (a *actAgg) tools() []ToolCount {
	src := a.toolsPre
	if a.pre == 0 {
		src = a.toolsPost
	}
	out := make([]ToolCount, 0, len(src))
	for t, c := range src {
		out = append(out, ToolCount{t, c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Tool < out[j].Tool
	})
	if len(out) > maxActionTools {
		out = out[:maxActionTools]
	}
	return out
}

// actions joins the action records with the launches of the process tree.
// nodes are all processes, ordered by device, start time and process id.
func (r *Reconciler) actions(nodes []*node) *Actions {
	byID := launchNodes(nodes)
	r.act.resolve(byID, func(n *node) string {
		if g := n.group; g != nil {
			p := n
			if g.agent != nil {
				p = g.agent
			}
			if row := r.row(p); row.TagID != "" {
				return row.TagID
			}
		}
		return n.tagID
	})
	out := &Actions{Launches: []ActionLaunch{}, Unattributed: r.act.unattributed}
	type entry struct {
		start time.Time
		l     ActionLaunch
	}
	var entries []entry
	for id, a := range r.act.launches {
		n := byID[id]
		if n == nil {
			out.Findings = append(out.Findings, ActionFinding{
				Finding: FindingActionUnknownLaunch, LaunchID: id, Hosts: sortedKeys(a.hosts), TagID: minNonEmpty("", firstKey(a.tagIDs)), Calls: a.calls(),
				Detail: sprintf("the action log has %d tool calls under launch id %s, and no launch log record or telemetry knows that launch: records from a process the endpoint never recorded launching", a.calls(), id),
			})
			continue
		}
		l := ActionLaunch{
			LaunchID: id, Device: n.device, Sources: sortedKeys(a.sources), Calls: a.calls(), Pre: a.pre, Post: a.post, Failed: a.failed, Denied: a.denied,
			Prompts: a.prompts, Tools: a.tools(), Classes: a.classes, MCPServers: sortedKeys(a.mcp),
			First: telemetry.FormatTime(a.first), Last: telemetry.FormatTime(a.last), SessionIDs: sortedKeys(a.sessions),
		}
		if len(l.Classes) == 0 {
			l.Classes = nil
		}
		secrets := max(a.secretPre, a.secretPost)
		start := n.start
		if g := n.group; g != nil {
			p := n
			if g.agent != nil {
				p = g.agent
			}
			row := r.row(p)
			l.Verdict, l.Reason, l.TagID, l.Owner, l.Agent = row.Verdict, row.Reason, row.TagID, row.Owner, row.Agent
			if g.launcher != nil {
				l.Launcher, start = refOf(g.launcher), g.launcher.start
			}
			if g.agent != nil {
				l.AgentProcess = refOf(g.agent)
			}
		}
		if l.TagID == "" {
			l.TagID = n.tagID
		}
		for t := range a.tagIDs {
			if l.TagID != "" && t != l.TagID {
				l.Findings = append(l.Findings, FindingActionTagMismatch)
				out.Findings = append(out.Findings, ActionFinding{
					Finding: FindingActionTagMismatch, LaunchID: id, Device: n.device, TagID: t, Calls: a.calls(),
					Detail: sprintf("the action records name tag %s, the launch used %s", t, l.TagID),
				})
				break
			}
		}
		for _, h := range sortedKeys(a.hosts) {
			if !sameGatewayHost(h, n.device) {
				l.Findings = append(l.Findings, FindingActionHostMismatch)
				out.Findings = append(out.Findings, ActionFinding{
					Finding: FindingActionHostMismatch, LaunchID: id, Device: n.device, Hosts: sortedKeys(a.hosts), TagID: l.TagID, Calls: a.calls(),
					Detail: sprintf("the action records were written on %s, the telemetry recorded the launch on %s", strings.Join(sortedKeys(a.hosts), ", "), n.device),
				})
				break
			}
		}
		if secrets > 0 {
			l.SecretAccess, l.SecretClasses = secrets, sortedKeys(a.secretClasses)
			l.Findings = append(l.Findings, FindingSecretAccess)
			out.Findings = append(out.Findings, ActionFinding{
				Finding: FindingSecretAccess, LaunchID: id, Device: n.device, TagID: l.TagID, Calls: secrets,
				Detail: sprintf("%d tool calls of launch %s touched credential files (%s): paths of the file tools and of the shell commands the agent ran", secrets, id, strings.Join(l.SecretClasses, ", ")),
			})
		}
		entries = append(entries, entry{start, l})
	}
	out.Findings = append(out.Findings, r.unaudited(byID)...)
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.l.Device != b.l.Device {
			return a.l.Device < b.l.Device
		}
		if !a.start.Equal(b.start) {
			return a.start.Before(b.start)
		}
		return a.l.LaunchID < b.l.LaunchID
	})
	for _, e := range entries {
		out.Launches = append(out.Launches, e.l)
	}
	rank := map[string]int{FindingActionUnknownLaunch: 0, FindingActionTagMismatch: 1, FindingActionHostMismatch: 2, FindingUnauditedSession: 3, FindingSecretAccess: 4}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if rank[a.Finding] != rank[b.Finding] {
			return rank[a.Finding] < rank[b.Finding]
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		return a.LaunchID < b.LaunchID
	})
	return out
}

// unaudited lists the verified launches whose agent process was recorded and
// that neither an action record nor an OpenTelemetry stream names: a session
// whose tool calls nobody audits. Launches of an agent that has no tool hooks
// and no OpenTelemetry export are among them, which is the point: the
// finding says where the audit has a gap, not that the agent did something.
func (r *Reconciler) unaudited(byID map[string]*node) []ActionFinding {
	var out []ActionFinding
	for id, n := range byID {
		g := n.group
		if g == nil || g.agent == nil || r.act.launches[id] != nil || r.act.otel[id] {
			continue
		}
		row := r.row(g.agent)
		if row.Verdict != Verified {
			continue
		}
		who := row.Agent
		if who == "" {
			who = row.Name
		}
		out = append(out, ActionFinding{
			Finding: FindingUnauditedSession, LaunchID: id, Device: n.device, TagID: row.TagID,
			Detail: sprintf("the verified agent %s (launch %s) has no action record and no OpenTelemetry stream: its tool calls are not audited", who, id),
		})
	}
	return out
}

func firstKey(set map[string]bool) string {
	keys := sortedKeys(set)
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// launchNodes maps each launch id to its node, preferring the launcher.
func launchNodes(nodes []*node) map[string]*node {
	byID := map[string]*node{}
	for _, n := range nodes {
		if n.launchID == "" {
			continue
		}
		isLauncher := n.group != nil && n.group.launcher == n
		if cur := byID[n.launchID]; cur == nil || (isLauncher && (cur.group == nil || cur.group.launcher != cur)) {
			byID[n.launchID] = n
		}
	}
	return byID
}

// writeMarkdown appends the Markdown section of the action correlation.
func (a *Actions) writeMarkdown(b *strings.Builder) {
	b.WriteString("\n## Agent actions (tool calls)\n\n")
	b.WriteString("What each launch's own tool hooks and OpenTelemetry export recorded: self-reported by the endpoint, joined by launch id. The arguments are not shown.\n\n")
	if len(a.Launches) == 0 {
		b.WriteString("No action record names a launch that the launch logs or the telemetry know.\n")
	} else {
		b.WriteString("| Device | Agent process | Verdict | Tag | Owner | Source | Calls | Failed | Tools | MCP servers | First | Last |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, x := range a.Launches {
			verdict := x.Verdict
			if x.Reason != "" {
				verdict += ": " + x.Reason
			}
			tag := ""
			if x.TagID != "" {
				tag = "`" + x.TagID + "`"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %d | %d | %s | %s | %s | %s |\n",
				cell(x.Device), procCell(x.AgentProcess), cell(verdict), tag, cell(x.Owner), strings.Join(x.Sources, ", "), x.Calls, x.Failed,
				cell(toolsCell(x.Tools)), cell(strings.Join(x.MCPServers, ", ")), x.First, x.Last)
		}
	}
	if a.Unattributed > 0 {
		fmt.Fprintf(b, "\n%d action records name no launch.\n", a.Unattributed)
	}
	if len(a.Findings) > 0 {
		b.WriteString("\n### Action findings\n\n| Finding | Launch | Device | Detail |\n| --- | --- | --- | --- |\n")
		for _, f := range a.Findings {
			fmt.Fprintf(b, "| %s | `%s` | %s | %s |\n", f.Finding, f.LaunchID, cell(f.Device), cell(f.Detail))
		}
	}
}

// toolsCell lists the tools with their counts, the five most called.
func toolsCell(tools []ToolCount) string {
	n := len(tools)
	if n > 5 {
		n = 5
	}
	parts := make([]string, 0, n+1)
	for _, t := range tools[:n] {
		parts = append(parts, fmt.Sprintf("%s %d", t.Tool, t.Count))
	}
	if len(tools) > n {
		parts = append(parts, fmt.Sprintf("+%d more", len(tools)-n))
	}
	return strings.Join(parts, ", ")
}
