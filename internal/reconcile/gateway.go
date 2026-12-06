package reconcile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// GatewayFormat is the input format name of gateway logs in the report.
const GatewayFormat = "gatewaylog"

// gatewayVersion is the version of the gateway log record this package
// reads (spec section 13.6).
const gatewayVersion = 1

// maxGatewaySet caps the distinct session ids and gateway hosts kept per
// launch: the smallest ones in byte order stay, so the result never depends
// on the order of the records.
const maxGatewaySet = 16

// Findings of the gateway correlation.
const (
	// FindingUnknownLaunch: the gateway saw a launch id that no launch log
	// record or telemetry knows.
	FindingUnknownLaunch = "unknown-launch"
	// FindingHostMismatch: the gateway host of a launch's requests differs
	// from the device the telemetry recorded the launch on.
	FindingHostMismatch = "host-mismatch"
	// FindingNoTraffic: a launch said it pointed its agent at a gateway,
	// and no gateway record names the launch.
	FindingNoTraffic = "no-gateway-traffic"
)

// LLM is the correlation of gateway logs with launches: what each launch
// sent through the gateway, and what does not add up. It is present when
// gateway logs were given.
type LLM struct {
	// Launches are the launches the gateways saw, ordered by device, launch
	// start and launch id.
	Launches []LLMLaunch `json:"launches"`
	// Untagged counts the gateway records that carry no launch id, per
	// gateway and verdict.
	Untagged []GatewayUntagged `json:"untagged,omitempty"`
	// Findings are unknown launches, host mismatches and launches without
	// gateway traffic.
	Findings []GatewayFinding `json:"findings,omitempty"`
}

// LLMLaunch is the gateway traffic of one launch known to the reconciler.
type LLMLaunch struct {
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
	// Hosts are the host names the gateway recorded for the launch.
	Hosts []string `json:"hosts"`

	Requests  int `json:"requests"`
	Forwarded int `json:"forwarded"`
	Rejected  int `json:"rejected"`
	Errors    int `json:"errors,omitempty"`
	// Verdicts and Reasons count the gateway's verdicts and reasons.
	Verdicts      map[string]int `json:"gateway_verdicts"`
	Reasons       map[string]int `json:"gateway_reasons,omitempty"`
	First         string         `json:"first"`
	Last          string         `json:"last"`
	RequestBytes  int64          `json:"request_bytes"`
	ResponseBytes int64          `json:"response_bytes"`
	SessionIDs    []string       `json:"session_ids,omitempty"`
	Findings      []string       `json:"findings,omitempty"`
}

// GatewayUntagged counts the requests of one gateway and verdict that
// carried no launch id.
type GatewayUntagged struct {
	Gateway  string `json:"gateway"`
	Verdict  string `json:"verdict"`
	Requests int    `json:"requests"`
}

// GatewayFinding is one thing about the gateway traffic that does not add
// up.
type GatewayFinding struct {
	Finding  string `json:"finding"`
	LaunchID string `json:"launch_id"`
	// Device is the device of the launch, when a launch record or telemetry
	// knows it.
	Device string `json:"device,omitempty"`
	// Hosts are the host names the gateway recorded.
	Hosts []string `json:"hosts,omitempty"`
	// Gateway is the gateway URL the launch reported (no-gateway-traffic).
	Gateway  string `json:"gateway,omitempty"`
	TagID    string `json:"tag_id,omitempty"`
	Requests int    `json:"requests,omitempty"`
	Detail   string `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// gwRecord is one line of a gateway log, the members the correlation reads.
type gwRecord struct {
	V             int    `json:"v"`
	Time          string `json:"time"`
	Gateway       string `json:"gateway"`
	Decision      string `json:"decision"`
	Verdict       string `json:"verdict"`
	Reason        string `json:"reason"`
	TagID         string `json:"tag_id"`
	Owner         string `json:"owner"`
	Agent         string `json:"agent"`
	LaunchID      string `json:"launch_id"`
	Host          string `json:"host"`
	SessionID     string `json:"session_id"`
	RequestBytes  int64  `json:"request_bytes"`
	ResponseBytes int64  `json:"response_bytes"`
}

var (
	gwDecisions = map[string]bool{"forwarded": true, "rejected": true, "allowed": true, "denied": true, "error": true}
	gwVerdicts  = map[string]bool{Verified: true, OtherOwner: true, ClaimInvalid: true, Untagged: true}
)

// decodeGateway parses and validates one gateway log line.
func decodeGateway(line []byte) (gwRecord, time.Time, error) {
	var rec gwRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return rec, time.Time{}, fmt.Errorf("not a gateway log record: %w", err)
	}
	if rec.V != gatewayVersion {
		return rec, time.Time{}, fmt.Errorf("unsupported gateway log record version %d", rec.V)
	}
	at, err := telemetry.ParseTime(rec.Time)
	if err != nil {
		return rec, at, fmt.Errorf("time: %w", err)
	}
	switch {
	case !gwDecisions[rec.Decision]:
		return rec, at, fmt.Errorf("unknown decision %q", rec.Decision)
	case !gwVerdicts[rec.Verdict]:
		return rec, at, fmt.Errorf("unknown verdict %q", rec.Verdict)
	case rec.LaunchID != "" && !isLaunchID(rec.LaunchID):
		return rec, at, fmt.Errorf("launch_id %q is not 32 lowercase hex digits", rec.LaunchID)
	case rec.RequestBytes < 0 || rec.ResponseBytes < 0:
		return rec, at, errors.New("negative byte count")
	}
	return rec, at, nil
}

func isLaunchID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// gwAgg is everything the records of one launch id add up to.
type gwAgg struct {
	requests, forwarded, rejected, errors int
	verdicts, reasons                     map[string]int
	first, last                           time.Time
	reqBytes, respBytes                   int64
	sessions, hosts                       map[string]bool
	tagID, owner, agent                   string
}

// gwKey groups records without a launch id.
type gwKey struct{ gateway, verdict string }

// gatewayState is what the reconciler keeps of the gateway logs.
type gatewayState struct {
	given    bool
	launches map[string]*gwAgg
	untagged map[gwKey]int
}

// ReadGatewayLog reads a gateway log (JSON lines, spec section 13.6) into
// the reconciler. Lines that are not valid records are listed as problems of
// the report and skipped; an error is returned only for input that cannot be
// read at all.
func (r *Reconciler) ReadGatewayLog(rd io.Reader, file string) error {
	if r.gw.launches == nil {
		r.gw.launches, r.gw.untagged = map[string]*gwAgg{}, map[gwKey]int{}
	}
	r.gw.given = true
	r.inputs = append(r.inputs, Input{Format: GatewayFormat, File: file})
	idx := len(r.inputs) - 1
	why := map[string]int{}
	err := telemetry.EachLine(rd, func(n int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a request
		}
		rec, at, err := decodeGateway(line)
		if err != nil {
			r.Problem("%s %s: line %d: skipped: %v", GatewayFormat, file, n, err)
			r.inputs[idx].Skipped++
			why[skipReason(err)]++
			return nil
		}
		r.inputs[idx].Events++
		r.gw.add(rec, at)
		return nil
	})
	r.inputs[idx].SkippedWhy = commonest(why)
	return err
}

// skipReason is why a line was skipped without the value in it, so that a
// thousand lines with a thousand different bad values are one reason:
// `unknown verdict "none"` is "unknown verdict".
func skipReason(err error) string {
	return strings.TrimSpace(quoted.ReplaceAllString(err.Error(), ""))
}

// quoted matches a quoted value and the space before it.
var quoted = regexp.MustCompile(`\s*"[^"]*"`)

// commonest returns the reason with the most lines, the first in order of
// name among equals.
func commonest(why map[string]int) string {
	best, n := "", 0
	for w, c := range why {
		if c > n || (c == n && w < best) {
			best, n = w, c
		}
	}
	return best
}

func (g *gatewayState) add(rec gwRecord, at time.Time) {
	if rec.LaunchID == "" {
		g.untagged[gwKey{rec.Gateway, rec.Verdict}]++
		return
	}
	a := g.launches[rec.LaunchID]
	if a == nil {
		a = &gwAgg{verdicts: map[string]int{}, reasons: map[string]int{}, sessions: map[string]bool{}, hosts: map[string]bool{}}
		g.launches[rec.LaunchID] = a
	}
	a.requests++
	switch rec.Decision {
	case "forwarded", "allowed":
		a.forwarded++
	case "rejected", "denied":
		a.rejected++
	default:
		a.errors++
	}
	a.verdicts[rec.Verdict]++
	if rec.Reason != "" {
		a.reasons[rec.Reason]++
	}
	if a.first.IsZero() || at.Before(a.first) {
		a.first = at
	}
	if at.After(a.last) {
		a.last = at
	}
	a.reqBytes += rec.RequestBytes
	a.respBytes += rec.ResponseBytes
	addCapped(a.sessions, rec.SessionID)
	addCapped(a.hosts, strings.TrimSpace(rec.Host))
	a.tagID, a.owner, a.agent = minNonEmpty(a.tagID, rec.TagID), minNonEmpty(a.owner, rec.Owner), minNonEmpty(a.agent, rec.Agent)
}

// addCapped adds s to a set that keeps the maxGatewaySet smallest members.
func addCapped(set map[string]bool, s string) {
	if s == "" {
		return
	}
	set[s] = true
	if len(set) <= maxGatewaySet {
		return
	}
	var latest string
	for k := range set {
		if k > latest {
			latest = k
		}
	}
	delete(set, latest)
}

func minNonEmpty(a, b string) string {
	if a == "" || (b != "" && b < a) {
		return b
	}
	return a
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sameGatewayHost compares the host a gateway recorded with a device: a
// name without a dot on either side is compared with the first label of the
// other, as host bindings are (section 13.3).
func sameGatewayHost(host, device string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	d := strings.ToLower(strings.TrimSuffix(device, "."))
	if h == d {
		return true
	}
	if !strings.Contains(h, ".") || !strings.Contains(d, ".") {
		return firstLabel(h) == firstLabel(d)
	}
	return false
}

// llm joins the gateway records with the launches of the process tree.
// nodes are all processes, ordered by device, start time and process id.
func (r *Reconciler) llm(nodes []*node) *LLM {
	out := &LLM{Launches: []LLMLaunch{}}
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
	type entry struct {
		start time.Time
		l     LLMLaunch
	}
	var entries []entry
	for id, a := range r.gw.launches {
		n := byID[id]
		if n == nil {
			hosts := sortedKeys(a.hosts)
			out.Findings = append(out.Findings, GatewayFinding{
				Finding: FindingUnknownLaunch, LaunchID: id, Hosts: hosts, TagID: a.tagID, Requests: a.requests,
				Detail: sprintf("the gateway saw %d requests under launch id %s, and no launch log record or telemetry knows that launch: a valid chain used from a process the endpoint never recorded launching", a.requests, id),
			})
			continue
		}
		l := LLMLaunch{
			LaunchID: id, Device: n.device, Hosts: sortedKeys(a.hosts),
			Requests: a.requests, Forwarded: a.forwarded, Rejected: a.rejected, Errors: a.errors,
			Verdicts: a.verdicts, First: telemetry.FormatTime(a.first), Last: telemetry.FormatTime(a.last),
			RequestBytes: a.reqBytes, ResponseBytes: a.respBytes, SessionIDs: sortedKeys(a.sessions),
		}
		if len(a.reasons) > 0 {
			l.Reasons = a.reasons
		}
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
		if l.Owner == "" {
			l.Owner = a.owner
		}
		if l.Agent == "" {
			l.Agent = a.agent
		}
		for _, h := range l.Hosts {
			if !sameGatewayHost(h, n.device) {
				l.Findings = []string{FindingHostMismatch}
				out.Findings = append(out.Findings, GatewayFinding{
					Finding: FindingHostMismatch, LaunchID: id, Device: n.device, Hosts: l.Hosts, TagID: l.TagID, Requests: a.requests,
					Detail: sprintf("the gateway recorded the launch on %s, the telemetry on %s", strings.Join(l.Hosts, ", "), n.device),
				})
				break
			}
		}
		entries = append(entries, entry{start, l})
	}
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
	for _, n := range nodes {
		if n.gateway == "" || n.launchID == "" || byID[n.launchID] != n || r.gw.launches[n.launchID] != nil {
			continue
		}
		out.Findings = append(out.Findings, GatewayFinding{
			Finding: FindingNoTraffic, LaunchID: n.launchID, Device: n.device, Gateway: n.gateway, TagID: n.tagID,
			Detail: sprintf("the launch (launcher pid %d) says it pointed its agent at %s, and no gateway record names launch id %s", n.pid, n.gateway, n.launchID),
		})
	}
	rank := map[string]int{FindingUnknownLaunch: 0, FindingHostMismatch: 1, FindingNoTraffic: 2}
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
	for k, c := range r.gw.untagged {
		out.Untagged = append(out.Untagged, GatewayUntagged{Gateway: k.gateway, Verdict: k.verdict, Requests: c})
	}
	sort.Slice(out.Untagged, func(i, j int) bool {
		a, b := out.Untagged[i], out.Untagged[j]
		if a.Gateway != b.Gateway {
			return a.Gateway < b.Gateway
		}
		return a.Verdict < b.Verdict
	})
	return out
}

// writeMarkdown appends the Markdown section of the gateway correlation.
func (l *LLM) writeMarkdown(b *strings.Builder) {
	b.WriteString("\n## LLM usage through the gateway\n\n")
	if len(l.Launches) == 0 {
		b.WriteString("No gateway record names a launch that the launch logs or the telemetry know.\n")
	} else {
		b.WriteString("| Device | Launcher | Agent process | Verdict | Tag | Owner | Requests | Forwarded | Rejected | Gateway verdicts | First | Last | Bytes in | Bytes out | Sessions |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, x := range l.Launches {
			verdict := x.Verdict
			if x.Reason != "" {
				verdict += ": " + x.Reason
			}
			tag := ""
			if x.TagID != "" {
				tag = "`" + x.TagID + "`"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %d | %d | %d | %s | %s | %s | %d | %d | %s |\n",
				cell(x.Device), procCell(x.Launcher), procCell(x.AgentProcess), cell(verdict), tag, cell(x.Owner),
				x.Requests, x.Forwarded, x.Rejected, countsCell(x.Verdicts), x.First, x.Last, x.RequestBytes, x.ResponseBytes,
				cell(strings.Join(x.SessionIDs, ", ")))
		}
	}
	if len(l.Findings) > 0 {
		b.WriteString("\n### Gateway findings\n\n| Finding | Launch | Device | Detail |\n| --- | --- | --- | --- |\n")
		for _, f := range l.Findings {
			fmt.Fprintf(b, "| %s | `%s` | %s | %s |\n", f.Finding, f.LaunchID, cell(f.Device), cell(f.Detail))
		}
	}
	if len(l.Untagged) > 0 {
		b.WriteString("\n### Gateway requests without a launch id\n\n| Gateway | Verdict | Requests |\n| --- | --- | --- |\n")
		for _, u := range l.Untagged {
			fmt.Fprintf(b, "| %s | %s | %d |\n", cell(u.Gateway), u.Verdict, u.Requests)
		}
	}
}

func procCell(p *ProcRef) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%d (%s)", p.PID, p.Start)
}

func countsCell(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, m[k])
	}
	return strings.Join(parts, ", ")
}
