package reconcile

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
)

// Findings of the AI egress join (docs/reconcile.md, "AI egress attribution").
const (
	// FindingEgressUnattributed: a process (or, for telemetry that names none,
	// a device or an account) talked to an AI endpoint of the catalog and no
	// accepted verdict stands behind it: the process is untagged, claims a tag
	// that does not hold, belongs to no agent the reconciler knows, or is not
	// in the telemetry at all.
	FindingEgressUnattributed = "egress-unattributed"
	// FindingEgressOutsideScope: a process with an accepted verdict reached an
	// AI host that its tag's signed tool scope (the hosts matcher) does not
	// allow.
	FindingEgressOutsideScope = "egress-outside-scope"
	// FindingRelayCandidate: an agent points at an API host that is not in the
	// endpoint catalog, by a base-URL variable on its command line (or on one of
	// its ancestors') or by a request to a model API path.
	FindingRelayCandidate = "relay-candidate"
)

// Reasons of an egress finding.
const (
	ReasonNoVerdict       = "no-verdict"               // egress-unattributed: the process is known and no agent verdict covers it
	ReasonProcessUnknown  = "process-not-in-telemetry" // egress-unattributed: no process event for the process that made the connection
	ReasonDeviceNoAgent   = "device-has-no-accepted-agent"
	ReasonAccountNoAgent  = "account-has-no-accepted-agent"
	ReasonClientUnknown   = "client-not-in-telemetry"
	ReasonBaseURLVariable = "base-url-variable" // relay-candidate
	ReasonModelAPIPath    = "model-api-path"    // relay-candidate
)

// Via says what an egress finding was attributed by.
const (
	ViaProcess = "process"
	ViaDevice  = "device"
	ViaAccount = "account"
	ViaClient  = "client"
)

// DefaultDNSWindow is how long a DNS answer names the address it holds for a
// later connection of the same client: the Agent Detector paper measured one to
// five minutes for the Windows DNS cache.
const DefaultDNSWindow = 5 * time.Minute

// Egress is the join of network telemetry with the verdicts and the AI
// endpoint catalog. It is present when network telemetry was given.
type Egress struct {
	Counts EgressCounts `json:"counts"`
	// Hosts are the AI endpoints that were reached, ordered by their
	// unattributed and outside-scope traffic, then by name: the "Unattributed
	// AI egress" section of the report.
	Hosts []EgressHost `json:"hosts"`
	// Findings are ordered by finding, device, process and host.
	Findings []EgressFinding `json:"findings,omitempty"`
}

// EgressCounts summarizes the network events.
type EgressCounts struct {
	// Events is the number of network events read; Matched those that name an
	// endpoint of the catalog (by name, by the DNS answers of the same client
	// or by a documented address range); Shared those of them to a shared host,
	// which never make a finding; Excluded those of a browser or an editor,
	// left alone as the LLM-egress rules do.
	Events   int `json:"events"`
	Matched  int `json:"matched"`
	Shared   int `json:"shared,omitempty"`
	Excluded int `json:"excluded,omitempty"`
	// Attributed counts the events with an accepted verdict behind them, in
	// scope, and ByProcess those of them that joined a process (the others
	// joined only a device or an account).
	Attributed int `json:"attributed"`
	ByProcess  int `json:"by_process"`
	// Unattributed, OutsideScope and Relay count findings, not events.
	Unattributed int `json:"unattributed"`
	OutsideScope int `json:"outside_scope"`
	Relay        int `json:"relay"`
	// Unmatched counts the events that named a host and no endpoint of the
	// catalog (not counted as findings; see relay-candidate).
	Unmatched int `json:"unmatched,omitempty"`
}

// EgressHost is one AI endpoint of the catalog that traffic reached.
type EgressHost struct {
	// Host is the host name as the telemetry gave it (or the one the DNS answers
	// of the client named for an address), Endpoint the catalog entry that
	// matched it (it may be a pattern).
	Host       string `json:"host"`
	Endpoint   string `json:"endpoint"`
	Provider   string `json:"provider"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Shared     bool   `json:"shared,omitempty"`
	// Events is the traffic to the host, Attributed the part of it with an
	// accepted verdict behind it. The three counts after them are findings.
	Events       int `json:"events"`
	Attributed   int `json:"attributed"`
	Unattributed int `json:"unattributed"`
	OutsideScope int `json:"outside_scope"`
	// Sources are the sources of the events (for example "sysmon-net").
	Sources []string `json:"sources,omitempty"`
}

// EgressFinding is one thing about AI traffic that does not add up.
type EgressFinding struct {
	Finding string `json:"finding"`
	Reason  string `json:"reason,omitempty"`
	// Via says what the finding is attributed by: the process, the device (the
	// client of a network log that names no process), the account of a proxy
	// log, or the bare client address.
	Via    string `json:"via"`
	Device string `json:"device,omitempty"`
	// Client and Account are the client address and the account the telemetry
	// gave, when it did.
	Client  string `json:"client,omitempty"`
	Account string `json:"account,omitempty"`
	// PID, Start and Process say which process, when the telemetry names one;
	// Verdict is the verdict of its agent, "" for a process that belongs to
	// none.
	PID     int    `json:"pid,omitempty"`
	Start   string `json:"start,omitempty"`
	Process string `json:"process,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Agent   string `json:"agent,omitempty"`
	// Host is the AI host reached (for a relay-candidate, the relay host),
	// Endpoint the catalog entry, Provider its provider; Variable is the
	// base-URL variable of a relay-candidate.
	Host     string `json:"host"`
	Endpoint string `json:"endpoint,omitempty"`
	Provider string `json:"provider,omitempty"`
	Variable string `json:"variable,omitempty"`
	// Violation says which entry of the tag's hosts scope the host broke
	// ("allow" or "deny" with the entry), for an egress-outside-scope finding.
	Violation string `json:"violation,omitempty"`
	Events    int    `json:"events"`
	First     string `json:"first,omitempty"`
	Last      string `json:"last,omitempty"`
	Detail    string `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// egressState collects the network events of a run.
type egressState struct {
	given  bool
	events []egressEvent
	// clients maps a client address to the device that has it, for network logs
	// that name no device (Zeek, a proxy); learned from the events that name
	// both and from MapClient.
	clients map[string]string
}

type egressEvent struct {
	network.Event
	input int
}

// AddNetwork registers a network telemetry input, like AddInput does for
// process telemetry. device is the device of events that name none (a Zeek log
// of one machine, say). Events with no host name, no DNS answer and no peer
// address are skipped as problems.
func (r *Reconciler) AddNetwork(format, file, device string) func(network.Event) error {
	r.net.given = true
	r.inputs = append(r.inputs, Input{Format: format, File: file})
	idx := len(r.inputs) - 1
	return func(e network.Event) error {
		if e.Device == "" {
			e.Device = device
		}
		e.Normalize()
		if e.Time.IsZero() {
			r.Problem("%s %s: skipped a network event with no time", format, file)
			return nil
		}
		if e.Host == "" && e.RemoteIP == "" {
			r.Problem("%s %s: skipped a network event that names neither a host nor an address", format, file)
			return nil
		}
		r.inputs[idx].Events++
		r.net.events = append(r.net.events, egressEvent{Event: e, input: idx})
		return nil
	}
}

// MapClient says that the client address is the device's: a Zeek or proxy
// event from that address is judged as traffic of that device.
func (r *Reconciler) MapClient(addr, device string) {
	if r.net.clients == nil {
		r.net.clients = map[string]string{}
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil {
		addr = ip.Unmap().String()
	}
	r.net.clients[strings.ToLower(strings.TrimSpace(addr))] = strings.TrimSpace(device)
}

// resolver turns events into AI endpoints: by name, by the DNS answers the same
// client got shortly before, or by a documented address range.
type resolver struct {
	eps    *catalog.Endpoints
	window time.Duration
	// answers: client key, address -> the names answered for it, in time order.
	answers map[string]map[string][]answer
}

type answer struct {
	at   time.Time
	host string
}

func newResolver(eps *catalog.Endpoints, window time.Duration, events []egressEvent, key func(*network.Event) string) *resolver {
	rs := &resolver{eps: eps, window: window, answers: map[string]map[string][]answer{}}
	for i := range events {
		e := &events[i].Event
		if e.Kind != network.KindDNS || e.Host == "" {
			continue
		}
		k := key(e)
		for _, a := range e.Answers {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			m := rs.answers[k]
			if m == nil {
				m = map[string][]answer{}
				rs.answers[k] = m
			}
			s := ip.Unmap().String()
			m[s] = append(m[s], answer{at: e.Time, host: e.Host})
		}
	}
	for _, m := range rs.answers {
		for _, list := range m {
			sort.SliceStable(list, func(i, j int) bool { return list[i].at.Before(list[j].at) })
		}
	}
	return rs
}

// resolve returns the host name and the catalog entry of an event, or "" and
// nil. A connection that names no host is named by the latest DNS answer of its
// client within the window before it.
func (rs *resolver) resolve(e *network.Event, clientKey string) (string, *catalog.Endpoint) {
	if e.Host != "" && !network.IsIP(e.Host) {
		if ep := rs.eps.Match(e.Host); ep != nil {
			return e.Host, ep
		}
	}
	if e.Kind == network.KindDNS || e.RemoteIP == "" {
		return e.Host, nil
	}
	ip, err := netip.ParseAddr(e.RemoteIP)
	if err != nil {
		return e.Host, nil
	}
	list := rs.answers[clientKey][ip.Unmap().String()]
	for i := len(list) - 1; i >= 0; i-- {
		a := list[i]
		if a.at.After(e.Time) {
			continue
		}
		if e.Time.Sub(a.at) > rs.window {
			break
		}
		if ep := rs.eps.Match(a.host); ep != nil {
			return a.host, ep
		}
		return e.Host, nil // the latest answer names a host that is not an AI host
	}
	if ep := rs.eps.MatchIP(ip); ep != nil {
		return ep.Host, ep
	}
	return e.Host, nil
}

// clientKeyOf is the key of the client of an event, for DNS answers: the
// device when the event names one, else the device of the client's address,
// else the address.
func (r *Reconciler) clientKeyOf(e *network.Event) string {
	if e.Device != "" {
		return "dev:" + deviceKey(e.Device)
	}
	if e.Client != "" {
		if d := r.net.clients[strings.ToLower(e.Client)]; d != "" {
			return "dev:" + deviceKey(d)
		}
		return "ip:" + strings.ToLower(e.Client)
	}
	return ""
}

// egressSubject is who made the traffic.
type egressSubject struct {
	via     string
	device  string
	client  string
	account string
	n       *node // the process, when it is in the telemetry
	e       *network.Event
}

type egressKey struct {
	finding, reason, via, device, client, account, host, variable string
	pid                                                           int
	start, entity                                                 string
}

// egress joins the network events with the process tree and the endpoint
// catalog, once the verdicts are decided.
func (r *Reconciler) egress(nodes []*node) *Egress {
	eps := r.cfg.Endpoints
	if eps == nil {
		eps = r.cat.Endpoints
	}
	window := r.cfg.DNSWindow
	if window <= 0 {
		window = DefaultDNSWindow
	}
	out := &Egress{}
	events := r.net.events
	// Learn which device has which client address from the events that name
	// both.
	for i := range events {
		e := &events[i].Event
		if e.Device != "" && e.Client != "" {
			if r.net.clients == nil {
				r.net.clients = map[string]string{}
			}
			if _, ok := r.net.clients[strings.ToLower(e.Client)]; !ok {
				r.net.clients[strings.ToLower(e.Client)] = e.Device
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	rs := newResolver(eps, window, events, r.clientKeyOf)
	hosts := map[string]*EgressHost{}
	findings := map[egressKey]*EgressFinding{}
	var order []egressKey
	note := func(k egressKey, f EgressFinding, at time.Time) {
		if old := findings[k]; old != nil {
			old.Events++
			if at.Before(timeOf(old.First)) {
				old.First = telemetry.FormatTime(at)
			}
			if at.After(timeOf(old.Last)) {
				old.Last = telemetry.FormatTime(at)
			}
			return
		}
		f.Events, f.First, f.Last = 1, telemetry.FormatTime(at), telemetry.FormatTime(at)
		findings[k] = &f
		order = append(order, k)
	}
	out.Counts.Events = len(events)
	for i := range events {
		e := &events[i].Event
		host, ep := rs.resolve(e, r.clientKeyOf(e))
		if ep == nil {
			if host != "" && !network.IsIP(host) {
				out.Counts.Unmatched++
			}
			r.relayByPath(e, host, note)
			continue
		}
		out.Counts.Matched++
		hostOf := func() *EgressHost {
			h := hosts[ep.Host+"\x00"+host]
			if h == nil {
				h = &EgressHost{Host: host, Endpoint: ep.Host, Provider: ep.Provider, Category: ep.Category, Confidence: ep.Confidence, Shared: ep.Shared}
				hosts[ep.Host+"\x00"+host] = h
			}
			return h
		}
		if ep.Shared {
			out.Counts.Shared++
			h := hostOf()
			h.Events++
			h.Sources = addSorted(h.Sources, e.Source)
			continue
		}
		subj := r.egressSubject(e, nodes)
		if subj.n != nil && r.leftAlone(subj.n) {
			out.Counts.Excluded++
			continue
		}
		h := hostOf()
		h.Events++
		h.Sources = addSorted(h.Sources, e.Source)
		vd, accepted := r.acceptedFor(subj, e.Time)
		base := EgressFinding{Via: subj.via, Device: subj.device, Client: subj.client, Account: subj.account, Host: host, Endpoint: ep.Host, Provider: ep.Provider}
		if subj.n != nil {
			base.PID, base.Start, base.Process = subj.n.pid, formatStart(subj.n), subj.n.name()
			if g := subj.n.group; g != nil {
				base.Verdict = g.verdict.verdict
			}
		} else if e.ProcessKnown() {
			base.PID, base.Start, base.Process = e.PID, telemetry.FormatTime(e.Start), telemetry.BaseName(e.Image)
		}
		key := egressKey{via: subj.via, device: subj.device, host: ep.Host + "|" + host, pid: base.PID, start: base.Start, entity: e.EntityID}
		switch subj.via {
		case ViaAccount:
			key.account = subj.account
		case ViaClient:
			key.client, key.account = subj.client, subj.account
		}
		if !accepted {
			base.Finding, base.Reason = FindingEgressUnattributed, subj.noVerdictReason()
			base.Detail = r.unattributedDetail(&base, ep)
			key.finding, key.reason = base.Finding, base.Reason
			note(key, base, e.Time)
			h.Unattributed++
			continue
		}
		if v := scopeViolation(vd, host); v != nil && subj.via == ViaProcess {
			base.Finding, base.Reason = FindingEgressOutsideScope, ""
			t := vd.tag
			base.TagID, base.Owner, base.Agent, base.Verdict = vd.tagID, t.Owner, t.Agent, vd.verdict
			base.Violation = v.Matcher + " " + v.List
			if v.Entry != "" {
				base.Violation += " " + v.Entry
			}
			why := "its hosts allow list is " + strings.Join(t.ToolScope.Hosts.Allow, ", ")
			if v.List == "deny" {
				why = "its hosts deny list has " + v.Entry
			}
			base.Detail = sprintf("%s (pid %d) of tag %s reached %s (%s), which the hosts scope of its tag does not allow: %s", base.Process, base.PID, vd.tagID, host, ep.Provider, why)
			key.finding = base.Finding
			note(key, base, e.Time)
			h.OutsideScope++
			continue
		}
		out.Counts.Attributed++
		if subj.via == ViaProcess {
			out.Counts.ByProcess++
		}
		h.Attributed++
	}
	r.relayByVariable(nodes, eps, note)
	for _, k := range order {
		f := findings[k]
		out.Findings = append(out.Findings, *f)
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := &out.Findings[i], &out.Findings[j]
		if a.Finding != b.Finding {
			return a.Finding < b.Finding
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		if a.Account != b.Account {
			return a.Account < b.Account
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.Host < b.Host
	})
	for _, f := range out.Findings {
		switch f.Finding {
		case FindingEgressUnattributed:
			out.Counts.Unattributed++
		case FindingEgressOutsideScope:
			out.Counts.OutsideScope++
		case FindingRelayCandidate:
			out.Counts.Relay++
		}
	}
	for _, h := range hosts {
		out.Hosts = append(out.Hosts, *h)
	}
	sort.SliceStable(out.Hosts, func(i, j int) bool {
		a, b := &out.Hosts[i], &out.Hosts[j]
		if ka, kb := a.Unattributed+a.OutsideScope, b.Unattributed+b.OutsideScope; ka != kb {
			return ka > kb
		}
		if a.Events != b.Events {
			return a.Events > b.Events
		}
		return a.Host < b.Host
	})
	d := framework.Default()
	for i := range out.Findings {
		if refs := d.Finding(out.Findings[i].Finding); !refs.IsZero() {
			out.Findings[i].Frameworks = &refs
		}
	}
	return out
}

func timeOf(s string) time.Time {
	t, _ := telemetry.ParseTime(s)
	return t
}

func addSorted(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	list = append(list, s)
	sort.Strings(list)
	return list
}

// leftAlone says whether a process is a browser or an editor, whose traffic to
// AI hosts is a person on a chat website or an editor's own feature, as the
// LLM-egress rules leave them alone. A process that belongs to an agent with
// an accepted verdict is never left alone.
func (r *Reconciler) leftAlone(n *node) bool {
	if n.group != nil && valid(n.group.verdict) {
		return false
	}
	name := strings.ToLower(n.name())
	for _, list := range [][]string{r.cat.Browsers, r.cat.Editors} {
		for _, b := range list {
			if strings.ToLower(b) == name {
				return true
			}
		}
	}
	return false
}

// egressSubject finds who made an event's traffic: the process in the tree
// when the event names one, else the device of its client, else its account.
func (r *Reconciler) egressSubject(e *network.Event, nodes []*node) egressSubject {
	s := egressSubject{e: e, client: e.Client, account: e.User}
	devName := e.Device
	if devName == "" && e.Client != "" {
		devName = r.net.clients[strings.ToLower(e.Client)]
	}
	if devName == "" && e.Client != "" && r.tree.deviceByName(e.Client) != nil {
		devName = e.Client // a proxy that logs host names as clients
	}
	if d := r.tree.deviceByName(devName); d != nil {
		s.device = d.name
	} else {
		s.device = devName
	}
	if e.ProcessKnown() {
		s.via = ViaProcess
		if d := r.tree.deviceByName(e.Device); d != nil {
			s.n = d.lookup(r.tree, e.PID, e.Start, e.EntityID, e.Time)
		}
		return s
	}
	switch {
	case s.device != "" && r.tree.deviceByName(s.device) != nil:
		s.via = ViaDevice
	case e.User != "":
		s.via = ViaAccount
	default:
		s.via = ViaClient
	}
	return s
}

// acceptedFor says whether an accepted verdict stands behind the subject's
// traffic at the time, and returns that verdict. For a process it is the
// verdict of the agent the process belongs to. For a device or an account it is
// the verdict of an agent process that was running there: the first of the
// device's (or the account's) agents that started no later than the event.
func (r *Reconciler) acceptedFor(s egressSubject, at time.Time) (verdict, bool) {
	switch s.via {
	case ViaProcess:
		if s.n == nil || s.n.group == nil {
			return verdict{}, false
		}
		v := s.n.group.verdict
		return v, valid(v)
	case ViaDevice:
		d := r.tree.deviceByName(s.device)
		if d == nil {
			return verdict{}, false
		}
		return r.acceptedAmong(d.all(), at, func(*node) bool { return true })
	case ViaAccount:
		key := telemetry.AccountKey(s.account)
		var all []*node
		for _, d := range r.tree.devices {
			all = append(all, d.all()...)
		}
		sortNodes(all)
		return r.acceptedAmong(all, at, func(n *node) bool {
			return key != "" && (telemetry.AccountKey(n.account.Name) == key || telemetry.AccountKey(n.account.UPN) == key)
		})
	}
	return verdict{}, false
}

// acceptedAmong returns the verdict of the first agent process among nodes
// that has an accepted verdict, started no later than at and satisfies ok.
func (r *Reconciler) acceptedAmong(nodes []*node, at time.Time, ok func(*node) bool) (verdict, bool) {
	for _, n := range nodes {
		if n.role != RoleAgent || n.group == nil || !valid(n.group.verdict) || !ok(n) {
			continue
		}
		if !n.start.IsZero() && n.start.After(at.Add(r.tree.tolerance)) {
			continue
		}
		return n.group.verdict, true
	}
	return verdict{}, false
}

func (s egressSubject) noVerdictReason() string {
	switch s.via {
	case ViaProcess:
		if s.n == nil {
			return ReasonProcessUnknown
		}
		return ReasonNoVerdict
	case ViaDevice:
		return ReasonDeviceNoAgent
	case ViaAccount:
		return ReasonAccountNoAgent
	}
	return ReasonClientUnknown
}

func (r *Reconciler) unattributedDetail(f *EgressFinding, ep *catalog.Endpoint) string {
	var who string
	switch f.Via {
	case ViaProcess:
		who = sprintf("%s (pid %d) on %s", nz(f.Process, "a process"), f.PID, nz(f.Device, "an unnamed device"))
		switch {
		case f.Reason == ReasonProcessUnknown:
			who += ", which is not in the process telemetry,"
		case f.Verdict != "":
			who += sprintf(", whose agent is %s,", f.Verdict)
		default:
			who += ", which belongs to no agent the catalog knows,"
		}
	case ViaDevice:
		who = sprintf("The device %s (client %s), where no agent with an accepted verdict was running,", f.Device, nz(f.Client, "not named"))
	case ViaAccount:
		who = sprintf("The account %s, which runs no agent with an accepted verdict,", f.Account)
	default:
		who = sprintf("The client %s, which is in no process telemetry,", nz(f.Client, "not named"))
	}
	return sprintf("%s talked to %s (%s, %s confidence) and no accepted verdict stands behind it", who, f.Host, ep.Provider, ep.Confidence)
}

func nz(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// scopeViolation holds a host against the hosts matcher of a verified tag's
// tool scope; nil when the host is allowed or the tag has no hosts scope.
func scopeViolation(v verdict, host string) *approval.Violation {
	if v.tag == nil || v.tag.ToolScope == nil || v.tag.ToolScope.Hosts == nil {
		return nil
	}
	only := &tag.ToolScope{Hosts: v.tag.ToolScope.Hosts}
	return approval.CheckRoute(only, host, "")
}

// ---- relay candidates

// modelAPIPath matches the request paths of the model APIs that most relays
// re-expose: Anthropic and OpenAI style, Gemini, Azure OpenAI and Ollama.
var modelAPIPath = regexp.MustCompile(`(?i)(^|/)(v1/(messages|chat/completions|completions|responses|embeddings)|v1(beta|alpha)?/models/[^/]+:(generateContent|streamGenerateContent)|openai/deployments/[^/]+/(chat/)?completions|api/(chat|generate))(\?|/|$)`)

// relayByPath adds a relay-candidate for a process of an agent that sent a
// request on a model API path to a host that is not in the catalog.
func (r *Reconciler) relayByPath(e *network.Event, host string, note func(egressKey, EgressFinding, time.Time)) {
	if e.URL == "" || host == "" || network.IsIP(host) || isLoopback(host) || !e.ProcessKnown() {
		return
	}
	_, rest, ok := strings.Cut(e.URL, "://")
	if !ok {
		rest = e.URL
	}
	_, path, _ := strings.Cut(rest, "/")
	if !modelAPIPath.MatchString("/" + path) {
		return
	}
	d := r.tree.deviceByName(e.Device)
	if d == nil {
		return
	}
	n := d.lookup(r.tree, e.PID, e.Start, e.EntityID, e.Time)
	if n == nil || n.group == nil || n.group.agent == nil {
		return
	}
	ag := n.group.agent
	f := EgressFinding{Finding: FindingRelayCandidate, Reason: ReasonModelAPIPath, Via: ViaProcess, Device: ag.device, PID: ag.pid, Start: formatStart(ag), Process: ag.name(),
		Verdict: n.group.verdict.verdict, Host: host}
	f.TagID = n.group.verdict.tagID
	f.Detail = sprintf("%s (pid %d), an agent whose verdict is %s, sent a request on a model API path (%s) to %s, which is in no endpoint catalog: a relay re-exposing a model API, or a model provider the catalog lacks", f.Process, f.PID, f.Verdict, modelAPIPathOf(path), host)
	note(egressKey{finding: f.Finding, reason: f.Reason, via: ViaProcess, device: f.Device, pid: f.PID, start: f.Start, host: host}, f, e.Time)
}

func modelAPIPathOf(path string) string {
	if m := modelAPIPath.FindString("/" + path); m != "" {
		return "/" + strings.Trim(m, "/?")
	}
	return "/" + path
}

var envAssignment = regexp.MustCompile(`(?:^|[\s;&|"'(])(?:export\s+|set\s+|setx\s+)?([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;&|"')]+)`)

// relayByVariable adds a relay-candidate for each agent whose command line, or
// one of its ancestors' (a shell that set the variable for it), assigns a
// base-URL variable of the catalog a URL whose host is not in the endpoint
// catalog and is not a loopback address. A launch's own gateway (agent-tag run
// --proxy) is left alone: it is a declared route, and the gateway log judges it.
func (r *Reconciler) relayByVariable(nodes []*node, eps *catalog.Endpoints, note func(egressKey, EgressFinding, time.Time)) {
	if len(eps.BaseURLVars) == 0 {
		return
	}
	for _, n := range nodes {
		if n.role != RoleAgent || n.group == nil {
			continue
		}
		gw := network.HostOf(n.gateway)
		if gw == "" && n.group.launcher != nil {
			gw = network.HostOf(n.group.launcher.gateway)
		}
		seen := map[string]bool{}
		for m, depth := n, 0; m != nil && depth < 8; m, depth = m.parent, depth+1 {
			cl := m.img.cmdline
			if !m.observed {
				cl = m.selfImg.cmdline
			}
			for _, a := range envAssignment.FindAllStringSubmatch(cl, -1) {
				name, val := a[1], strings.Trim(a[2], `"'`)
				if eps.BaseURLVar(name) == nil {
					continue
				}
				host := network.HostOf(val)
				if host == "" || network.IsIP(host) && isLoopback(host) || isLoopback(host) || host == gw || eps.Match(host) != nil || seen[host] {
					continue
				}
				seen[host] = true
				f := EgressFinding{Finding: FindingRelayCandidate, Reason: ReasonBaseURLVariable, Via: ViaProcess, Device: n.device, PID: n.pid, Start: formatStart(n), Process: n.name(),
					Verdict: n.group.verdict.verdict, TagID: n.group.verdict.tagID, Host: host, Variable: name}
				f.Detail = sprintf("%s (pid %d), an agent whose verdict is %s, is pointed at %s by %s, which is in no endpoint catalog: a relay or gateway between the agent and its model provider, or a provider the catalog lacks", f.Process, f.PID, f.Verdict, host, name)
				at := n.start
				if at.IsZero() {
					at = n.seen
				}
				note(egressKey{finding: f.Finding, reason: f.Reason, via: ViaProcess, device: f.Device, pid: f.PID, start: f.Start, host: host, variable: name}, f, at)
			}
		}
	}
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ---- tree lookups

// deviceByName returns the device a name stands for: the exact name, or the
// only fully qualified device that starts with a short name. nil when none.
func (t *tree) deviceByName(name string) *devIndex {
	key := deviceKey(name)
	if key == "" {
		return nil
	}
	if d := t.devices[key]; d != nil {
		return d
	}
	var found *devIndex
	for k, d := range t.devices {
		if strings.HasPrefix(k, key+".") {
			if found != nil {
				return nil // two devices share the short name
			}
			found = d
		}
	}
	if found == nil && strings.Contains(key, ".") {
		// an FQDN in the network log, a short name in the process telemetry
		short := key[:strings.IndexByte(key, '.')]
		if d := t.devices[short]; d != nil {
			return d
		}
	}
	return found
}

// lookup returns the process an event names: by its entity id; else by its
// process id and start time; else, for an event that records no start time, by
// its process id: the latest process with that id that started no later than
// the event (a process id is reused).
func (d *devIndex) lookup(t *tree, pid int, start time.Time, entity string, at time.Time) *node {
	if entity != "" {
		if n := d.entity[entity]; n != nil {
			return n
		}
	}
	if pid <= 0 {
		return nil
	}
	if !start.IsZero() {
		for _, n := range d.byPID[pid] {
			if t.near(n.start, start) {
				return n
			}
		}
		return nil
	}
	var best *node
	for _, n := range d.byPID[pid] {
		if n.start.IsZero() || !n.start.After(at.Add(t.tolerance)) {
			if best == nil || n.start.After(best.start) {
				best = n
			}
		}
	}
	return best
}

// String describes the finding for a one-line list.
func (f *EgressFinding) String() string {
	return fmt.Sprintf("%s %s %s", f.Finding, f.Host, f.Detail)
}
