package tui

import (
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

// Class is the verdict class of an agent, as 'top' groups them: the five
// things a person asks about a process. They are the five classes of the
// dashboard and the report (internal/ui): the same word, glyph and hue.
type Class uint8

// Classes, in the order of classTokens (tokens_gen.go).
const (
	ClassMine     Class = iota // a valid claim to a tag of your own key
	ClassVerified              // a valid claim to a tag of a key you trust, which is not yours
	ClassOther                 // a valid claim to a tag of another trusted owner
	ClassInvalid               // a claim that does not hold
	ClassUntagged              // a known agent that runs without a launcher
	numClasses
)

// classToken is what the terminal draws for a verdict class; see
// classTokens in tokens_gen.go, which internal/ui generates.
type classToken struct {
	Name, Word, Glyph, ASCII, Fill, ASCIIFill string
	ANSI, Dark256, Light256, Bright           Color
}

// Label is the short word of the class.
func (c Class) Label() string { return classTokens[c].Name }

// Accounted reports whether an agent of the class is accounted for: its
// claim holds, whoever the owner is.
func (c Class) Accounted() bool { return c == ClassMine || c == ClassVerified || c == ClassOther }

// Meaning explains the class in a sentence, for the detail pane and help.
func (c Class) Meaning() string {
	switch c {
	case ClassMine:
		return "a tag of your key holds"
	case ClassVerified:
		return "a tag of a key you trust holds"
	case ClassOther:
		return "a tag of another trusted owner holds"
	case ClassInvalid:
		return "it claims a tag, and the claim does not hold"
	}
	return "a known agent with no agent-tag launcher"
}

// severity orders classes for the default sort: what needs a look first.
func (c Class) severity() int {
	switch c {
	case ClassInvalid:
		return 0
	case ClassUntagged:
		return 1
	case ClassOther:
		return 2
	case ClassVerified:
		return 3
	}
	return 4
}

// severity orders agents for the default sort: an agent whose tag no longer
// holds while it runs comes first, whatever its verdict was at the launch.
func (a *Agent) severity() int {
	if a.Lapse != "" || a.Enforce != nil {
		return -1
	}
	return a.Class.severity()
}

// Symbol is the badge symbol of the class; ASCII stands in for terminals
// that cannot draw it.
func (c Class) Symbol(ascii bool) string {
	if ascii {
		return classTokens[c].ASCII
	}
	return classTokens[c].Glyph
}

// Agent is one agent process and its verdict.
type Agent struct {
	Device string
	PID    int
	Start  time.Time
	Class  Class
	// Verdict is the reconciler's verdict word (verified, other-owner,
	// claim-invalid, untagged); Reason says why a claim fails.
	Verdict string
	Reason  string
	Detail  string

	Name         string // the process name
	CatalogAgent string // the agent product the catalog recognizes
	Agent        string // the agent named in the tag
	Owner        string
	Purpose      string
	TagID        string
	KID          string
	Launch       string // run, wrap or attach:<kind>
	// ToolScope describes the tool scope the tag signs, one line per matcher
	// ("tools: allow Read, Grep"); empty for a tag without one.
	ToolScope   []string
	TagSource   string
	ClaimsMyKey bool

	Account string
	// Listens are the TCP sockets the agent process listens on (a local model
	// runner, an agent daemon); the LISTENS column shows them when any agent
	// has one. Findings are the findings about how it serves (exposed-listener,
	// runner-untagged, detached-agent), Detached says which launch a daemon
	// that left its process tree was attributed to.
	Listens  []Listen
	Findings []string
	Detached string
	Image    string
	SHA256   string
	Signer   string
	Launcher string // "pid 4242 agent-tag"
	Notes    []string
	Tree     []TreeNode // the processes the agent started
	// Identities are the SPIFFE ID and Microsoft Entra agent id the tag links
	// to the agent, each with its state.
	Identities []Identity

	// Frameworks are the MITRE ATLAS and OWASP ids of the verdict reason and
	// the findings (rules/frameworks.json); the detail pane lists them.
	Frameworks framework.Refs

	// Lapse is why the agent's tag no longer holds while it runs (revoked,
	// expired, not-yet-valid, binding-mismatch:<kind>), "" when it holds or
	// the agent is not enforced. 'watch --enforce' acts on these agents.
	Lapse string
	// Enforce is the newest enforced record of the agent: what the
	// enforcer did about it. Nil when watch has recorded nothing.
	Enforce *Enforced
}

// Listen is a listening socket of an agent process.
type Listen struct {
	Addr string
	Port int
	// Exposed is set when the address is not loopback.
	Exposed bool
}

// Identity is one identity link of an agent's tag. State is "claimed" (the
// tag's owner wrote it), "verified" (the launcher checked an identity token
// against it offline at the launch) or "mismatch" (the token names another
// id); the launch log is the launcher's own record, an EDR cannot confirm it.
type Identity struct {
	Label string // "SPIFFE ID", "Entra agent id"
	Value string
	State string
}

// Enforced is an enforced launch log record, as 'top' shows it on the agent.
type Enforced struct {
	Time time.Time
	// Action is what the enforcer was set to do (report or stop), Outcome
	// what came of it (reported, terminated, killed, denied, failed, gone,
	// skipped); Reason is why the tag no longer holds.
	Action, Outcome, Reason, Detail string
}

// Word is the short text of the enforcement state of the agent for the
// PURPOSE / REASON column: why the tag fails and what was done, or that
// nothing acts on it. It is "" for an agent whose tag holds.
func (a *Agent) enforceWord() string {
	switch {
	case a.Enforce != nil:
		return enforceReason(a.Enforce.Reason) + ": " + a.Enforce.Outcome
	case a.Lapse != "" && a.Class != ClassInvalid:
		return enforceReason(a.Lapse) + ": not enforced"
	}
	return ""
}

// enforceReason is the words for the reason an agent's tag no longer holds
// (internal/ui/reasons.go): "Tag revoked", not "revoked". An agent that the
// policy stops for being untagged keeps the verdict word.
func enforceReason(code string) string {
	if code == "untagged" {
		return "Untagged"
	}
	return ui.ReasonTitle(code)
}

// reasonWords is a reason for a detail line: its words and, in brackets,
// the code, which is what the JSON and the logs say. A text that is not a
// code (the cause of a refused launch) stays as it is.
func reasonWords(code string) string {
	title := ui.ReasonTitle(code)
	if code == "" || title == code || strings.ContainsAny(code, " \t") {
		return code
	}
	return title + " (" + code + ")"
}

// enforceReasonWords is enforceReason with the code in brackets, for a detail line.
func enforceReasonWords(code string) string {
	if code == "untagged" {
		return "Untagged"
	}
	return reasonWords(code)
}

// TreeNode is a process below an agent.
type TreeNode struct {
	Depth int
	Name  string
	PID   int
}

// Label is what the AGENT column shows: the agent the tag names, else the
// catalog's product name, else the process name.
func (a *Agent) Label() string {
	for _, s := range []string{a.Agent, a.CatalogAgent, a.Name} {
		if s != "" {
			return s
		}
	}
	return "?"
}

// key identifies an agent process across refreshes.
type agentKey struct {
	device string
	pid    int
	start  int64
}

func (a *Agent) key() agentKey { return agentKey{a.Device, a.PID, a.Start.Unix()} }

// Event is one record of the launch log.
type Event struct {
	Time   time.Time
	Kind   string // start, stop, refused, attach, config, agent-start, agent-change, agent-stop, enforced
	Host   string
	PID    int
	Name   string // the agent's file name, or the catalog agent
	TagID  string
	Owner  string
	Launch string
	// Verdict is set on the records of watch (agent-*).
	Verdict string
	Class   Class
	Reason  string
	Detail  string
	Mine    bool
	User    string
	Exe     string
	// Action and Outcome are those of an enforced record.
	Action, Outcome string
	// LaunchID joins the record with the gateway log.
	LaunchID string
	// Exit is the exit status of a stop record.
	Exit    int
	HasExit bool

	seq int // the order the model read the record in
}

// Group says which filter group of the Log tab the event belongs to.
func (e *Event) group() string {
	switch e.Kind {
	case "agent-start", "agent-change", "agent-stop", "enforced":
		return "watch"
	case "refused":
		return "refused"
	}
	return "launch"
}

// Activity is one record of the action log: a tool call of an agent as its
// own tool hook ('agent-tag hook') or its OpenTelemetry export reported it.
// It holds what the record holds: no arguments.
type Activity struct {
	Time time.Time
	// Source is "hook" or "otel"; Phase "pre" or "post".
	Source, Phase string
	// Event is the event as the agent names it, Kind the agent's catalog
	// kind.
	Event, Kind, Host string
	TagID, LaunchID   string
	SessionID, CallID string
	Tool, Class       string
	// Summary is the command's program, the file path, the web host or the
	// MCP server and tool.
	Summary string
	// Decision is allow, deny, denied:scope, denied:rule or ask; Status ok,
	// error or unknown (post records only).
	Decision, Status string
	// Scope is denied, would-deny or cannot-tell when the tag's tool scope or
	// a deny rule found something in the call; ScopeBy, ScopeMatcher and
	// ScopeDetail say whose, which matcher and the value.
	Scope, ScopeBy, ScopeMatcher, ScopeDetail string
	// AuthZEN is allow, deny, would-deny or error when the hook asked an
	// AuthZEN policy decision point, AuthZENReason its reason.
	AuthZEN, AuthZENReason string
	// Finding is "secret-access" when the call names a path of the sensitive
	// path list, Sensitive the class ids.
	Finding   string
	Sensitive []string
	Exit      int
	HasExit   bool
	ArgsBytes int

	seq int // the order the model read the record in
}

// Gateway is what the gateway logs say about the launches: the 'reconcile
// --gateway-log' correlation.
type Gateway struct {
	Files    []string
	Launches []GWLaunch
	Findings []GWFinding
	// Untagged counts the requests that named no launch.
	Untagged int
	Err      string
	// Skipped counts the log lines that were not valid records and were left
	// out, and SkippedWhy is their commonest reason ("unknown verdict"). A log
	// whose lines were all skipped is not an empty log.
	Skipped    int
	SkippedWhy string
	// Quotas and Denials are what the logs say about quota use and about
	// refusals by rule: the use view of the gateway.
	Quotas  []GWQuota
	Denials []GWDenial
	// TokensIn and TokensOut add up the usage read from responses; Unknown
	// counts the metered responses whose usage was not read.
	TokensIn, TokensOut int64
	Unknown             int
}

// GWQuota is the use of one quota rule by one tag, as the newest request in
// the log shows it.
type GWQuota struct {
	Rule, TagID, Owner, Agent string
	Requests                  int
	Refused, Observed         int
	// HasRate is set when the rule has a rate: RequestsLeft of RPM a minute.
	HasRate      bool
	RequestsLeft int
	RPM          int
	// TokensLimit is the daily budget (0: none), TokensUsed what is used.
	TokensUsed, TokensLimit int64
	TokensIn, TokensOut     int64
	Unknown                 int
	Last                    time.Time
}

// GWDenial counts the requests refused (or, in observe mode, that would be)
// for one reason and rule.
type GWDenial struct {
	Reason, Rule      string
	Refused, Observed int
	Status            int
	Last              time.Time
}

// GWLaunch is the gateway traffic of one launch.
type GWLaunch struct {
	LaunchID  string
	Device    string
	Agent     string
	Owner     string
	TagID     string
	Verdict   string
	Class     Class
	HasClass  bool
	Reason    string
	Hosts     []string
	Requests  int
	Forwarded int
	Rejected  int
	Errors    int
	Last      time.Time
	First     time.Time
	Findings  []string
	Bytes     [2]int64 // request and response bytes
}

// GWFinding is a gateway observation that does not add up.
type GWFinding struct {
	Finding  string
	LaunchID string
	Device   string
	Detail   string
	Requests int
}

// Approval is a request that waits for a human approval, or has one: a tool
// call or a gateway route that a require_approval rule holds. The screen only
// shows it, with the command a person runs to approve it.
type Approval struct {
	Request string // apr_...
	Surface string // hook or gateway
	// State is "pending" or "approved".
	State  string
	Tool   string
	Detail string
	Rule   string
	// Message is the operator's note of the rule.
	Message string
	TagID   string
	Kind    string
	Host    string
	Launch  string
	Session string
	Count   int
	Created time.Time
	Last    time.Time
	// Expires, Once and ApprovedBy are those of an approved request's
	// approval (the key is a short key id).
	Expires    time.Time
	Once       bool
	ApprovedBy string
	// Previous says why an earlier approval of a pending request no longer
	// counts: expired, used, or an error.
	Previous string
	// Command is what a person runs to approve the request.
	Command string
}

// pendingGroups are the filters of the Pending tab.
var pendingGroups = []string{"all", "pending", "approved"}

func (a *Approval) matches(q string) bool {
	if q == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{a.Request, a.Surface, a.State, a.Tool, a.Detail, a.Rule, a.TagID, a.Kind, a.Host, a.Message}, "\x00"))
	return containsAll(hay, q)
}

// Data is what one refresh found.
type Data struct {
	Time   time.Time
	Device string
	Agents []Agent
	// NewEvents are the launch log records read since the last refresh (all
	// of them at the first).
	NewEvents []Event
	// NewActivity are the action records read since the last refresh (all of
	// them at the first), from the hook's action log and the OpenTelemetry
	// files that were given.
	NewActivity []Activity
	// ActivityFiles name the files the Activity tab reads.
	ActivityFiles []string
	// Gateway is set when gateway logs were given.
	Gateway *Gateway
	// Approvals are the requests of the approvals directory that wait for a
	// person or are approved, newest first; ApprovalDir is that directory.
	Approvals   []Approval
	ApprovalDir string
	// Notes are things worth knowing about this refresh: unreadable
	// processes, log lines that were skipped.
	Notes []string
	// LogPath is the launch log being read.
	LogPath string
}

// counts returns how many agents each class has.
func counts(agents []Agent) [numClasses]int {
	var n [numClasses]int
	for i := range agents {
		n[agents[i].Class]++
	}
	return n
}

// matches reports whether every word of q is in the agent's text, ignoring
// case.
func (a *Agent) matches(q string) bool {
	if q == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		a.Label(), a.Name, a.CatalogAgent, a.Owner, a.Purpose, a.TagID, a.Reason, a.Class.Label(), a.Verdict, a.Account, a.Image, strconv.Itoa(a.PID),
	}, "\x00"))
	return containsAll(hay, q)
}

func (e *Event) matches(q string) bool {
	if q == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		e.Kind, e.Name, e.TagID, e.Owner, e.Verdict, e.Reason, e.Detail, e.Launch, e.User, e.Exe, e.LaunchID, e.Action, e.Outcome, strconv.Itoa(e.PID),
	}, "\x00"))
	return containsAll(hay, q)
}

func containsAll(hay, q string) bool {
	for _, w := range strings.Fields(strings.ToLower(q)) {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}
