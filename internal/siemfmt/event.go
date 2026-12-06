// Package siemfmt writes what agent-tag knows as events a SIEM ingests: OCSF
// (the Open Cybersecurity Schema Framework, pinned to 1.10) as one JSON object
// per line, and the two line formats that most SIEMs read through a syslog or
// file input, CEF (ArcSight, Splunk, Microsoft Sentinel) and LEEF 2.0 (IBM
// QRadar). docs/siem-formats.md has the mapping of every field.
//
// One event model, Event, stands for everything agent-tag already produces: a
// verdict, a finding about how an agent was started, an enforcement record, an
// action record of the hook, a human approval and a gateway decision. The
// reconcile package, the audit log readers and the report build Events; the
// three encoders know nothing of where they came from.
//
// Everything that reaches an event from outside the process (a command's first
// word, a path, an MCP tool name, a gateway path, a detail text that an agent
// influenced) is cleaned and bounded before it is written: control characters,
// invalid UTF-8 and format characters are dropped, and every field is cut at a
// fixed length, so one hostile record cannot forge a second line or fill the
// SIEM's index.
package siemfmt

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

// Kind is what an event says.
type Kind string

// The kinds of events.
const (
	// KindVerdict: the verdict of one agent process (reconcile, scan, watch).
	KindVerdict Kind = "verdict"
	// KindFinding: something about how an agent was started, or about gateway
	// traffic, that the verdict does not say (unsafe-mode, lifecycle-ancestor,
	// unknown-launch, no-gateway-traffic, an unaudited session, a configuration
	// finding of the inventory).
	KindFinding Kind = "finding"
	// KindEnforcement: 'watch --enforce' or 'enforce' acted on a running agent
	// whose tag no longer holds.
	KindEnforcement Kind = "enforcement"
	// KindAction: one record of the action log, a tool call the agent's hook
	// saw.
	KindAction Kind = "action"
	// KindApproval: a human approval (or the request for one) of a call or a
	// route that a require_approval rule holds.
	KindApproval Kind = "approval"
	// KindGateway: the decision of the gateway about one request.
	KindGateway Kind = "gateway"
)

// Limits on what one field of an event holds, in bytes. A longer value is cut
// on a character boundary.
const (
	MaxText = 1024 // messages, details, summaries
	MaxName = 256  // names, paths, hosts, tool names
	MaxID   = 128  // ids, digests, short codes
)

// Event is one thing agent-tag reports, in the words of every SIEM format.
// Fields that do not apply to the Kind stay empty.
type Event struct {
	Kind Kind
	// Time is when it happened (UTC).
	Time time.Time
	// Source says where it was read: "reconcile", "scan", "launchlog",
	// "actionlog", "gatewaylog", "approvals".
	Source string
	// Key identifies the thing the event is about, so that the same event
	// written twice has the same id (see ID). The builder sets it.
	Key string
	// Seq is the number of the source record in its hash chain, when it has one.
	Seq uint64

	// The agent: the tag id, the launch id (32 hex digits), the agent's own
	// session id, the tag's agent name and kind, its owner and purpose. Untagged
	// agents have the catalog's name for the agent and no tag.
	TagID, LaunchID, SessionID string
	Agent, AgentKind           string
	Owner, Purpose             string
	// Launch is how the tag was claimed: run, wrap or attach:<kind>.
	Launch string

	// The machine and the process.
	Device      string
	PID         int
	Start       string
	ProcessName string
	Image       string
	SHA256      string
	Signer      string
	Account     string

	// Verdict and Reason are the verdict of an agent process (a Finding or an
	// Enforcement carries those of the row it belongs to); Mine says the tag is
	// one of the caller's own.
	Verdict, Reason string
	Mine            bool
	// Detail says it in words.
	Detail string
	// Frameworks are the threat framework ids of the verdict, finding or
	// reason (rules/frameworks.json).
	Frameworks *framework.Refs

	// A finding: its name, the loosest permission mode it names, the flags that
	// ask for it, and whether the tag allows it.
	Finding string
	Mode    string
	Flags   []string
	Allowed bool

	// An enforcement: what the enforcer was set to do, what came of it and the
	// agent's process ids, the agent first.
	EnforceAction, Outcome string
	PIDs                   []int

	// An action record and an approval: the phase (pre or post), the tool, its
	// class (shell, file, mcp, web, other, prompt), the MCP server and tool,
	// the summary the hook recorded (a command's first word, a path, a host),
	// the hook's decision, how a finished call ended and the digest of its
	// arguments.
	Phase, Tool, ToolClass string
	MCPServer, MCPTool     string
	Summary                string
	Decision               string
	Status                 string
	ExitCode               *int
	ArgsSHA256             string
	CallID                 string
	// The tool scope (v57): whether the call was outside what the tag signs or a
	// deny rule matched (denied, would-deny, cannot-tell), whose scope, which
	// matcher and the value that failed.
	Scope, ScopeBy, ScopeMatcher, ScopeDetail string
	// The approval state (required, granted, pending, approved), the rule, the
	// request id, the approval id, the approver's short key id, the surface
	// (hook or gateway) and how often the request was refused.
	Approval, ApprovalRule, ApprovalRequest string
	ApprovalID, ApprovedBy, Surface         string
	Count                                   int

	// A gateway decision.
	Gateway    string
	GWMode     string
	GWDecision string
	HTTPStatus int
	Method     string
	Path       string
	Route      string
	Upstream   string
	Remote     string
	Policy     string
	PolicyRule string
	DenyReason string
	DenyRule   string
	Quota      string
	TokensIn   int64
	TokensOut  int64
	ReqBytes   int64
	RespBytes  int64
	DurationMS int64

	// Delegation receipts the launch runs under: the id of the last receipt,
	// the chain hash, the number of receipts, the sub-agent's name and the ids
	// of the receipts, root to leaf, when the source has them.
	Receipt    string
	Chain      string
	ChainDepth int
	SubAgent   string
	Receipts   []string
}

// Product is the producer the events name.
const (
	ProductName = "agent-tag"
	VendorName  = "agent-tag"
)

// ID returns the stable id of the event: the first 32 hex digits of the
// SHA-256 of its kind and key, or of its fields when the builder set no key.
func (e *Event) ID() string {
	key := e.Key
	if key == "" {
		key = strings.Join([]string{e.Source, e.TagID, e.LaunchID, e.Device, e.Time.UTC().Format(time.RFC3339Nano), e.Verdict, e.Reason, e.Finding, e.Tool, e.CallID}, "\x00")
	}
	sum := sha256.Sum256([]byte(string(e.Kind) + "\x00" + key))
	return hex.EncodeToString(sum[:16])
}

// Severity levels, the OCSF severity_id values.
const (
	SevInformational = 1
	SevLow           = 2
	SevMedium        = 3
	SevHigh          = 4
	SevCritical      = 5
)

// Severity says how much the event matters, as an OCSF severity_id: a verified
// agent and an allowed tool call are informational; an agent of another owner
// is low; a tool call a rule or the tag's scope denied, an unsafe permission mode and an untagged
// agent are medium; a claim that does not hold and a package manager's install
// script that started an agent are high; an agent that had to be stopped, and
// one that could not, are critical.
func (e *Event) Severity() int {
	switch e.Kind {
	case KindVerdict:
		switch e.Verdict {
		case "claim-invalid":
			return SevHigh
		case "untagged":
			return SevMedium
		case "other-owner":
			return SevLow
		}
		return SevInformational
	case KindFinding:
		switch e.Finding {
		case "lifecycle-ancestor":
			return SevHigh
		case "unsafe-mode":
			if e.Allowed {
				return SevLow
			}
			return SevMedium
		case "unknown-launch", "host-mismatch":
			return SevHigh
		case "no-gateway-traffic":
			return SevMedium
		}
		return SevMedium
	case KindEnforcement:
		switch e.Outcome {
		case "terminated", "killed":
			return SevHigh
		case "failed", "denied":
			return SevCritical
		}
		return SevMedium
	case KindAction:
		if e.Denied() {
			return SevMedium
		}
		if e.Status == "error" || e.Scope == "would-deny" {
			return SevLow
		}
	case KindApproval:
		if e.Approval == "pending" || e.Approval == "required" {
			return SevMedium
		}
	case KindGateway:
		switch e.GWDecision {
		case "rejected", "denied":
			return SevMedium
		case "error":
			return SevLow
		}
	}
	return SevInformational
}

// Denied reports whether the hook refused the call: a deny that an approval
// rule made, or a call outside the tag's scope or against a deny rule
// ("denied:scope", "denied:rule").
func (e *Event) Denied() bool { return e.Decision == "deny" || strings.HasPrefix(e.Decision, "denied") }

// SeverityName is the caption of an OCSF severity_id.
func SeverityName(id int) string {
	switch id {
	case SevInformational:
		return "Informational"
	case SevLow:
		return "Low"
	case SevMedium:
		return "Medium"
	case SevHigh:
		return "High"
	case SevCritical:
		return "Critical"
	}
	return "Unknown"
}

// Title is a one-line name for the event, the title of a finding and the name
// of a CEF event.
func (e *Event) Title() string {
	who := e.who()
	switch e.Kind {
	case KindVerdict:
		s := "agent-tag verdict: " + e.Verdict
		if e.Reason != "" {
			s += " (" + e.Reason + ")"
		}
		return s + " - " + who
	case KindFinding:
		s := "agent-tag finding: " + e.Finding
		if e.Mode != "" {
			s += " (" + e.Mode + ")"
		}
		return s + " - " + who
	case KindEnforcement:
		s := "agent-tag enforcement: " + e.EnforceAction + " " + e.Outcome
		if e.Reason != "" {
			s += " (" + e.Reason + ")"
		}
		return s + " - " + who
	case KindAction:
		s := "agent-tag action: " + e.Tool + " " + e.Decision
		if e.Phase != "" {
			s += " (" + e.Phase + ")"
		}
		return s + " - " + who
	case KindApproval:
		return "agent-tag approval: " + e.Approval + " " + e.Tool + " - " + who
	case KindGateway:
		return "agent-tag gateway: " + e.GWDecision + " " + e.Method + " " + e.Route + " - " + who
	}
	return "agent-tag event"
}

// who names the agent in words.
func (e *Event) who() string {
	switch {
	case e.Agent != "":
		return e.Agent
	case e.AgentKind != "":
		return e.AgentKind
	case e.ProcessName != "":
		return e.ProcessName
	case e.TagID != "":
		return e.TagID
	}
	return "agent"
}

// SignatureID is the short, stable name of what the event is, for the event id
// of CEF and LEEF: "verdict:claim-invalid", "finding:unsafe-mode",
// "action:shell", "gateway:rejected".
func (e *Event) SignatureID() string {
	switch e.Kind {
	case KindVerdict:
		return "verdict:" + e.Verdict
	case KindFinding:
		return "finding:" + e.Finding
	case KindEnforcement:
		return "enforcement:" + e.EnforceAction
	case KindAction:
		c := e.ToolClass
		if c == "" {
			c = "other"
		}
		return "action:" + c
	case KindApproval:
		return "approval:" + e.Approval
	case KindGateway:
		return "gateway:" + e.GWDecision
	}
	return string(e.Kind)
}

// Message is the human-readable text of the event.
func (e *Event) Message() string {
	var parts []string
	add := func(s string) {
		if s != "" {
			parts = append(parts, s)
		}
	}
	add(e.Title())
	add(e.Detail)
	if e.Kind == KindAction || e.Kind == KindApproval {
		add(e.Summary)
	}
	return strings.Join(parts, ": ")
}

// Clean makes text from outside safe for a log line and a JSON string: invalid
// UTF-8, control characters and format characters (bidirectional overrides,
// zero-width characters, line and paragraph separators) are dropped, line
// breaks and tabs become one space, and the result is cut at limit bytes on a
// character boundary and trimmed.
func Clean(s string, limit int) string {
	var b strings.Builder
	b.Grow(min(len(s), limit))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size <= 1 {
			continue
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == ' ' || r == '\u0085':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
