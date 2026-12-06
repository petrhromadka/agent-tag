// Package audit records what an agent does: one JSON line per tool call, as
// the agent's own PreToolUse and PostToolUse hooks (and the vendors'
// equivalents) report it to 'agent-tag hook'. The action log sits next to the
// launch log, and each record carries the tag id, the launch id and the
// agent's session id, so that an auditor can join what an agent did to who
// launched it ('agent-tag reconcile --action-log'). The record format is
// defined in docs/audit.md and docs/schema/action-record.schema.json.
//
// Arguments never appear in a record unless the hook was told to record them:
// the record holds a SHA-256 digest of the canonical arguments and a short
// summary that names the command's first word, the file path, the web host or
// the MCP server and tool.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// EnvPath overrides the action log file.
const EnvPath = "AGENT_TAG_ACTION_LOG"

// Version is the record format version.
const Version = 1

// FileName is the action log's file name, next to the launch log.
const FileName = "actions.jsonl"

// maxSize is the size at which the log is rotated to "<path>.1".
const maxSize = 10 << 20

// Phases of a tool call: the hook that runs before the tool and the hook that
// runs after it.
const (
	Pre  = "pre"
	Post = "post"
)

// Decisions. 'agent-tag hook' observes: without an approval policy in enforce
// mode it never blocks a tool call, so every record says Allow. Deny is a call
// that a require_approval rule held for want of a valid human approval
// (docs/approvals.md). Ask is reserved for a policy that would put the
// question to the user; nothing writes it yet.
const (
	Allow = "allow"
	Deny  = "deny"
	Ask   = "ask"
	// DeniedScope is a call the hook refused because it is outside the scope
	// the tag (or the delegation receipt) signs; DeniedRule one that a deny
	// rule of the hook policy refused (docs/approvals.md, "Scope and deny
	// rules"). Both are decisions of enforce mode (scope_mode); in report mode
	// the decision is Allow and Record.Scope says ScopeWouldDeny.
	DeniedScope = "denied:scope"
	DeniedRule  = "denied:rule"
	// DeniedHalt is a call the hook refused because an emergency halt order
	// is in force (docs/halt.md), whatever the policy and the scope say;
	// Record.Halt names the order.
	DeniedHalt = "denied:halt"
	// DeniedAuthZEN is a call the hook refused because the AuthZEN policy
	// decision point denied it, or could not be asked and on_error is deny
	// (docs/authzen.md). Record.AuthZEN and AuthZENReason say which.
	DeniedAuthZEN = "denied:authzen"
)

// IsDenied reports whether a decision refused the call: Deny, DeniedScope,
// DeniedRule, DeniedHalt or DeniedAuthZEN.
func IsDenied(decision string) bool {
	return decision == Deny || decision == DeniedScope || decision == DeniedRule || decision == DeniedHalt || decision == DeniedAuthZEN
}

// AuthZEN states of a record (Record.AuthZEN): what the policy decision point
// of the hook policy's authzen member answered.
const (
	// AuthZENAllow: the PDP permitted the call.
	AuthZENAllow = "allow"
	// AuthZENDeny: the PDP denied the call and the hook refused it (decision
	// denied:authzen).
	AuthZENDeny = "deny"
	// AuthZENWouldDeny: the same, in report mode (scope_mode): the call ran.
	AuthZENWouldDeny = "would-deny"
	// AuthZENError: the PDP could not be asked, or answered with something
	// that is not a decision. The decision of the record follows on_error:
	// denied:authzen for deny (in enforce mode), allow for allow.
	AuthZENError = "error"
)

// Scope states of a record (Record.Scope): what the tool scope of the tag, or
// a deny rule of the hook policy, found for the call.
const (
	// ScopeDenied: the call is outside the scope (or a deny rule matched)
	// and the hook refused it (decision denied:scope or denied:rule).
	ScopeDenied = "denied"
	// ScopeWouldDeny: the same, in report mode: the call ran.
	ScopeWouldDeny = "would-deny"
	// ScopeCannotTell: part of the shell command could not be read, and the
	// scope restricts what that part names; without "strict" the call ran.
	ScopeCannotTell = "cannot-tell"
)

// Findings of a record (Record.Finding): something about the call itself that
// the hook saw, whatever it decided.
const (
	// FindingSecretAccess: the call touches a file the sensitive path
	// classifier (catalog/sensitive-paths.json) puts in a credential class:
	// the path a file tool names, or a path 'agent-tag hook' reads from the
	// shell command (docs/audit.md). Record.Sensitive lists the classes. It
	// says what the command line names, not that the file was read: a path
	// that is written, deleted or only listed counts too.
	FindingSecretAccess = "secret-access"
)

// MaxSensitive bounds the class ids Record.Sensitive lists.
const MaxSensitive = 8

// Approval states of a record (Record.Approval): what a require_approval rule
// of the hook policy found for the call.
const (
	// ApprovalRequired: a rule gates the call and no valid approval was
	// there. In enforce mode the decision is Deny; a policy in report mode
	// logs the same state with the decision Allow (the call was not held).
	ApprovalRequired = "required"
	// ApprovalGranted: a rule gates the call and a valid approval let it
	// through.
	ApprovalGranted = "granted"
)

// Statuses of a finished tool call (post records only).
const (
	StatusOK      = "ok"
	StatusError   = "error"
	StatusUnknown = "unknown"
)

// Tool classes: what kind of thing the tool does, as far as its name and
// arguments say.
const (
	ClassShell = "shell"
	ClassFile  = "file"
	ClassMCP   = "mcp"
	ClassWeb   = "web"
	ClassOther = "other"
	// ClassPrompt marks the record of a user prompt that an agent's
	// OpenTelemetry stream reports (source otel). It is not a tool call and
	// is not counted as one.
	ClassPrompt = "prompt"
)

// Sources of a record: where the record came from. A record without a source
// was written by 'agent-tag hook'.
const (
	SourceHook = "hook"
	SourceOTel = "otel"
)

// Notes (Record.Truncated) say which parts of a record were cut or could not
// be read.
const (
	NoteInput     = "input"      // the hook input was larger than the limit or not JSON; only what was readable is here
	NoteArgs      = "args"       // the recorded arguments (--record-args) were cut
	NoteSummary   = "summary"    // the summary was cut
	NoteTool      = "tool"       // the tool name was cut
	NoteDigestRaw = "digest-raw" // the arguments could not be canonicalized; the digest covers their raw bytes
)

// Limits on what one record holds, in bytes.
const (
	MaxTool    = 128
	MaxSummary = 256
	MaxID      = 256
	MaxArgs    = 4096
)

// Record is one line of the action log. Times are RFC 3339 UTC with
// sub-second precision.
type Record struct {
	V     int    `json:"v"`
	Time  string `json:"time"`
	Phase string `json:"phase"`
	// Event is the event name as the agent calls it ("PreToolUse",
	// "preToolUse", "BeforeTool", "tool.execute.before"), when the hook
	// was given one; for a record of an OpenTelemetry stream, the event's
	// name ("claude_code.tool_result").
	Event string `json:"event,omitempty"`
	// Source is SourceOTel for a record made from an agent's OpenTelemetry
	// log records ('audit import', 'reconcile --input otel:'), and empty
	// (SourceHook) for a record 'agent-tag hook' wrote.
	Source string `json:"source,omitempty"`
	// Kind is the agent's catalog kind or integrate name (claude-code,
	// codex, cursor, ...).
	Kind string `json:"kind,omitempty"`
	Host string `json:"host,omitempty"`
	// TagID and LaunchID join the record to the launch that started or
	// attached to the agent: they come from the agent's environment ('run',
	// 'wrap') or from the attach marker of the session. Both are claims
	// until 'reconcile' checks them against the launch.
	TagID     string `json:"tag_id,omitempty"`
	LaunchID  string `json:"launch_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	// CallID is the agent's own id of the tool call, when it gives one: it
	// pairs the pre and the post record.
	CallID string `json:"call_id,omitempty"`
	Tool   string `json:"tool"`
	Class  string `json:"tool_class,omitempty"`
	// MCPServer and MCPTool are set for a tool of an MCP server.
	MCPServer string `json:"mcp_server,omitempty"`
	MCPTool   string `json:"mcp_tool,omitempty"`
	// ArgsSHA256 is the SHA-256 of the canonical arguments (see Canonical),
	// ArgsBytes their length. A digest of arguments that are easy to guess
	// ("ls") is easy to reverse: it is a fingerprint, not a secret.
	ArgsSHA256 string `json:"args_sha256,omitempty"`
	ArgsBytes  int    `json:"args_bytes,omitempty"`
	// Summary is the command's first word, the file path, the web host, or
	// "<server>/<tool>" for MCP.
	Summary string `json:"summary,omitempty"`
	// Args are the arguments in clear, only with 'hook --record-args', cut
	// at MaxArgs bytes.
	Args string `json:"args,omitempty"`
	// Decision is Allow, Deny or Ask: what the hook decided. Status and
	// ExitCode say how a finished tool call ended (post records).
	Decision string `json:"decision"`
	// Approval is ApprovalRequired or ApprovalGranted when a require_approval
	// rule matched the call, and the members after it say which rule, which
	// request ("apr_...", the id 'agent-tag approve' takes), and for a
	// granted call which approval ("apv_...") and which approver key
	// (a short key id) let it through.
	Approval        string `json:"approval,omitempty"`
	ApprovalRule    string `json:"approval_rule,omitempty"`
	ApprovalRequest string `json:"approval_request,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	ApprovedBy      string `json:"approved_by,omitempty"`
	// Halt is the id of the emergency halt order ("hlt_...") that refused the
	// call (decision denied:halt).
	Halt string `json:"halt,omitempty"`
	// Scope is ScopeDenied, ScopeWouldDeny or ScopeCannotTell when the tool
	// scope of the tag or a deny rule found something in the call; ScopeBy
	// says whose ("tag", "receipt agr_...", "rule <id>"), ScopeMatcher which
	// matcher failed ("paths.deny", "tools.allow", "commands.cannot-tell") and
	// ScopeDetail the value, redacted and bounded.
	// AuthZEN is AuthZENAllow, AuthZENDeny, AuthZENWouldDeny or AuthZENError
	// when the hook policy names an AuthZEN policy decision point and the
	// hook asked it; AuthZENReason is the PDP's context.reason (or the text of
	// the failure) and AuthZENCached says the answer came from the cache.
	AuthZEN       string `json:"authzen,omitempty"`
	AuthZENReason string `json:"authzen_reason,omitempty"`
	AuthZENCached bool   `json:"authzen_cached,omitempty"`
	Scope         string `json:"scope,omitempty"`
	ScopeBy       string `json:"scope_by,omitempty"`
	ScopeMatcher  string `json:"scope_matcher,omitempty"`
	ScopeDetail   string `json:"scope_detail,omitempty"`
	// Finding is FindingSecretAccess when the call touches a credential file
	// of the sensitive path classifier, and Sensitive the sorted class ids
	// ("ssh-private-key", "aws-credentials") of at most MaxSensitive of them.
	// The agent's own login files are not counted.
	Finding   string   `json:"finding,omitempty"`
	Sensitive []string `json:"sensitive,omitempty"`
	Status    string   `json:"status,omitempty"`
	ExitCode  *int     `json:"exit_code,omitempty"`
	Truncated []string `json:"truncated,omitempty"`

	// Seq and Prev chain the record to the one before it (internal/chain):
	// its number in the log, and the SHA-256 of the previous line. Records
	// written before version 42 have neither.
	Seq  uint64 `json:"seq,omitempty"`
	Prev string `json:"prev,omitempty"`
}

// Path returns $AGENT_TAG_ACTION_LOG, or actions.jsonl next to the launch
// log's directory (".../agent-tag/actions.jsonl" for the default
// directories).
func Path(markerDir string) string {
	if v := os.Getenv(EnvPath); v != "" {
		return v
	}
	return filepath.Join(filepath.Dir(markerDir), FileName)
}

// Append writes r as one line, the next link of the log's hash chain
// (internal/chain). The file is created with mode 0600 (and its directory with
// 0700) and rotated once it exceeds 10 MiB; the chain continues in the new
// file. Concurrent hooks (an agent runs tool calls in parallel) do not
// interleave lines and keep one chain: writers take a lock. Every 100 records,
// or after 5 minutes, a signed checkpoint follows; a machine without a key
// writes none.
func Append(path string, r Record) error {
	r.V = Version
	return chain.Append(path, chain.Options{Name: ChainName, Host: r.Host, MaxSize: maxSize, Keep: 1}, func(l chain.Link) ([]byte, error) {
		r.Seq, r.Prev = l.Seq, l.Prev
		return json.Marshal(r)
	})
}

// ChainName is the name of the action log in its checkpoints.
const ChainName = "actions"

var (
	launchIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	tagIDRe    = regexp.MustCompile(`^agt2?_[0-9a-f]+_[0-9a-f]+$`)
	digestRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidLaunchID reports whether s is a launch id: 32 lowercase hex digits.
func ValidLaunchID(s string) bool { return launchIDRe.MatchString(s) }

// ValidTagID reports whether s has the shape of a tag id.
func ValidTagID(s string) bool { return tagIDRe.MatchString(s) }

// Decode parses and validates one line of an action log. It is strict about
// the shape, so a reader (reconcile, report, a dashboard) never has to
// handle a record that is not what this package writes: a line that is not a
// record, of another version, or with an out-of-range member is an error.
func Decode(line []byte) (Record, time.Time, error) {
	var r Record
	if err := json.Unmarshal(line, &r); err != nil {
		return r, time.Time{}, fmt.Errorf("not an action record: %w", err)
	}
	if r.V != Version {
		return r, time.Time{}, fmt.Errorf("unsupported action record version %d", r.V)
	}
	at, err := time.Parse(time.RFC3339Nano, r.Time)
	if err != nil {
		return r, at, fmt.Errorf("time: %w", err)
	}
	switch {
	case r.Phase != Pre && r.Phase != Post:
		return r, at, fmt.Errorf("unknown phase %q", r.Phase)
	case r.Decision != Allow && !IsDenied(r.Decision) && r.Decision != Ask:
		return r, at, fmt.Errorf("unknown decision %q", r.Decision)
	case r.Tool == "":
		return r, at, errors.New("no tool name")
	case r.LaunchID != "" && !ValidLaunchID(r.LaunchID):
		return r, at, fmt.Errorf("launch_id %q is not 32 lowercase hex digits", r.LaunchID)
	case r.TagID != "" && !ValidTagID(r.TagID):
		return r, at, fmt.Errorf("tag_id %q is not a tag id", r.TagID)
	case r.ArgsSHA256 != "" && !digestRe.MatchString(r.ArgsSHA256):
		return r, at, fmt.Errorf("args_sha256 %q is not 64 lowercase hex digits", r.ArgsSHA256)
	case r.Source != "" && r.Source != SourceHook && r.Source != SourceOTel:
		return r, at, fmt.Errorf("unknown source %q", r.Source)
	case r.Approval != "" && r.Approval != ApprovalRequired && r.Approval != ApprovalGranted:
		return r, at, fmt.Errorf("unknown approval state %q", r.Approval)
	case r.Scope != "" && r.Scope != ScopeDenied && r.Scope != ScopeWouldDeny && r.Scope != ScopeCannotTell:
		return r, at, fmt.Errorf("unknown scope state %q", r.Scope)
	case r.AuthZEN != "" && r.AuthZEN != AuthZENAllow && r.AuthZEN != AuthZENDeny && r.AuthZEN != AuthZENWouldDeny && r.AuthZEN != AuthZENError:
		return r, at, fmt.Errorf("unknown authzen state %q", r.AuthZEN)
	case r.Finding != "" && r.Finding != FindingSecretAccess:
		return r, at, fmt.Errorf("unknown finding %q", r.Finding)
	case len(r.Sensitive) > MaxSensitive:
		return r, at, fmt.Errorf("sensitive lists %d classes, at most %d", len(r.Sensitive), MaxSensitive)
	case r.Status != "" && r.Status != StatusOK && r.Status != StatusError && r.Status != StatusUnknown:
		return r, at, fmt.Errorf("unknown status %q", r.Status)
	}
	return r, at, nil
}

// Clean makes text from an agent safe for a log line that people and log
// shippers read: invalid UTF-8, control characters (a newline would forge a
// log line, an escape sequence would drive a terminal) and format characters
// (bidirectional overrides, zero-width characters) are dropped, and the result
// is cut at limit bytes on a character boundary. It reports whether it cut.
func Clean(s string, limit int) (string, bool) {
	var b strings.Builder
	cut := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError {
			continue // invalid UTF-8, which a JSON decoder has already turned into U+FFFD
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if b.Len()+size > limit {
			cut = true
			break
		}
		b.WriteRune(r)
	}
	return b.String(), cut
}
