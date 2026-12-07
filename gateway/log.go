package gateway

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// ChainName is the name of the gateway log in its checkpoints.
const ChainName = "gateway"

// LogVersion is the value of the "v" member of a log record.
const LogVersion = 1

// Decisions of a LogRecord.
const (
	DecisionForwarded = "forwarded" // sent upstream
	DecisionRejected  = "rejected"  // refused by require mode
	DecisionAllowed   = "allowed"   // authz: 200
	DecisionDenied    = "denied"    // authz: refused
	DecisionError     = "error"     // no route, body too large, upstream failure
)

// LogRecord is one line of the gateway's JSONL log: what the gateway decided
// about one request and the claims of its proof. It never holds a body, an
// Authorization or API key field, or the tag token.
type LogRecord struct {
	V        int       `json:"v"`
	Time     time.Time `json:"time"`
	Gateway  string    `json:"gateway,omitempty"`
	Mode     string    `json:"mode,omitempty"`
	Decision string    `json:"decision"`
	Status   int       `json:"status"`

	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Mine    *bool  `json:"mine,omitempty"`

	// Policy is "allow" or "deny" when a policy was evaluated (valid proof,
	// policy configured). PolicyRule is the rule that decided and
	// PolicyReason the reason of a denial. In observe mode a "deny" is
	// logged but the request is forwarded.
	Policy       string `json:"policy,omitempty"`
	PolicyRule   string `json:"policy_rule,omitempty"`
	PolicyReason string `json:"policy_reason,omitempty"`

	// Quota is "ok" or "exceeded" when a quota of the policy applied to the
	// request (valid proof, a quota rule that matches). In observe mode an
	// "exceeded" is logged but the request is forwarded. QuotaRule is the
	// rule that is used up and QuotaLimit says which of its limits ("requests"
	// or "tokens"). QuotaUse has an entry for every rule that applied: the
	// requests left in its bucket and the tokens used today (after the
	// response, when it was read). RetryAfter is the number of seconds a
	// refused client is told to wait.
	Quota      string     `json:"quota,omitempty"`
	QuotaRule  string     `json:"quota_rule,omitempty"`
	QuotaLimit string     `json:"quota_limit,omitempty"`
	QuotaUse   []QuotaUse `json:"quota_use,omitempty"`
	RetryAfter int64      `json:"retry_after,omitempty"`

	// TokensIn and TokensOut are the tokens the upstream reported in the
	// usage object of the response, and Usage says how: "read" or "unknown"
	// (a response without a usage object that could be read, such as a
	// stream that ended before its last event). They are set only for
	// requests a token quota applies to.
	TokensIn  int64  `json:"tokens_in,omitempty"`
	TokensOut int64  `json:"tokens_out,omitempty"`
	Usage     string `json:"usage,omitempty"`

	// Halt is the id of the emergency halt order that refused the request
	// (reason "halted").
	Halt string `json:"halt,omitempty"`

	// Signal is the jti of the Shared Signals event that refused the request
	// (reason "ssf-revoked").
	Signal string `json:"signal,omitempty"`

	// Approval is "required" or "granted" when a require_approval rule of the
	// policy matched the request (valid proof). ApprovalRule is the rule,
	// ApprovalRequest the request id ('agent-tag approve' takes it) and, for
	// a granted request, ApprovalID and ApprovedBy name the approval and the
	// short key id of the approver. In observe mode "required" is logged and
	// the request is forwarded.
	Approval        string `json:"approval,omitempty"`
	ApprovalRule    string `json:"approval_rule,omitempty"`
	ApprovalRequest string `json:"approval_request,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	ApprovedBy      string `json:"approved_by,omitempty"`

	// DenyReason is the Agent-Tag-Deny-Reason of a request the gateway
	// refused (or could not serve), and DenyRule the policy or quota rule
	// that decided, when one did.
	DenyReason string `json:"deny_reason,omitempty"`
	DenyRule   string `json:"deny_rule,omitempty"`

	// Receipt, Chain, ChainDepth and SubAgent are set for a launch that runs
	// under delegation receipts: the id of the last receipt, the chain hash
	// of the launch certificate, the number of receipts and the sub-agent's
	// name. ReceiptRoute is "allow" or "deny" for a receipt that restricts
	// routes (in observe mode a "deny" is not enforced).
	Receipt      string `json:"receipt,omitempty"`
	Chain        string `json:"chain,omitempty"`
	ChainDepth   int    `json:"chain_depth,omitempty"`
	SubAgent     string `json:"sub_agent,omitempty"`
	ReceiptRoute string `json:"receipt_route,omitempty"`

	// ScopeRoute is "allow" or "deny" when the tool scope of the tag (or of
	// the receipt) restricts hosts or MCP servers and the route of the request
	// was judged against it; ScopeMatcher says which matcher refused it
	// ("hosts.allow", "mcp_servers.deny") and ScopeBy whose scope it is. In
	// observe mode a "deny" is logged and not enforced.
	ScopeRoute   string `json:"scope_route,omitempty"`
	ScopeMatcher string `json:"scope_matcher,omitempty"`
	ScopeBy      string `json:"scope_by,omitempty"`

	// AuthZEN is "allow", "deny" or "error" when the policy names an AuthZEN
	// policy decision point and the gateway asked it (valid proof):
	// AuthZENReason is the PDP's context.reason, or the text of the failure,
	// and AuthZENCached says the answer came from the decision cache. A "deny",
	// and an "error" with on_error deny, refuse the request in require mode; in
	// observe mode they are logged and the request is forwarded.
	AuthZEN       string `json:"authzen,omitempty"`
	AuthZENReason string `json:"authzen_reason,omitempty"`
	AuthZENCached bool   `json:"authzen_cached,omitempty"`

	// IdentityToken is "verified" when the gateway requires an identity token
	// (--require-identity-token) and the request verified against its keys
	// and the tag's link; IdentityID is the identity it proved and
	// IdentityProfile the kind of token. The token itself is never logged.
	IdentityToken   string `json:"identity_token,omitempty"`
	IdentityID      string `json:"identity_id,omitempty"`
	IdentityProfile string `json:"identity_profile,omitempty"`

	// UpstreamIdentity says how the verified identity was passed on:
	// "header", "body" or "header+body". Empty when it was not.
	UpstreamIdentity string `json:"upstream_identity,omitempty"`

	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Route    string `json:"route,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	Remote   string `json:"remote,omitempty"`

	TagID      string `json:"tag_id,omitempty"`
	KID        string `json:"kid,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Agent      string `json:"agent,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	LaunchID   string `json:"launch_id,omitempty"`
	Launch     string `json:"launch,omitempty"`
	Host       string `json:"host,omitempty"`
	Device     string `json:"device,omitempty"`
	Delegation string `json:"delegation,omitempty"`
	LaunchKey  string `json:"launch_key,omitempty"`
	SessionID  string `json:"session_id,omitempty"`

	RequestBytes  int64 `json:"request_bytes"`
	ResponseBytes int64 `json:"response_bytes"`
	DurationMS    int64 `json:"duration_ms"`

	// Seq and Prev chain the record to the one before it (internal/chain):
	// its number in the log, and the SHA-256 of the previous line. A gateway
	// started with a chain sets them; records of older gateways have neither.
	Seq  uint64 `json:"seq,omitempty"`
	Prev string `json:"prev,omitempty"`
}

// setResult copies the verdict and claims of a verification.
func (l *LogRecord) setResult(r Result) {
	l.Verdict, l.Reason, l.Detail = r.Verdict, r.Reason, encodeLogDetail(r.Detail)
	if r.OK() {
		m := r.Mine
		l.Mine = &m
	}
	l.TagID, l.KID, l.Owner, l.Agent, l.Kind, l.Purpose = r.TagID, r.KID, r.Owner, r.Agent, r.Kind, r.Purpose
	l.LaunchID, l.Launch, l.Host, l.Device, l.Delegation, l.LaunchKey = r.LaunchID, r.Launch, r.Host, r.Device, r.Delegation, r.LaunchKey
	l.Receipt, l.Chain, l.ChainDepth, l.SubAgent = r.Receipt, r.Chain, r.ChainDepth, r.SubAgent
	l.IdentityToken, l.IdentityID, l.IdentityProfile = r.IdentityLink, r.IdentityID, r.IdentityProfile
}

// maxLogDetail is the most bytes of a verification's detail that a log record
// holds.
const maxLogDetail = 1024

// encodeLogDetail makes the detail of a verification fit a log record. The
// detail is prose that can quote what the client sent (the character a
// malformed signature field stopped at, a name from a claim), so the log holds
// a bounded copy: at most maxLogDetail bytes, cut at a character boundary, and
// a control character or a byte that is not UTF-8 is written as %XX, so a line
// break cannot forge a second record in a line-oriented sink. The client's own
// refusal message keeps the full detail. CodeQL go/clear-text-logging reports
// the detail because it traces it to a request header (docs/limits.md).
func encodeLogDetail(v string) string {
	const upperHex = "0123456789ABCDEF"
	var sb strings.Builder
	for i := 0; i < len(v); {
		r, n := utf8.DecodeRuneInString(v[i:])
		if r == utf8.RuneError && n == 1 || r < 0x20 || r == 0x7f {
			if sb.Len()+3 > maxLogDetail {
				break
			}
			sb.WriteByte('%')
			sb.WriteByte(upperHex[v[i]>>4])
			sb.WriteByte(upperHex[v[i]&15])
			i++
			continue
		}
		if sb.Len()+n > maxLogDetail {
			break
		}
		sb.WriteString(v[i : i+n])
		i += n
	}
	return sb.String()
}

// Logger receives one record per request. Implementations must be safe for
// concurrent use.
type Logger interface {
	Log(LogRecord)
}

// LogWriter writes records as JSON lines to a writer. It is safe for
// concurrent use: each record is one Write call under a lock, so lines never
// interleave.
type LogWriter struct {
	// OnError, when set, is called with a failed write or encoding.
	OnError func(error)
	// Chain, when set, makes the log tamper-evident: each record gets the
	// seq and prev members, and signed checkpoints follow every N records
	// (docs/audit.md). The stream must be the only writer of the log.
	Chain *chain.Stream

	mu sync.Mutex
	w  io.Writer
}

// NewLogWriter returns a LogWriter over w.
func NewLogWriter(w io.Writer) *LogWriter { return &LogWriter{w: w} }

// Log writes the record as one line.
func (l *LogWriter) Log(rec LogRecord) {
	rec.V = LogVersion
	rec.Time = rec.Time.UTC()
	l.mu.Lock()
	err := l.write(rec)
	l.mu.Unlock()
	if err != nil && l.OnError != nil {
		l.OnError(err)
	}
}

// write encodes and writes one record, and the checkpoint that is due after
// it. The caller holds mu, which also orders the chain.
func (l *LogWriter) write(rec LogRecord) error {
	if l.Chain == nil {
		b, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		_, err = l.w.Write(append(b, '\n'))
		return err
	}
	line, cp, err := l.Chain.Record(func(k chain.Link) ([]byte, error) {
		rec.Seq, rec.Prev = k.Seq, k.Prev
		return json.Marshal(rec)
	})
	if err != nil {
		return err
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return err
	}
	if cp == nil {
		return nil
	}
	if _, err := l.w.Write(append(cp, '\n')); err != nil {
		return err
	}
	return l.Chain.Checkpointed(cp)
}

// discard is the Logger used when none is configured.
type discard struct{}

func (discard) Log(LogRecord) {}
