package gateway

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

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
}

// setResult copies the verdict and claims of a verification.
func (l *LogRecord) setResult(r Result) {
	l.Verdict, l.Reason, l.Detail = r.Verdict, r.Reason, r.Detail
	if r.OK() {
		m := r.Mine
		l.Mine = &m
	}
	l.TagID, l.KID, l.Owner, l.Agent, l.Kind, l.Purpose = r.TagID, r.KID, r.Owner, r.Agent, r.Kind, r.Purpose
	l.LaunchID, l.Launch, l.Host, l.Device, l.Delegation, l.LaunchKey = r.LaunchID, r.Launch, r.Host, r.Device, r.Delegation, r.LaunchKey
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

	mu sync.Mutex
	w  io.Writer
}

// NewLogWriter returns a LogWriter over w.
func NewLogWriter(w io.Writer) *LogWriter { return &LogWriter{w: w} }

// Log writes the record as one line.
func (l *LogWriter) Log(rec LogRecord) {
	rec.V = LogVersion
	rec.Time = rec.Time.UTC()
	b, err := json.Marshal(rec)
	if err == nil {
		b = append(b, '\n')
		l.mu.Lock()
		_, err = l.w.Write(b)
		l.mu.Unlock()
	}
	if err != nil && l.OnError != nil {
		l.OnError(err)
	}
}

// discard is the Logger used when none is configured.
type discard struct{}

func (discard) Log(LogRecord) {}
