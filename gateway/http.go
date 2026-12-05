package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/httpsig"
)

// Modes of a Proxy or Authz handler.
const (
	// ModeObserve forwards (allows) every request and logs the verdict.
	ModeObserve = "observe"
	// ModeRequire refuses untagged requests and requests whose proof fails.
	ModeRequire = "require"
)

// DefaultMaxBody is the default cap of a request body.
const DefaultMaxBody = 64 << 20

// DefaultSessionHeaders are the request fields read for the session_id of a
// log record: Claude Code, Codex and a generic one.
var DefaultSessionHeaders = []string{"x-claude-code-session-id", "session-id", "session_id"}

const maxSessionID = 256

// base is what Proxy and Authz share.
type base struct {
	verifier *Verifier
	require  bool
	mode     string // the mode named in log records
	maxBody  int64
	log      Logger
	host     string
	sessions []string
	now      func() time.Time
	policy   *PolicyStore // nil: no policy
}

func newBase(v *Verifier, mode string, authz bool, maxBody int64, log Logger, hostname string, sessions []string, now func() time.Time) (base, error) {
	if v == nil {
		return base{}, errors.New("gateway: no verifier")
	}
	if mode == "" {
		mode = ModeObserve
	}
	if mode != ModeObserve && mode != ModeRequire {
		return base{}, errors.New("gateway: mode must be observe or require")
	}
	b := base{verifier: v, require: mode == ModeRequire, mode: mode, maxBody: maxBody, log: log, host: hostname, sessions: sessions, now: now}
	if authz {
		b.mode = "authz-" + mode
	}
	if b.maxBody <= 0 {
		b.maxBody = DefaultMaxBody
	}
	if b.log == nil {
		b.log = discard{}
	}
	if b.host == "" {
		b.host, _ = os.Hostname()
	}
	if len(b.sessions) == 0 {
		b.sessions = DefaultSessionHeaders
	}
	if b.now == nil {
		b.now = time.Now
	}
	return b, nil
}

// record starts the log record of a request.
func (b *base) record(r *http.Request, start time.Time) *LogRecord {
	rec := &LogRecord{Time: start, Gateway: b.host, Mode: b.mode, Method: r.Method, Remote: r.RemoteAddr}
	if r.URL != nil {
		rec.Path = r.URL.Path
	}
	for _, h := range b.sessions {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			if len(v) > maxSessionID {
				v = v[:maxSessionID]
			}
			rec.SessionID = v
			break
		}
	}
	return rec
}

// readBody reads the request body up to the cap. tooLarge is true when the
// body is longer.
func (b *base) readBody(w http.ResponseWriter, r *http.Request) (body []byte, tooLarge bool, err error) {
	if r.ContentLength > b.maxBody {
		return nil, true, nil
	}
	if r.Body == nil {
		return nil, false, nil
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, b.maxBody))
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return nil, true, nil
	}
	return body, false, err
}

// errorBody is the JSON body of every refusal and error. Anthropic and
// OpenAI shaped clients both print error.message.
type errorBody struct {
	Type  string      `json:"type"`
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

var codeReplacer = strings.NewReplacer("-", "_", ":", "_")

// writeError answers with a JSON error. For a 401 it asks for a proof with
// Accept-Signature.
func writeError(w http.ResponseWriter, status int, errType, reason, message string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	if status == http.StatusUnauthorized {
		h.Set("Accept-Signature", httpsig.AcceptSignature())
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Type: "error", Error: errorDetail{
		Type: errType, Code: "agent_tag_" + codeReplacer.Replace(reason), Message: "agent-tag gateway: " + message,
	}})
}

// writeRefusal answers a require-mode refusal of a verification result.
func writeRefusal(w http.ResponseWriter, res Result) {
	reason, msg := res.Reason, res.Verdict
	if reason == "" {
		reason = res.Verdict
	} else {
		msg += " (" + res.Reason + ")"
	}
	writeError(w, res.Status(), "permission_error", reason, msg+": "+res.Detail)
}

// stripProof removes the proof fields from a header. Hop-by-hop and
// Forwarded fields are removed by the reverse proxy itself.
func stripProof(h http.Header) {
	for k := range h {
		l := strings.ToLower(k)
		if strings.HasPrefix(l, "agent-tag-") || l == "x-agent-tag" || l == "signature" || l == "signature-input" || l == "content-digest" {
			delete(h, k)
		}
	}
}

// statusWriter records the status and the bytes written, and keeps the
// flush and hijack abilities of the underlying writer reachable.
type statusWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 && code >= 200 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(p)
	s.n += int64(n)
	return n, err
}

// Flush implements http.Flusher.
func (s *statusWriter) Flush() { _ = http.NewResponseController(s.ResponseWriter).Flush() }

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
