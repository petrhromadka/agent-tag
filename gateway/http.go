package gateway

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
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
	limiter  *Limiter     // the buckets of the policy's quotas
	identity UpstreamIdentity
	// approvals is where approvals of gated requests are looked up and
	// refused requests are written; nil: no approvals directory.
	approvals *Approvals
	// halt is asked for every request whether an emergency halt order
	// covers it; nil: none is looked for.
	halt HaltFunc
	// signals is asked for every request of an agent whether a received
	// Shared Signals event revokes it; nil: none is looked for.
	signals SignalFunc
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
	b := base{verifier: v, require: mode == ModeRequire, mode: mode, maxBody: maxBody, log: log, host: hostname, sessions: sessions, now: now, limiter: NewLimiter()}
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
	if err := checkSessionHeaders(b.sessions); err != nil {
		return base{}, err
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
		// The field is named by the operator (--session-header) and newBase has
		// refused every name that carries a credential, so what is read here is an
		// identifier the client chose for its session, which the log is meant to
		// hold; CodeQL's go/clear-text-logging reports it because it cannot see
		// the name. encodeSessionID bounds it and escapes what a log line must
		// not carry.
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			rec.SessionID = encodeSessionID(v)
			break
		}
	}
	return rec
}

// encodeSessionID makes the value of a session field fit a log record: at
// most maxSessionID bytes, in printable ASCII. A byte outside 0x21 to 0x7e, and
// the percent sign itself, is written as %XX, so a control character or a line
// break cannot forge a second record in a line-oriented sink, a cut never splits
// a UTF-8 sequence, and the encoding can be undone. Session ids are UUIDs and
// the like, which it leaves as they are.
func encodeSessionID(v string) string {
	const upperHex = "0123456789ABCDEF"
	var sb strings.Builder
	for i := range len(v) {
		c := v[i]
		if c > 0x20 && c < 0x7f && c != '%' {
			if sb.Len()+1 > maxSessionID {
				break
			}
			sb.WriteByte(c)
			continue
		}
		if sb.Len()+3 > maxSessionID {
			break
		}
		sb.WriteByte('%')
		sb.WriteByte(upperHex[c>>4])
		sb.WriteByte(upperHex[c&15])
	}
	return sb.String()
}

// credentialFieldWords are parts of a request field name that say the field
// carries a credential. The log must never hold one (see LogRecord), so such a
// field cannot be named as a session field.
var credentialFieldWords = []string{
	"authorization", "authenticate", "cookie", "token", "secret", "password", "passwd",
	"credential", "api-key", "api_key", "apikey", "signature", "agent-tag", "content-digest",
}

// checkSessionHeaders refuses a session field whose name is not a plain field
// name or that carries a credential.
func checkSessionHeaders(names []string) error {
	for _, n := range names {
		l := strings.ToLower(strings.TrimSpace(n))
		if l == "" {
			return errors.New("gateway: a session field name is empty")
		}
		for _, c := range []byte(l) {
			if c <= 0x20 || c >= 0x7f || c == ':' {
				return fmt.Errorf("gateway: %q is not a request field name", n)
			}
		}
		for _, w := range credentialFieldWords {
			if strings.Contains(l, w) {
				return fmt.Errorf("gateway: %q cannot be a session field: its name says it carries a credential, and the log must not hold one", n)
			}
		}
	}
	return nil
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
