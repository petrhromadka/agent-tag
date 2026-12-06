package ssf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// RejectError codes: why a SET was refused. Each maps to the error code RFC 8935
// answers a push with.
const (
	RejectMalformed  = "malformed"
	RejectIssuer     = "issuer"
	RejectAudience   = "audience"
	RejectSignature  = "signature"
	RejectAlg        = "alg"
	RejectReplay     = "replay"
	RejectStale      = "stale"
	RejectFuture     = "future"
	RejectClaims     = "claims"
	RejectEventCount = "events"
)

// RejectError is the error of a SET that was refused.
type RejectError struct {
	// Code is one of the Reject constants.
	Code string
	// Detail says what is wrong, in words.
	Detail string
}

func (r *RejectError) Error() string { return r.Code + ": " + r.Detail }

// PushError is the err member RFC 8935 section 2.4 answers a refused push
// with.
func (r *RejectError) PushError() string {
	switch r.Code {
	case RejectIssuer:
		return "invalid_issuer"
	case RejectAudience:
		return "invalid_audience"
	case RejectSignature, RejectAlg:
		return "invalid_key"
	}
	return "invalid_request"
}

func reject(code, format string, args ...any) *RejectError {
	return &RejectError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Kinds of revocation a SET carries.
const (
	// RevokesCredential: the tag is revoked, whenever its agent started (a
	// credential-change that revokes, a credential-compromise, a WISE
	// credential-revoked).
	RevokesCredential = "credential"
	// RevokesSession: the sessions of the agent that started before the
	// event are revoked; a launch after it is not (a session-revoked, a WISE
	// workload-disabled).
	RevokesSession = "session"
)

// Receiver verifies and keeps SETs.
type Receiver struct {
	Home   Home
	Config *Config
	// Now is the clock; time.Now when nil.
	Now func() time.Time

	keys map[string]*jose.KeySet
}

// NewReceiver returns the receiver of a configuration, which must have a
// receiver section.
func NewReceiver(h Home, c *Config) (*Receiver, error) {
	if c == nil || c.Receiver == nil {
		return nil, errors.New("the Shared Signals configuration has no receiver section")
	}
	return &Receiver{Home: h, Config: c, keys: map[string]*jose.KeySet{}}, nil
}

func (r *Receiver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// trusted finds the transmitter of an issuer.
func (r *Receiver) trusted(iss string) (Trusted, bool) {
	for _, t := range r.Config.Receiver.Transmitters {
		if t.Issuer == iss {
			return t, true
		}
	}
	return Trusted{}, false
}

func (r *Receiver) keySet(t Trusted) (*jose.KeySet, error) {
	path := r.Config.Path(t.Keys)
	if ks, ok := r.keys[path]; ok {
		return ks, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ks, err := jose.ParseKeySet(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	r.keys[path] = ks
	return ks, nil
}

// Accepted is a SET that passed every check.
type Accepted struct {
	SET *SET
	// Transmitter is the name of the trusted transmitter that sent it.
	Transmitter string
	// Event is the short name of its event, Payload the event's payload.
	Event   string
	Payload json.RawMessage
	// Revokes is RevokesCredential, RevokesSession or "" for a SET that is
	// valid and says nothing agent-tag acts on.
	Revokes string
	// At is when the event happened (its event_timestamp, else the iat).
	At time.Time
	// Reason is the reason_admin of the event.
	Reason string
	// File is where the SET is kept, for a revoking one.
	File string
}

// Verify checks a SET without keeping it or looking at the jti: the
// transmitter, the signature, the audience, the claims SSF requires and the
// event. It is what State runs again over each kept SET.
func (r *Receiver) Verify(compact string) (*Accepted, error) {
	if len(compact) > MaxSETSize {
		return nil, reject(RejectMalformed, "the SET is larger than %d bytes", MaxSETSize)
	}
	set, err := ParseSET(compact)
	if err != nil {
		return nil, reject(RejectMalformed, "%v", err)
	}
	tr, ok := r.trusted(set.Issuer)
	if !ok {
		return nil, reject(RejectIssuer, "the issuer %s is not a trusted transmitter", set.Issuer)
	}
	ks, err := r.keySet(tr)
	if err != nil {
		return nil, reject(RejectSignature, "the keys of %s cannot be read: %v", set.Issuer, err)
	}
	algs := tr.Algs
	if len(algs) == 0 {
		algs = []string{AlgEdDSA, AlgRS256}
	}
	if _, err := set.token.Verify(ks, algs); err != nil {
		code := RejectSignature
		switch jose.Reason(err) {
		case "alg-none", "alg-hmac", "alg-not-allowed":
			code = RejectAlg
		}
		return nil, reject(code, "%v", err)
	}
	if !contains(set.Audience, tr.Audience) {
		return nil, reject(RejectAudience, "the SET is for %s, not %q", describe(set.Audience), tr.Audience)
	}
	if typ := strings.TrimPrefix(strings.ToLower(set.Header.Typ), "application/"); typ != TypSET {
		return nil, reject(RejectClaims, "the typ header is %q, not %s (SSF requires explicit typing)", set.Header.Typ, TypSET)
	}
	if _, ok := set.Claims["exp"]; ok {
		return nil, reject(RejectClaims, "an SSF SET has no exp claim")
	}
	if _, ok := set.Claims["sub"]; ok {
		return nil, reject(RejectClaims, "an SSF SET has no sub claim; the subject is sub_id")
	}
	if !set.HasSubject {
		return nil, reject(RejectClaims, "sub_id is missing")
	}
	if len(set.Events) != 1 {
		return nil, reject(RejectEventCount, "an SSF SET carries one event, this one carries %d", len(set.Events))
	}
	uri, payload, _ := set.Single()
	acc := &Accepted{SET: set, Transmitter: tr.Name, Event: ShortName(uri), Payload: payload, Reason: ReasonAdmin(payload)}
	if acc.Transmitter == "" {
		acc.Transmitter = tr.Issuer
	}
	if acc.At = EventTimestamp(payload); acc.At.IsZero() {
		acc.At = set.IssuedAt
	}
	acc.Revokes = r.revokes(uri, payload)
	return acc, nil
}

// revokes classifies an event: what, if anything, it revokes.
func (r *Receiver) revokes(uri string, payload json.RawMessage) string {
	switch uri {
	case EventSessionRevoked:
		return RevokesSession
	case EventCredentialChange:
		var p struct {
			Change string `json:"change_type"`
		}
		if json.Unmarshal(payload, &p) == nil && (p.Change == "revoke" || p.Change == "delete") {
			return RevokesCredential
		}
	case EventCredentialCompromise:
		return RevokesCredential
	case EventWISECredentialRevoke:
		if r.Config.Receiver.WISE {
			return RevokesCredential
		}
	case EventWISEWorkloadDisabled:
		if r.Config.Receiver.WISE {
			return RevokesSession
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

func describe(aud []string) string {
	if len(aud) == 0 {
		return "no audience"
	}
	return strings.Join(aud, ", ")
}

// Accept verifies a SET, refuses a jti that was seen before and an iat that
// is in the future or older than the receiver's max age, and keeps a SET that
// revokes. A valid SET that revokes nothing is remembered as seen, and not
// kept.
func (r *Receiver) Accept(compact string) (*Accepted, error) {
	acc, err := r.Verify(strings.TrimSpace(compact))
	if err != nil {
		return nil, err
	}
	now := r.now()
	if acc.SET.IssuedAt.After(now.Add(futureSkew)) {
		return nil, reject(RejectFuture, "iat %s is in the future", acc.SET.IssuedAt.Format(time.RFC3339))
	}
	if age := r.Config.Receiver.Age(); now.Sub(acc.SET.IssuedAt) > age {
		return nil, reject(RejectStale, "iat %s is older than %s", acc.SET.IssuedAt.Format(time.RFC3339), age)
	}
	marker := r.seenPath(acc.SET)
	fresh, err := mark(marker)
	if err != nil {
		return nil, fmt.Errorf("cannot record the jti: %w", err)
	}
	if !fresh {
		return nil, reject(RejectReplay, "jti %s from %s was seen before", acc.SET.JTI, acc.SET.Issuer)
	}
	if acc.Revokes == "" {
		return acc, nil
	}
	acc.File = filepath.Join(r.Home.ReceivedDir(), keyOf(acc.SET)+".jws")
	if err := safefile.Write(acc.File, []byte(acc.SET.Compact+"\n"), 0o644); err != nil {
		_ = os.Remove(marker)
		return nil, fmt.Errorf("cannot keep the SET: %w", err)
	}
	return acc, nil
}

// keyOf names a SET by its issuer and jti.
func keyOf(s *SET) string {
	sum := sha256.Sum256([]byte(s.Issuer + "\n" + s.JTI))
	return hex.EncodeToString(sum[:16])
}

func (r *Receiver) seenPath(s *SET) string { return filepath.Join(r.Home.SeenDir(), keyOf(s)) }

// mark creates a marker file, and reports whether it was new.
func mark(path string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

// PruneSeen forgets the jti markers older than twice the max age: a SET that
// old is refused as stale anyway.
func (r *Receiver) PruneSeen() {
	cut := r.now().Add(-2 * r.Config.Receiver.Age())
	entries, err := os.ReadDir(r.Home.SeenDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.ModTime().Before(cut) {
			_ = os.Remove(filepath.Join(r.Home.SeenDir(), e.Name()))
		}
	}
}
