package ssf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

// SET is a parsed Security Event Token (RFC 8417). Parsing does not verify
// the signature: Receiver does.
type SET struct {
	// Compact is the token as it was received.
	Compact string
	Header  jose.Header
	Issuer  string
	// Audience is the aud claim, one string or several.
	Audience []string
	IssuedAt time.Time
	JTI      string
	// TxN is the txn claim that ties the SETs of one occurrence together.
	TxN string
	// Subject is the sub_id claim; HasSubject says whether it was there.
	Subject    Subject
	HasSubject bool
	// Events are the event payloads by event type URI.
	Events map[string]json.RawMessage
	// Claims are all the claims, as the token carries them.
	Claims jose.Claims

	token *jose.Token
}

// ParseSET reads a compact SET: the JWS structure, the claims RFC 8417 makes
// mandatory (iss, iat, jti and events) and the subject. A SET that is
// unsecured (alg none, as in the example of RFC 8417 section 2.3) parses; it
// never verifies.
func ParseSET(compact string) (*SET, error) {
	compact = strings.TrimSpace(compact)
	t, err := jose.Parse(compact)
	if err != nil {
		return nil, err
	}
	s := &SET{Compact: compact, Header: t.Header, Claims: t.Claims, token: t}
	var ok bool
	if s.Issuer, ok = t.Claims.String("iss"); !ok || s.Issuer == "" {
		return nil, fail("iss is missing")
	}
	if s.JTI, ok = t.Claims.String("jti"); !ok || s.JTI == "" {
		return nil, fail("jti is missing")
	}
	iat, present, ok := t.Claims.Time("iat")
	if !present || !ok {
		return nil, fail("iat is missing or not a number")
	}
	s.IssuedAt = iat
	if _, present := t.Claims["aud"]; present {
		if s.Audience, ok = t.Claims.Strings("aud"); !ok {
			return nil, fail("aud is neither a string nor an array of strings")
		}
	}
	if v, present := t.Claims["txn"]; present {
		if s.TxN, ok = v.(string); !ok {
			return nil, fail("txn is not a string")
		}
	}
	var body struct {
		Events map[string]json.RawMessage `json:"events"`
		SubID  json.RawMessage            `json:"sub_id"`
	}
	if err := json.Unmarshal(t.Payload, &body); err != nil {
		return nil, fail("the claims cannot be read: %v", err)
	}
	if len(body.Events) == 0 {
		return nil, fail("events is missing or empty")
	}
	for uri, payload := range body.Events {
		if len(bytes.TrimSpace(payload)) == 0 || bytes.TrimSpace(payload)[0] != '{' {
			return nil, fail("the payload of event %s is not an object", uri)
		}
	}
	s.Events = body.Events
	if len(body.SubID) > 0 && string(body.SubID) != "null" {
		if s.Subject, err = ParseSubject(body.SubID); err != nil {
			return nil, fail("%v", err)
		}
		s.HasSubject = true
	}
	return s, nil
}

// ErrMalformed marks a SET that cannot be read.
var ErrMalformed = errors.New("malformed SET")

func fail(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// EventTimestamp returns the event_timestamp of an event payload (the time
// the event happened), or the zero time when it has none.
func EventTimestamp(payload json.RawMessage) time.Time {
	var p struct {
		At json.Number `json:"event_timestamp"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if dec.Decode(&p) != nil || p.At == "" {
		return time.Time{}
	}
	f, err := p.At.Float64()
	if err != nil || f < 0 || f > 253402300799 {
		return time.Time{}
	}
	return time.Unix(int64(f), 0).UTC()
}

// ReasonAdmin returns the English reason_admin of an event payload.
func ReasonAdmin(payload json.RawMessage) string {
	var p struct {
		Reason map[string]string `json:"reason_admin"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	if r := p.Reason["en"]; r != "" {
		return r
	}
	for _, r := range p.Reason {
		return r
	}
	return ""
}

// Single returns the one event of a SET and its payload. SSF SETs carry one
// event; with several, the first in the order of the URIs is returned, and
// many is true.
func (s *SET) Single() (uri string, payload json.RawMessage, many bool) {
	for u := range s.Events {
		if uri == "" || u < uri {
			uri = u
		}
	}
	return uri, s.Events[uri], len(s.Events) > 1
}
