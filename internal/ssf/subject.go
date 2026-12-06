package ssf

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/identity"
)

// Subject identifier formats (RFC 9493, and "complex" of SSF 1.0).
const (
	FormatOpaque  = "opaque"
	FormatURI     = "uri"
	FormatISSSub  = "iss_sub"
	FormatComplex = "complex"
)

// Members of a complex subject that agent-tag sends and understands: the
// agent (its tag id) and the session (its launch id).
const (
	MemberApplication = "application"
	MemberSession     = "session"
)

// Subject is a subject identifier: who or what an event is about.
type Subject struct {
	Format string
	// ID is the id of an opaque subject.
	ID string
	// URI is the URI of a uri subject.
	URI string
	// Iss and Sub are the members of an iss_sub subject.
	Iss, Sub string
	// Members are the members of a complex subject, each a simple subject.
	Members map[string]*Subject
}

// TagURIPrefix starts the uri subject that names a tag where the agent has no
// workload identifier of its own (a WISE event needs a URI): urn:agent-tag:tag:
// and the tag id.
const TagURIPrefix = "urn:agent-tag:tag:"

// Opaque returns an opaque subject.
func Opaque(id string) Subject { return Subject{Format: FormatOpaque, ID: id} }

// URISubject returns a uri subject.
func URISubject(uri string) Subject { return Subject{Format: FormatURI, URI: uri} }

// ForAgent returns the subject of an agent: the opaque tag id, or, when
// nested is set and the launch is known, a complex subject of the tag as the
// application and the launch as the session.
func ForAgent(tagID, launchID string, nested bool) Subject {
	if !nested || launchID == "" {
		return Opaque(tagID)
	}
	app, sess := Opaque(tagID), Opaque(launchID)
	return Subject{Format: FormatComplex, Members: map[string]*Subject{MemberApplication: &app, MemberSession: &sess}}
}

// MarshalJSON renders the subject as RFC 9493 and SSF write it.
func (s Subject) MarshalJSON() ([]byte, error) {
	m := map[string]any{"format": s.Format}
	switch s.Format {
	case FormatOpaque:
		m["id"] = s.ID
	case FormatURI:
		m["uri"] = s.URI
	case FormatISSSub:
		m["iss"], m["sub"] = s.Iss, s.Sub
	case FormatComplex:
		for k, v := range s.Members {
			m[k] = v
		}
	default:
		return nil, fmt.Errorf("subject format %q is not one this package writes", s.Format)
	}
	return json.Marshal(m)
}

// maxSubjectDepth stops a subject that nests complex subjects.
const maxSubjectDepth = 2

// ParseSubject reads a subject identifier. Formats this package does not use
// (email, account, phone_number, did, aliases, ...) are kept as Format only:
// they match nothing, which is the safe reading of a subject that cannot be
// understood.
func ParseSubject(raw json.RawMessage) (Subject, error) { return parseSubject(raw, 0) }

func parseSubject(raw json.RawMessage, depth int) (Subject, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return Subject{}, errors.New("sub_id is not a JSON object")
	}
	var format string
	if err := json.Unmarshal(m["format"], &format); err != nil || format == "" {
		return Subject{}, errors.New("sub_id has no format")
	}
	s := Subject{Format: format}
	str := func(name string) (string, error) {
		var v string
		if err := json.Unmarshal(m[name], &v); err != nil || v == "" {
			return "", fmt.Errorf("sub_id of format %s needs a string %s", format, name)
		}
		return v, nil
	}
	var err error
	switch format {
	case FormatOpaque:
		s.ID, err = str("id")
	case FormatURI:
		s.URI, err = str("uri")
	case FormatISSSub:
		if s.Iss, err = str("iss"); err == nil {
			s.Sub, err = str("sub")
		}
	case FormatComplex:
		if depth >= maxSubjectDepth {
			return Subject{}, errors.New("sub_id nests complex subjects")
		}
		s.Members = map[string]*Subject{}
		for k, v := range m {
			if k == "format" {
				continue
			}
			sub, e := parseSubject(v, depth+1)
			if e != nil {
				return Subject{}, fmt.Errorf("sub_id member %s: %w", k, e)
			}
			s.Members[k] = &sub
		}
		if len(s.Members) == 0 {
			err = errors.New("a complex sub_id has no member")
		}
	}
	return s, err
}

// Target is an agent as the enforcer knows it: what a subject is matched
// against.
type Target struct {
	TagID    string
	LaunchID string
	// Links are the links of the agent's tag (spiffe_id, entra_agent_id).
	Links map[string]string
}

// Matches reports whether the subject names the agent: its tag id, its Entra
// agent id or its SPIFFE ID (as an opaque, uri or iss_sub subject), or its
// launch id. A complex subject names it when every member does, and when it
// has a member this package cannot read it names nothing: an event about "this
// tag, for that user" must not stop the agents of the tag for every user.
func (s Subject) Matches(t Target) bool {
	switch s.Format {
	case FormatOpaque:
		return s.ID != "" && (s.ID == t.TagID || s.ID == t.LaunchID || entraIs(t, s.ID))
	case FormatURI:
		return s.URI != "" && (spiffeIs(t, s.URI) || (t.TagID != "" && s.URI == TagURIPrefix+t.TagID))
	case FormatISSSub:
		return s.Sub != "" && (spiffeIs(t, s.Sub) || entraIs(t, s.Sub))
	case FormatComplex:
		if len(s.Members) == 0 {
			return false
		}
		for name, m := range s.Members {
			switch name {
			case MemberApplication:
				if !m.Matches(Target{TagID: t.TagID, Links: t.Links}) {
					return false
				}
			case MemberSession:
				if t.LaunchID == "" || m.Format != FormatOpaque || m.ID != t.LaunchID {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}

func spiffeIs(t Target, id string) bool {
	return strings.HasPrefix(id, "spiffe://") && t.Links[identity.LinkSPIFFE] == id
}

func entraIs(t Target, id string) bool {
	v := t.Links[identity.LinkEntraAgent]
	return v != "" && strings.EqualFold(v, id)
}

// String is the subject on one line, for output.
func (s Subject) String() string {
	switch s.Format {
	case FormatOpaque:
		return s.ID
	case FormatURI:
		return s.URI
	case FormatISSSub:
		return s.Iss + " " + s.Sub
	case FormatComplex:
		names := make([]string, 0, len(s.Members))
		for k := range s.Members {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, len(names))
		for i, k := range names {
			parts[i] = k + "=" + s.Members[k].String()
		}
		return strings.Join(parts, " ")
	}
	return "(" + s.Format + ")"
}
