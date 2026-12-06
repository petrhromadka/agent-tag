package bom

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Types of the in-toto Statement that carries the BOM.
const (
	StatementType = "https://in-toto.io/Statement/v1"
	// PredicateType is the in-toto predicate type of a CycloneDX BOM
	// (in-toto/attestation, spec/predicates/cyclonedx.md): the predicate is
	// the BOM, the subject whatever software the BOM describes.
	PredicateType = "https://cyclonedx.org/bom"
)

// SubjectPrefix starts the name of the subject that stands for the tag.
const SubjectPrefix = "agent-tag:"

// Subject is a subject of an in-toto Statement: a name and the digests of
// what it names (hex).
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// TagSubject is the subject that stands for the tag: named by the tag's id,
// with the SHA-256 of its configuration object (the digest the passport's
// agent_build.config carries for the tag's own policy), so that a statement
// cannot be moved to another tag.
func TagSubject(t *tag.Tag) (Subject, error) {
	d, err := passport.ConfigDigest(t)
	if err != nil {
		return Subject{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(d.Val)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Name: SubjectPrefix + t.ID, Digest: map[string]string{"sha256": hex.EncodeToString(raw)}}, nil
}

// NewStatement wraps a document. Its subjects are the tag and, when the
// harness executable's hash is known, the executable: the file that an
// artifact verifier looks for by digest.
func NewStatement(d *Document, t *tag.Tag) (*Statement, error) {
	ts, err := TagSubject(t)
	if err != nil {
		return nil, err
	}
	subjects := []Subject{ts}
	if h := d.Harness().SHA256(); h != "" {
		subjects = append(subjects, Subject{Name: d.Harness().Name, Digest: map[string]string{"sha256": h}})
	}
	body, err := d.Marshal()
	if err != nil {
		return nil, err
	}
	return &Statement{Type: StatementType, Subject: subjects, PredicateType: PredicateType, Predicate: body}, nil
}

// Marshal writes the statement as indented JSON.
func (s *Statement) Marshal() ([]byte, error) { return marshalIndent(s) }

// ParseStatement reads the payload of an envelope and checks that it is an
// in-toto Statement v1 for a CycloneDX BOM with at least one subject, each
// with a SHA-256 digest.
func ParseStatement(body []byte) (*Statement, error) {
	var s Statement
	if err := json.Unmarshal(body, &s); err != nil {
		return nil, fmt.Errorf("the payload is not an in-toto Statement: %w", err)
	}
	switch {
	case s.Type != StatementType:
		return nil, fmt.Errorf("the statement's _type is %q, not %s", s.Type, StatementType)
	case s.PredicateType != PredicateType:
		return nil, fmt.Errorf("the statement's predicateType is %q, not %s", s.PredicateType, PredicateType)
	case len(s.Subject) == 0:
		return nil, errors.New("the statement has no subject")
	case len(s.Predicate) == 0:
		return nil, errors.New("the statement has no predicate")
	}
	for _, sub := range s.Subject {
		h := sub.Digest["sha256"]
		if sub.Name == "" || len(h) != 64 || strings.ToLower(h) != h {
			return nil, fmt.Errorf("subject %q needs a name and a sha256 digest of 64 lowercase hex characters", sub.Name)
		}
		if _, err := hex.DecodeString(h); err != nil {
			return nil, fmt.Errorf("subject %q: the sha256 digest is not hex", sub.Name)
		}
	}
	return &s, nil
}

// Document reads the BOM the statement carries.
func (s *Statement) Document() (*Document, error) {
	return ParseDocument(s.Predicate)
}

// Digest is the BOM digest: the SHA-256 over the RFC 8785 canonical form of
// the BOM itself, so that it does not depend on white space or member order,
// nor on the statement or envelope the BOM travels in. The passport's
// agent_build carries it.
func Digest(predicate []byte) (passport.Digest, error) {
	c, err := passport.Canonicalize(predicate)
	if err != nil {
		return passport.Digest{}, fmt.Errorf("the BOM cannot be canonicalized: %w", err)
	}
	return passport.SHA256Digest(c), nil
}

// DigestHex returns the BOM digest as hex, the form a subject uses.
func DigestHex(d passport.Digest) string {
	raw, err := base64.RawURLEncoding.DecodeString(d.Val)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}
