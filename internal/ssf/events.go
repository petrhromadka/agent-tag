package ssf

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/identity"
)

// Kinds of occurrence: what happened to an agent's tag or session that a
// receiver may want to know.
const (
	// KindRevoke is 'agent-tag revoke' of a tag.
	KindRevoke = "revoke"
	// KindStatusFlip is the flip of a tag's entry in its status list (RFC
	// 10100) to "not valid", when something other than revoke makes it.
	KindStatusFlip = "status-flip"
	// KindExpiry is a running agent whose tag has expired.
	KindExpiry = "expiry"
	// KindStop is a stop (or a report) of 'watch --enforce' for any other
	// reason: a revoked tag, a binding that no longer matches, a halt.
	KindStop = "stop"
	// KindVerdict is a running agent whose verdict went from verified to
	// claim-invalid.
	KindVerdict = "verdict-change"
)

// Occurrence is what a SET tells about.
type Occurrence struct {
	Kind string
	// TagID is the tag, LaunchID the launch when the occurrence is about a
	// running agent.
	TagID, LaunchID string
	// Links are the links of the tag, from which a WISE event takes its
	// workload identifier (the SPIFFE ID).
	Links map[string]string
	// Reason says why, in the owner's words (the --reason of revoke) or the
	// enforcement reason code; Detail adds to it.
	Reason, Detail string
	// At is when it happened.
	At time.Time
	// ID ties together the SETs of this occurrence (the txn claim); Emit
	// makes one when it is empty.
	ID string
}

// IsCompromise reports whether a revocation reason says that the credential
// was compromised, which RISC has an event for.
func IsCompromise(reason string) bool {
	r := strings.ToLower(reason)
	for _, w := range []string{"compromis", "leak", "stolen", "exposed"} {
		if strings.Contains(r, w) {
			return true
		}
	}
	return false
}

// event picks the event of an occurrence for a profile: its URI, its short
// name and its payload (without the event_timestamp and reason, which Build
// adds).
func (o Occurrence) event(profile, credentialType string) (uri string, payload map[string]any, err error) {
	if credentialType == "" {
		credentialType = CredentialType
	}
	compromise := IsCompromise(o.Reason)
	payload = map[string]any{}
	if profile == ProfileWISE {
		switch o.Kind {
		case KindRevoke, KindStatusFlip:
			payload["credential_type"] = credentialType
			payload["credential_id"] = o.TagID
			if compromise {
				payload["reason"] = "compromise"
			}
			return EventWISECredentialRevoke, payload, nil
		case KindExpiry:
			payload["reason"] = "administrative"
		case KindStop, KindVerdict:
			payload["reason"] = "policy_violation"
			if compromise {
				payload["reason"] = "compromise"
			}
		default:
			return "", nil, fmt.Errorf("occurrence kind %q has no WISE event", o.Kind)
		}
		return EventWISEWorkloadDisabled, payload, nil
	}
	switch o.Kind {
	case KindRevoke, KindStatusFlip:
		payload["credential_type"] = credentialType
		if compromise {
			return EventCredentialCompromise, payload, nil
		}
		payload["change_type"] = "revoke"
		payload["initiating_entity"] = InitiatedAdmin
		return EventCredentialChange, payload, nil
	case KindStop:
		payload["initiating_entity"] = InitiatedPolicy
	case KindExpiry, KindVerdict:
		payload["initiating_entity"] = InitiatedSystem
	default:
		return "", nil, fmt.Errorf("occurrence kind %q has no event", o.Kind)
	}
	return EventSessionRevoked, payload, nil
}

// text is the reason_admin of the event.
func (o Occurrence) text() string {
	why := o.Reason
	switch {
	case why == "" && o.Kind == KindRevoke, why == "" && o.Kind == KindStatusFlip:
		why = "the tag was revoked"
	case why == "" && o.Kind == KindExpiry:
		why = "the tag expired while the agent ran"
	case why == "" && o.Kind == KindVerdict:
		why = "the verdict went from verified to claim-invalid"
	case why == "":
		why = "the agent's tag no longer holds"
	case o.Kind == KindStop || o.Kind == KindVerdict || o.Kind == KindExpiry:
		why = "agent-tag: " + why
		if o.Detail != "" {
			why += " (" + o.Detail + ")"
		}
	}
	if len(why) > 240 {
		why = why[:240]
	}
	return why
}

// Built is a SET made for one receiver.
type Built struct {
	// Stream is the receiver it is for.
	Stream Stream
	// JTI is the id of the token, Event the short name of its event.
	JTI, Event string
	// Subject is the subject it names.
	Subject Subject
	// Compact is the signed token.
	Compact string
}

// ErrSkipped says a stream does not take an occurrence: its events list
// leaves the event out.
var ErrSkipped = errors.New("the receiver does not take this event")

// Build makes the SET of an occurrence for one receiver and signs it.
func (t *Transmitter) Build(sig *Signer, st Stream, o Occurrence, now time.Time) (*Built, error) {
	uri, payload, err := o.event(st.Profile, t.CredentialType)
	if err != nil {
		return nil, err
	}
	name := ShortName(uri)
	if len(st.Events) > 0 {
		keep := false
		for _, e := range st.Events {
			keep = keep || e == name
		}
		if !keep {
			return nil, ErrSkipped
		}
	}
	if o.TagID == "" {
		return nil, errors.New("an occurrence needs a tag id")
	}
	at := o.At
	if at.IsZero() {
		at = now
	}
	payload["event_timestamp"] = at.Unix()
	payload["reason_admin"] = map[string]string{"en": o.text()}
	var sub Subject
	if st.Profile == ProfileWISE {
		sub = URISubject(TagURIPrefix + o.TagID)
		if id := o.Links[identity.LinkSPIFFE]; id != "" {
			sub = URISubject(id)
		}
	} else {
		sub = ForAgent(o.TagID, o.LaunchID, t.SubjectFormat == FormatComplex)
	}
	jti, err := randomID(16)
	if err != nil {
		return nil, err
	}
	claims := map[string]any{
		"iss": t.Issuer, "aud": st.Audience, "iat": now.Unix(), "jti": jti,
		"sub_id": sub, "events": map[string]any{uri: payload},
	}
	if o.ID != "" {
		claims["txn"] = o.ID
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	compact, err := sig.Sign(raw)
	if err != nil {
		return nil, err
	}
	return &Built{Stream: st, JTI: jti, Event: name, Subject: sub, Compact: compact}, nil
}

// NewOccurrenceID returns a random id for the txn claim.
func NewOccurrenceID() string {
	id, err := randomID(8)
	if err != nil {
		return ""
	}
	return id
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
