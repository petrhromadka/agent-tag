package tag

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
)

const (
	// RevocationPrefix starts every serialized revocation list.
	RevocationPrefix = "agtrl1"

	revocationDomain = "agent-tag/v1/revocations\x00"
)

// Revocation is one revoked tag.
type Revocation struct {
	ID     string `json:"id"`
	At     int64  `json:"at"`
	Reason string `json:"reason,omitempty"`
}

// RevocationList is the signed content of a revocation list. One list exists
// per owner key; Seq increases by one on every re-issue.
type RevocationList struct {
	V       int          `json:"v"`
	KID     string       `json:"kid"`
	Seq     int64        `json:"seq"`
	Updated int64        `json:"updated"`
	Revoked []Revocation `json:"revoked"`
}

// IsRevoked implements RevocationChecker.
func (l *RevocationList) IsRevoked(id string) bool {
	for _, r := range l.Revoked {
		if r.ID == id {
			return true
		}
	}
	return false
}

// Revocations is a set of verified revocation lists.
type Revocations []*RevocationList

// IsRevoked implements RevocationChecker over all lists.
func (rs Revocations) IsRevoked(id string) bool {
	for _, l := range rs {
		if l.IsRevoked(id) {
			return true
		}
	}
	return false
}

// SignRevocationList serializes and signs a list. Entries are sorted by id.
func SignRevocationList(priv ed25519.PrivateKey, l RevocationList) (string, error) {
	if kid := KeyID(priv.Public().(ed25519.PublicKey)); kid != l.KID {
		return "", fmt.Errorf("%w: list kid does not match signing key", ErrRevocationBad)
	}
	l.V = Version
	if l.Revoked == nil {
		l.Revoked = []Revocation{}
	}
	sort.Slice(l.Revoked, func(i, j int) bool { return l.Revoked[i].ID < l.Revoked[j].ID })
	raw, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return seal(RevocationPrefix, revocationDomain, priv, raw), nil
}

// ParseRevocationList decodes a revocation list and verifies its signature
// against the trusted key matching the list's kid.
func ParseRevocationList(token string, trust TrustSet) (*RevocationList, error) {
	raw, sig, err := open(RevocationPrefix, token)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRevocationBad, err)
	}
	var l RevocationList
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("%w: not valid JSON", ErrRevocationBad)
	}
	if l.V != Version {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrRevocationBad, l.V)
	}
	pub, ok := trust[l.KID]
	if !ok {
		return nil, fmt.Errorf("%w: %s (kid %s)", ErrUntrustedKey, "revocation list", l.KID)
	}
	if !ed25519.Verify(pub, append([]byte(revocationDomain), raw...), sig) {
		return nil, fmt.Errorf("%w: %v", ErrRevocationBad, ErrBadSignature)
	}
	for _, r := range l.Revoked {
		if kid, ok := KeyIDFromTagID(r.ID); !ok || kid != l.KID {
			return nil, fmt.Errorf("%w: entry %q does not belong to kid %s", ErrRevocationBad, r.ID, l.KID)
		}
	}
	return &l, nil
}
