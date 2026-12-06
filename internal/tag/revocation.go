package tag

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// RevocationPrefix starts every version 1 revocation list.
	RevocationPrefix = "agtrl1"

	revocationDomain = "agent-tag/v1/revocations\x00"
)

// Revocation is one revoked tag, one revoked device delegation or one revoked
// delegation receipt.
type Revocation struct {
	ID     string `json:"id"`
	At     int64  `json:"at"`
	Reason string `json:"reason,omitempty"`
}

// RevocationList is the signed content of a revocation list. One list exists
// per owner key; Seq increases by one on every re-issue. IssuedAt (version 2)
// is when the list was signed, which can be later than the last change
// (Updated) when an owner re-signs an unchanged list to show it is current.
// Delegations (version 2 only) are revoked device delegations (spec section
// 14); verifiers that do not know the member ignore it, and they do not
// accept launch proofs either. Receipts (version 2 only) are revoked
// delegation receipts (spec section 17); a verifier that does not know the
// member ignores it, and it does not accept receipts either.
type RevocationList struct {
	V           int          `json:"v"`
	KID         string       `json:"kid"`
	Seq         int64        `json:"seq"`
	IssuedAt    int64        `json:"iat,omitempty"`
	Updated     int64        `json:"updated"`
	Revoked     []Revocation `json:"revoked"`
	Delegations []Revocation `json:"delegations,omitempty"`
	Receipts    []Revocation `json:"receipts,omitempty"`
}

// SignedAt returns when the list was signed: IssuedAt for version 2, the
// time of the last change for version 1 lists, which carry nothing else.
func (l *RevocationList) SignedAt() time.Time {
	if l.IssuedAt > 0 {
		return time.Unix(l.IssuedAt, 0).UTC()
	}
	return time.Unix(l.Updated, 0).UTC()
}

// IsRevoked implements RevocationChecker, for tag ids, delegation ids and
// receipt ids.
func (l *RevocationList) IsRevoked(id string) bool {
	entries := l.Revoked
	switch {
	case DelegationIDPattern.MatchString(id):
		entries = l.Delegations
	case ReceiptIDPattern.MatchString(id):
		entries = l.Receipts
	}
	for _, r := range entries {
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

// SignRevocationList serializes and signs a list in the current format
// (version 2, a compact JWS). It sets V and KID (the key's fingerprint) and
// keeps Seq, IssuedAt, Updated and the entries; entries are sorted by id.
// Revoked entries may be version 1 or version 2 tag ids of the same key,
// Delegations entries delegation ids of the key, Receipts entries receipt ids
// of the key.
func SignRevocationList(priv ed25519.PrivateKey, l RevocationList) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	if l.KID != "" && ShortKeyID(l.KID) != KeyID(pub) {
		return "", fmt.Errorf("%w: list kid does not match signing key", ErrRevocationBad)
	}
	l.V, l.KID = Version, Fingerprint(pub)
	if l.IssuedAt <= 0 {
		return "", fmt.Errorf("%w: iat is required", ErrRevocationBad)
	}
	raw, err := marshalList(l, pub)
	if err != nil {
		return "", err
	}
	return sealJWS(RevocationType, priv, raw)
}

// signRevocationListV1 produces a legacy version 1 list (tests only).
func signRevocationListV1(priv ed25519.PrivateKey, l RevocationList) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	l.V, l.KID, l.IssuedAt, l.Delegations, l.Receipts = Version1, KeyID(pub), 0, nil, nil
	raw, err := marshalList(l, pub)
	if err != nil {
		return "", err
	}
	return seal(RevocationPrefix, revocationDomain, priv, raw), nil
}

func marshalList(l RevocationList, pub ed25519.PublicKey) ([]byte, error) {
	if l.Revoked == nil {
		l.Revoked = []Revocation{}
	}
	sort.Slice(l.Revoked, func(i, j int) bool { return l.Revoked[i].ID < l.Revoked[j].ID })
	sort.Slice(l.Delegations, func(i, j int) bool { return l.Delegations[i].ID < l.Delegations[j].ID })
	sort.Slice(l.Receipts, func(i, j int) bool { return l.Receipts[i].ID < l.Receipts[j].ID })
	if err := checkEntries(&l, pub); err != nil {
		return nil, err
	}
	return json.Marshal(l)
}

// checkEntries verifies that every revoked id belongs to the list's key.
func checkEntries(l *RevocationList, pub ed25519.PublicKey) error {
	short, full := KeyID(pub), Fingerprint(pub)
	for _, r := range l.Revoked {
		kid, ok := KeyIDFromTagID(r.ID)
		if !ok || (kid != short && kid != full) {
			return fmt.Errorf("%w: entry %q does not belong to key %s", ErrRevocationBad, r.ID, short)
		}
	}
	for _, r := range l.Delegations {
		if !DelegationIDPattern.MatchString(r.ID) || r.ID[4:36] != full {
			return fmt.Errorf("%w: delegation entry %q does not belong to key %s", ErrRevocationBad, r.ID, short)
		}
	}
	for _, r := range l.Receipts {
		if !ReceiptIDPattern.MatchString(r.ID) || r.ID[4:36] != full {
			return fmt.Errorf("%w: receipt entry %q does not belong to key %s", ErrRevocationBad, r.ID, short)
		}
	}
	return nil
}

// ParseRevocationList decodes a revocation list of either format and
// verifies its signature against the trusted key matching the list's kid.
// A list from an untrusted key fails with an error wrapping ErrUntrustedKey.
func ParseRevocationList(token string, trust TrustSet) (*RevocationList, error) {
	token = strings.TrimSpace(token)
	var (
		raw, signed, sig []byte
		v                int
		hdrKID           string
	)
	if strings.HasPrefix(token, RevocationPrefix+".") {
		r, s, err := open(RevocationPrefix, token)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRevocationBad, err)
		}
		raw, sig, signed, v = r, s, append([]byte(revocationDomain), r...), Version1
	} else {
		j, err := openJWS(RevocationType, token, ErrRevocationBad)
		if err != nil {
			return nil, err
		}
		raw, sig, signed, v, hdrKID = j.raw, j.sig, j.signed, Version, j.kid
	}
	var l RevocationList
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("%w: not valid JSON", ErrRevocationBad)
	}
	if l.V != v {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrRevocationBad, l.V)
	}
	if v == Version1 {
		l.Delegations, l.Receipts = nil, nil // a format 1 list predates delegations and receipts
	}
	if v == Version && l.KID != hdrKID {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrRevocationBad)
	}
	if v == Version && l.IssuedAt <= 0 {
		return nil, fmt.Errorf("%w: iat is required", ErrRevocationBad)
	}
	pub, ok := trust.Lookup(l.KID)
	if !ok {
		return nil, fmt.Errorf("%w: %s (kid %s)", ErrUntrustedKey, "revocation list", l.KID)
	}
	if !ed25519.Verify(pub, signed, sig) {
		return nil, fmt.Errorf("%w: %w", ErrRevocationBad, ErrBadSignature)
	}
	if err := checkEntries(&l, pub); err != nil {
		return nil, err
	}
	return &l, nil
}

// IsUntrusted reports whether err says a list's key is not trusted.
func IsUntrusted(err error) bool { return errors.Is(err, ErrUntrustedKey) }
