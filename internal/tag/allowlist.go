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

// AllowListType is the "typ" of a signed allow-list (spec section 16): the
// MCP servers, skills, hooks and rules files an owner has approved. The type
// is part of the signed header, so an allow-list never verifies as a tag, a
// revocation list or an index.
const AllowListType = "agent-tag-al+jwt"

// AllowListVersion is the payload version of allow-lists.
const AllowListVersion = 1

// ErrAllowListBad reports a malformed or unverifiable allow-list.
var ErrAllowListBad = errors.New("allow-list invalid")

// Kinds of artifact an allow-list names.
const (
	AllowMCP   = "mcp"
	AllowSkill = "skill"
	AllowHook  = "hook"
	AllowRules = "rules"
	// AllowManaged is the digest of a machine-wide settings file that
	// 'agent-tag managed generate' wrote: the name is "<agent>:<os>" and the
	// hash the SHA-256 of the file. 'managed verify' compares the deployed
	// file to it. An entry of this kind always needs a hash.
	AllowManaged = "managed"
)

// AllowKinds lists the kinds in the order they are shown.
var AllowKinds = []string{AllowMCP, AllowSkill, AllowHook, AllowRules, AllowManaged}

const (
	maxAllowed    = 10000
	maxAllowName  = 512
	maxAllowNote  = 512
	allowHashPref = "sha256:"
)

// Allowed is one approved artifact. An entry with a Hash approves exactly the
// artifact with that hash, whatever it is called; an entry with only a Name
// approves every artifact of that kind with that name, however it changes
// (use a hash to pin content). An entry with both needs both to match.
type Allowed struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	// Hash is "sha256:" and 64 lowercase hex characters: the artifact hash
	// 'agent-tag inventory' shows.
	Hash string `json:"hash,omitempty"`
	At   int64  `json:"at"`
	Note string `json:"note,omitempty"`
}

// AllowList is the signed content of an allow-list. One list exists per
// owner key; Seq increases by one on every re-issue, like a revocation list.
type AllowList struct {
	V        int       `json:"v"`
	KID      string    `json:"kid"`
	Seq      int64     `json:"seq"`
	IssuedAt int64     `json:"iat"`
	Updated  int64     `json:"updated"`
	Allowed  []Allowed `json:"allowed"`
}

// SignedAt returns when the list was signed.
func (l *AllowList) SignedAt() time.Time { return time.Unix(l.IssuedAt, 0).UTC() }

// Allows reports whether an artifact of the kind with the name and hash is
// approved. hash is "sha256:<hex>" or "".
func (l *AllowList) Allows(kind, name, hash string) bool {
	for _, a := range l.Allowed {
		if a.Kind != kind {
			continue
		}
		if a.Hash != "" && a.Hash != hash {
			continue
		}
		if a.Name != "" && a.Name != name {
			continue
		}
		return true
	}
	return false
}

// Find returns the entry that approves the artifact, if any.
func (l *AllowList) Find(kind, name, hash string) (Allowed, bool) {
	for _, a := range l.Allowed {
		if a.Kind == kind && (a.Hash == "" || a.Hash == hash) && (a.Name == "" || a.Name == name) {
			return a, true
		}
	}
	return Allowed{}, false
}

// AllowLists is a set of verified allow-lists, one per trusted owner key.
type AllowLists []*AllowList

// Allows reports whether any list approves the artifact.
func (ls AllowLists) Allows(kind, name, hash string) bool {
	for _, l := range ls {
		if l.Allows(kind, name, hash) {
			return true
		}
	}
	return false
}

// NormalizeHash turns "sha256:<hex>" or bare hex into the stored form.
func NormalizeHash(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	hex := strings.TrimPrefix(h, allowHashPref)
	if !isHex(hex, 64) {
		return "", fmt.Errorf("%q is not a SHA-256 (64 hex characters, optionally after %q)", h, allowHashPref)
	}
	return allowHashPref + hex, nil
}

// SignAllowList serializes and signs a list as a compact JWS. It sets V and
// KID, sorts the entries and checks them.
func SignAllowList(priv ed25519.PrivateKey, l AllowList) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	if l.KID != "" && ShortKeyID(l.KID) != KeyID(pub) {
		return "", fmt.Errorf("%w: list kid does not match signing key", ErrAllowListBad)
	}
	l.V, l.KID = AllowListVersion, Fingerprint(pub)
	if l.Seq < 1 || l.IssuedAt <= 0 {
		return "", fmt.Errorf("%w: seq and iat are required", ErrAllowListBad)
	}
	if l.Allowed == nil {
		l.Allowed = []Allowed{}
	}
	sort.Slice(l.Allowed, func(i, j int) bool {
		a, b := l.Allowed[i], l.Allowed[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Hash < b.Hash
	})
	if err := l.check(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return sealJWS(AllowListType, priv, raw)
}

func (l *AllowList) check() error {
	if len(l.Allowed) > maxAllowed {
		return fmt.Errorf("%w: more than %d entries", ErrAllowListBad, maxAllowed)
	}
	seen := map[Allowed]bool{}
	for i, a := range l.Allowed {
		switch a.Kind {
		case AllowMCP, AllowSkill, AllowHook, AllowRules, AllowManaged:
		default:
			return fmt.Errorf("%w: entry %d: kind must be mcp, skill, hook, rules or managed, not %q", ErrAllowListBad, i+1, a.Kind)
		}
		if a.Kind == AllowManaged && (a.Name == "" || a.Hash == "") {
			return fmt.Errorf("%w: entry %d: a managed entry needs a name (agent:os) and a hash", ErrAllowListBad, i+1)
		}
		if a.Name == "" && a.Hash == "" {
			return fmt.Errorf("%w: entry %d: a name or a hash is required", ErrAllowListBad, i+1)
		}
		if len(a.Name) > maxAllowName || len(a.Note) > maxAllowNote {
			return fmt.Errorf("%w: entry %d: name or note is too long", ErrAllowListBad, i+1)
		}
		if a.Hash != "" {
			h, err := NormalizeHash(a.Hash)
			if err != nil || h != a.Hash {
				return fmt.Errorf("%w: entry %d: hash must be sha256: and 64 lowercase hex characters", ErrAllowListBad, i+1)
			}
		}
		key := Allowed{Kind: a.Kind, Name: a.Name, Hash: a.Hash}
		if seen[key] {
			return fmt.Errorf("%w: entry %d is listed twice", ErrAllowListBad, i+1)
		}
		seen[key] = true
	}
	return nil
}

// ParseAllowList decodes an allow-list and verifies its signature against
// the trusted key matching the list's kid. A list from an untrusted key fails
// with an error wrapping ErrUntrustedKey.
func ParseAllowList(token string, trust TrustSet) (*AllowList, error) {
	j, err := openJWS(AllowListType, token, ErrAllowListBad)
	if err != nil {
		return nil, err
	}
	var l AllowList
	if err := json.Unmarshal(j.raw, &l); err != nil {
		return nil, fmt.Errorf("%w: not valid JSON", ErrAllowListBad)
	}
	if l.V != AllowListVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrAllowListBad, l.V)
	}
	if l.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrAllowListBad)
	}
	if l.Seq < 1 || l.IssuedAt <= 0 {
		return nil, fmt.Errorf("%w: seq and iat are required", ErrAllowListBad)
	}
	pub, ok := trust.Lookup(l.KID)
	if !ok {
		return nil, fmt.Errorf("%w: %s (kid %s)", ErrUntrustedKey, "allow-list", l.KID)
	}
	if !ed25519.Verify(pub, j.signed, j.sig) {
		return nil, fmt.Errorf("%w: %w", ErrAllowListBad, ErrBadSignature)
	}
	if err := l.check(); err != nil {
		return nil, err
	}
	return &l, nil
}
