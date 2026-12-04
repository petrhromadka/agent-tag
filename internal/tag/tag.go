package tag

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	// Version is the tag format version carried in the "v" field.
	Version = 1
	// TokenPrefix starts every serialized tag.
	TokenPrefix = "agt1"

	tagDomain = "agent-tag/v1/tag\x00"

	maxClockSkew = 5 * time.Minute

	maxOwner   = 200
	maxAgent   = 100
	maxKind    = 64
	maxPurpose = 500
	maxHosts   = 32
	maxHost    = 253
)

// IDPattern matches a tag id: "agt_" + key id (12 hex) + "_" + random (12 hex).
// Because the key id is part of the tag id, any EDR that records a command
// line or file name containing a tag id also records which owner key issued it.
var IDPattern = regexp.MustCompile(`^agt_[0-9a-f]{12}_[0-9a-f]{12}$`)

// Sentinel errors returned (wrapped) by Parse and Verify.
var (
	ErrMalformed     = errors.New("malformed tag")
	ErrUntrustedKey  = errors.New("signing key is not trusted")
	ErrBadSignature  = errors.New("signature does not verify")
	ErrExpired       = errors.New("tag expired")
	ErrNotYetValid   = errors.New("tag is not valid yet")
	ErrRevoked       = errors.New("tag revoked")
	ErrHostNotAllow  = errors.New("host not allowed by tag")
	ErrRevocationBad = errors.New("revocation list invalid")
)

// Payload is the signed content of a tag.
type Payload struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	KID       string   `json:"kid"`
	Owner     string   `json:"owner"`
	Agent     string   `json:"agent"`
	Kind      string   `json:"kind,omitempty"`
	Purpose   string   `json:"purpose,omitempty"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	Hosts     []string `json:"hosts,omitempty"`
}

// Tag is a parsed, not necessarily verified, tag.
type Tag struct {
	Payload
	Token string
	raw   []byte
	sig   []byte
}

// Issued returns the issue time.
func (t *Tag) Issued() time.Time { return time.Unix(t.IssuedAt, 0).UTC() }

// Expires returns the expiry time.
func (t *Tag) Expires() time.Time { return time.Unix(t.ExpiresAt, 0).UTC() }

// NewID returns a fresh tag id for the given key id.
func NewID(kid string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "agt_" + kid + "_" + hex.EncodeToString(b[:]), nil
}

// KeyIDFromTagID extracts the key id embedded in a tag id.
func KeyIDFromTagID(id string) (string, bool) {
	if !IDPattern.MatchString(id) {
		return "", false
	}
	return id[4:16], true
}

// Validate checks the structural rules of a payload.
func (p *Payload) Validate() error {
	if p.V != Version {
		return fmt.Errorf("%w: unsupported version %d", ErrMalformed, p.V)
	}
	if !IDPattern.MatchString(p.ID) {
		return fmt.Errorf("%w: invalid id %q", ErrMalformed, p.ID)
	}
	if kid, _ := KeyIDFromTagID(p.ID); kid != p.KID {
		return fmt.Errorf("%w: id does not match kid", ErrMalformed)
	}
	if err := checkText("owner", p.Owner, 1, maxOwner); err != nil {
		return err
	}
	if err := checkText("agent", p.Agent, 1, maxAgent); err != nil {
		return err
	}
	if err := checkText("kind", p.Kind, 0, maxKind); err != nil {
		return err
	}
	if err := checkText("purpose", p.Purpose, 0, maxPurpose); err != nil {
		return err
	}
	if p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt {
		return fmt.Errorf("%w: invalid iat/exp", ErrMalformed)
	}
	if len(p.Hosts) > maxHosts {
		return fmt.Errorf("%w: too many hosts", ErrMalformed)
	}
	for _, h := range p.Hosts {
		if err := checkText("hosts entry", h, 1, maxHost); err != nil {
			return err
		}
	}
	return nil
}

func checkText(name, s string, min, max int) error {
	n := len([]rune(s))
	if n < min || n > max {
		return fmt.Errorf("%w: %s must be %d-%d characters", ErrMalformed, name, min, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains a control character", ErrMalformed, name)
		}
	}
	return nil
}

// Sign validates the payload and returns the serialized, signed tag.
func Sign(priv ed25519.PrivateKey, p Payload) (string, error) {
	if kid := KeyID(priv.Public().(ed25519.PublicKey)); kid != p.KID {
		return "", errors.New("payload kid does not match signing key")
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return seal(TokenPrefix, tagDomain, priv, raw), nil
}

func seal(prefix, domain string, priv ed25519.PrivateKey, raw []byte) string {
	sig := ed25519.Sign(priv, append([]byte(domain), raw...))
	return prefix + "." + b64.EncodeToString(raw) + "." + b64.EncodeToString(sig)
}

// open splits a serialized token into its payload bytes and signature.
func open(prefix, token string) (raw, sig []byte, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, nil, fmt.Errorf("%w: expected %s.<payload>.<signature>", ErrMalformed, prefix)
	}
	if raw, err = b64.DecodeString(parts[1]); err != nil {
		return nil, nil, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	if sig, err = b64.DecodeString(parts[2]); err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	return raw, sig, nil
}

// Parse decodes a serialized tag without checking its signature.
func Parse(token string) (*Tag, error) {
	token = strings.TrimSpace(token)
	raw, sig, err := open(TokenPrefix, token)
	if err != nil {
		return nil, err
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrMalformed)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Tag{Payload: p, Token: token, raw: raw, sig: sig}, nil
}

// RevocationChecker reports whether a tag id is revoked.
type RevocationChecker interface {
	IsRevoked(id string) bool
}

// VerifyOptions controls Verify. The zero value of Now means time.Now().
type VerifyOptions struct {
	Now time.Time
	// Host is this machine's name. A tag with a hosts constraint is refused
	// when Host is empty or not allowed.
	Host string
	// Revocations, when non-nil, is consulted after the signature checks.
	Revocations RevocationChecker
}

// Verify parses a tag and checks, in order: format, signing key trust,
// signature, validity window, host constraint and revocation.
func Verify(token string, trust TrustSet, opts VerifyOptions) (*Tag, error) {
	t, err := Parse(token)
	if err != nil {
		return nil, err
	}
	pub, ok := trust[t.KID]
	if !ok {
		return t, fmt.Errorf("%w: %s", ErrUntrustedKey, t.KID)
	}
	if !ed25519.Verify(pub, append([]byte(tagDomain), t.raw...), t.sig) {
		return t, ErrBadSignature
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Unix() >= t.ExpiresAt {
		return t, fmt.Errorf("%w at %s", ErrExpired, t.Expires().Format(time.RFC3339))
	}
	if now.Add(maxClockSkew).Unix() < t.IssuedAt {
		return t, fmt.Errorf("%w (issued %s)", ErrNotYetValid, t.Issued().Format(time.RFC3339))
	}
	if len(t.Hosts) > 0 && (opts.Host == "" || !hostAllowed(t.Hosts, opts.Host)) {
		return t, fmt.Errorf("%w: %q", ErrHostNotAllow, opts.Host)
	}
	if opts.Revocations != nil && opts.Revocations.IsRevoked(t.ID) {
		return t, fmt.Errorf("%w: %s", ErrRevoked, t.ID)
	}
	return t, nil
}

// hostAllowed matches host against the allowed list, case-insensitively.
// An entry is either an exact host name or "*.suffix" which matches any
// subdomain of suffix.
func hostAllowed(allowed []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSuffix(a, "."))
		if a == host {
			return true
		}
		if strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:]) {
			return true
		}
	}
	return false
}
