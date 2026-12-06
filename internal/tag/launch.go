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
)

// Launch proof documents (spec section 14). A device delegation lets a
// device key certify launches for an owner's tags; a launch certificate binds
// a per-launch key to one launch of one tag. Both are compact JWS signed like
// tags; the "typ" header keeps them from being accepted as each other, as a
// tag or as a registry document.
const (
	// DelegationType is the "typ" of a device delegation, signed by an owner key.
	DelegationType = "agent-tag-delegation+jwt"
	// LaunchType is the "typ" of a launch certificate, signed by a device key
	// (or, in personal mode, by the owner key itself).
	LaunchType = "agent-tag-launch+jwt"
	// LaunchProofVersion is the payload version of delegations and launch
	// certificates.
	LaunchProofVersion = 1

	// MaxLaunchCertLifetime bounds exp - iat of a launch certificate.
	MaxLaunchCertLifetime = 24 * time.Hour

	maxDelegationTags = 256
)

var (
	// ErrDelegationBad reports a malformed or unverifiable delegation.
	ErrDelegationBad = errors.New("device delegation invalid")
	// ErrLaunchCertBad reports a malformed or unverifiable launch certificate.
	ErrLaunchCertBad = errors.New("launch certificate invalid")
)

// DelegationIDPattern matches a delegation id: "agd_" + the owner key's
// fingerprint (32 hex) + "_" + random (16 hex). Like a tag id it names the
// owner key, so the owner's revocation list can carry it.
var DelegationIDPattern = regexp.MustCompile(`^agd_[0-9a-f]{32}_[0-9a-f]{16}$`)

var launchIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Confirmation is the "cnf" member of RFC 7800: the public key whose holder
// the document vouches for.
type Confirmation struct {
	JWK JWK `json:"jwk"`
}

func confirm(pub ed25519.PublicKey) Confirmation { return Confirmation{JWK: PublicJWK(pub)} }

// key decodes the confirmed key; its JWK kid must be its fingerprint.
func (c Confirmation) key(bad error) (ed25519.PublicKey, error) {
	raw, err := json.Marshal(c.JWK)
	if err != nil {
		return nil, fmt.Errorf("%w: cnf", bad)
	}
	pub, err := ParsePublicJWK(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: cnf: %w", bad, err)
	}
	if c.JWK.KID == "" {
		return nil, fmt.Errorf("%w: cnf jwk needs its fingerprint as kid", bad)
	}
	return pub, nil
}

// Delegation is the signed content of a device delegation: the owner key KID
// lets the device key in Cnf certify launches of the tags Tags (every tag of
// the key when empty) on the hosts Hosts, until ExpiresAt.
type Delegation struct {
	V         int          `json:"v"`
	ID        string       `json:"id"`
	KID       string       `json:"kid"`
	Hosts     []string     `json:"hosts"`
	Tags      []string     `json:"tags,omitempty"`
	IssuedAt  int64        `json:"iat"`
	ExpiresAt int64        `json:"exp"`
	Cnf       Confirmation `json:"cnf"`

	// Token is the serialized delegation.
	Token  string            `json:"-"`
	device ed25519.PublicKey // the key in Cnf
}

// NewDelegationID returns a fresh delegation id for an owner fingerprint.
func NewDelegationID(ownerFingerprint string) (string, error) {
	if !isHex(ownerFingerprint, 2*fingerprintBytes) {
		return "", fmt.Errorf("invalid owner fingerprint %q", ownerFingerprint)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "agd_" + ownerFingerprint + "_" + hex.EncodeToString(b[:]), nil
}

// DeviceKey returns the delegated device public key.
func (d *Delegation) DeviceKey() ed25519.PublicKey { return d.device }

// Device returns the fingerprint of the delegated device key.
func (d *Delegation) Device() string { return Fingerprint(d.device) }

// Covers reports whether the delegation lets the device certify launches of
// the tag id.
func (d *Delegation) Covers(tagID string) bool {
	if len(d.Tags) == 0 {
		return true
	}
	for _, t := range d.Tags {
		if t == tagID {
			return true
		}
	}
	return false
}

// Issued returns the issue time.
func (d *Delegation) Issued() time.Time { return time.Unix(d.IssuedAt, 0).UTC() }

// Expires returns the expiry time.
func (d *Delegation) Expires() time.Time { return time.Unix(d.ExpiresAt, 0).UTC() }

// CheckTime reports whether the delegation is valid at now: before exp, and
// not issued more than the allowed clock skew in the future.
func (d *Delegation) CheckTime(now time.Time) error {
	return checkWindow(d.IssuedAt, d.ExpiresAt, now, ErrDelegationBad)
}

func (d *Delegation) validate() error {
	if d.V != LaunchProofVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrDelegationBad, d.V)
	}
	if !DelegationIDPattern.MatchString(d.ID) {
		return fmt.Errorf("%w: invalid id %q", ErrDelegationBad, d.ID)
	}
	if !isHex(d.KID, 2*fingerprintBytes) || d.ID[4:36] != d.KID {
		return fmt.Errorf("%w: id does not match kid", ErrDelegationBad)
	}
	if len(d.Hosts) == 0 || len(d.Hosts) > maxHosts {
		return fmt.Errorf("%w: hosts needs 1-%d entries", ErrDelegationBad, maxHosts)
	}
	for _, h := range d.Hosts {
		if err := checkText("hosts entry", h, 1, maxHost); err != nil {
			return fmt.Errorf("%w: %w", ErrDelegationBad, err)
		}
	}
	if len(d.Tags) > maxDelegationTags {
		return fmt.Errorf("%w: too many tags", ErrDelegationBad)
	}
	for _, id := range d.Tags {
		if !IDPatternV2.MatchString(id) || id[5:37] != d.KID {
			return fmt.Errorf("%w: tags entry %q is not a format 2 tag id of key %s", ErrDelegationBad, id, d.KID)
		}
	}
	if d.IssuedAt <= 0 || d.ExpiresAt <= d.IssuedAt {
		return fmt.Errorf("%w: invalid iat/exp", ErrDelegationBad)
	}
	dev, err := d.Cnf.key(ErrDelegationBad)
	if err != nil {
		return err
	}
	if Fingerprint(dev) == d.KID {
		return fmt.Errorf("%w: an owner key cannot delegate to itself (personal mode needs no delegation)", ErrDelegationBad)
	}
	d.device = dev
	return nil
}

// SignDelegation signs a delegation of the owner key to the device key. It
// sets V, KID and Cnf; ID, Hosts, Tags, IssuedAt and ExpiresAt come from d.
func SignDelegation(owner ed25519.PrivateKey, d Delegation, device ed25519.PublicKey) (string, error) {
	d.V, d.KID, d.Cnf = LaunchProofVersion, Fingerprint(owner.Public().(ed25519.PublicKey)), confirm(device)
	if err := d.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	return sealJWS(DelegationType, owner, raw)
}

// ParseDelegation decodes a delegation and verifies its signature with the
// trusted owner key it names. It checks structure and signature only; the
// caller checks time (CheckTime), revocation, hosts and tags.
func ParseDelegation(token string, trust TrustSet) (*Delegation, error) {
	j, err := openJWS(DelegationType, token, ErrDelegationBad)
	if err != nil {
		return nil, err
	}
	var d Delegation
	if err := json.Unmarshal(j.raw, &d); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrDelegationBad)
	}
	if err := d.validate(); err != nil {
		return nil, err
	}
	if d.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrDelegationBad)
	}
	pub, ok := trust.Lookup(d.KID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUntrustedKey, d.KID)
	}
	if !ed25519.Verify(pub, j.signed, j.sig) {
		return nil, fmt.Errorf("%w: %w", ErrDelegationBad, ErrBadSignature)
	}
	d.Token = strings.TrimSpace(token)
	return &d, nil
}

// LaunchCert is the signed content of a launch certificate: the key KID (a
// device key under the delegation Delegation, or the owner key of the tag
// itself in personal mode) certifies that the per-launch key in Cnf belongs
// to the launch LaunchID of the tag Tag on the host Host, started with the
// launch mode Launch, until ExpiresAt. Chain, when set, is the chain hash
// (ChainHash) of the delegation receipts the launch runs under: the
// gateway then requires the receipts and enforces their leaf. Verifiers that
// predate receipts ignore the member.
type LaunchCert struct {
	V          int          `json:"v"`
	KID        string       `json:"kid"`
	Tag        string       `json:"tag"`
	LaunchID   string       `json:"launch_id"`
	Host       string       `json:"host"`
	Launch     string       `json:"launch"`
	Delegation string       `json:"delegation,omitempty"`
	Chain      string       `json:"chain,omitempty"`
	IssuedAt   int64        `json:"iat"`
	ExpiresAt  int64        `json:"exp"`
	Cnf        Confirmation `json:"cnf"`

	// Token is the serialized certificate.
	Token  string            `json:"-"`
	key    ed25519.PublicKey // the per-launch key in Cnf
	signed []byte
	sig    []byte
}

// LaunchKey returns the per-launch public key.
func (c *LaunchCert) LaunchKey() ed25519.PublicKey { return c.key }

// Issued returns the issue time.
func (c *LaunchCert) Issued() time.Time { return time.Unix(c.IssuedAt, 0).UTC() }

// Expires returns the expiry time.
func (c *LaunchCert) Expires() time.Time { return time.Unix(c.ExpiresAt, 0).UTC() }

// CheckTime reports whether the certificate is valid at now.
func (c *LaunchCert) CheckTime(now time.Time) error {
	return checkWindow(c.IssuedAt, c.ExpiresAt, now, ErrLaunchCertBad)
}

// VerifySignature reports whether the certificate's signature verifies with
// pub. The caller decides which key that must be (spec section 14.4).
func (c *LaunchCert) VerifySignature(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, c.signed, c.sig)
}

func (c *LaunchCert) validate() error {
	switch {
	case c.V != LaunchProofVersion:
		return fmt.Errorf("%w: unsupported version %d", ErrLaunchCertBad, c.V)
	case !isHex(c.KID, 2*fingerprintBytes):
		return fmt.Errorf("%w: kid must be a 32 hex character fingerprint", ErrLaunchCertBad)
	case !IDPatternV2.MatchString(c.Tag):
		return fmt.Errorf("%w: tag must be a format 2 tag id", ErrLaunchCertBad)
	case !launchIDPattern.MatchString(c.LaunchID):
		return fmt.Errorf("%w: launch_id must be 32 lowercase hex characters", ErrLaunchCertBad)
	case c.Launch != "run" && c.Launch != "wrap":
		return fmt.Errorf("%w: launch must be run or wrap", ErrLaunchCertBad)
	case c.Delegation != "" && (!DelegationIDPattern.MatchString(c.Delegation) || c.Delegation[4:36] != c.Tag[5:37]):
		return fmt.Errorf("%w: delegation must be a delegation id of the tag's key", ErrLaunchCertBad)
	case c.Chain != "" && !IsChainHash(c.Chain):
		return fmt.Errorf("%w: chain must be 64 lowercase hex characters", ErrLaunchCertBad)
	case c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt:
		return fmt.Errorf("%w: invalid iat/exp", ErrLaunchCertBad)
	case time.Duration(c.ExpiresAt-c.IssuedAt)*time.Second > MaxLaunchCertLifetime:
		return fmt.Errorf("%w: lifetime longer than %s", ErrLaunchCertBad, MaxLaunchCertLifetime)
	}
	if err := checkText("host", c.Host, 1, maxHost); err != nil {
		return fmt.Errorf("%w: %w", ErrLaunchCertBad, err)
	}
	key, err := c.Cnf.key(ErrLaunchCertBad)
	if err != nil {
		return err
	}
	c.key = key
	return nil
}

// SignLaunchCert signs a launch certificate for the per-launch key with
// signer: the device key, or the owner key in personal mode. It sets V, KID
// and Cnf; the other members come from c.
func SignLaunchCert(signer ed25519.PrivateKey, c LaunchCert, launchKey ed25519.PublicKey) (string, error) {
	c.V, c.KID, c.Cnf = LaunchProofVersion, Fingerprint(signer.Public().(ed25519.PublicKey)), confirm(launchKey)
	if err := c.validate(); err != nil {
		return "", err
	}
	if c.Delegation == "" && c.KID != c.Tag[5:37] {
		return "", fmt.Errorf("%w: without a delegation the certificate must be signed by the tag's own key", ErrLaunchCertBad)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return sealJWS(LaunchType, signer, raw)
}

// ParseLaunchCert decodes a launch certificate and checks its structure. It
// does not verify the signature: which key must have signed it depends on
// the delegation (VerifySignature).
func ParseLaunchCert(token string) (*LaunchCert, error) {
	j, err := openJWS(LaunchType, token, ErrLaunchCertBad)
	if err != nil {
		return nil, err
	}
	var c LaunchCert
	if err := json.Unmarshal(j.raw, &c); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrLaunchCertBad)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrLaunchCertBad)
	}
	c.Token, c.signed, c.sig = strings.TrimSpace(token), j.signed, j.sig
	return &c, nil
}

// checkWindow applies the validity rules tags use (spec section 4.4): now
// is before exp, and now plus the allowed clock skew is not before iat.
func checkWindow(iat, exp int64, now time.Time, bad error) error {
	if now.Unix() >= exp {
		return fmt.Errorf("%w: expired at %s", bad, time.Unix(exp, 0).UTC().Format(time.RFC3339))
	}
	if now.Add(maxClockSkew).Unix() < iat {
		return fmt.Errorf("%w: not valid yet (issued %s)", bad, time.Unix(iat, 0).UTC().Format(time.RFC3339))
	}
	return nil
}
