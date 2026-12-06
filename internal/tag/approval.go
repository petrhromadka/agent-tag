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

// Approver keys and human approval attestations (docs/approvals.md).
//
// An approver key is an Ed25519 key of a person who may approve one tool call
// or one gateway route for a short time. It is a different kind of key from an
// owner key: its files carry other prefixes, so that a key file of one kind
// is refused where the other is expected, and it is trusted in a set of its
// own. An approver key can sign approvals and nothing else; it cannot issue a
// tag, and an owner key cannot sign an approval.

const (
	approverPrivateKeyPrefix = "agent-tag-approver-private-key-v1"
	approverPublicKeyPrefix  = "agent-tag-approver-public-key-v1"
)

const (
	// ApprovalType is the "typ" of an approval, signed by an approver key.
	ApprovalType = "agent-tag-approval+jwt"
	// ApprovalVersion is the payload version of an approval.
	ApprovalVersion = 1
	// MaxApprovalLifetime is the longest an approval may be valid. A human
	// approves one thing for a short time; a longer lifetime is a standing
	// permission, which a policy rule or an allow rule expresses better.
	MaxApprovalLifetime = 24 * time.Hour
)

// ErrApprovalBad reports an approval that is malformed, expired or not valid
// yet. An approval from a key that is not trusted wraps ErrUntrustedKey, and
// one whose signature fails ErrBadSignature.
var ErrApprovalBad = errors.New("approval invalid")

var (
	// ApprovalIDPattern is the shape of an approval id: "apv_" and 16 hex
	// digits.
	ApprovalIDPattern = regexp.MustCompile(`^apv_[0-9a-f]{16}$`)
	// RequestIDPattern is the shape of a request id: "apr_" and 16 hex
	// digits, the first 16 of the request digest.
	RequestIDPattern = regexp.MustCompile(`^apr_[0-9a-f]{16}$`)
	approvalDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// EncodeApproverPrivateKey renders an approver private key in its file format.
func EncodeApproverPrivateKey(priv ed25519.PrivateKey) string {
	return approverPrivateKeyPrefix + " " + b64.EncodeToString(priv.Seed()) + "\n"
}

// EncodeApproverPublicKey renders an approver public key in its file format.
func EncodeApproverPublicKey(pub ed25519.PublicKey) string {
	return approverPublicKeyPrefix + " " + b64.EncodeToString(pub) + "\n"
}

// ParseApproverPrivateKey parses the content of an approver private key file.
// A file of an owner key is refused.
func ParseApproverPrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := parseKeyFile(s, approverPrivateKeyPrefix, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// ParseApproverPublicKey parses the content of an approver public key file. A
// file of an owner key is refused.
func ParseApproverPublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := parseKeyFile(s, approverPublicKeyPrefix, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

// Approval is the signed content of a human approval: one approver allows the
// request with the digest Digest until ExpiresAt, once or repeatedly.
type Approval struct {
	V int `json:"v"`
	// KID is the fingerprint of the approver key that signed it.
	KID string `json:"kid"`
	// ID names the approval ("apv_..."); a once-approval is used up by its id.
	ID string `json:"id"`
	// Request is the id of the request approved ("apr_...", derived from
	// Digest) and Digest the SHA-256 of what is approved: see the approval
	// package for how a tool call or a gateway route is digested.
	Request string `json:"req"`
	Digest  string `json:"digest"`
	// Subject is the tag id the approval is for, when it is for one.
	Subject string `json:"sub,omitempty"`
	// What is a short human readable description of what was approved,
	// copied from the request, so that a log of approvals reads without the
	// requests. It is part of the signed content but decides nothing.
	What string `json:"what,omitempty"`
	// Once makes the approval good for one use only.
	Once      bool  `json:"once,omitempty"`
	IssuedAt  int64 `json:"iat"`
	ExpiresAt int64 `json:"exp"`

	// Token is the serialized approval.
	Token  string `json:"-"`
	signed []byte
	sig    []byte
}

// maxApprovalWhat bounds the description an approval carries.
const maxApprovalWhat = 256

// NewApprovalID returns a random approval id.
func NewApprovalID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "apv_" + hex.EncodeToString(b[:]), nil
}

// RequestID returns the id of the request with a digest: "apr_" and its first
// 16 hex digits. The same request gets the same id every time, so a call that
// is retried is one pending request, not many.
func RequestID(digest string) string { return "apr_" + digest[:16] }

// Issued returns the time the approval was signed.
func (a *Approval) Issued() time.Time { return time.Unix(a.IssuedAt, 0).UTC() }

// Expires returns the time the approval ends.
func (a *Approval) Expires() time.Time { return time.Unix(a.ExpiresAt, 0).UTC() }

// CheckTime fails unless now is inside the validity of the approval.
func (a *Approval) CheckTime(now time.Time) error {
	return checkWindow(a.IssuedAt, a.ExpiresAt, now, ErrApprovalBad)
}

func (a *Approval) validate() error {
	switch {
	case a.V != ApprovalVersion:
		return fmt.Errorf("%w: unsupported version %d", ErrApprovalBad, a.V)
	case !isHex(a.KID, 2*fingerprintBytes):
		return fmt.Errorf("%w: kid must be a 32 hex character fingerprint", ErrApprovalBad)
	case !ApprovalIDPattern.MatchString(a.ID):
		return fmt.Errorf("%w: id is not an approval id", ErrApprovalBad)
	case !approvalDigest.MatchString(a.Digest):
		return fmt.Errorf("%w: digest must be 64 lowercase hex characters", ErrApprovalBad)
	case a.Request != RequestID(a.Digest):
		return fmt.Errorf("%w: req does not belong to the digest", ErrApprovalBad)
	case a.Subject != "" && !IDPattern.MatchString(a.Subject) && !IDPatternV2.MatchString(a.Subject):
		return fmt.Errorf("%w: sub is not a tag id", ErrApprovalBad)
	case a.IssuedAt <= 0 || a.ExpiresAt <= a.IssuedAt:
		return fmt.Errorf("%w: invalid iat/exp", ErrApprovalBad)
	case time.Duration(a.ExpiresAt-a.IssuedAt)*time.Second > MaxApprovalLifetime:
		return fmt.Errorf("%w: lifetime longer than %s", ErrApprovalBad, MaxApprovalLifetime)
	}
	if a.What != "" {
		if err := checkText("what", a.What, 1, maxApprovalWhat); err != nil {
			return fmt.Errorf("%w: %w", ErrApprovalBad, err)
		}
	}
	return nil
}

// SignApproval signs an approval with an approver key. It sets V and KID; the
// other members come from a.
func SignApproval(approver ed25519.PrivateKey, a Approval) (string, error) {
	a.V, a.KID = ApprovalVersion, Fingerprint(approver.Public().(ed25519.PublicKey))
	if a.Digest != "" && a.Request == "" && len(a.Digest) == 64 {
		a.Request = RequestID(a.Digest)
	}
	if err := a.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return sealJWS(ApprovalType, approver, raw)
}

// ParseApproval decodes an approval and verifies its signature with the
// approver key named by its kid, which must be in approvers. A signer that is
// not there yields an error wrapping ErrUntrustedKey. The validity window is
// the caller's check (CheckTime), as is whether the approval is for the
// request at hand.
func ParseApproval(token string, approvers TrustSet) (*Approval, error) {
	j, err := openJWS(ApprovalType, token, ErrApprovalBad)
	if err != nil {
		return nil, err
	}
	var a Approval
	if err := json.Unmarshal(j.raw, &a); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrApprovalBad)
	}
	if err := a.validate(); err != nil {
		return nil, err
	}
	if a.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrApprovalBad)
	}
	pub, ok := approvers.Lookup(a.KID)
	if !ok {
		return nil, fmt.Errorf("%w: approver key %s: %w", ErrApprovalBad, ShortKeyID(a.KID), ErrUntrustedKey)
	}
	if !ed25519.Verify(pub, j.signed, j.sig) {
		return nil, fmt.Errorf("%w: %w", ErrApprovalBad, ErrBadSignature)
	}
	a.Token, a.signed, a.sig = strings.TrimSpace(token), j.signed, j.sig
	return &a, nil
}

// IsApproval reports whether token looks like an approval, judging by its
// header only.
func IsApproval(token string) bool {
	typ, _, err := PeekJWS(token)
	return err == nil && typ == ApprovalType
}
