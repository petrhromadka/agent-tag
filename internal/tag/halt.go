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

// Emergency halt (docs/halt.md): a signed order that every agent of a
// machine, or every agent of one owner, stops working until an administrator
// clears it. The hook refuses the agents' tool calls, 'run' and 'wrap' refuse
// to start one, the gateway answers 503, and 'watch --enforce=stop' ends the
// agents that run. A halt can only refuse: it is signed by an owner key the
// machine trusts, so that a file someone dropped into the directory does
// nothing, and the signature says who stopped the agents and why.

const (
	// HaltType is the "typ" of a halt order.
	HaltType = "agent-tag-halt+jwt"
	// HaltVersion is the payload version of a halt order.
	HaltVersion = 1
	// MaxHaltReason bounds the reason a halt order carries, in characters.
	MaxHaltReason = 240
)

// ErrHaltBad reports a halt order that is malformed. An order from a key that
// is not trusted wraps ErrUntrustedKey and one whose signature fails
// ErrBadSignature.
var ErrHaltBad = errors.New("halt order invalid")

// HaltIDPattern is the shape of a halt id: "hlt_" and 16 hex digits.
var HaltIDPattern = regexp.MustCompile(`^hlt_[0-9a-f]{16}$`)

// Halt is the signed content of a halt order. A halt has no end of its own:
// it holds until it is cleared ('agent-tag halt --clear').
type Halt struct {
	V int `json:"v"`
	// KID is the fingerprint of the owner key that signed it.
	KID string `json:"kid"`
	// ID names the halt ("hlt_...").
	ID string `json:"id"`
	// Owner is the short key id of the owner whose agents are halted: the
	// agents whose tag id names that key. Empty halts every agent.
	Owner string `json:"owner,omitempty"`
	// Reason is why, in the words of the person who stopped the agents.
	Reason   string `json:"reason,omitempty"`
	IssuedAt int64  `json:"iat"`

	// Token is the serialized order.
	Token string `json:"-"`
}

// NewHaltID returns a random halt id.
func NewHaltID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "hlt_" + hex.EncodeToString(b[:]), nil
}

// Issued returns the time the order was signed.
func (h *Halt) Issued() time.Time { return time.Unix(h.IssuedAt, 0).UTC() }

// Covers reports whether the order halts the agent under the tag id: every
// agent when the order names no owner, else the agents whose tag id names the
// owner's key. A tag id that is not one halts only under an order for all.
func (h *Halt) Covers(tagID string) bool {
	if h.Owner == "" {
		return true
	}
	kid, ok := KeyIDFromTagID(tagID)
	return ok && ShortKeyID(kid) == h.Owner
}

// CoversKey is Covers for a key id or fingerprint, as a gateway's verified
// result carries it.
func (h *Halt) CoversKey(kid string) bool {
	return h.Owner == "" || (kid != "" && ShortKeyID(kid) == h.Owner)
}

func (h *Halt) validate() error {
	switch {
	case h.V != HaltVersion:
		return fmt.Errorf("%w: unsupported version %d", ErrHaltBad, h.V)
	case !isHex(h.KID, 2*fingerprintBytes):
		return fmt.Errorf("%w: kid must be a 32 hex character fingerprint", ErrHaltBad)
	case !HaltIDPattern.MatchString(h.ID):
		return fmt.Errorf("%w: id is not a halt id", ErrHaltBad)
	case h.Owner != "" && !isHex(h.Owner, 2*kidBytes):
		return fmt.Errorf("%w: owner must be a 12 hex character key id", ErrHaltBad)
	case h.IssuedAt <= 0:
		return fmt.Errorf("%w: invalid iat", ErrHaltBad)
	}
	if h.Reason != "" {
		if err := checkText("reason", h.Reason, 1, MaxHaltReason); err != nil {
			return fmt.Errorf("%w: %w", ErrHaltBad, err)
		}
	}
	return nil
}

// SignHalt signs a halt order with an owner key. It sets V and KID, and
// shortens Owner to a short key id; the other members come from h.
func SignHalt(owner ed25519.PrivateKey, h Halt) (string, error) {
	h.V, h.KID = HaltVersion, Fingerprint(owner.Public().(ed25519.PublicKey))
	h.Owner = strings.ToLower(strings.TrimSpace(h.Owner))
	if len(h.Owner) == 2*fingerprintBytes {
		h.Owner = ShortKeyID(h.Owner)
	}
	if err := h.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return sealJWS(HaltType, owner, raw)
}

// ParseHalt decodes a halt order and verifies its signature with the owner
// key named by its kid, which must be in trusted. A signer that is not there
// yields an error wrapping ErrUntrustedKey.
func ParseHalt(token string, trusted TrustSet) (*Halt, error) {
	j, err := openJWS(HaltType, token, ErrHaltBad)
	if err != nil {
		return nil, err
	}
	var h Halt
	if err := json.Unmarshal(j.raw, &h); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrHaltBad)
	}
	if err := h.validate(); err != nil {
		return nil, err
	}
	if h.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrHaltBad)
	}
	pub, ok := trusted.Lookup(h.KID)
	if !ok {
		return nil, fmt.Errorf("%w: owner key %s: %w", ErrHaltBad, ShortKeyID(h.KID), ErrUntrustedKey)
	}
	if !ed25519.Verify(pub, j.signed, j.sig) {
		return nil, fmt.Errorf("%w: %w", ErrHaltBad, ErrBadSignature)
	}
	h.Token = strings.TrimSpace(token)
	return &h, nil
}

// IsHalt reports whether token looks like a halt order, judging by its header
// only.
func IsHalt(token string) bool {
	typ, _, err := PeekJWS(token)
	return err == nil && typ == HaltType
}
