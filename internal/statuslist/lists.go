package statuslist

import (
	"fmt"
	"time"
)

// Result is what a lookup of one token's status found.
type Result struct {
	// Found is false when no list the verifier holds is the one the token
	// points at: nothing is known, which is not the same as valid.
	Found bool
	// Value is the status at the token's index (Valid when !Found).
	Value uint8
	// Token is the list that answered.
	Token *Token
}

// Source answers status lookups. kid is the key id of the token's signer
// (agent-tag uses the 32 hex character fingerprint): a list only counts for
// tokens of the key that signed the list.
type Source interface {
	Lookup(kid string, ref Ref, now time.Time) (Result, error)
}

// Lists is a set of status list tokens whose signatures the caller already
// verified against trusted keys.
type Lists []*Token

// Lookup implements Source. A list that is expired, or too short for the
// index, is an error (draft section 8.3: no statement can be made, reject).
func (ls Lists) Lookup(kid string, ref Ref, now time.Time) (Result, error) {
	var best *Token
	for _, t := range ls {
		if t.KID != kid || t.Sub != ref.URI {
			continue
		}
		if best == nil || t.Seq() > best.Seq() || (t.Seq() == best.Seq() && t.Iat > best.Iat) {
			best = t
		}
	}
	if best == nil {
		return Result{}, nil
	}
	if best.Expired(now) {
		return Result{Found: true, Token: best}, fmt.Errorf("%w: the status list %s expired at %s", ErrBadList, ref.URI, time.Unix(best.Exp, 0).UTC().Format(time.RFC3339))
	}
	v, err := best.Get(ref.Idx)
	if err != nil {
		return Result{Found: true, Token: best}, err
	}
	return Result{Found: true, Value: v, Token: best}, nil
}

// For returns the newest list of key kid, whatever its URI, or nil.
func (ls Lists) For(kid string) *Token {
	var best *Token
	for _, t := range ls {
		if t.KID != kid {
			continue
		}
		if best == nil || t.Seq() > best.Seq() || (t.Seq() == best.Seq() && t.Iat > best.Iat) {
			best = t
		}
	}
	return best
}
