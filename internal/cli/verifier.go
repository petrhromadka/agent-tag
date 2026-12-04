package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ErrRevocationsRequired reports that the machine policy requires a fresh
// revocation list that is not available.
var ErrRevocationsRequired = errors.New("machine policy requires a current revocation list")

// verifier is what tags are checked against: the trusted keys and revocation
// lists, from the machine policy when this machine has one, otherwise from
// the user's store.
type verifier struct {
	trust  tag.TrustSet
	revs   tag.Revocations
	policy *policy.Policy
}

// loadVerifier builds the verifier. pub (only without a machine policy)
// replaces the store's trusted keys; revFiles are extra revocation lists.
// With a machine policy the policy's trust bundle is the only trust, and
// revocation lists from the policy, the store and revFiles all apply: a list
// can only revoke tags of its own key, so more lists can only refuse more.
func (a *App) loadVerifier(s *store.Store, pub, revFiles []string) (*verifier, error) {
	pol, err := policy.Load()
	if err != nil {
		return nil, err
	}
	if pol == nil {
		trust, err := s.Trust(pub...)
		if err != nil {
			return nil, err
		}
		revs, err := s.Revocations(trust, revFiles...)
		if err != nil {
			return nil, err
		}
		return &verifier{trust: trust, revs: revs}, nil
	}
	if len(pub) > 0 {
		return nil, fmt.Errorf("the machine policy in %s decides which owner keys are trusted; --pub is not allowed", pol.Dir)
	}
	trust, err := pol.Trust()
	if err != nil {
		return nil, err
	}
	files, err := pol.RevocationFiles()
	if err != nil {
		return nil, err
	}
	revs, err := s.Revocations(trust, append(files, revFiles...)...)
	if err != nil {
		return nil, err
	}
	return &verifier{trust: trust, revs: revs, policy: pol}, nil
}

// verify checks a serialized tag: signature, validity, host and revocation
// (package tag), then the machine policy's version and revocation freshness
// rules. The tag is returned whenever it could be parsed.
func (v *verifier) verify(token, host string, now time.Time) (*tag.Tag, error) {
	opts := tag.VerifyOptions{Now: now, Host: host, Revocations: v.revs}
	if v.policy != nil {
		opts.MinVersion = v.policy.MinVersion
	}
	t, err := tag.Verify(token, v.trust, opts)
	if err != nil {
		return t, err
	}
	if v.policy != nil && v.policy.RequireRevocations != nil {
		if err := v.freshList(t.KID, now, v.policy.RequireRevocations.MaxAge); err != nil {
			return t, err
		}
	}
	return t, nil
}

// freshList fails closed unless a verified revocation list of the key kid,
// signed at most maxAge ago, is available.
func (v *verifier) freshList(kid string, now time.Time, maxAge time.Duration) error {
	short := tag.ShortKeyID(kid)
	for _, l := range v.revs {
		if tag.ShortKeyID(l.KID) != short {
			continue
		}
		if signed := l.SignedAt(); now.Sub(signed) > maxAge {
			return fmt.Errorf("%w: the newest revocation list of key %s was signed %s, more than %s ago (the owner re-signs it with 'agent-tag revoke --refresh')",
				ErrRevocationsRequired, short, signed.Format(time.RFC3339), maxAge)
		}
		return nil
	}
	return fmt.Errorf("%w: no revocation list of key %s is installed (put the owner's list in %s/revocations)",
		ErrRevocationsRequired, short, v.policy.Dir)
}

// policyNote describes where trust comes from, for verify's output.
func (v *verifier) policyNote() string {
	if v.policy == nil {
		return ""
	}
	return "machine policy " + v.policy.Dir
}
