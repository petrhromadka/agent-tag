package gateway

import (
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Trust is what requests are verified against: one snapshot of the trusted
// owner keys and the revocation state. A Trust is read-only once it is
// handed to a Verifier; to change it, build a new one and swap it in.
type Trust struct {
	// Keys are the trusted owner public keys. A tag, device delegation or
	// launch certificate is only accepted when its signing key is one of them.
	Keys []ed25519.PublicKey
	// Revoked reports whether a tag id (agt2_...) or a delegation id
	// (agd_...) is revoked. Nil means nothing is revoked.
	Revoked func(id string) bool
	// Fresh is the optional freshness hook, for a machine policy that
	// requires current revocation data: it is called with the fingerprint
	// of the tag's owner key and the time, and an error refuses the request
	// with the reason revocations-stale. Nil means no requirement.
	Fresh func(kid string, now time.Time) error
	// Status answers for the Token Status Lists (RFC-to-be 10100) the owners
	// published: a tag with a status claim whose list says "not valid" is
	// refused as revoked. Nil means no lists are consulted.
	Status statuslist.Source
	// FreshStatus is Fresh for the status list a tag points at: an error
	// refuses the request with the reason revocations-stale. Nil means no
	// requirement.
	FreshStatus func(kid string, ref statuslist.Ref, now time.Time) error
	// Mine reports whether a key fingerprint is one of the gateway
	// operator's own keys. A valid proof for another trusted key gets the
	// verdict other-owner. Nil means every trusted key is the operator's.
	Mine func(kid string) bool

	once sync.Once
	set  tag.TrustSet
	err  error
}

// trustSet builds the lookup table on first use, so a Trust can be shared by
// many concurrent requests.
func (t *Trust) trustSet() (tag.TrustSet, error) {
	t.once.Do(func() {
		t.set = tag.TrustSet{}
		for _, k := range t.Keys {
			if err := t.set.Add(k); err != nil {
				t.err = err
				return
			}
		}
	})
	return t.set, t.err
}

// revoked adapts the Revoked function to the tag package.
type revoked func(id string) bool

func (r revoked) IsRevoked(id string) bool { return r != nil && r(id) }

// SwapTrust holds the current Trust and can replace it while requests are
// being verified, for a gateway that reloads its keys and revocation lists
// periodically. The zero value holds no trust: Load fails until Store or
// Fail is called, and every request is refused as verifier-unavailable.
type SwapTrust struct {
	cur atomic.Pointer[swapState]
}

type swapState struct {
	trust *Trust
	err   error
}

// Store makes t the current trust.
func (s *SwapTrust) Store(t *Trust) { s.cur.Store(&swapState{trust: t}) }

// Fail records that the trust could not be loaded; requests are refused as
// verifier-unavailable (with err in the detail) until Store succeeds.
func (s *SwapTrust) Fail(err error) { s.cur.Store(&swapState{err: err}) }

// Load returns the current trust or the error of the last failed reload. It
// is the function NewVerifier takes.
func (s *SwapTrust) Load() (*Trust, error) {
	st := s.cur.Load()
	switch {
	case st == nil:
		return nil, errNoTrust
	case st.err != nil:
		return nil, st.err
	}
	return st.trust, nil
}
