package tag

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

// StatusListURI returns the URI an owner key's status list gets when the
// owner did not choose one: a URN, so that nothing pretends to be served at a
// URL. Verifiers match a tag's status claim to a list by this URI, they never
// fetch it; an owner who publishes the list at a URL passes that URL to
// 'agent-tag issue --status-uri' instead.
func StatusListURI(kid string) string {
	return "urn:agent-tag:status-list:" + ShortKeyID(kid)
}

// SignStatusList signs list as the status list of the owner key priv, at the
// given sequence number, in the standard "statuslist+jwt" form. ttl (how long
// a verifier may cache the list) is left out when zero.
func SignStatusList(priv ed25519.PrivateKey, uri string, list *statuslist.List, now time.Time, ttl time.Duration, seq int64) (string, error) {
	c, err := statuslist.Make(uri, list, now, ttl, 0, seq)
	if err != nil {
		return "", err
	}
	return statuslist.Sign(priv, Fingerprint(priv.Public().(ed25519.PublicKey)), c)
}

// ParseStatusList decodes a status list and verifies its signature against
// the trusted key named by its header. A list from an untrusted key fails with
// an error wrapping ErrUntrustedKey, any other defect with ErrStatusBad.
func ParseStatusList(token string, trust TrustSet) (*statuslist.Token, error) {
	t, err := statuslist.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatusBad, err)
	}
	if !isHex(t.KID, 2*fingerprintBytes) {
		return nil, fmt.Errorf("%w: header kid must be a 32 hex character fingerprint", ErrStatusBad)
	}
	pub, ok := trust.Lookup(t.KID)
	if !ok {
		return nil, fmt.Errorf("%w: status list (kid %s)", ErrUntrustedKey, t.KID)
	}
	if !t.VerifySignature(pub) {
		return nil, fmt.Errorf("%w: %w", ErrStatusBad, ErrBadSignature)
	}
	return t, nil
}

// IsStatusList reports whether token is a status list by its header alone, so
// that a file that is one is not read as a revocation list.
func IsStatusList(token string) bool {
	typ, _, err := PeekJWS(token)
	return err == nil && typ == statuslist.Type
}
