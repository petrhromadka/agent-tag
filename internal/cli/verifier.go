package cli

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ErrRevocationsRequired reports that the machine policy requires a fresh
// revocation list that is not available.
var ErrRevocationsRequired = errors.New("machine policy requires a current revocation list")

// verifier is what tags are checked against: the trusted keys and revocation
// lists, from the machine policy when this machine has one, otherwise from
// the user's store, plus what pulled registries and trust bundles add.
type verifier struct {
	trust  tag.TrustSet
	revs   tag.Revocations
	policy *policy.Policy
	regs   *registry.Set
	orgs   int // number of org keys whose trust bundles count
}

// trustRoots are the keys verification starts from and the caches of pulled
// registries that may add to them.
type trustRoots struct {
	policy *policy.Policy
	base   tag.TrustSet // owner keys trusted directly
	orgs   tag.TrustSet // org keys whose trust bundles count
	user   *registry.Cache
	mach   *registry.Cache // machine cache, under a machine policy
	files  []string        // revocation list files of the machine policy
}

// caches returns the registry caches to read, the machine cache first.
func (r *trustRoots) caches() []*registry.Cache {
	if r.mach != nil {
		return []*registry.Cache{r.mach, r.user}
	}
	return []*registry.Cache{r.user}
}

// loadRoots reads the machine policy or the user's store. pub (only without a
// machine policy) replaces the store's trusted keys and disables trust
// bundles.
func loadRoots(s *store.Store, pub []string) (*trustRoots, error) {
	pol, err := policy.Load()
	if err != nil {
		return nil, err
	}
	r := &trustRoots{policy: pol, user: &registry.Cache{Dir: s.RegistryDir(), Mode: 0o600}}
	if pol == nil {
		if r.base, err = s.Trust(pub...); err != nil {
			return nil, err
		}
		r.orgs = tag.TrustSet{}
		if len(pub) == 0 {
			if r.orgs, err = s.OrgTrust(); err != nil {
				return nil, err
			}
		}
		return r, nil
	}
	if len(pub) > 0 {
		return nil, fmt.Errorf("the machine policy in %s decides which owner keys are trusted; --pub is not allowed", pol.Dir)
	}
	if r.base, err = pol.Trust(); err != nil {
		return nil, err
	}
	if r.orgs, err = pol.OrgTrust(); err != nil {
		return nil, err
	}
	if r.files, err = pol.RevocationFiles(); err != nil {
		return nil, err
	}
	r.mach = &registry.Cache{Dir: pol.CacheDir(), Mode: 0o644, Check: pol.Check}
	return r, nil
}

// loadVerifier builds the verifier. pub (only without a machine policy)
// replaces the store's trusted keys; revFiles are extra revocation lists.
// Trust is the base trust plus the owners of trusted, unexpired bundles in
// the registry caches. Revocation lists from the machine policy, the store,
// pulled registries and revFiles all apply: a list can only revoke tags of
// its own key, so more lists can only refuse more.
func (a *App) loadVerifier(s *store.Store, pub, revFiles []string) (*verifier, error) {
	roots, err := loadRoots(s, pub)
	if err != nil {
		return nil, err
	}
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{Base: roots.base, Orgs: roots.orgs, Now: time.Now()})
	if err != nil {
		return nil, err
	}
	var lists []store.RevocationSource
	for _, r := range regs.Indexes {
		if rl := r.Revocations(); rl != "" {
			lists = append(lists, store.RevocationSource{Name: "revocation list of the registry " + r.Source, Token: rl})
		}
	}
	revs, err := s.Revocations(regs.Trust, append(roots.files, revFiles...), lists...)
	if err != nil {
		return nil, err
	}
	return &verifier{trust: regs.Trust, revs: revs, policy: roots.policy, regs: regs, orgs: len(roots.orgs)}, nil
}

// resolve turns a tag reference into a serialized tag: the store's own tags
// first, then, for a tag id, the pulled registry of the key in the id. from
// names the registry when the tag came from one.
func (v *verifier) resolve(s *store.Store, ref string, stdin io.Reader) (token, from string, err error) {
	token, err = s.Resolve(ref, stdin)
	if err == nil || !errors.Is(err, store.ErrTagNotFound) {
		return token, "", err
	}
	if tok, r := v.regs.Tag(ref); r != nil {
		return tok, r.Source, nil
	}
	if tok, src := v.regs.UntrustedTag(ref); tok != "" {
		return tok, src, nil // verification reports the key as not trusted
	}
	return "", "", fmt.Errorf("%w, nor in a pulled registry of its key (run 'agent-tag pull')", err)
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
	if errors.Is(err, tag.ErrUntrustedKey) && len(v.regs.Bundles) == 0 && v.orgs > 0 {
		err = fmt.Errorf("%w (no trust bundle has been pulled yet: run 'agent-tag pull')", err)
	}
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

// freshList fails closed unless the revocation data of the key kid is
// current: its newest list was signed at most maxAge ago, or an unexpired
// registry index of the key signed at most maxAge ago carries that same list
// (or, when the key has no list at all, carries none).
func (v *verifier) freshList(kid string, now time.Time, maxAge time.Duration) error {
	short := tag.ShortKeyID(kid)
	var list *tag.RevocationList
	for _, l := range v.revs {
		if tag.ShortKeyID(l.KID) == short {
			list = l
		}
	}
	var current time.Time
	var listSeq int64
	if list != nil {
		current, listSeq = list.SignedAt(), list.Seq
	}
	if at, ok := v.regs.Vouched(kid, listSeq, now); ok && at.After(current) {
		current = at
	}
	switch {
	case current.IsZero():
		return fmt.Errorf("%w: no revocation list of key %s is available (pull the owner's registry with 'agent-tag pull', or put the owner's list in %s/revocations)",
			ErrRevocationsRequired, short, v.policy.Dir)
	case now.Sub(current) > maxAge:
		return fmt.Errorf("%w: the revocation data of key %s is from %s, more than %s ago (the owner re-publishes the registry with 'agent-tag publish' or re-signs the list with 'agent-tag revoke --refresh'; then run 'agent-tag pull')",
			ErrRevocationsRequired, short, current.Format(time.RFC3339), maxAge)
	}
	return nil
}

// registryNote warns when the pulled registry of a tag's key is out of date.
func (v *verifier) registryNote(t *tag.Tag, now time.Time) string {
	r := v.regs.Registry(t.KID)
	switch {
	case r == nil:
		return ""
	case r.Expired(now):
		return fmt.Sprintf("the pulled registry of key %s (%s) expired at %s; run 'agent-tag pull'",
			r.Short(), r.Source, time.Unix(r.Index.ExpiresAt, 0).UTC().Format(time.RFC3339))
	case r.Stale(now):
		return fmt.Sprintf("the pulled registry of key %s (%s) is past its next update (%s); run 'agent-tag pull'",
			r.Short(), r.Source, time.Unix(r.Index.NextUpdate, 0).UTC().Format(time.RFC3339))
	}
	return ""
}

// policyNote describes where trust comes from, for verify's output.
func (v *verifier) policyNote(t *tag.Tag) string {
	note := ""
	if v.policy != nil {
		note = "machine policy " + v.policy.Dir
	}
	if t == nil {
		return note
	}
	if b := v.regs.ViaBundle[tag.ShortKeyID(t.KID)]; b != nil {
		via := fmt.Sprintf("trust bundle of org key %s (seq %d, %s)", tag.ShortKeyID(b.Bundle.KID), b.Bundle.Seq, b.Source)
		if b.Bundle.Name != "" {
			via = fmt.Sprintf("trust bundle %q of org key %s (seq %d, %s)", b.Bundle.Name, tag.ShortKeyID(b.Bundle.KID), b.Bundle.Seq, b.Source)
		}
		if note != "" {
			return note + ", " + via
		}
		return via
	}
	return note
}

// printProblems prints the entries a lenient load skipped.
func (a *App) printProblems(regs *registry.Set) {
	for _, p := range regs.Problems {
		a.errorf("note: skipped %s", p)
	}
}
