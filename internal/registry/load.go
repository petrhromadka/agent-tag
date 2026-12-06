package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ErrRollback reports a cached or fetched document older than one already
// seen for the same key.
var ErrRollback = fmt.Errorf("%w: rollback", tag.ErrRegistryBad)

// Registry is a verified cached index: the owner's files, each checked against
// the index.
type Registry struct {
	Source string
	Pulled string
	Index  *tag.Index
	pub    ed25519.PublicKey
	files  map[string][]byte
	revSeq int64 // seq of the carried revocation list, 0 when there is none
	stSeq  int64 // seq of the carried status list, 0 when there is none
	alSeq  int64 // seq of the carried allow-list, 0 when there is none
}

// Short returns the owner's short key id.
func (r *Registry) Short() string { return tag.KeyID(r.pub) }

// Tag returns the token of a tag the registry publishes.
func (r *Registry) Tag(id string) (string, bool) {
	data, ok := r.files[tagPath(id)]
	return strings.TrimSpace(string(data)), ok
}

// Tags returns every tag token the registry publishes, ordered by path.
func (r *Registry) Tags() []string {
	var paths []string
	for p := range r.files {
		if strings.HasPrefix(p, "tags/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.TrimSpace(string(r.files[p])))
	}
	return out
}

// Revocations returns the serialized revocation list the registry carries, or
// "" when it carries none.
func (r *Registry) Revocations() string {
	return strings.TrimSpace(string(r.files[revocationPath(r.Short())]))
}

// StatusList returns the serialized status list the registry carries, or ""
// when it carries none.
func (r *Registry) StatusList() string {
	return strings.TrimSpace(string(r.files[statusPath(r.Short())]))
}

// StatusSeq returns the seq of the carried status list and whether there is
// one.
func (r *Registry) StatusSeq() (int64, bool) { return r.stSeq, r.stSeq > 0 }

// AllowList returns the serialized allow-list the registry carries, or "" when
// it carries none.
func (r *Registry) AllowList() string {
	return strings.TrimSpace(string(r.files[allowListPath(r.Short())]))
}

// AllowListSeq returns the seq of the carried allow-list and whether there is
// one.
func (r *Registry) AllowListSeq() (int64, bool) { return r.alSeq, r.alSeq > 0 }

// RevocationSeq returns the seq of the carried revocation list and whether
// there is one.
func (r *Registry) RevocationSeq() (int64, bool) { return r.revSeq, r.revSeq > 0 }

// Expired reports whether the index is past its exp.
func (r *Registry) Expired(now time.Time) bool { return now.Unix() >= r.Index.ExpiresAt }

// Stale reports whether the index is past its next_update.
func (r *Registry) Stale(now time.Time) bool { return now.Unix() >= r.Index.NextUpdate }

// TrustedBundle is a verified cached org trust bundle.
type TrustedBundle struct {
	Source string
	Bundle *tag.Bundle
}

// Expired reports whether the bundle is past its exp; an expired bundle
// makes no key trusted.
func (b *TrustedBundle) Expired(now time.Time) bool { return now.Unix() >= b.Bundle.ExpiresAt }

// Registries returns the bundle's registry sources resolved against the
// bundle's own location.
func (b *TrustedBundle) Registries() []string {
	var out []string
	for _, r := range b.Bundle.Registries {
		if loc, err := Resolve(DocumentLocation(b.Source), r); err == nil {
			out = append(out, Normalize(loc))
		}
	}
	return out
}

// Set is what the caches contribute to verification: for each signing key
// the cached document with the highest seq, verified, and the trust that
// results.
type Set struct {
	// Trust is the base trust plus the owners of unexpired trusted bundles.
	Trust tag.TrustSet
	// Approvers is the base approver trust plus the approvers of unexpired
	// trusted bundles. Approver keys are a trust set of their own: a key
	// here is not an owner key, and the other way round.
	Approvers tag.TrustSet
	// Bundles holds the newest bundle per org key, expired ones included.
	Bundles []*TrustedBundle
	// Indexes holds the newest index per owner key, by short key id.
	Indexes map[string]*Registry
	// ViaBundle names, per short key id, the bundle that made a key trusted
	// when the base trust did not already include it.
	ViaBundle map[string]*TrustedBundle
	// Problems lists the entries a lenient load skipped.
	Problems []string
	// untrusted holds cached indexes whose signer is not (or no longer)
	// trusted, by short key id. They are not verified and are used only to
	// find a tag by id, which then fails verification as untrusted instead
	// of looking unknown.
	untrusted map[string]Entry
}

// LoadOptions controls Load.
type LoadOptions struct {
	Base tag.TrustSet // owner keys trusted directly
	// BaseApprovers are the approver keys trusted directly.
	BaseApprovers tag.TrustSet
	Orgs          tag.TrustSet // org keys whose bundles are accepted
	Now           time.Time
	Lenient       bool // skip entries that fail verification, listing them in Problems
}

// Load verifies everything in the caches. Entries signed by a key that is not
// (or no longer) trusted are skipped. An entry that fails verification, or
// that is older than one already seen, is an error, unless Lenient is set.
func Load(caches []*Cache, opts LoadOptions) (*Set, error) {
	set := &Set{Trust: tag.TrustSet{}, Approvers: tag.TrustSet{}, Indexes: map[string]*Registry{}, ViaBundle: map[string]*TrustedBundle{}, untrusted: map[string]Entry{}}
	for k, v := range opts.Base {
		set.Trust[k] = v
	}
	for k, v := range opts.BaseApprovers {
		set.Approvers[k] = v
	}
	fail := func(err error) error {
		if opts.Lenient {
			set.Problems = append(set.Problems, err.Error())
			return nil
		}
		return err
	}
	var all []cached
	seen := map[*Cache]map[string]int64{}
	for _, c := range caches {
		entries, problems, err := c.entries()
		if err == nil {
			seen[c], err = c.seen()
		}
		if err != nil {
			if err := fail(fmt.Errorf("registry cache %s: %w", c.Dir, err)); err != nil {
				return nil, err
			}
			continue
		}
		for _, p := range problems {
			if err := fail(p); err != nil {
				return nil, err
			}
		}
		all = append(all, entries...)
	}
	rollback := func(e cached, kid string, seq int64) error {
		if floor := seen[e.cache][e.kind+":"+kid]; seq < floor {
			return fmt.Errorf("%w: %s has seq %d, but seq %d was already pulled here", ErrRollback, e.path, seq, floor)
		}
		return nil
	}

	newestBundle := map[string]*TrustedBundle{}
	for _, e := range all {
		if e.kind != KindBundle {
			continue
		}
		b, err := tag.ParseBundle(e.entry.Document, opts.Orgs)
		if tag.IsUntrusted(err) {
			continue
		}
		if err == nil {
			err = rollback(e, b.KID, b.Seq)
		}
		if err != nil {
			if err := fail(fmt.Errorf("%s: %w (run 'agent-tag pull' to refresh it)", e.path, err)); err != nil {
				return nil, err
			}
			continue
		}
		if cur := newestBundle[b.KID]; cur == nil || b.Seq > cur.Bundle.Seq {
			newestBundle[b.KID] = &TrustedBundle{Source: e.entry.Source, Bundle: b}
		}
	}
	for _, b := range newestBundle {
		set.Bundles = append(set.Bundles, b)
	}
	sort.Slice(set.Bundles, func(i, j int) bool { return set.Bundles[i].Bundle.KID < set.Bundles[j].Bundle.KID })
	for _, b := range set.Bundles {
		if b.Expired(opts.Now) {
			continue
		}
		for _, pub := range b.Bundle.OwnerKeys() {
			short := tag.KeyID(pub)
			if _, ok := set.Trust.Lookup(tag.Fingerprint(pub)); ok {
				continue
			}
			if err := set.Trust.Add(pub); err != nil {
				if err := fail(fmt.Errorf("trust bundle %s: %w", b.Source, err)); err != nil {
					return nil, err
				}
				continue
			}
			set.ViaBundle[short] = b
		}
		for _, pub := range b.Bundle.ApproverKeys() {
			if err := set.Approvers.Add(pub); err != nil {
				if err := fail(fmt.Errorf("trust bundle %s: approver: %w", b.Source, err)); err != nil {
					return nil, err
				}
			}
		}
	}

	for _, e := range all {
		if e.kind != KindIndex {
			continue
		}
		r, err := verifyEntry(e.entry, set.Trust)
		if tag.IsUntrusted(err) {
			if _, kid, perr := tag.PeekJWS(e.entry.Document); perr == nil {
				set.untrusted[tag.ShortKeyID(kid)] = e.entry
			}
			continue
		}
		if err == nil {
			err = rollback(e, r.Index.KID, r.Index.Seq)
		}
		if err != nil {
			if err := fail(fmt.Errorf("%s: %w (run 'agent-tag pull' to refresh it)", e.path, err)); err != nil {
				return nil, err
			}
			continue
		}
		short := r.Short()
		if cur := set.Indexes[short]; cur == nil || r.Index.Seq > cur.Index.Seq {
			set.Indexes[short] = r
		}
	}
	return set, nil
}

// verifyEntry verifies a cached index against trust and checks that every
// file it lists and this implementation uses is present with the listed size
// and SHA-256.
func verifyEntry(e Entry, trust tag.TrustSet) (*Registry, error) {
	x, err := tag.ParseIndex(e.Document, trust)
	if err != nil {
		return nil, err
	}
	pub, _ := trust.Lookup(x.KID)
	r := &Registry{Source: e.Source, Pulled: e.Pulled, Index: x, pub: pub, files: map[string][]byte{}}
	if err := checkSizes(x, r.Short()); err != nil {
		return nil, err
	}
	for _, f := range x.Files {
		if !known(f.Path, r.Short()) {
			continue
		}
		data, ok := e.Files[f.Path]
		if !ok {
			return nil, fmt.Errorf("%w: file %s listed in the index is missing", tag.ErrRegistryBad, f.Path)
		}
		if err := matches(f, data); err != nil {
			return nil, err
		}
		r.files[f.Path] = data
	}
	if rl := r.Revocations(); rl != "" {
		l, err := tag.ParseRevocationList(rl, trustOf(pub))
		if err != nil {
			return nil, err
		}
		r.revSeq = l.Seq
	}
	if sl := r.StatusList(); sl != "" {
		l, err := tag.ParseStatusList(sl, trustOf(pub))
		if err != nil {
			return nil, err
		}
		r.stSeq = l.Seq()
	}
	if al := r.AllowList(); al != "" {
		l, err := tag.ParseAllowList(al, trustOf(pub))
		if err != nil {
			return nil, err
		}
		r.alSeq = l.Seq
	}
	return r, nil
}

// known reports whether a listed path is one this implementation fetches and
// uses for the key with short id short. Other paths are ignored, so a newer
// publisher can add files without breaking older verifiers.
func known(path, short string) bool {
	switch {
	case path == keyPath(short), path == jwksPath, path == revocationPath(short), path == statusPath(short), path == allowListPath(short):
		return true
	case strings.HasPrefix(path, "tags/") && strings.HasSuffix(path, ".tag") && strings.Count(path, "/") == 1:
		return tag.IsID(strings.TrimSuffix(strings.TrimPrefix(path, "tags/"), ".tag"))
	}
	return false
}

// Size limits for the files of a registry that this implementation uses. A
// tag with every member at its maximum is about 50 KiB.
const (
	maxTagFile = 64 << 10
	// maxStatusFile bounds a status list token. Even the largest list
	// compresses to far less; the bound only stops a huge file being fetched.
	maxStatusFile = 8 << 20
	maxRegistry   = 64 << 20
)

// checkSizes refuses an index whose used files are larger than a tag can be,
// or larger than maxRegistry together, before anything is fetched or stored.
func checkSizes(x *tag.Index, short string) error {
	var total int64
	for _, f := range x.Files {
		if !known(f.Path, short) {
			continue
		}
		if f.Path == statusPath(short) && f.Size > maxStatusFile {
			return fmt.Errorf("%w: %s is larger than a status list can be (%d bytes)", tag.ErrRegistryBad, f.Path, f.Size)
		}
		if strings.HasPrefix(f.Path, "tags/") && f.Size > maxTagFile {
			return fmt.Errorf("%w: %s is larger than a tag can be (%d bytes)", tag.ErrRegistryBad, f.Path, f.Size)
		}
		if total += f.Size; total > maxRegistry {
			return fmt.Errorf("%w: the files of the registry exceed %d MiB", tag.ErrRegistryBad, maxRegistry>>20)
		}
	}
	return nil
}

// matches checks a file's size and SHA-256 against its index entry.
func matches(f tag.File, data []byte) error {
	if int64(len(data)) != f.Size {
		return fmt.Errorf("%w: file %s has %d bytes, the index says %d", tag.ErrRegistryBad, f.Path, len(data), f.Size)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != f.SHA256 {
		return fmt.Errorf("%w: file %s does not match its SHA-256 in the index", tag.ErrRegistryBad, f.Path)
	}
	return nil
}

// Tag finds a tag by id in the registry of the key the id names.
func (s *Set) Tag(id string) (string, *Registry) {
	kid, ok := tag.KeyIDFromTagID(id)
	if !ok {
		return "", nil
	}
	r := s.Indexes[tag.ShortKeyID(kid)]
	if r == nil || (len(kid) == 32 && r.Index.KID != kid) {
		return "", nil
	}
	tok, ok := r.Tag(id)
	if !ok {
		return "", nil
	}
	return tok, r
}

// UntrustedTag finds a tag by id in a cached registry whose signer is not
// trusted. Nothing about it is verified: the caller must verify the tag,
// which then fails because its key is not trusted.
func (s *Set) UntrustedTag(id string) (token, source string) {
	kid, ok := tag.KeyIDFromTagID(id)
	if !ok {
		return "", ""
	}
	e, ok := s.untrusted[tag.ShortKeyID(kid)]
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(string(e.Files[tagPath(id)])), e.Source
}

// Registry returns the newest verified registry of a key (short key id or
// fingerprint), if one is cached.
func (s *Set) Registry(kid string) *Registry {
	r := s.Indexes[tag.ShortKeyID(kid)]
	if r == nil || (len(kid) == 32 && r.Index.KID != kid) {
		return nil
	}
	return r
}

// Vouched returns when a registry index last vouched that the key's current
// revocation list is the one with seq listSeq (0: the key has no list): the
// iat of an unexpired index of the key that carries exactly that list.
func (s *Set) Vouched(kid string, listSeq int64, now time.Time) (time.Time, bool) {
	r := s.Registry(kid)
	if r == nil || r.Expired(now) || r.revSeq != listSeq {
		return time.Time{}, false
	}
	return time.Unix(r.Index.IssuedAt, 0).UTC(), true
}

// VouchedStatus returns when a registry index last vouched that the key's
// current status list is the one with seq listSeq (0: the key has none): the
// iat of an unexpired index of the key that carries exactly that list.
func (s *Set) VouchedStatus(kid string, listSeq int64, now time.Time) (time.Time, bool) {
	r := s.Registry(kid)
	if r == nil || r.Expired(now) || r.stSeq != listSeq {
		return time.Time{}, false
	}
	return time.Unix(r.Index.IssuedAt, 0).UTC(), true
}
