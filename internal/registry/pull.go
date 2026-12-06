package registry

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// maxSkew is how far in the future a document's iat may be (clock skew).
const maxSkew = 5 * time.Minute

// Puller fetches sources into a cache.
type Puller struct {
	Fetch  *Fetcher
	Target *Cache
	// Others are caches whose trusted bundles also count for trust while
	// pulling (the machine cache, when pulling into a user's cache).
	Others []*Cache
	Base   tag.TrustSet // owner keys trusted directly
	Orgs   tag.TrustSet // org keys whose bundles are accepted
	// RevocationSeen returns the highest revocation list seq this machine
	// has seen for a short key id; a registry carrying an older list is
	// refused.
	RevocationSeen func(short string) int64
	// StatusSeen is the same for status lists (RFC-to-be 10100).
	StatusSeen func(short string) int64
	Now        time.Time
}

// Result is the outcome of pulling one source.
type Result struct {
	Source    string
	Kind      string // KindIndex or KindBundle, when the document could be read
	KID       string
	Seq       int64
	Expires   time.Time
	Unchanged bool
	Index     *tag.Index
	Bundle    *tag.Bundle
	Tags      int
	RevSeq    int64 // seq of the carried revocation list, 0 when none
	StatusSeq int64 // seq of the carried status list, 0 when none
	AllowSeq  int64 // seq of the carried allow-list, 0 when none
	Err       error
}

type fetched struct {
	src, loc   string
	fromBundle bool // listed by a bundle: must be an index
	doc        string
	typ        string
	err        error
	done       bool
}

// Pull fetches every source, verifies it and stores it in the target cache.
// Bundles are verified first, because they make owner keys trusted; the
// registries a pulled bundle lists are pulled in the same run, and must be
// indexes, so one run fetches a bounded number of documents. A failing source
// does not stop the others; its Result carries the error and nothing of it is
// cached. Concurrent pulls into the same cache wait for each other.
func (p *Puller) Pull(sources []string) ([]Result, error) {
	unlock, err := p.Target.lock()
	if err != nil {
		return nil, fmt.Errorf("lock the registry cache %s: %w", p.Target.Dir, err)
	}
	defer unlock()
	existing, err := Load(append([]*Cache{p.Target}, p.Others...), LoadOptions{Base: p.Base, Orgs: p.Orgs, Now: p.Now, Lenient: true})
	if err != nil {
		return nil, err
	}
	owners := map[string][]ed25519.PublicKey{} // org key fingerprint -> owners of its newest bundle
	for _, b := range existing.Bundles {
		if !b.Expired(p.Now) {
			owners[b.Bundle.KID] = b.Bundle.OwnerKeys()
		}
	}
	var queue []*fetched
	queued := map[string]bool{}
	enqueue := func(src string, fromBundle bool) {
		src = Normalize(src)
		if !queued[src] {
			queued[src] = true
			queue = append(queue, &fetched{src: src, loc: DocumentLocation(src), fromBundle: fromBundle})
		}
	}
	for _, s := range sources {
		enqueue(s, false)
	}
	results := map[*fetched]*Result{}
	// Fetch documents and process bundles until no bundle adds a source.
	for i := 0; ; {
		for ; i < len(queue); i++ {
			p.fetchDoc(queue[i])
		}
		progressed := false
		for _, f := range queue {
			if f.done || f.err != nil || f.typ != tag.BundleType {
				continue
			}
			f.done, progressed = true, true
			if f.fromBundle {
				f.err = fmt.Errorf("%s is listed as a registry by a trust bundle, but it is a trust bundle itself; a bundle may only list registries", f.loc)
				continue
			}
			res := p.pullBundle(f)
			results[f] = res
			if res.Err == nil {
				owners[res.Bundle.KID] = res.Bundle.OwnerKeys()
				for _, r := range res.Bundle.Registries {
					loc, err := Resolve(f.loc, r)
					if err != nil {
						bad := &fetched{src: r, err: fmt.Errorf("registry %q listed by the trust bundle %s: %w", r, f.src, err)}
						queue = append(queue, bad)
						continue
					}
					enqueue(loc, true)
				}
			}
		}
		if !progressed {
			break
		}
	}
	trust := tag.TrustSet{}
	for k, v := range p.Base {
		trust[k] = v
	}
	for _, keys := range owners {
		for _, k := range keys {
			_ = trust.Add(k) // a colliding key stays untrusted; its index then fails as untrusted
		}
	}
	out := make([]Result, 0, len(queue))
	for _, f := range queue {
		switch {
		case f.err != nil:
			out = append(out, Result{Source: f.src, Err: f.err})
		case f.typ == tag.BundleType:
			out = append(out, *results[f])
		case f.typ == tag.IndexType:
			out = append(out, *p.pullIndex(f, trust))
		default:
			out = append(out, Result{Source: f.src, Err: fmt.Errorf("%s is not a registry index or trust bundle (typ %q)", f.loc, f.typ)})
		}
	}
	return out, nil
}

func (p *Puller) fetchDoc(f *fetched) {
	if f.err != nil {
		return
	}
	data, err := p.Fetch.Get(f.loc, maxDocument)
	if err != nil {
		f.err = err
		return
	}
	f.doc = strings.TrimSpace(string(data))
	f.typ, _, f.err = tag.PeekJWS(f.doc)
}

// checkFresh refuses an expired document or one signed in the future.
func (p *Puller) checkFresh(v tag.Validity) error {
	if p.Now.Unix() >= v.ExpiresAt {
		return fmt.Errorf("%w: expired at %s (the publisher has to publish a new one)", tag.ErrRegistryBad, stamp(time.Unix(v.ExpiresAt, 0)))
	}
	if p.Now.Add(maxSkew).Unix() < v.IssuedAt {
		return fmt.Errorf("%w: signed in the future (%s); check the clock", tag.ErrRegistryBad, stamp(time.Unix(v.IssuedAt, 0)))
	}
	return nil
}

// checkSeq refuses a document older than one already pulled into the target
// cache, and one with the same seq but different content. It returns the
// cached entry when the document is unchanged.
func (p *Puller) checkSeq(kind, kid string, seq int64, doc string) (*Entry, error) {
	seen, err := p.Target.seen()
	if err != nil {
		return nil, err
	}
	if floor := seen[kind+":"+kid]; seq < floor {
		return nil, fmt.Errorf("%w: seq %d is older than seq %d, already pulled here", ErrRollback, seq, floor)
	}
	cur, err := p.Target.lookup(kind, kid)
	if err != nil || cur == nil {
		return nil, nil //nolint:nilerr // an entry that cannot be read is no cached entry; the rollback check above already ran
	}
	if cur.Document == doc {
		return cur, nil
	}
	if seq == seen[kind+":"+kid] {
		return nil, fmt.Errorf("%w: seq %d was already pulled here with different content", ErrRollback, seq)
	}
	return nil, nil
}

func (p *Puller) pullBundle(f *fetched) *Result {
	res := &Result{Source: f.src, Kind: KindBundle}
	_, kid, _ := tag.PeekJWS(f.doc)
	b, err := tag.ParseBundle(f.doc, p.Orgs)
	if tag.IsUntrusted(err) {
		res.Err = fmt.Errorf("trust bundle signed by key %s, which is not a trusted org key here (trust it with 'agent-tag trust --org <its public key file>' after checking its fingerprint %s)", tag.ShortKeyID(kid), kid)
		return res
	}
	if err == nil {
		err = p.checkFresh(b.Validity)
	}
	var cur *Entry
	if err == nil {
		cur, err = p.checkSeq(KindBundle, b.KID, b.Seq, f.doc)
	}
	if err == nil {
		err = p.Target.save(KindBundle, b.KID, Entry{Source: f.src, Pulled: stamp(p.Now), Document: f.doc})
	}
	if err == nil {
		err = p.Target.noteSeen(KindBundle, b.KID, b.Seq)
	}
	if err != nil {
		res.Err = err
		return res
	}
	res.KID, res.Seq, res.Expires, res.Bundle, res.Unchanged = b.KID, b.Seq, time.Unix(b.ExpiresAt, 0).UTC(), b, cur != nil
	return res
}

func (p *Puller) pullIndex(f *fetched, trust tag.TrustSet) *Result {
	res := &Result{Source: f.src, Kind: KindIndex}
	x, err := tag.ParseIndex(f.doc, trust)
	if tag.IsUntrusted(err) {
		_, kid, _ := tag.PeekJWS(f.doc)
		where, _ := Resolve(f.loc, keyPath(tag.ShortKeyID(kid)))
		res.Err = fmt.Errorf("registry signed by key %s, which is not trusted here: check its fingerprint %s with the owner, then 'agent-tag trust' its public key (%s), or use an org trust bundle that lists it",
			tag.ShortKeyID(kid), kid, where)
		return res
	}
	if err == nil {
		err = p.checkFresh(x.Validity)
	}
	var cur *Entry
	if err == nil {
		cur, err = p.checkSeq(KindIndex, x.KID, x.Seq, f.doc)
	}
	var files map[string][]byte
	var r *Registry
	if err == nil {
		files, err = p.fetchFiles(f, x, trust)
	}
	if err == nil {
		r, err = verifyEntry(Entry{Source: f.src, Document: f.doc, Files: files}, trust)
	}
	if err == nil {
		err = p.Target.save(KindIndex, x.KID, Entry{Source: f.src, Pulled: stamp(p.Now), Document: f.doc, Files: files})
	}
	if err == nil {
		err = p.Target.noteSeen(KindIndex, x.KID, x.Seq)
	}
	if err != nil {
		res.Err = err
		return res
	}
	res.KID, res.Seq, res.Expires, res.Index, res.Unchanged = x.KID, x.Seq, time.Unix(x.ExpiresAt, 0).UTC(), x, cur != nil
	res.Tags, res.RevSeq, res.StatusSeq, res.AllowSeq = len(r.Tags()), r.revSeq, r.stSeq, r.alSeq
	return res
}

// fetchFiles fetches the files of an index that this implementation uses,
// reusing cached copies with the same SHA-256, and checks each one: size and
// hash against the index, then its content against the index's key.
func (p *Puller) fetchFiles(f *fetched, x *tag.Index, trust tag.TrustSet) (map[string][]byte, error) {
	pub, _ := trust.Lookup(x.KID)
	short, fp := tag.KeyID(pub), tag.Fingerprint(pub)
	if err := checkSizes(x, short); err != nil {
		return nil, err
	}
	cached := map[string][]byte{}
	if cur, err := p.Target.lookup(KindIndex, x.KID); err == nil && cur != nil {
		cached = cur.Files
	}
	files := map[string][]byte{}
	for _, file := range x.Files {
		if !known(file.Path, short) {
			continue
		}
		data, ok := cached[file.Path]
		if !ok || matches(file, data) != nil {
			loc, err := Resolve(f.loc, file.Path)
			if err != nil {
				return nil, err
			}
			if data, err = p.Fetch.Get(loc, file.Size); err != nil {
				return nil, fmt.Errorf("file %s: %w", file.Path, err)
			}
			if err := matches(file, data); err != nil {
				return nil, err
			}
		}
		if err := p.checkContent(file.Path, data, pub, short, fp); err != nil {
			return nil, err
		}
		files[file.Path] = data
	}
	return files, nil
}

// checkContent verifies a registry file against the key that signed the
// index: the published key is that key, tags verify with it, and the
// revocation list verifies with it and is not older than one seen here.
func (p *Puller) checkContent(path string, data []byte, pub ed25519.PublicKey, short, fp string) error {
	text := string(data)
	switch {
	case path == keyPath(short):
		k, err := tag.ParsePublicKey(text)
		if err != nil || !bytes.Equal(k, pub) {
			return fmt.Errorf("%w: %s is not the key that signed the index", tag.ErrRegistryBad, path)
		}
	case path == jwksPath:
		keys, err := tag.ParseJWKSet(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if len(keys) != 1 || !keys[0].Equal(pub) {
			return fmt.Errorf("%w: %s must hold exactly the key that signed the index", tag.ErrRegistryBad, path)
		}
	case path == revocationPath(short):
		l, err := tag.ParseRevocationList(text, trustOf(pub))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if p.RevocationSeen != nil {
			if floor := p.RevocationSeen(short); l.Seq < floor {
				return fmt.Errorf("%w: %s has seq %d, but revocation list seq %d of this key was already seen here", ErrRollback, path, l.Seq, floor)
			}
		}
	case path == statusPath(short):
		l, err := tag.ParseStatusList(text, trustOf(pub))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if p.StatusSeen != nil {
			if lowest := p.StatusSeen(short); l.Seq() < lowest {
				return fmt.Errorf("%w: %s has seq %d, but status list seq %d of this key was already seen here", ErrRollback, path, l.Seq(), lowest)
			}
		}
	case path == allowListPath(short):
		if _, err := tag.ParseAllowList(text, trustOf(pub)); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	default: // tags/<id>.tag
		id := strings.TrimSuffix(strings.TrimPrefix(path, "tags/"), ".tag")
		t, err := tag.Parse(text)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if t.ID != id || (t.KID != fp && t.KID != short) || !t.VerifySignature(pub) {
			return fmt.Errorf("%w: %s is not tag %s signed by key %s", tag.ErrRegistryBad, path, id, short)
		}
	}
	return nil
}
