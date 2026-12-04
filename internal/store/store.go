// Package store holds the local agent-tag state: owner keys, trusted public
// keys, issued tags and revocation lists.
package store

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// EnvHome overrides the state directory.
const EnvHome = "AGENT_TAG_HOME"

// Store is a state directory laid out as:
//
//	keys/<kid>.key  owner private keys (mode 0600)
//	keys/<kid>.pub  owner public keys
//	trusted/*.pub   public keys this machine accepts tags from
//	tags/<id>.tag   tags issued or imported on this machine
//	revocations/<kid>.rl  signed revocation lists
//	state/revocation-seq.json  highest revocation list seq seen per key
type Store struct{ Root string }

// DefaultRoot returns $AGENT_TAG_HOME or the per-OS user config directory.
func DefaultRoot() (string, error) {
	if v := os.Getenv(EnvHome); v != "" {
		return v, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate config dir (set %s): %w", EnvHome, err)
	}
	return filepath.Join(dir, "agent-tag"), nil
}

// Open returns the store at root, or the default root when root is empty.
func Open(root string) (*Store, error) {
	if root == "" {
		var err error
		if root, err = DefaultRoot(); err != nil {
			return nil, err
		}
	}
	return &Store{Root: root}, nil
}

func (s *Store) dir(name string) string { return filepath.Join(s.Root, name) }

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_ = tmp.Chmod(mode) // best effort: not supported on Windows
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// SaveKeyPair writes a new key pair and trusts its public key locally.
func (s *Store) SaveKeyPair(pub ed25519.PublicKey, priv ed25519.PrivateKey) (string, error) {
	kid := tag.KeyID(pub)
	if _, err := os.Stat(filepath.Join(s.dir("keys"), kid+".key")); err == nil {
		return "", fmt.Errorf("key %s already exists", kid)
	}
	if err := writeFile(filepath.Join(s.dir("keys"), kid+".key"), []byte(tag.EncodePrivateKey(priv)), 0o600); err != nil {
		return "", err
	}
	pubText := []byte(tag.EncodePublicKey(pub))
	if err := writeFile(filepath.Join(s.dir("keys"), kid+".pub"), pubText, 0o644); err != nil {
		return "", err
	}
	return kid, writeFile(filepath.Join(s.dir("trusted"), kid+".pub"), pubText, 0o644)
}

// LoadPrivate resolves ref to a private key. An empty ref selects the only
// key in the store; otherwise ref is a short key id, a fingerprint, or a path
// to a key file.
func (s *Store) LoadPrivate(ref string) (ed25519.PrivateKey, error) {
	path := ref
	switch {
	case ref == "":
		matches, _ := filepath.Glob(filepath.Join(s.dir("keys"), "*.key"))
		if len(matches) == 0 {
			return nil, errors.New("no owner key found; run 'agent-tag keygen' first")
		}
		if len(matches) > 1 {
			return nil, errors.New("several owner keys found; choose one with --key <key id>")
		}
		path = matches[0]
	case isKeyID(ref):
		path = filepath.Join(s.dir("keys"), tag.ShortKeyID(ref)+".key")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	priv, err := tag.ParsePrivateKey(string(data))
	if err != nil {
		return nil, err
	}
	if len(ref) == 32 && isKeyID(ref) && tag.Fingerprint(priv.Public().(ed25519.PublicKey)) != ref {
		return nil, fmt.Errorf("the key stored as %s does not have fingerprint %s", tag.ShortKeyID(ref), ref)
	}
	return priv, nil
}

// isKeyID reports whether s is a short key id (12 hex) or a fingerprint (32 hex).
func isKeyID(s string) bool {
	if len(s) != 12 && len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// Trust loads every trusted public key plus any extra key files. When only
// is non-empty the stored keys are ignored and just those files are trusted.
func (s *Store) Trust(only ...string) (tag.TrustSet, error) {
	set := tag.TrustSet{}
	files := only
	if len(only) == 0 {
		files, _ = filepath.Glob(filepath.Join(s.dir("trusted"), "*.pub"))
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read public key: %w", err)
		}
		pub, err := tag.ParsePublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := set.Add(pub); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// AddTrusted copies the public key in file into the trusted directory.
func (s *Store) AddTrusted(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	pub, err := tag.ParsePublicKey(string(data))
	if err != nil {
		return "", err
	}
	kid := tag.KeyID(pub)
	return kid, writeFile(filepath.Join(s.dir("trusted"), kid+".pub"), []byte(tag.EncodePublicKey(pub)), 0o644)
}

// SaveTag stores a serialized tag under its id, readable only by its owner:
// whoever holds the token can launch under it with a launcher that trusts
// the owner key.
func (s *Store) SaveTag(t *tag.Tag) error {
	return writeFile(filepath.Join(s.dir("tags"), t.ID+".tag"), []byte(t.Token+"\n"), 0o600)
}

// Tags returns every parseable tag in the store, ordered by issue time.
func (s *Store) Tags() ([]*tag.Tag, error) {
	files, _ := filepath.Glob(filepath.Join(s.dir("tags"), "*.tag"))
	var out []*tag.Tag
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		t, err := tag.Parse(string(data))
		if err != nil {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt < out[j].IssuedAt })
	return out, nil
}

// Resolve turns a tag reference into a serialized tag. ref is a serialized
// tag, a tag id found in the store, a path to a tag file, or "-" for stdin.
func (s *Store) Resolve(ref string, stdin io.Reader) (string, error) {
	switch {
	case ref == "-":
		data, err := io.ReadAll(stdin)
		return strings.TrimSpace(string(data)), err
	case tag.IsToken(ref):
		return strings.TrimSpace(ref), nil
	case tag.IsID(ref):
		data, err := os.ReadFile(filepath.Join(s.dir("tags"), ref+".tag"))
		if err != nil {
			return "", fmt.Errorf("tag %s not found in %s", ref, s.dir("tags"))
		}
		return strings.TrimSpace(string(data)), nil
	default:
		data, err := os.ReadFile(ref)
		if err != nil {
			return "", fmt.Errorf("cannot read tag %q: %w", ref, err)
		}
		return strings.TrimSpace(string(data)), nil
	}
}

// revocationPath names a key's list by its short key id, so a key keeps one
// list file across format versions.
func (s *Store) revocationPath(kid string) string {
	return filepath.Join(s.dir("revocations"), tag.ShortKeyID(kid)+".rl")
}

// LoadRevocationList reads and verifies the stored list for kid (a short key
// id or a fingerprint). A missing file yields an empty list at sequence 0. A
// list older than one already seen is refused with ErrRevocationRollback.
func (s *Store) LoadRevocationList(kid string, trust tag.TrustSet) (*tag.RevocationList, error) {
	kid = tag.ShortKeyID(kid)
	l := &tag.RevocationList{V: tag.Version, KID: kid}
	data, err := os.ReadFile(s.revocationPath(kid))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if l, err = tag.ParseRevocationList(string(data), trust); err != nil {
			return nil, err
		}
	}
	seen, err := s.seenSeqs()
	if err != nil {
		return nil, err
	}
	if l.Seq < seen[kid] {
		return nil, fmt.Errorf("%w: the stored revocation list for key %s has seq %d, but seq %d was already seen here",
			ErrRevocationRollback, kid, l.Seq, seen[kid])
	}
	return l, nil
}

// SaveRevocationList stores a serialized list for kid.
func (s *Store) SaveRevocationList(kid, token string) error {
	return writeFile(s.revocationPath(kid), []byte(token+"\n"), 0o644)
}

// Revocations loads and verifies every stored list plus extra list files. A
// list that fails verification is an error: revocation checks fail closed. A
// list from a key that is not in trust is skipped: it can only revoke tags of
// that key, which are refused anyway.
//
// Per owner key only the list with the highest seq is used, and the highest
// seq ever used is remembered in the store. When every list available for a
// key is older than that, or none is left for a trusted key, Revocations
// fails with ErrRevocationRollback, so an old list cannot be swapped in, nor
// the list deleted, to un-revoke a tag.
func (s *Store) Revocations(trust tag.TrustSet, extra ...string) (tag.Revocations, error) {
	files, _ := filepath.Glob(filepath.Join(s.dir("revocations"), "*.rl"))
	files = append(files, extra...)
	newest := map[string]*tag.RevocationList{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read revocation list: %w", err)
		}
		l, err := tag.ParseRevocationList(string(data), trust)
		if tag.IsUntrusted(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		kid := tag.ShortKeyID(l.KID)
		if cur, ok := newest[kid]; !ok || l.Seq > cur.Seq {
			newest[kid] = l
		}
	}
	seen, err := s.seenSeqs()
	if err != nil {
		return nil, err
	}
	// A list that was seen here for a trusted key must not just disappear:
	// deleting it would un-revoke every tag on it.
	for kid := range trust {
		if seen[kid] > 0 && newest[kid] == nil {
			return nil, fmt.Errorf("%w: no revocation list for key %s is available, but seq %d was already seen here",
				ErrRevocationRollback, kid, seen[kid])
		}
	}
	changed := false
	out := make(tag.Revocations, 0, len(newest))
	for kid, l := range newest {
		if l.Seq < seen[kid] {
			return nil, fmt.Errorf("%w: the newest revocation list for key %s has seq %d, but seq %d was already seen here",
				ErrRevocationRollback, kid, l.Seq, seen[kid])
		}
		if l.Seq > seen[kid] {
			seen[kid] = l.Seq
			changed = true
		}
		out = append(out, l)
	}
	if changed {
		if err := s.saveSeenSeqs(seen); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out, nil
}

// ErrRevocationRollback reports a revocation list older than one already seen.
var ErrRevocationRollback = fmt.Errorf("%w: rollback", tag.ErrRevocationBad)

func (s *Store) seenPath() string { return filepath.Join(s.dir("state"), "revocation-seq.json") }

// seenSeqs returns the highest revocation list seq seen per key id.
func (s *Store) seenSeqs() (map[string]int64, error) {
	seen := map[string]int64{}
	data, err := os.ReadFile(s.seenPath())
	if errors.Is(err, os.ErrNotExist) {
		return seen, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &seen); err != nil {
		return nil, fmt.Errorf("%s: %w", s.seenPath(), err)
	}
	return seen, nil
}

func (s *Store) saveSeenSeqs(seen map[string]int64) error {
	data, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return writeFile(s.seenPath(), append(data, '\n'), 0o600)
}

// NoteRevocationSeq records that a list with seq exists for kid, so that
// older lists are refused from now on.
func (s *Store) NoteRevocationSeq(kid string, seq int64) error {
	kid = tag.ShortKeyID(kid)
	seen, err := s.seenSeqs()
	if err != nil {
		return err
	}
	if seq <= seen[kid] {
		return nil
	}
	seen[kid] = seq
	return s.saveSeenSeqs(seen)
}
