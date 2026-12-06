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

	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// EnvHome overrides the state directory.
const EnvHome = "AGENT_TAG_HOME"

// Store is a state directory laid out as:
//
//	keys/<kid>.key  owner private keys (mode 0600)
//	keys/<kid>.pub  owner public keys
//	trusted/*.pub   public keys this machine accepts tags from
//	org/*.pub       org keys this user accepts trust bundles from
//	approver-keys/<kid>.key  approver private keys (mode 0600), for 'agent-tag approve'
//	approver-keys/<kid>.pub  approver public keys
//	approvers/*.pub public keys of the approvers whose approvals this machine accepts
//	tags/<id>.tag   tags issued or imported on this machine
//	receipts/<id>.receipt  delegation receipts issued or imported on this machine (mode 0600)
//	revocations/<kid>.rl  signed revocation lists
//	registries/     pulled registries and trust bundles (package registry)
//	device/device.key  this device's private key for delegations (mode 0600)
//	device/device.pub  this device's public key, which an owner delegates to
//	delegations/<id>.jws  device delegations installed on this machine (mode 0600)
//	issued/<id>.jws  copies of the delegations this owner signed (mode 0600), for the key directory
//	state/revocation-seq.json  highest revocation list seq seen per key
//	state/published-seq.json   highest index and bundle seq published per key
type Store struct{ Root string }

// ErrNoDevice reports that this machine has no device key.
var ErrNoDevice = errors.New("this machine has no device key; run 'agent-tag device init'")

// ErrDeviceExists reports that a device key exists already.
var ErrDeviceExists = errors.New("a device key exists already")

// ErrTagNotFound reports a tag id that is not in the store.
var ErrTagNotFound = errors.New("tag not found")

// ErrReceiptNotFound reports a receipt id that is not in the store.
var ErrReceiptNotFound = errors.New("receipt not found")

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
	return safefile.Write(path, data, mode)
}

// files lists the files with a suffix in a store subdirectory. It reads the
// directory rather than globbing, so a store path with glob characters (for
// example "home[1]") cannot silently hide keys or revocation lists.
func (s *Store) files(sub, suffix string) ([]string, error) {
	return safefile.List(s.dir(sub), "", suffix)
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

// SaveApproverKeyPair writes a new approver key pair and trusts its public key
// locally as an approver. The files are of the approver kind: an owner key
// file is not accepted in their place, nor they as an owner key.
func (s *Store) SaveApproverKeyPair(pub ed25519.PublicKey, priv ed25519.PrivateKey) (string, error) {
	kid := tag.KeyID(pub)
	if _, err := os.Stat(filepath.Join(s.dir("approver-keys"), kid+".key")); err == nil {
		return "", fmt.Errorf("approver key %s already exists", kid)
	}
	if err := writeFile(filepath.Join(s.dir("approver-keys"), kid+".key"), []byte(tag.EncodeApproverPrivateKey(priv)), 0o600); err != nil {
		return "", err
	}
	pubText := []byte(tag.EncodeApproverPublicKey(pub))
	if err := writeFile(filepath.Join(s.dir("approver-keys"), kid+".pub"), pubText, 0o644); err != nil {
		return "", err
	}
	return kid, writeFile(filepath.Join(s.dir("approvers"), kid+".pub"), pubText, 0o644)
}

// LoadApproverPrivate resolves ref to an approver private key: empty for the
// only one in the store, else a short key id, a fingerprint or a key file.
func (s *Store) LoadApproverPrivate(ref string) (ed25519.PrivateKey, error) {
	path := ref
	switch {
	case ref == "":
		matches, err := s.files("approver-keys", ".key")
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, errors.New("no approver key found; run 'agent-tag keygen --approver' first")
		}
		if len(matches) > 1 {
			return nil, errors.New("several approver keys found; choose one with --key <key id>")
		}
		path = matches[0]
	case isKeyID(ref):
		path = filepath.Join(s.dir("approver-keys"), tag.ShortKeyID(ref)+".key")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read approver key: %w", err)
	}
	priv, err := tag.ParseApproverPrivateKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w (an owner key cannot approve; create an approver key with 'agent-tag keygen --approver')", path, err)
	}
	if len(ref) == 32 && isKeyID(ref) && tag.Fingerprint(priv.Public().(ed25519.PublicKey)) != ref {
		return nil, fmt.Errorf("the key stored as %s does not have fingerprint %s", tag.ShortKeyID(ref), ref)
	}
	return priv, nil
}

// ApproverTrust loads the approver public keys this user trusts, plus extra
// key files; when only is non-empty the stored keys are ignored.
func (s *Store) ApproverTrust(only ...string) (tag.TrustSet, error) {
	files := only
	if len(only) == 0 {
		var err error
		if files, err = s.files("approvers", ".pub"); err != nil {
			return nil, err
		}
	}
	return loadApproverKeys(files)
}

func loadApproverKeys(files []string) (tag.TrustSet, error) {
	set := tag.TrustSet{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read approver public key: %w", err)
		}
		pub, err := tag.ParseApproverPublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := set.Add(pub); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// AddTrustedApprover copies the approver public key in file into the
// directory of trusted approvers.
func (s *Store) AddTrustedApprover(file string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pub, err := tag.ParseApproverPublicKey(string(data))
	if err != nil {
		return nil, err
	}
	return pub, writeFile(filepath.Join(s.dir("approvers"), tag.KeyID(pub)+".pub"), []byte(tag.EncodeApproverPublicKey(pub)), 0o644)
}

// LoadPrivate resolves ref to a private key. An empty ref selects the only
// key in the store; otherwise ref is a short key id, a fingerprint, or a path
// to a key file.
func (s *Store) LoadPrivate(ref string) (ed25519.PrivateKey, error) {
	path := ref
	switch {
	case ref == "":
		matches, err := s.files("keys", ".key")
		if err != nil {
			return nil, err
		}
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
	files := only
	if len(only) == 0 {
		var err error
		if files, err = s.files("trusted", ".pub"); err != nil {
			return nil, err
		}
	}
	return loadKeys(files)
}

// OwnKeys returns the public keys of the owner keys in the store: those
// whose private key is here too.
func (s *Store) OwnKeys() (tag.TrustSet, error) {
	privs, err := s.files("keys", ".key")
	if err != nil {
		return nil, err
	}
	var pubs []string
	for _, p := range privs {
		pub := strings.TrimSuffix(p, ".key") + ".pub"
		if _, err := os.Stat(pub); err == nil {
			pubs = append(pubs, pub)
		}
	}
	return loadKeys(pubs)
}

// OrgTrust loads the org keys whose trust bundles this user accepts.
func (s *Store) OrgTrust() (tag.TrustSet, error) {
	files, err := s.files("org", ".pub")
	if err != nil {
		return nil, err
	}
	return loadKeys(files)
}

// RegistryDir is the user's cache of pulled registries and trust bundles.
func (s *Store) RegistryDir() string { return s.dir("registries") }

func loadKeys(files []string) (tag.TrustSet, error) {
	set := tag.TrustSet{}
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

// AddTrusted copies the public key in file into the trusted directory, or
// with org into the directory of org keys that may sign trust bundles.
func (s *Store) AddTrusted(file string, org bool) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pub, err := tag.ParsePublicKey(string(data))
	if err != nil {
		return nil, err
	}
	dir := s.dir("trusted")
	if org {
		dir = s.dir("org")
	}
	return pub, writeFile(filepath.Join(dir, tag.KeyID(pub)+".pub"), []byte(tag.EncodePublicKey(pub)), 0o644)
}

// SaveTag stores a serialized tag under its id, readable only by its owner:
// whoever holds the token can launch under it with a launcher that trusts
// the owner key.
func (s *Store) SaveTag(t *tag.Tag) error {
	return writeFile(filepath.Join(s.dir("tags"), t.ID+".tag"), []byte(t.Token+"\n"), 0o600)
}

// Tags returns every parseable tag in the store, ordered by issue time.
func (s *Store) Tags() ([]*tag.Tag, error) {
	files, err := s.files("tags", ".tag")
	if err != nil {
		return nil, err
	}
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
			return "", fmt.Errorf("%w: %s is not in %s", ErrTagNotFound, ref, s.dir("tags"))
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

// SaveReceipt stores a serialized delegation receipt under its id, readable
// only by its owner: like a tag, whoever holds it can launch under it with a
// launcher that trusts the owner key.
func (s *Store) SaveReceipt(r *tag.Receipt) error {
	return writeFile(filepath.Join(s.dir("receipts"), r.ID+".receipt"), []byte(r.Token+"\n"), 0o600)
}

// Receipts returns every parseable receipt in the store, ordered by issue
// time and then by chain depth.
func (s *Store) Receipts() ([]*tag.Receipt, error) {
	files, err := s.files("receipts", ".receipt")
	if err != nil {
		return nil, err
	}
	var out []*tag.Receipt
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		r, err := tag.ParseReceipt(string(data))
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IssuedAt != out[j].IssuedAt {
			return out[i].IssuedAt < out[j].IssuedAt
		}
		return out[i].Depth < out[j].Depth
	})
	return out, nil
}

// ResolveReceipt turns a receipt reference into a serialized receipt. ref is
// a serialized receipt, a receipt id found in the store, a path to a receipt
// file, or "-" for stdin.
func (s *Store) ResolveReceipt(ref string, stdin io.Reader) (string, error) {
	switch {
	case ref == "-":
		data, err := io.ReadAll(stdin)
		return strings.TrimSpace(string(data)), err
	case tag.IsReceiptToken(ref):
		return strings.TrimSpace(ref), nil
	case tag.IsReceiptID(ref):
		data, err := os.ReadFile(filepath.Join(s.dir("receipts"), ref+".receipt"))
		if err != nil {
			return "", fmt.Errorf("%w: %s is not in %s", ErrReceiptNotFound, ref, s.dir("receipts"))
		}
		return strings.TrimSpace(string(data)), nil
	default:
		data, err := os.ReadFile(ref)
		if err != nil {
			return "", fmt.Errorf("cannot read receipt %q: %w", ref, err)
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

// RevocationToken returns the stored serialized list for kid, or "" when the
// key has none.
func (s *Store) RevocationToken(kid string) (string, error) {
	data, err := os.ReadFile(s.revocationPath(kid))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

// RevocationSource is a serialized revocation list that does not come from a
// file, such as one carried by a pulled registry, named for error messages.
type RevocationSource struct{ Name, Token string }

// Revocations loads and verifies every stored list plus extra list files and
// lists from other sources. A list that fails verification is an error:
// revocation checks fail closed. A list from a key that is not in trust is
// skipped: it can only revoke tags of that key, which are refused anyway.
//
// Per owner key only the list with the highest seq is used, and the highest
// seq ever used is remembered in the store. When every list available for a
// key is older than that, or none is left for a trusted key, Revocations
// fails with ErrRevocationRollback, so an old list cannot be swapped in, nor
// the list deleted, to un-revoke a tag.
func (s *Store) Revocations(trust tag.TrustSet, extra []string, more ...RevocationSource) (tag.Revocations, error) {
	return s.revocations(true, trust, extra, more)
}

// CheckRevocations is Revocations without remembering the seqs it sees: it
// refuses lists older than the ones already seen here, but records nothing,
// for commands that read lists from sources the user gave for one run.
func (s *Store) CheckRevocations(trust tag.TrustSet, extra []string, more ...RevocationSource) (tag.Revocations, error) {
	return s.revocations(false, trust, extra, more)
}

func (s *Store) revocations(save bool, trust tag.TrustSet, extra []string, more []RevocationSource) (tag.Revocations, error) {
	files, err := s.files("revocations", ".rl")
	if err != nil {
		return nil, err
	}
	files = append(files, extra...)
	sources := make([]RevocationSource, 0, len(files)+len(more))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read revocation list: %w", err)
		}
		sources = append(sources, RevocationSource{Name: f, Token: string(data)})
	}
	sources = append(sources, more...)
	newest := map[string]*tag.RevocationList{}
	for _, src := range sources {
		l, err := tag.ParseRevocationList(src.Token, trust)
		if tag.IsUntrusted(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.Name, err)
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
	if changed && save {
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
func (s *Store) seenSeqs() (map[string]int64, error) { return readSeqs(s.seenPath()) }

func (s *Store) saveSeenSeqs(seen map[string]int64) error {
	data, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return writeFile(s.seenPath(), append(data, '\n'), 0o600)
}

// RevocationSeqs returns the highest revocation list seq seen per short key
// id.
func (s *Store) RevocationSeqs() (map[string]int64, error) { return s.seenSeqs() }

func (s *Store) publishedPath() string { return filepath.Join(s.dir("state"), "published-seq.json") }

// PublishedSeq returns the highest seq this store has published for a kind of
// document ("index" or "bundle") signed by the key with fingerprint fp.
func (s *Store) PublishedSeq(kind, fp string) (int64, error) {
	seqs, err := readSeqs(s.publishedPath())
	return seqs[kind+":"+fp], err
}

// SetPublishedSeq records a published seq.
func (s *Store) SetPublishedSeq(kind, fp string, seq int64) error {
	seqs, err := readSeqs(s.publishedPath())
	if err != nil {
		return err
	}
	seqs[kind+":"+fp] = seq
	data, err := json.Marshal(seqs)
	if err != nil {
		return err
	}
	return writeFile(s.publishedPath(), append(data, '\n'), 0o600)
}

func readSeqs(path string) (map[string]int64, error) {
	seqs := map[string]int64{}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return seqs, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &seqs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return seqs, nil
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

// DevicePath returns the path of the device private key (file "device.key")
// or, with pub, of the device public key (file "device.pub").
func (s *Store) DevicePath(pub bool) string {
	if pub {
		return filepath.Join(s.dir("device"), "device.pub")
	}
	return filepath.Join(s.dir("device"), "device.key")
}

// CreateDevice generates this machine's device key and stores it. It refuses
// to replace an existing key: a new device key would invalidate every
// delegation made for the old one.
func (s *Store) CreateDevice() (ed25519.PublicKey, error) {
	if _, err := os.Stat(s.DevicePath(false)); err == nil {
		return nil, fmt.Errorf("%w: %s (remove the file to start over; delegations made for it stop working)", ErrDeviceExists, s.DevicePath(false))
	}
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := writeFile(s.DevicePath(false), []byte(tag.EncodePrivateKey(priv)), 0o600); err != nil {
		return nil, err
	}
	return pub, writeFile(s.DevicePath(true), []byte(tag.EncodePublicKey(pub)), 0o644)
}

// LoadDevice reads the device private key; ErrNoDevice when there is none.
func (s *Store) LoadDevice() (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(s.DevicePath(false))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoDevice
	}
	if err != nil {
		return nil, fmt.Errorf("read device key: %w", err)
	}
	priv, err := tag.ParsePrivateKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.DevicePath(false), err)
	}
	return priv, nil
}

// DelegationFile is a stored, not yet verified device delegation.
type DelegationFile struct {
	Path  string
	Token string
}

// SaveDelegation stores a verified delegation under its id and returns the
// file's path. The file is readable only by its owner: the delegation is a
// credential of this device only together with the device key, but it names
// the owner's hosts and tags.
func (s *Store) SaveDelegation(d *tag.Delegation) (string, error) {
	path := filepath.Join(s.dir("delegations"), d.ID+".jws")
	return path, writeFile(path, []byte(d.Token+"\n"), 0o600)
}

// SaveIssuedDelegation keeps a copy of a delegation this owner signed, under
// its id, so that 'agent-tag publish' can list the device key in the key
// directory (spec section 15) for as long as the delegation is valid and not
// revoked. The copy is as private as an installed delegation.
func (s *Store) SaveIssuedDelegation(d *tag.Delegation) error {
	return writeFile(filepath.Join(s.dir("issued"), d.ID+".jws"), []byte(d.Token+"\n"), 0o600)
}

// IssuedDelegations returns the delegations this owner signed and kept, as
// stored files ordered by name.
func (s *Store) IssuedDelegations() ([]DelegationFile, error) {
	files, err := s.files("issued", ".jws")
	if err != nil {
		return nil, err
	}
	out := make([]DelegationFile, 0, len(files))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		out = append(out, DelegationFile{Path: f, Token: strings.TrimSpace(string(data))})
	}
	return out, nil
}

// Delegations returns the delegation files in the store, ordered by name. A
// file that cannot be read is an error.
func (s *Store) Delegations() ([]DelegationFile, error) {
	files, err := s.files("delegations", ".jws")
	if err != nil {
		return nil, err
	}
	out := make([]DelegationFile, 0, len(files))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		out = append(out, DelegationFile{Path: f, Token: strings.TrimSpace(string(data))})
	}
	return out, nil
}
