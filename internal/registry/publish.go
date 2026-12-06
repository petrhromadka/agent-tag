package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Material is what an owner publishes: public material only. The private key
// signs the index and is never written.
type Material struct {
	Key         ed25519.PrivateKey
	Tags        []*tag.Tag // tags signed by Key
	Revocations string     // the key's serialized revocation list, or ""
	StatusList  string     // the key's serialized status list (RFC-to-be 10100), or ""
	// AllowList is the key's serialized allow-list of MCP servers, skills,
	// hooks and rules files, or "" (spec section 16).
	AllowList      string
	LauncherHashes []string
	Validity       tag.Validity
	// Devices are the device keys of the owner's valid delegations. They go
	// into the key directory next to the owner key.
	Devices []DirKey
	// Authority, when set, makes Publish sign the key directory for that
	// host (spec 15.4) for as long as the index is valid.
	Authority string
	// SigAgentCard, when set, is a Signature Agent Card (spec 15.8) the caller has already
	// validated. Publish places it beside the key directory and, so that the directory is
	// served with the media type of the Web Bot Auth working group, makes sure the directory has
	// a headers file even when it is not signed for an authority.
	SigAgentCard []byte
}

// Paths of the files a registry holds for a key (spec section 10.2).
func keyPath(short string) string        { return "keys/" + short + ".pub" }
func revocationPath(short string) string { return "revocations/" + short + ".rl" }
func statusPath(short string) string     { return "statuslists/" + short + ".sl" }
func tagPath(id string) string           { return "tags/" + id + ".tag" }
func allowListPath(short string) string  { return "allowlists/" + short + ".al" }

const jwksPath = "jwks.json"

// Publish writes the registry of one owner key into dir: its public key (key
// file and JWK Set), its revocation list, its tags, and the signed index that
// lists them, written last. Other files in dir are left alone, so dir can be a
// git checkout.
func Publish(dir string, m Material) (*tag.Index, string, error) {
	pub := m.Key.Public().(ed25519.PublicKey)
	short, fp := tag.KeyID(pub), tag.Fingerprint(pub)
	jwks, err := tag.EncodeJWKSet(pub)
	if err != nil {
		return nil, "", err
	}
	files := map[string][]byte{
		keyPath(short): []byte(tag.EncodePublicKey(pub)),
		jwksPath:       jwks,
	}
	if m.Revocations != "" {
		files[revocationPath(short)] = []byte(strings.TrimSpace(m.Revocations) + "\n")
	}
	if m.StatusList != "" {
		files[statusPath(short)] = []byte(strings.TrimSpace(m.StatusList) + "\n")
	}
	if m.AllowList != "" {
		if _, err := tag.ParseAllowList(m.AllowList, trustOf(pub)); err != nil {
			return nil, "", fmt.Errorf("the allow-list is not signed by key %s: %w", short, err)
		}
		files[allowListPath(short)] = []byte(strings.TrimSpace(m.AllowList) + "\n")
	}
	for _, t := range m.Tags {
		if (t.KID != fp && t.KID != short) || !t.VerifySignature(pub) {
			return nil, "", fmt.Errorf("tag %s is not signed by key %s", t.ID, short)
		}
		files[tagPath(t.ID)] = []byte(t.Token + "\n")
	}
	list := make([]tag.File, 0, len(files))
	for p, data := range files {
		sum := sha256.Sum256(data)
		list = append(list, tag.File{Path: p, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
	}
	if err := checkSizes(&tag.Index{Files: list}, short); err != nil {
		return nil, "", err
	}
	token, err := tag.SignIndex(m.Key, tag.Index{Validity: m.Validity, Files: list, LauncherHashes: m.LauncherHashes})
	if err != nil {
		return nil, "", err
	}
	// The key directory is not part of the index (spec 15.1): the index lists
	// what 'pull' fetches, the directory is for verifiers that know a URL.
	directory, err := BuildDirectory(append([]DirKey{{Key: pub, Role: RoleOwner}}, m.Devices...))
	if err != nil {
		return nil, "", err
	}
	var proof *DirectoryProof
	if m.Authority != "" {
		created := time.Unix(m.Validity.IssuedAt, 0)
		if proof, err = SignDirectory(m.Key, directory, m.Authority, created, time.Duration(m.Validity.ExpiresAt-m.Validity.IssuedAt)*time.Second); err != nil {
			return nil, "", err
		}
	}
	for p, data := range files {
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(p)), data, 0o644); err != nil {
			return nil, "", err
		}
	}
	if err := writeFile(filepath.Join(dir, filepath.FromSlash(DirectoryPath)), directory, 0o644); err != nil {
		return nil, "", err
	}
	headers := filepath.Join(dir, filepath.FromSlash(DirectoryHeaders))
	switch {
	case proof != nil:
		if err := writeFile(headers, []byte(proof.Headers()), 0o644); err != nil {
			return nil, "", err
		}
	case m.SigAgentCard != nil:
		// No proof, but a card names the directory as its key set: say how it is served.
		if err := writeFile(headers, []byte("Content-Type: "+DirectoryMediaType+"\n"), 0o644); err != nil {
			return nil, "", err
		}
	default:
		if err := os.Remove(headers); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, "", err // a proof of an older directory would no longer match
		}
	}
	cardPath := filepath.Join(dir, filepath.FromSlash(SigAgentCardPath))
	if m.SigAgentCard != nil {
		if err := writeFile(cardPath, m.SigAgentCard, 0o644); err != nil {
			return nil, "", err
		}
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(SigAgentCardHeaders)), []byte("Content-Type: "+SigAgentMediaType+"\n"), 0o644); err != nil {
			return nil, "", err
		}
	}
	if err := writeFile(filepath.Join(dir, IndexFile), []byte(token+"\n"), 0o644); err != nil {
		return nil, "", err
	}
	x, err := tag.ParseIndex(token, trustOf(pub))
	return x, token, err
}

// Existing is what a registry directory already holds for a key, verified.
type Existing struct {
	Index       *tag.Index
	Tags        []*tag.Tag
	Revocations string // the carried revocation list, "" when none
	RevSeq      int64
	StatusList  string // the carried status list, "" when none
	StatusSeq   int64
	AllowList   string // the carried allow-list, "" when none
	AllowSeq    int64
	Skipped     []string // tag files that did not verify and are left out
}

// ReadExisting reads the registry already in dir, if any, and checks that pub
// signed it. It returns nil when dir has no index. Tag files that do not
// match the index or do not verify are skipped and reported; a carried
// revocation list that does not verify is an error, because publishing
// without it could un-revoke tags.
func ReadExisting(dir string, pub ed25519.PublicKey) (*Existing, error) {
	data, err := os.ReadFile(filepath.Join(dir, IndexFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	x, err := tag.ParseIndex(string(data), trustOf(pub))
	if tag.IsUntrusted(err) {
		_, kid, _ := tag.PeekJWS(string(data))
		return nil, fmt.Errorf("%s already holds the registry of key %s, not of key %s", dir, tag.ShortKeyID(kid), tag.KeyID(pub))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w (move it away to start a new registry)", filepath.Join(dir, IndexFile), err)
	}
	short, fp := tag.KeyID(pub), tag.Fingerprint(pub)
	ex := &Existing{Index: x}
	read := func(f tag.File) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err == nil {
			err = matches(f, data)
		}
		return data, err
	}
	for _, f := range x.Files {
		switch {
		case f.Path == revocationPath(short):
			data, err := read(f)
			var l *tag.RevocationList
			if err == nil {
				l, err = tag.ParseRevocationList(string(data), trustOf(pub))
			}
			if err != nil {
				return nil, fmt.Errorf("the registry in %s lists a revocation list that cannot be used (%w); restore it or move the registry away", dir, err)
			}
			ex.Revocations, ex.RevSeq = strings.TrimSpace(string(data)), l.Seq
		case f.Path == statusPath(short):
			data, err := read(f)
			var l *statuslist.Token
			if err == nil {
				l, err = tag.ParseStatusList(string(data), trustOf(pub))
			}
			if err != nil {
				return nil, fmt.Errorf("the registry in %s lists a status list that cannot be used (%w); restore it or move the registry away", dir, err)
			}
			ex.StatusList, ex.StatusSeq = strings.TrimSpace(string(data)), l.Seq()
		case f.Path == allowListPath(short):
			data, err := read(f)
			var l *tag.AllowList
			if err == nil {
				l, err = tag.ParseAllowList(string(data), trustOf(pub))
			}
			if err != nil {
				return nil, fmt.Errorf("the registry in %s lists an allow-list that cannot be used: %w; restore it or move the registry away", dir, err)
			}
			ex.AllowList, ex.AllowSeq = strings.TrimSpace(string(data)), l.Seq
		case known(f.Path, short) && strings.HasPrefix(f.Path, "tags/"):
			data, err := read(f)
			var t *tag.Tag
			if err == nil {
				t, err = tag.Parse(string(data))
			}
			if err != nil || t.ID+".tag" != strings.TrimPrefix(f.Path, "tags/") || (t.KID != fp && t.KID != short) || !t.VerifySignature(pub) {
				ex.Skipped = append(ex.Skipped, f.Path)
				continue
			}
			ex.Tags = append(ex.Tags, t)
		}
	}
	return ex, nil
}

func trustOf(pubs ...ed25519.PublicKey) tag.TrustSet {
	t := tag.TrustSet{}
	for _, p := range pubs {
		_ = t.Add(p)
	}
	return t
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	return safefile.Write(path, data, mode)
}
