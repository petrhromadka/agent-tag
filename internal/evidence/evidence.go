// Package evidence writes and checks an evidence bundle: a directory with the
// launch, action and gateway log records of a time window, their checkpoints,
// the reconcile output, the tags used and the keys that verify them, and a
// manifest that lists every file with its SHA-256 and is signed with the
// device key (or the owner key in personal mode). A bundle is checked offline,
// on another machine, with nothing but the bundle: docs/audit.md.
package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ManifestName is the manifest's file name in a bundle.
const ManifestName = "manifest.json"

// Kind is the kind member of a manifest.
const Kind = "agent-tag-evidence"

// Version is the manifest format version.
const Version = 1

const sigDomain = "agent-tag evidence manifest v1\n"

// Signer says who signed the manifest.
type Signer struct {
	Role string `json:"role"`
	Key  string `json:"key"`
	Pub  string `json:"pub"`
}

// File is one file of a bundle.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// Anchor is where the segment of a chain begins: the last record before it
// and its hash, which the first record of the segment names as its prev.
type Anchor struct {
	Seq  uint64 `json:"seq"`
	Head string `json:"head,omitempty"`
}

// Log describes one log of a bundle.
type Log struct {
	// Name is "launches", "actions" or "gateway"; File and Checkpoints are
	// the files of the segment and of its checkpoints.
	Name        string `json:"name"`
	File        string `json:"file"`
	Checkpoints string `json:"checkpoints,omitempty"`
	Records     int    `json:"records"`
	Chained     int    `json:"chained"`
	FirstSeq    uint64 `json:"first_seq,omitempty"`
	LastSeq     uint64 `json:"last_seq,omitempty"`
	// Head is the hash of the segment's last line.
	Head   string  `json:"head,omitempty"`
	Anchor *Anchor `json:"anchor,omitempty"`
	First  string  `json:"first_time,omitempty"`
	Last   string  `json:"last_time,omitempty"`
	// Status is what Verify said of the whole log at export: "intact" or
	// "unchained", or "broken" with --allow-broken.
	Status string `json:"status"`
}

// Manifest is the signed list of what a bundle holds.
type Manifest struct {
	V       int    `json:"v"`
	Kind    string `json:"kind"`
	Created string `json:"created"`
	Host    string `json:"host,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Since   string `json:"since,omitempty"`
	Until   string `json:"until,omitempty"`
	Signer  Signer `json:"signer"`
	Logs    []Log  `json:"logs"`
	// Tags are the ids of the tags in tags/, and TagsMissing those the
	// records name that this machine does not have.
	Tags        []string `json:"tags"`
	TagsMissing []string `json:"tags_missing,omitempty"`
	Notes       []string `json:"notes,omitempty"`
	Files       []File   `json:"files"`
	Sig         string   `json:"sig"`
}

var b64 = base64.RawURLEncoding

// signingInput is what the signature covers: the domain and the manifest as
// compact JSON without its signature.
func (m Manifest) signingInput() ([]byte, error) {
	m.Sig = ""
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	body = bytes.TrimSuffix(body, []byte(`,"sig":""}`))
	return append([]byte(sigDomain), body...), nil
}

// Sign signs the manifest with the signer (setting Signer and Sig).
func (m *Manifest) Sign(sg chain.Signer) error {
	m.Signer = Signer{Role: sg.Role, Key: sg.Fingerprint(), Pub: b64.EncodeToString(sg.Public())}
	in, err := m.signingInput()
	if err != nil {
		return err
	}
	m.Sig = b64.EncodeToString(ed25519.Sign(sg.Priv, in))
	return nil
}

// PublicKey returns the signer's public key, after checking it is the key the
// manifest names.
func (m Manifest) PublicKey() (ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(m.Signer.Pub)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("the manifest carries no public key")
	}
	pub := ed25519.PublicKey(raw)
	if tag.Fingerprint(pub) != m.Signer.Key {
		return nil, errors.New("the manifest's key does not match its fingerprint")
	}
	return pub, nil
}

// VerifySignature checks the manifest's signature against the key it carries.
func (m Manifest) VerifySignature() error {
	pub, err := m.PublicKey()
	if err != nil {
		return err
	}
	in, err := m.signingInput()
	if err != nil {
		return err
	}
	sig, err := b64.DecodeString(m.Sig)
	if err != nil || !ed25519.Verify(pub, in, sig) {
		return errors.New("the manifest's signature does not verify")
	}
	return nil
}

// Write writes the signed manifest, indented, into dir.
func (m Manifest) Write(dir string) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ManifestName), append(data, '\n'), 0o600)
}

// Read reads and parses the manifest of the bundle in dir. It refuses a
// manifest with a member this version does not know, which no signature
// would cover.
func Read(dir string) (Manifest, error) {
	var m Manifest
	data, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return m, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("%s: %w", ManifestName, err)
	}
	if dec.More() {
		return m, fmt.Errorf("%s: data after the manifest", ManifestName)
	}
	if m.Kind != Kind || m.V != Version {
		return m, fmt.Errorf("%s: not an agent-tag evidence manifest of version %d", ManifestName, Version)
	}
	return m, nil
}

// FilesOf lists the files below dir (not the manifest) with their digests.
// Anything that is not a regular file is an error: a bundle holds no links.
func FilesOf(dir string) ([]File, error) {
	var out []File
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ManifestName {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		sum, n, err := digest(p)
		if err != nil {
			return err
		}
		out = append(out, File{Path: rel, SHA256: sum, Bytes: n})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func digest(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// safeRel reports whether p is a relative path that stays inside the bundle.
func safeRel(p string) bool {
	return p != "" && p == path.Clean(p) && !path.IsAbs(p) && !strings.HasPrefix(p, "../") && p != ".." && !strings.Contains(p, `\`)
}
