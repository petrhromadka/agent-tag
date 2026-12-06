package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Roles of the key that signs checkpoints and evidence manifests.
const (
	RoleDevice = "device" // this machine's device key
	RoleOwner  = "owner"  // an owner key of the store, in personal mode (no device key)
)

// sigDomain separates the signatures of checkpoints from every other
// signature of an agent-tag key.
const sigDomain = "agent-tag chain checkpoint v1\n"

// ErrNoSigner reports that this machine has no key to sign checkpoints with:
// the log is chained, but its tail is not attested.
var ErrNoSigner = errors.New("no device key or single owner key to sign checkpoints with")

// Signer signs checkpoints and evidence manifests.
type Signer struct {
	Role string // RoleDevice or RoleOwner
	Priv ed25519.PrivateKey
}

// Public returns the public key.
func (s Signer) Public() ed25519.PublicKey { return s.Priv.Public().(ed25519.PublicKey) }

// Fingerprint returns the key's fingerprint (32 hex digits).
func (s Signer) Fingerprint() string { return tag.Fingerprint(s.Public()) }

// SignerFunc returns the signer, or ErrNoSigner. It is called when a
// checkpoint is due, not for every record.
type SignerFunc func() (Signer, error)

// StoreSigner returns a SignerFunc that reads the keys of the store at root:
// the device key when there is one, else the owner key when there is exactly
// one. An empty root is the default state directory.
func StoreSigner(root string) SignerFunc {
	return func() (Signer, error) {
		if root == "" {
			r, err := store.DefaultRoot()
			if err != nil {
				return Signer{}, ErrNoSigner
			}
			root = r
		}
		s, err := store.Open(root)
		if err != nil {
			return Signer{}, ErrNoSigner
		}
		return SignerOf(s, "")
	}
}

// SignerOf returns the signer of the store: the key given by ref (an owner
// key id, fingerprint or file) when ref is not empty; otherwise the device
// key, else the only owner key. ErrNoSigner when there is none.
func SignerOf(s *store.Store, ref string) (Signer, error) {
	if ref != "" {
		priv, err := s.LoadPrivate(ref)
		if err != nil {
			return Signer{}, err
		}
		return Signer{Role: RoleOwner, Priv: priv}, nil
	}
	if priv, err := s.LoadDevice(); err == nil {
		return Signer{Role: RoleDevice, Priv: priv}, nil
	} else if !errors.Is(err, store.ErrNoDevice) {
		return Signer{}, err
	}
	priv, err := s.LoadPrivate("")
	if err != nil {
		return Signer{}, ErrNoSigner
	}
	return Signer{Role: RoleOwner, Priv: priv}, nil
}

// Checkpoint is a signed statement that the log had this many records, ending
// in this one. It is a record of the chain itself (Seq and Prev), so that
// removing it is detected like removing any record.
type Checkpoint struct {
	V     int    `json:"v"`
	Event string `json:"event"`
	Time  string `json:"time"`
	// Log names the log: "launches", "actions" or "gateway".
	Log  string `json:"log"`
	Host string `json:"host,omitempty"`
	// Covers is the number of the last record the checkpoint covers and Head
	// the hash of that record's line.
	Covers uint64 `json:"covers"`
	Head   string `json:"head"`
	// Role, Key and Pub say who signed: the role of the key, its fingerprint
	// and its public key (base64url). A verifier trusts the key, not the
	// member: see Verify.
	Role string `json:"role"`
	Key  string `json:"key"`
	Pub  string `json:"pub"`
	Seq  uint64 `json:"seq"`
	Prev string `json:"prev,omitempty"`
	Sig  string `json:"sig"`
}

var b64 = base64.RawURLEncoding

// signingInput is what the signature covers: the domain and the checkpoint
// without its signature.
func signingInput(c Checkpoint) ([]byte, error) {
	c.Sig = ""
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	// "sig":"" is the last member and is not part of what is signed.
	body = bytes.TrimSuffix(body, []byte(`,"sig":""}`))
	return append([]byte(sigDomain), body...), nil
}

// NewCheckpoint signs a checkpoint of the log that is in state st (the
// checkpoint covers st's record and takes the next number).
func NewCheckpoint(sg Signer, name, host string, st State, now time.Time) (Checkpoint, []byte, error) {
	l := st.Next()
	c := Checkpoint{
		V: Version, Event: EventCheckpoint, Time: now.UTC().Format(time.RFC3339Nano), Log: name, Host: host,
		Covers: st.Seq, Head: st.Head, Role: sg.Role, Key: sg.Fingerprint(), Pub: b64.EncodeToString(sg.Public()),
		Seq: l.Seq, Prev: l.Prev,
	}
	in, err := signingInput(c)
	if err != nil {
		return c, nil, err
	}
	c.Sig = b64.EncodeToString(ed25519.Sign(sg.Priv, in))
	line, err := json.Marshal(c)
	return c, line, err
}

// ParseCheckpoint reads a checkpoint line and checks that it is exactly what
// NewCheckpoint writes (no member added, none changed in form). It does not
// check the signature.
func ParseCheckpoint(line []byte) (Checkpoint, error) {
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("not a checkpoint: %w", err)
	}
	if c.Event != EventCheckpoint || c.V != Version {
		return c, errors.New("not a checkpoint of this version")
	}
	if !ValidHash(c.Head) || (c.Prev != "" && !ValidHash(c.Prev)) || c.Seq == 0 || c.Sig == "" || c.Log == "" {
		return c, errors.New("checkpoint members are not well formed")
	}
	again, err := json.Marshal(c)
	if err != nil || !bytes.Equal(again, trimEOL(line)) {
		return c, errors.New("checkpoint is not in the canonical form that was signed")
	}
	return c, nil
}

// PublicKey returns the public key a checkpoint carries, after checking that
// it is the key the checkpoint names.
func (c Checkpoint) PublicKey() (ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(c.Pub)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("checkpoint carries no public key")
	}
	pub := ed25519.PublicKey(raw)
	if tag.Fingerprint(pub) != c.Key {
		return nil, errors.New("checkpoint key does not match its fingerprint")
	}
	return pub, nil
}

// VerifySignature checks the signature against the public key the checkpoint
// carries. It says nothing about whether the key may be trusted.
func (c Checkpoint) VerifySignature() error {
	pub, err := c.PublicKey()
	if err != nil {
		return err
	}
	in, err := signingInput(c)
	if err != nil {
		return err
	}
	sig, err := b64.DecodeString(c.Sig)
	if err != nil || !ed25519.Verify(pub, in, sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// CheckpointPath returns where the separate copy of a log's checkpoints is
// kept: checkpoints/<file name of the log> in the log's directory.
func CheckpointPath(logPath string) string {
	return filepath.Join(filepath.Dir(logPath), "checkpoints", filepath.Base(logPath))
}

// lastCheckpoint reads the last checkpoint of the checkpoints file.
func lastCheckpoint(path string) (*Checkpoint, error) {
	line, _, err := LastLine(path)
	if err != nil || line == nil {
		return nil, err
	}
	c, err := ParseCheckpoint(line)
	if err != nil {
		return nil, nil //nolint:nilerr // a damaged last line is treated as no checkpoint: the next one is written anyway
	}
	return &c, nil
}

func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
