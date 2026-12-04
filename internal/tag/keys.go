// Package tag implements the agent-tag v1 format: Ed25519 owner keys,
// signed agent tags and signed revocation lists. See docs/spec.md.
package tag

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	privateKeyPrefix = "agent-tag-private-key-v1"
	publicKeyPrefix  = "agent-tag-public-key-v1"
	kidBytes         = 6 // key id = first 6 bytes of SHA-256(public key), hex encoded
)

var b64 = base64.RawURLEncoding

// KeyID returns the 12 hex character key id of a public key. It is a short
// fingerprint used for attribution and for key lookup; it is not a security
// boundary because verification always uses the full public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:kidBytes])
}

// GenerateKey creates a new owner key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePrivateKey renders a private key in the key file format.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return privateKeyPrefix + " " + b64.EncodeToString(priv.Seed()) + "\n"
}

// EncodePublicKey renders a public key in the key file format.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return publicKeyPrefix + " " + b64.EncodeToString(pub) + "\n"
}

// ParsePrivateKey parses the content of a private key file.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := parseKeyFile(s, privateKeyPrefix, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// ParsePublicKey parses the content of a public key file.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := parseKeyFile(s, publicKeyPrefix, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

func parseKeyFile(s, prefix string, size int) ([]byte, error) {
	fields := strings.Fields(s)
	if len(fields) != 2 || fields[0] != prefix {
		return nil, fmt.Errorf("not an %s file", prefix)
	}
	raw, err := b64.DecodeString(fields[1])
	if err != nil {
		return nil, fmt.Errorf("invalid key encoding: %w", err)
	}
	if len(raw) != size {
		return nil, errors.New("invalid key length")
	}
	return raw, nil
}

// TrustSet maps key ids to the public keys a verifier accepts.
type TrustSet map[string]ed25519.PublicKey

// Add inserts a public key. Adding two different keys with the same key id is
// an error rather than a silent overwrite.
func (t TrustSet) Add(pub ed25519.PublicKey) error {
	kid := KeyID(pub)
	if old, ok := t[kid]; ok && !old.Equal(pub) {
		return fmt.Errorf("key id collision for %s", kid)
	}
	t[kid] = pub
	return nil
}
