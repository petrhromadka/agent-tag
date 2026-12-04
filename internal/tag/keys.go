// Package tag implements the agent-tag formats: Ed25519 owner keys, signed
// agent tags and signed revocation lists, in format version 2 (compact JWS)
// and the legacy format version 1. See docs/spec.md.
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
	kidBytes         = 6  // short key id = first 6 bytes of SHA-256(public key), hex encoded
	fingerprintBytes = 16 // fingerprint = first 16 bytes of SHA-256(public key), hex encoded
)

var b64 = base64.RawURLEncoding

// KeyID returns the 12 hex character short key id of a public key, used by
// format version 1 and for file names. It is the first 12 characters of the
// fingerprint. It is a lookup hint, not a security boundary.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:kidBytes])
}

// Fingerprint returns the 32 hex character key fingerprint of a public key,
// the key id of format version 2. 128 bits make it impractical to find a
// second key with the same fingerprint.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:fingerprintBytes])
}

// ShortKeyID returns the 12 character short form of a key id or fingerprint.
func ShortKeyID(kid string) string {
	if len(kid) > 2*kidBytes {
		return kid[:2*kidBytes]
	}
	return kid
}

// isHex reports whether s is n lowercase hex characters.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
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

// TrustSet maps short key ids to the public keys a verifier accepts.
type TrustSet map[string]ed25519.PublicKey

// Add inserts a public key. Adding two different keys with the same short key
// id is an error rather than a silent overwrite.
func (t TrustSet) Add(pub ed25519.PublicKey) error {
	kid := KeyID(pub)
	if old, ok := t[kid]; ok && !old.Equal(pub) {
		return fmt.Errorf("key id collision for %s", kid)
	}
	t[kid] = pub
	return nil
}

// Lookup returns the trusted key for a short key id (12 hex characters) or a
// fingerprint (32 hex characters). A fingerprint must match the key in full.
func (t TrustSet) Lookup(kid string) (ed25519.PublicKey, bool) {
	switch {
	case isHex(kid, 2*kidBytes):
		pub, ok := t[kid]
		return pub, ok
	case isHex(kid, 2*fingerprintBytes):
		pub, ok := t[kid[:2*kidBytes]]
		if !ok || Fingerprint(pub) != kid {
			return nil, false
		}
		return pub, true
	}
	return nil, false
}
