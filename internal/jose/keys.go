package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Limits on a key file.
const (
	MaxKeyFileSize = 1 << 20
	maxKeys        = 256
	minRSABits     = 2048
	maxRSABits     = 16384
)

// Key is one public key of a key set.
type Key struct {
	KID string
	// Alg is the key's own alg member; when set, the key signs with that
	// algorithm only.
	Alg string
	// Use is the key's use member ("sig", "jwt-svid", ...).
	Use string
	// Public is an ed25519.PublicKey, an *ecdsa.PublicKey or an
	// *rsa.PublicKey.
	Public crypto.PublicKey
}

// Type returns the JWK key type: "OKP", "EC" or "RSA".
func (k Key) Type() string {
	switch k.Public.(type) {
	case ed25519.PublicKey:
		return "OKP"
	case *ecdsa.PublicKey:
		return "EC"
	case *rsa.PublicKey:
		return "RSA"
	}
	return ""
}

// fits checks that the key can verify an algorithm: the right type, for ECDSA
// the right curve, for RSA a modulus of at least 2048 bits, and the key's own
// alg member when it has one.
func (k Key) fits(a algorithm) error {
	if k.Type() != a.kty {
		return fail(ErrKeyType, "alg %s needs a %s key, key %s is %s", a.name, a.kty, describeKID(k), orNone(k.Type()))
	}
	if k.Alg != "" && k.Alg != a.name {
		return fail(ErrKeyType, "key %s is restricted to alg %s, the token uses %s", describeKID(k), k.Alg, a.name)
	}
	switch pub := k.Public.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve.Params().Name != a.crv {
			return fail(ErrKeyType, "alg %s needs a %s key, key %s is on %s", a.name, a.crv, describeKID(k), pub.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() < minRSABits {
			return fail(ErrKeyType, "key %s has a %d-bit RSA modulus; at least %d bits are needed", describeKID(k), pub.N.BitLen(), minRSABits)
		}
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "of a type this verifier does not use"
	}
	return s
}

// KeySet is a set of public keys read from a JWKS or a SPIFFE bundle file.
type KeySet struct {
	Keys []Key
	// SPIFFE is true when the file is a SPIFFE bundle: then only its
	// "jwt-svid" keys (the JWT authorities) are in Keys.
	SPIFFE bool
	// Notes name the entries of the file that were left out and why (an
	// "oct" key, an X.509 authority, an unsupported curve).
	Notes []string
}

// Select returns the key for a token's kid. A token without kid gets the
// set's only key, and ErrKIDRequired when the set has several. A token with
// a kid gets the key of that kid, ErrKeyNotFound when there is none; the one
// exception is a set of a single key that has no kid, which cannot be
// told apart from any other and so verifies whichever kid the token names.
func (ks *KeySet) Select(kid string) (Key, error) {
	if len(ks.Keys) == 0 {
		return Key{}, fail(ErrNoKeys, "the key file has no key that can verify a signature")
	}
	if kid == "" {
		if len(ks.Keys) > 1 {
			return Key{}, fail(ErrKIDRequired, "the key set has %d keys and the token names none", len(ks.Keys))
		}
		return ks.Keys[0], nil
	}
	for _, k := range ks.Keys {
		if k.KID == kid {
			return k, nil
		}
	}
	if len(ks.Keys) == 1 && ks.Keys[0].KID == "" {
		return ks.Keys[0], nil
	}
	return Key{}, fail(ErrKeyNotFound, "the token names kid %q; the key set has %s", kid, listKIDs(ks.Keys))
}

func listKIDs(keys []Key) string {
	var ids []string
	for _, k := range keys {
		ids = append(ids, describeKID(k))
	}
	return strings.Join(ids, ", ")
}

// jwk is the JSON form of one key.
type jwk struct {
	KTY    string   `json:"kty"`
	KID    string   `json:"kid"`
	Use    string   `json:"use"`
	Alg    string   `json:"alg"`
	KeyOps []string `json:"key_ops"`
	CRV    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	// Private members: a public key file must not carry them.
	D, P, Q, DP, DQ, QI string
	K                   string `json:"k"`
}

// ParseKeySet reads a JWKS (RFC 7517), a single JWK, or a SPIFFE bundle (a
// JWKS with spiffe_sequence or spiffe_refresh_hint members and keys whose use
// is "x509-svid" or "jwt-svid", SPIFFE Trust Domain and Bundle). Entries that
// cannot verify a JWT are left out with a note: a symmetric ("oct") key, an
// encryption key, an X.509 authority of a bundle, a curve this verifier does
// not implement. A file with a private key member, a repeated kid or a key
// that is not valid is refused.
func ParseKeySet(data []byte) (*KeySet, error) {
	if len(data) > MaxKeyFileSize {
		return nil, fmt.Errorf("key file is larger than %d bytes", MaxKeyFileSize)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, errors.New("key file is not a JSON object (want a JWKS or a SPIFFE bundle)")
	}
	var entries []json.RawMessage
	if raw, ok := doc["keys"]; ok {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, errors.New("key file: keys is not an array")
		}
	} else if _, ok := doc["kty"]; ok {
		entries = []json.RawMessage{data}
	} else {
		return nil, errors.New("key file has no keys member and is not a JWK")
	}
	if len(entries) > maxKeys {
		return nil, fmt.Errorf("key file has %d keys; at most %d are read", len(entries), maxKeys)
	}
	ks := &KeySet{}
	_, hasSeq := doc["spiffe_sequence"]
	_, hasHint := doc["spiffe_refresh_hint"]
	ks.SPIFFE = hasSeq || hasHint
	jwks := make([]jwk, len(entries))
	for i, raw := range entries {
		if err := json.Unmarshal(raw, &jwks[i]); err != nil {
			return nil, fmt.Errorf("key %d is not a JWK: %w", i+1, err)
		}
		if jwks[i].Use == "x509-svid" || jwks[i].Use == "jwt-svid" {
			ks.SPIFFE = true
		}
	}
	seen := map[string]bool{}
	for i, j := range jwks {
		name := fmt.Sprintf("key %d", i+1)
		if j.KID != "" {
			name = fmt.Sprintf("key %q", j.KID)
		}
		if j.D != "" || j.P != "" || j.Q != "" || j.DP != "" || j.DQ != "" || j.QI != "" {
			return nil, fmt.Errorf("%s has a private key member; pass the public key file", name)
		}
		if ks.SPIFFE {
			if j.Use != "jwt-svid" {
				ks.Notes = append(ks.Notes, fmt.Sprintf("%s left out: bundle use %q is not a JWT authority", name, j.Use))
				continue
			}
		} else if j.Use != "" && j.Use != "sig" {
			ks.Notes = append(ks.Notes, fmt.Sprintf("%s left out: use %q is not a signature key", name, j.Use))
			continue
		}
		if len(j.KeyOps) > 0 && !contains(j.KeyOps, "verify") {
			ks.Notes = append(ks.Notes, name+" left out: key_ops lacks verify")
			continue
		}
		if j.KTY == "oct" {
			ks.Notes = append(ks.Notes, name+" left out: a symmetric key is never used to verify")
			continue
		}
		pub, skip, err := j.public()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if skip != "" {
			ks.Notes = append(ks.Notes, fmt.Sprintf("%s left out: %s", name, skip))
			continue
		}
		if j.KID != "" {
			if seen[j.KID] {
				return nil, fmt.Errorf("kid %q is used by two keys", j.KID)
			}
			seen[j.KID] = true
		}
		ks.Keys = append(ks.Keys, Key{KID: j.KID, Alg: j.Alg, Use: j.Use, Public: pub})
	}
	if ks.SPIFFE && len(ks.Keys) > 1 {
		for _, k := range ks.Keys {
			if k.KID == "" {
				return nil, errors.New("a SPIFFE bundle with several JWT authorities needs a kid on each")
			}
		}
	}
	return ks, nil
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// public builds the public key of a JWK. A key of a kind this verifier does
// not implement returns a reason to skip it instead of an error.
func (j jwk) public() (pub crypto.PublicKey, skip string, err error) {
	switch j.KTY {
	case "OKP":
		if j.CRV != "Ed25519" {
			return nil, fmt.Sprintf("OKP curve %q is not implemented (only Ed25519)", j.CRV), nil
		}
		x, err := b64(j.X, "x")
		if err != nil {
			return nil, "", err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("x is %d bytes, an Ed25519 key is %d", len(x), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(x), "", nil
	case "EC":
		var ell elliptic.Curve
		var size int
		switch j.CRV {
		case "P-256":
			ell, size = elliptic.P256(), 32
		case "P-384":
			ell, size = elliptic.P384(), 48
		case "P-521":
			ell, size = elliptic.P521(), 66
		default:
			return nil, fmt.Sprintf("EC curve %q is not implemented", j.CRV), nil
		}
		x, err := b64(j.X, "x")
		if err != nil {
			return nil, "", err
		}
		y, err := b64(j.Y, "y")
		if err != nil {
			return nil, "", err
		}
		if len(x) != size || len(y) != size {
			return nil, "", fmt.Errorf("x and y of a %s key are %d bytes each", j.CRV, size)
		}
		point := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(ell, point)
		if err != nil {
			return nil, "", fmt.Errorf("the point is not on curve %s", j.CRV)
		}
		return pub, "", nil
	case "RSA":
		n, err := b64(j.N, "n")
		if err != nil {
			return nil, "", err
		}
		e, err := b64(j.E, "e")
		if err != nil {
			return nil, "", err
		}
		nInt := new(big.Int).SetBytes(n)
		eInt := new(big.Int).SetBytes(e)
		if nInt.BitLen() < 512 || nInt.BitLen() > maxRSABits || nInt.Bit(0) == 0 {
			return nil, "", fmt.Errorf("the RSA modulus (%d bits) is not usable", nInt.BitLen())
		}
		if !eInt.IsInt64() || eInt.Int64() < 3 || eInt.Int64() > 1<<31-1 || eInt.Bit(0) == 0 {
			return nil, "", errors.New("the RSA public exponent is not usable")
		}
		return &rsa.PublicKey{N: nInt, E: int(eInt.Int64())}, "", nil
	case "":
		return nil, "", errors.New("kty is missing")
	}
	return nil, fmt.Sprintf("key type %q is not implemented", j.KTY), nil
}

func b64(s, name string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("%s is missing", name)
	}
	b, err := decodeSegment(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}
