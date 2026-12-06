package ssf

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Signature algorithms of a SET.
const (
	AlgEdDSA = "EdDSA"
	AlgRS256 = "RS256"
)

// RSAKeyBits is the size of the RSA key that 'agent-tag keygen --ssf-rsa'
// makes.
const RSAKeyBits = 3072

var b64 = base64.RawURLEncoding

// Signer signs SETs with one key: the owner's Ed25519 key (EdDSA), or an RSA
// key (RS256), which the CAEP Interoperability Profile requires of a
// transmitter that wants to be read by every receiver.
type Signer struct {
	// Alg is EdDSA or RS256.
	Alg string
	// KID is the kid of the key in the JWKS: the fingerprint of an owner key,
	// the RFC 7638 thumbprint of an RSA key.
	KID string

	ed  ed25519.PrivateKey
	rsa *rsa.PrivateKey
}

// NewEd25519Signer signs with an owner key. The kid is its fingerprint, as in
// the tag registry's key sets.
func NewEd25519Signer(priv ed25519.PrivateKey) *Signer {
	return &Signer{Alg: AlgEdDSA, KID: tag.Fingerprint(priv.Public().(ed25519.PublicKey)), ed: priv}
}

// NewRSASigner signs with an RSA key (RS256).
func NewRSASigner(priv *rsa.PrivateKey) *Signer {
	return &Signer{Alg: AlgRS256, KID: RSAThumbprint(&priv.PublicKey), rsa: priv}
}

// RSAThumbprint is the RFC 7638 SHA-256 thumbprint of an RSA public key.
func RSAThumbprint(pub *rsa.PublicKey) string {
	in := `{"e":"` + b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()) + `","kty":"RSA","n":"` + b64.EncodeToString(pub.N.Bytes()) + `"}`
	sum := sha256.Sum256([]byte(in))
	return b64.EncodeToString(sum[:])
}

// Sign makes the compact JWS of claims with the SET headers: typ
// secevent+jwt, the algorithm and the kid.
func (s *Signer) Sign(claims []byte) (string, error) {
	hdr, err := json.Marshal(map[string]string{"typ": TypSET, "alg": s.Alg, "kid": s.KID})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hdr) + "." + b64.EncodeToString(claims)
	var sig []byte
	switch {
	case s.ed != nil:
		sig = ed25519.Sign(s.ed, []byte(input))
	case s.rsa != nil:
		sum := sha256.Sum256([]byte(input))
		if sig, err = rsa.SignPKCS1v15(rand.Reader, s.rsa, crypto.SHA256, sum[:]); err != nil {
			return "", err
		}
	default:
		return "", errors.New("the signer has no key")
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// JWK returns the public key of the signer as a JWK.
func (s *Signer) JWK() map[string]any {
	switch {
	case s.ed != nil:
		pub := s.ed.Public().(ed25519.PublicKey)
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(pub), "kid": s.KID, "alg": AlgEdDSA, "use": "sig"}
	case s.rsa != nil:
		return rsaJWK(&s.rsa.PublicKey, s.KID)
	}
	return nil
}

func rsaJWK(pub *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{"kty": "RSA", "n": b64.EncodeToString(pub.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()), "kid": kid, "alg": AlgRS256, "use": "sig"}
}

// JWKS renders the public keys of signers as a JWK Set, one line and a
// newline.
func JWKS(signers ...*Signer) ([]byte, error) {
	keys := make([]map[string]any, 0, len(signers))
	for _, s := range signers {
		if j := s.JWK(); j != nil {
			keys = append(keys, j)
		}
	}
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// GenerateRSAKey makes an RSA key for RS256.
func GenerateRSAKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, RSAKeyBits) }

// EncodeRSAPrivate renders an RSA private key as a PKCS #8 PEM.
func EncodeRSAPrivate(k *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseRSAPrivate reads a PKCS #8 or PKCS #1 PEM RSA private key.
func ParseRSAPrivate(data []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, errors.New("not a PEM file")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA key")
		}
		return checkRSA(rk)
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("not a PKCS #8 or PKCS #1 RSA private key")
	}
	return checkRSA(k)
}

func checkRSA(k *rsa.PrivateKey) (*rsa.PrivateKey, error) {
	if k.N.BitLen() < 2048 {
		return nil, fmt.Errorf("the RSA key has %d bits; RS256 needs at least 2048", k.N.BitLen())
	}
	return k, nil
}
