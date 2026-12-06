// Package jose is a small, strict verifier for JSON Web Signatures in the
// compact serialization (RFC 7515), written for one job: checking, offline,
// a token that another identity system issued for an agent (a SPIFFE
// JWT-SVID, a Microsoft Entra agent token, an AWS STS web identity token, an
// OAuth Identity Assertion JWT Authorization Grant, a Transaction Token)
// against a key file the operator provides.
//
// It only verifies. The algorithms are EdDSA (Ed25519, RFC 8037), ES256,
// ES384 and ES512 (ECDSA), RS256, RS384 and RS512 (RSASSA-PKCS1-v1_5), and
// PS256, PS384 and PS512 (RSASSA-PSS). "none" and the HMAC algorithms are
// refused under their own error, so that a token that swaps its algorithm
// for HS256 and uses the public key as the secret cannot pass. Which of the
// algorithms a token may use is a per-profile allow-list (see Profile): the
// token's own header never widens it. Keys are never fetched; they come from
// a JWKS or SPIFFE bundle file (see ParseKeySet).
//
// Every way a check fails is a distinct sentinel error, so that a caller can
// log why: use errors.Is, or Reason for a short code.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// MaxTokenSize bounds a compact token, in bytes. Real identity tokens are a
// few kilobytes.
const MaxTokenSize = 32 << 10

// The reasons a token fails. Errors returned by this package wrap exactly one
// of them.
var (
	ErrMalformed     = errors.New("malformed token")
	ErrAlgNone       = errors.New("unsecured token (alg none)")
	ErrAlgHMAC       = errors.New("HMAC algorithm refused")
	ErrAlgNotAllowed = errors.New("algorithm not allowed")
	ErrCritical      = errors.New("unsupported critical header")
	ErrNoKeys        = errors.New("no usable key")
	ErrKeyNotFound   = errors.New("kid not in the key set")
	ErrKIDRequired   = errors.New("kid required")
	ErrKeyType       = errors.New("key does not fit the algorithm")
	ErrBadSignature  = errors.New("signature does not verify")
	ErrExpired       = errors.New("token expired")
	ErrNotYetValid   = errors.New("token not valid yet")
	ErrAudience      = errors.New("audience does not match")
	ErrIssuer        = errors.New("issuer does not match")
	ErrType          = errors.New("wrong token type")
	ErrClaim         = errors.New("claim missing or invalid")
	ErrProfile       = errors.New("profile")
)

// reasons maps each sentinel to its short code.
var reasons = []struct {
	err  error
	code string
}{
	{ErrAlgNone, "alg-none"}, {ErrAlgHMAC, "alg-hmac"}, {ErrAlgNotAllowed, "alg-not-allowed"},
	{ErrCritical, "crit"}, {ErrNoKeys, "no-keys"}, {ErrKeyNotFound, "kid-not-found"},
	{ErrKIDRequired, "kid-required"}, {ErrKeyType, "key-type"}, {ErrBadSignature, "bad-signature"},
	{ErrExpired, "expired"}, {ErrNotYetValid, "not-yet-valid"}, {ErrAudience, "audience"},
	{ErrIssuer, "issuer"}, {ErrType, "typ"}, {ErrClaim, "claim"}, {ErrProfile, "profile"},
	{ErrMalformed, "malformed"},
}

// Reason returns the short code of the reason a verification failed
// ("expired", "bad-signature", "alg-none", "kid-not-found", ...), or "" for a
// nil error and "error" for an error that is none of the reasons.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			return r.code
		}
	}
	return "error"
}

func fail(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}

// Header is the protected header of a token.
type Header struct {
	Alg string
	KID string
	Typ string
	Cty string
}

// Token is a parsed compact JWS. Parsing does not verify the signature.
type Token struct {
	Header  Header
	Claims  Claims
	Payload []byte // the payload as it was signed

	signingInput []byte
	signature    []byte
}

// Parse splits and decodes a compact JWS that carries a JWT: ParseJWS, and
// the payload as a JSON object of claims whose members are unique.
func Parse(compact string) (*Token, error) {
	t, err := ParseJWS(compact)
	if err != nil {
		return nil, err
	}
	claimsObj, err := decodeObject(t.Payload)
	if err != nil {
		return nil, fail(ErrMalformed, "payload is not a JSON object of claims: %v", err)
	}
	t.Claims = claimsObj
	return t, nil
}

// ParseJWS splits and decodes a compact JWS and its JSON header; the payload
// can be any octets. It refuses a token larger than MaxTokenSize, one with
// padding, whitespace or any other character outside the base64url
// alphabet, a header that repeats a member or is not a JSON object, and a
// header that asks for a critical extension (crit), because none is
// understood.
func ParseJWS(compact string) (*Token, error) {
	if len(compact) > MaxTokenSize {
		return nil, fail(ErrMalformed, "longer than %d bytes", MaxTokenSize)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		if len(parts) == 5 {
			return nil, fail(ErrMalformed, "an encrypted token (JWE) has five parts; only a signed token (JWS) is accepted")
		}
		return nil, fail(ErrMalformed, "want three dot-separated parts, got %d", len(parts))
	}
	hdrRaw, err := decodeSegment(parts[0])
	if err != nil {
		return nil, fail(ErrMalformed, "header: %v", err)
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return nil, fail(ErrMalformed, "payload: %v", err)
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, fail(ErrMalformed, "signature: %v", err)
	}
	hdrObj, err := decodeObject(hdrRaw)
	if err != nil {
		return nil, fail(ErrMalformed, "header: %v", err)
	}
	t := &Token{Payload: payload, signingInput: []byte(parts[0] + "." + parts[1]), signature: sig}
	for _, m := range []struct {
		name string
		dst  *string
	}{{"alg", &t.Header.Alg}, {"kid", &t.Header.KID}, {"typ", &t.Header.Typ}, {"cty", &t.Header.Cty}} {
		v, ok := hdrObj[m.name]
		if !ok {
			continue
		}
		s, isString := v.(string)
		if !isString {
			return nil, fail(ErrMalformed, "header %q is not a string", m.name)
		}
		*m.dst = s
	}
	if _, ok := hdrObj["crit"]; ok {
		return nil, fail(ErrCritical, "the header has a crit member and no extension is understood")
	}
	if t.Header.Alg == "" {
		return nil, fail(ErrMalformed, "the header has no alg")
	}
	return t, nil
}

// decodeSegment decodes one unpadded base64url segment, strictly.
func decodeSegment(s string) ([]byte, error) {
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return nil, fmt.Errorf("character %q is not base64url", c)
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("not valid base64url")
	}
	return b, nil
}

// decodeObject decodes a JSON object whose members are unique, keeping
// numbers exact.
func decodeObject(raw []byte) (map[string]any, error) {
	if err := rejectDuplicateMembers(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, errors.New("not a JSON object")
	}
	if obj == nil {
		return nil, errors.New("not a JSON object")
	}
	if dec.More() {
		return nil, errors.New("data after the JSON object")
	}
	return obj, nil
}

// rejectDuplicateMembers fails when the top-level object repeats a member
// name: parsers disagree on which value wins, which is a way to show one
// parser a different token than another.
func rejectDuplicateMembers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return errors.New("not a JSON object")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errors.New("not a JSON object")
		}
		key, _ := keyTok.(string)
		if seen[key] {
			return fmt.Errorf("member %q appears twice", key)
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return errors.New("not a JSON object")
		}
	}
	return nil
}

// algorithm describes one signature algorithm.
type algorithm struct {
	name  string
	kty   string // "OKP", "EC" or "RSA"
	crv   string // the curve of an ECDSA algorithm
	hash  crypto.Hash
	pss   bool
	ecLen int // the byte length of R and S of an ECDSA signature
}

var algorithms = map[string]algorithm{
	"EdDSA": {name: "EdDSA", kty: "OKP"},
	"ES256": {name: "ES256", kty: "EC", crv: "P-256", hash: crypto.SHA256, ecLen: 32},
	"ES384": {name: "ES384", kty: "EC", crv: "P-384", hash: crypto.SHA384, ecLen: 48},
	"ES512": {name: "ES512", kty: "EC", crv: "P-521", hash: crypto.SHA512, ecLen: 66},
	"RS256": {name: "RS256", kty: "RSA", hash: crypto.SHA256},
	"RS384": {name: "RS384", kty: "RSA", hash: crypto.SHA384},
	"RS512": {name: "RS512", kty: "RSA", hash: crypto.SHA512},
	"PS256": {name: "PS256", kty: "RSA", hash: crypto.SHA256, pss: true},
	"PS384": {name: "PS384", kty: "RSA", hash: crypto.SHA384, pss: true},
	"PS512": {name: "PS512", kty: "RSA", hash: crypto.SHA512, pss: true},
}

// SupportedAlgs lists the algorithms the verifier implements, in a stable
// order.
func SupportedAlgs() []string {
	return []string{"EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
}

// checkAlg classifies the header's alg against an allow-list: "none" and the
// HMAC family are refused whatever the list says, and so is any algorithm
// the verifier does not implement.
func checkAlg(alg string, allowed []string) (algorithm, error) {
	switch {
	case strings.EqualFold(alg, "none"):
		return algorithm{}, fail(ErrAlgNone, "the token says alg %q and carries no signature to check", alg)
	case len(alg) >= 2 && strings.EqualFold(alg[:2], "HS"):
		return algorithm{}, fail(ErrAlgHMAC, "alg %q is a shared-secret algorithm; a public key file cannot be a secret", alg)
	}
	a, ok := algorithms[alg]
	if !ok {
		return algorithm{}, fail(ErrAlgNotAllowed, "alg %q is not one of %s", alg, strings.Join(SupportedAlgs(), ", "))
	}
	for _, w := range allowed {
		if w == alg {
			return a, nil
		}
	}
	return algorithm{}, fail(ErrAlgNotAllowed, "alg %q is not allowed here (allowed: %s)", alg, strings.Join(allowed, ", "))
}

// Verify checks the token's signature with a key of the set, accepting only
// the algorithms in allowed. It does not look at the claims; see Check and
// Profile for the time, audience, issuer and type rules.
//
// The key is the one whose kid the header names. A header without kid picks
// the set's only key, and is refused (ErrKIDRequired) when the set has more
// than one.
func (t *Token) Verify(ks *KeySet, allowed []string) (Key, error) {
	a, err := checkAlg(t.Header.Alg, allowed)
	if err != nil {
		return Key{}, err
	}
	if ks == nil || len(ks.Keys) == 0 {
		return Key{}, fail(ErrNoKeys, "the key file has no key that can verify a signature")
	}
	key, err := ks.Select(t.Header.KID)
	if err != nil {
		return Key{}, err
	}
	if err := key.fits(a); err != nil {
		return Key{}, err
	}
	if err := verifySignature(a, key, t.signingInput, t.signature); err != nil {
		return Key{}, err
	}
	return key, nil
}

func verifySignature(a algorithm, key Key, input, sig []byte) error {
	switch a.kty {
	case "OKP":
		pub, _ := key.Public.(ed25519.PublicKey)
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, input, sig) {
			return fail(ErrBadSignature, "the %s signature does not verify with key %s", a.name, describeKID(key))
		}
	case "EC":
		pub, _ := key.Public.(*ecdsa.PublicKey)
		if len(sig) != 2*a.ecLen {
			return fail(ErrBadSignature, "an %s signature is %d bytes, not %d", a.name, len(sig), 2*a.ecLen)
		}
		digest := digestOf(a.hash, input)
		r := new(big.Int).SetBytes(sig[:a.ecLen])
		s := new(big.Int).SetBytes(sig[a.ecLen:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return fail(ErrBadSignature, "the %s signature does not verify with key %s", a.name, describeKID(key))
		}
	case "RSA":
		pub, _ := key.Public.(*rsa.PublicKey)
		digest := digestOf(a.hash, input)
		var err error
		if a.pss {
			err = rsa.VerifyPSS(pub, a.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			err = rsa.VerifyPKCS1v15(pub, a.hash, digest, sig)
		}
		if err != nil {
			return fail(ErrBadSignature, "the %s signature does not verify with key %s", a.name, describeKID(key))
		}
	default:
		return fail(ErrAlgNotAllowed, "alg %q", a.name)
	}
	return nil
}

func digestOf(h crypto.Hash, input []byte) []byte {
	switch h {
	case crypto.SHA256:
		d := sha256.Sum256(input)
		return d[:]
	case crypto.SHA384:
		d := sha512.Sum384(input)
		return d[:]
	default:
		d := sha512.Sum512(input)
		return d[:]
	}
}

func describeKID(k Key) string {
	if k.KID == "" {
		return "(no kid)"
	}
	return fmt.Sprintf("%q", k.KID)
}
