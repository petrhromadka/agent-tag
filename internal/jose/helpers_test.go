package jose_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

// signer is a key pair of the test: it signs tokens and publishes its public
// key as a JWK.
type signer struct {
	kid  string
	priv crypto.Signer
}

var (
	keyOnce sync.Once
	keys    struct {
		rsa1, rsa2 *rsa.PrivateKey
		p256, p384 *ecdsa.PrivateKey
		p521       *ecdsa.PrivateKey
		ed         ed25519.PrivateKey
	}
)

func initKeys(t testing.TB) {
	t.Helper()
	keyOnce.Do(func() {
		var errs [6]error
		keys.rsa1, errs[0] = rsa.GenerateKey(rand.Reader, 2048)
		keys.rsa2, errs[1] = rsa.GenerateKey(rand.Reader, 2048)
		keys.p256, errs[2] = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		keys.p384, errs[3] = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		keys.p521, errs[4] = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		_, keys.ed, errs[5] = ed25519.GenerateKey(rand.Reader)
		for _, err := range errs {
			if err != nil {
				panic(err)
			}
		}
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// jwkOf returns the public JWK of a signer as a JSON-ready map.
func (s signer) jwk() map[string]any {
	m := map[string]any{"kid": s.kid, "use": "sig"}
	switch k := s.priv.(type) {
	case *rsa.PrivateKey:
		m["kty"], m["n"], m["e"] = "RSA", b64(k.N.Bytes()), b64(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PrivateKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		m["kty"], m["crv"] = "EC", k.Curve.Params().Name
		m["x"], m["y"] = b64(pad(k.X.Bytes(), size)), b64(pad(k.Y.Bytes(), size))
	case ed25519.PrivateKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64(k.Public().(ed25519.PublicKey))
	}
	if s.kid == "" {
		delete(m, "kid")
	}
	return m
}

func jwksOf(t testing.TB, signers ...signer) *jose.KeySet {
	t.Helper()
	var list []map[string]any
	for _, s := range signers {
		list = append(list, s.jwk())
	}
	data, err := json.Marshal(map[string]any{"keys": list})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := jose.ParseKeySet(data)
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	return ks
}

// signerFor returns a signer whose key fits an algorithm.
func signerFor(t testing.TB, alg, kid string) signer {
	t.Helper()
	initKeys(t)
	switch alg {
	case "EdDSA":
		return signer{kid, keys.ed}
	case "ES256":
		return signer{kid, keys.p256}
	case "ES384":
		return signer{kid, keys.p384}
	case "ES512":
		return signer{kid, keys.p521}
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		return signer{kid, keys.rsa1}
	}
	t.Fatalf("no key for %s", alg)
	return signer{}
}

// hashOf returns the hash of an algorithm (ES256 and RS256 use SHA-256, the
// ones that end in 384 SHA-384, the rest SHA-512) and a function computing it.
func hashOf(alg string) (crypto.Hash, func([]byte) []byte) {
	switch alg[2:] {
	case "256":
		return crypto.SHA256, func(in []byte) []byte { d := sha256.Sum256(in); return d[:] }
	case "384":
		return crypto.SHA384, func(in []byte) []byte { d := sha512.Sum384(in); return d[:] }
	}
	return crypto.SHA512, func(in []byte) []byte { d := sha512.Sum512(in); return d[:] }
}

// sign makes a compact JWS with the signer's key. header members override the
// defaults (alg, kid).
func sign(t testing.TB, alg string, s signer, header, claims map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": alg}
	if s.kid != "" {
		h["kid"] = s.kid
	}
	for k, v := range header {
		if v == nil {
			delete(h, k)
			continue
		}
		h[k] = v
	}
	hb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64(hb) + "." + b64(cb)
	return input + "." + b64(rawSignature(t, alg, s, []byte(input)))
}

func rawSignature(t testing.TB, alg string, s signer, input []byte) []byte {
	t.Helper()
	switch k := s.priv.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, input)
	case *ecdsa.PrivateKey:
		_, sum := hashOf(alg)
		r, sv, err := ecdsa.Sign(rand.Reader, k, sum(input))
		if err != nil {
			t.Fatal(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		return append(pad(r.Bytes(), size), pad(sv.Bytes(), size)...)
	case *rsa.PrivateKey:
		h, sum := hashOf(alg)
		var sig []byte
		var err error
		if alg[:2] == "PS" {
			sig, err = rsa.SignPSS(rand.Reader, k, h, sum(input), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, h, sum(input))
		}
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	t.Fatalf("cannot sign with %T", s.priv)
	return nil
}

// base is the clock of the tests.
var base = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) int64 { return base.Add(d).Unix() }
