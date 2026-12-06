package tag

import (
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Native Go fuzz tests (docs/quality.md#fuzzing). `go test` runs every seed below as an
// ordinary test case; `scripts/fuzz.sh` and the fuzz workflow mutate them. A failure the fuzzer
// finds is written to testdata/fuzz/<name>/ and then runs on every `go test`: commit it with the fix.

// fuzzTrust is the trust set of the spec examples: the section 4.5 key.
func fuzzTrust(f *testing.F) (TrustSet, ed25519.PrivateKey) {
	f.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	trust := TrustSet{}
	if err := trust.Add(priv.Public().(ed25519.PublicKey)); err != nil {
		f.Fatal(err)
	}
	return trust, priv
}

// FuzzParse feeds arbitrary text to Parse, which every command and the gateway run on whatever a
// user or a client hands over. It must not panic, and what it accepts must be a valid payload that
// parses to the same thing again.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		vectorToken, vectorTokenV2, "", "agt1.", "agt1.a.b", "eyJ", "eyJ..", "eyJhbGciOiJFZERTQSJ9.e30.AAAA",
		" \t" + vectorTokenV2 + "\n", vectorTokenV2 + vectorTokenV2,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		parsed, err := Parse(token)
		if err != nil {
			if parsed != nil {
				t.Fatalf("Parse returned both a tag and the error %v", err)
			}
			return
		}
		if err := parsed.Validate(); err != nil {
			t.Fatalf("Parse accepted a payload that does not validate: %v", err)
		}
		if !IsToken(parsed.Token) {
			t.Fatalf("Parse accepted %q, which IsToken does not recognize as a tag", parsed.Token)
		}
		again, err := Parse(parsed.Token)
		if err != nil || !reflect.DeepEqual(again.Payload, parsed.Payload) {
			t.Fatalf("the token does not parse to the same payload again: %v", err)
		}
	})
}

// FuzzVerify feeds arbitrary text to Verify with the spec's key trusted. The only tags that key
// signed in the spec are the two examples, so anything Verify accepts must carry exactly their
// payload, whatever was done to the bytes around the signature; and every refusal must name its
// reason (an error that wraps none of the sentinels would reach the user as an unexplained failure).
func FuzzVerify(f *testing.F) {
	trust, _ := fuzzTrust(f)
	signed := map[string]Payload{}
	for _, seed := range []string{vectorToken, vectorTokenV2} {
		p, err := Parse(seed)
		if err != nil {
			f.Fatal(err)
		}
		signed[p.ID] = p.Payload
		f.Add(seed, "build-1.example.com")
	}
	f.Add("", "")
	f.Add(vectorTokenV2, "elsewhere.example.com")
	f.Add(vectorTokenV2[:len(vectorTokenV2)-1]+"A", "build-1.example.com")
	sentinels := []error{
		ErrMalformed, ErrUntrustedKey, ErrBadSignature, ErrOldVersion, ErrExpired, ErrNotYetValid, ErrHostNotAllow, ErrRevoked,
	}
	opts := VerifyOptions{Now: time.Unix(1800000100, 0)}
	f.Fuzz(func(t *testing.T, token, host string) {
		opts := opts
		opts.Host = host
		got, err := Verify(token, trust, opts)
		if err != nil {
			for _, s := range sentinels {
				if errors.Is(err, s) {
					return
				}
			}
			t.Fatalf("Verify refused %q with an error that names no reason: %v", token, err)
		}
		want, ok := signed[got.ID]
		if !ok || !reflect.DeepEqual(want, got.Payload) {
			t.Fatalf("Verify accepted a payload nobody signed: %+v", got.Payload)
		}
	})
}

// FuzzParseSignedDocuments feeds arbitrary text to the parsers of every other signed document the
// verifier reads from disk or the network: registry index, trust bundle, revocation list and the
// key encodings. None may panic.
func FuzzParseSignedDocuments(f *testing.F) {
	trust, priv := fuzzTrust(f)
	list, err := SignRevocationList(priv, RevocationList{
		Seq: 1, IssuedAt: 1800000000, Updated: 1800000050,
		Revoked: []Revocation{{ID: "agt2_" + vectorFingerprint + "_0123456789abcdef", At: 1800000050, Reason: "leaked"}},
	})
	if err != nil {
		f.Fatal(err)
	}
	jwks, err := EncodeJWKSet(priv.Public().(ed25519.PublicKey))
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{vectorIndex, vectorBundle, list, vectorTokenV2, vectorPublicKey, string(jwks), "{}", "[]", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		_, _ = ParseIndex(doc, trust)
		_, _ = ParseBundle(doc, trust)
		_, _ = ParseDelegation(doc, trust)
		_, _ = ParseLaunchCert(doc)
		_, _, _ = PeekJWS(doc)
		if l, err := ParseRevocationList(doc, trust); err == nil {
			// Whatever the list says about an id must be answerable.
			for _, r := range l.Revoked {
				_ = l.IsRevoked(r.ID)
			}
		}
		_, _ = ParsePublicKey(doc)
		_, _ = ParsePublicJWK([]byte(doc))
		_, _ = ParseJWKSet([]byte(doc))
	})
}
