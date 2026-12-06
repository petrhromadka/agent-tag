package passport

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// TestJWKThumbprintQuoting pins the fix of CodeQL go/unsafe-quoting: the JSON
// that is hashed is encoded, so a member value that holds a quote, a backslash
// or a control character cannot close its string and add or hide a member. The
// values come from the cnf.jwk of a passport the verifier does not trust.
func TestJWKThumbprintQuoting(t *testing.T) {
	// A plain key has the RFC 7638 form: three members, sorted, no white space.
	plain := JWK{Kty: "OKP", Crv: "Ed25519", X: "abc"}
	if got, want := JWKThumbprint(plain), thumbOf(`{"crv":"Ed25519","kty":"OKP","x":"abc"}`); got != want {
		t.Errorf("plain key: thumbprint %s, want %s", got, want)
	}

	tests := []struct {
		name string
		k    JWK
		json string // what has to be hashed
	}{
		{"quote", JWK{Kty: `OKP"`, Crv: "Ed25519", X: "abc"}, `{"crv":"Ed25519","kty":"OKP\"","x":"abc"}`},
		{"backslash", JWK{Kty: "OKP", Crv: `Ed\25519`, X: "abc"}, `{"crv":"Ed\\25519","kty":"OKP","x":"abc"}`},
		{"newline", JWK{Kty: "OKP", Crv: "Ed25519", X: "a\nb"}, `{"crv":"Ed25519","kty":"OKP","x":"a\nb"}`},
		{"control", JWK{Kty: "OKP", Crv: "Ed25519", X: "a\x01b"}, `{"crv":"Ed25519","kty":"OKP","x":"a\u0001b"}`},
		{"empty", JWK{}, `{"crv":"","kty":"","x":""}`},
	}
	for _, tt := range tests {
		if got, want := JWKThumbprint(tt.k), thumbOf(tt.json); got != want {
			t.Errorf("%s: thumbprint %s, want the hash of %s", tt.name, got, tt.json)
		}
	}

	// The attack the rule describes: a kty that ends its own string and adds the
	// members that a joined string would then read as the key's. It must not
	// hash like the key those members spell.
	forged := JWK{Kty: `OKP","x":"abc","y":"`, Crv: "Ed25519", X: "zzz"}
	if got := JWKThumbprint(forged); got == JWKThumbprint(JWK{Kty: "OKP", Crv: "Ed25519", X: "abc"}) || got == JWKThumbprint(JWK{Kty: "OKP", Crv: "Ed25519", X: "zzz"}) {
		t.Errorf("a quote in kty let the value pass for another key: %s", got)
	}
	if strings.Contains(JWKThumbprint(forged), `"`) {
		t.Errorf("thumbprint is not base64url: %s", JWKThumbprint(forged))
	}
}

func thumbOf(in string) string {
	sum := sha256.Sum256([]byte(in))
	return b64.EncodeToString(sum[:])
}
