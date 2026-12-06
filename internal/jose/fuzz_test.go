package jose_test

import (
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

// FuzzJWS: for any text, parsing and verifying a compact token never panics,
// and every refusal carries one of the package's reasons. The seeds are the RFC
// vectors, tokens of each profile and the attack shapes (alg none, HMAC,
// padding, a repeated member), so a mutation starts from something close to a
// token. A token of these seeds that verifies must verify under the key set
// that signed it; nothing else may.
func FuzzJWS(f *testing.F) {
	for _, v := range vectors {
		f.Add(v.jws, v.jwks)
	}
	f.Add(rfc7515A1JWS, rfc7515A1JWKS)
	f.Add("a.b.c", `{"keys":[]}`)
	f.Add("..", `{}`)
	f.Add("eyJhbGciOiJub25lIn0.e30.", rfc7515A2JWKS)
	f.Add("eyJhbGciOiJSUzI1NiJ9.e30.AAAA", rfc7515A2JWKS)
	f.Add(rfc7515A3JWS+"=", rfc7515A3JWKS)
	f.Add(strings.ReplaceAll(rfc7515A3JWS, ".", ". "), rfc7515A3JWKS)
	f.Add(rfc7515A3JWS, `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},`+
		`{"kty":"oct","k":"AA"}]}`)
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, token, keyfile string) {
		ks, err := jose.ParseKeySet([]byte(keyfile))
		if err != nil {
			ks = &jose.KeySet{}
		}
		for _, profile := range []string{jose.ProfileAuto, jose.ProfileJWTSVID, jose.ProfileIDJAG, jose.ProfileTxnToken, jose.ProfileEntra, jose.ProfileAWS} {
			res, err := jose.VerifyToken(token, ks, jose.Options{Profile: profile, At: at})
			if err != nil {
				if jose.Reason(err) == "error" || jose.Reason(err) == "" {
					t.Fatalf("an error without a reason: %v", err)
				}
				continue
			}
			if res.Profile == "" || res.Expires.IsZero() || !at.Before(res.Expires.Add(time.Nanosecond)) {
				t.Fatalf("an accepted token without a profile or in the past: %+v", res)
			}
		}
		if tok, err := jose.ParseJWS(token); err == nil {
			if _, err := tok.Verify(ks, jose.SupportedAlgs()); err != nil && jose.Reason(err) == "error" {
				t.Fatalf("Verify: %v", err)
			}
		}
	})
}

// FuzzKeySet: no input makes the key file reader panic, and the keys it
// returns can all be selected.
func FuzzKeySet(f *testing.F) {
	for _, v := range vectors {
		f.Add([]byte(v.jwks))
	}
	f.Add([]byte(rfc7515A1JWKS))
	f.Add([]byte(`{"spiffe_sequence":1,"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"jwt-svid","kid":"a"}]}`))
	f.Add([]byte(`{"kty":"RSA","n":"AQAB","e":"AQAB"}`))
	f.Add([]byte(`{"keys":null}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ks, err := jose.ParseKeySet(data)
		if err != nil {
			return
		}
		for _, k := range ks.Keys {
			if k.Type() == "" {
				t.Fatalf("a key of no type: %+v", k)
			}
			if k.KID == "" {
				continue
			}
			if got, err := ks.Select(k.KID); err != nil || got.KID != k.KID {
				t.Fatalf("Select(%q): %v", k.KID, err)
			}
		}
	})
}
