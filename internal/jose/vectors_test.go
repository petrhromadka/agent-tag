package jose_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

// The test vectors of RFC 7515 Appendix A (A.1 HMAC, A.2 RS256, A.3 ES256, A.4
// ES512) and RFC 8037 Appendix A (Ed25519), copied from the RFC texts. Their
// payloads expired long ago, so these tests check the signature only.
const (
	rfc7515A1JWS = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfc7515A1JWKS = `{"keys":[{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}]}`

	rfc7515A2JWS = "eyJhbGciOiJSUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7" +
		"AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4" +
		"BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K" +
		"0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv" +
		"hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB" +
		"p0igcN_IoypGlUPQGe77Rw"
	rfc7515A2JWKS = `{"keys":[{"kty":"RSA","kid":"a2","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx` +
		`HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs` +
		`D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH` +
		`SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV` +
		`MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8` +
		`NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB"}]}`

	rfc7515A3JWS = "eyJhbGciOiJFUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSA" +
		"pmWQxfKTUJqPP3-Kg6NU1Q"
	rfc7515A3JWKS = `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",` +
		`"y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

	rfc7515A4JWS = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA" +
		".AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq" +
		"wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp" +
		"EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn"
	rfc7515A4JWKS = `{"keys":[{"kty":"EC","crv":"P-521","x":"AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_` +
		`NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk","y":"ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDl` +
		`y79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2"}]}`

	rfc8037JWS = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc" +
		".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	rfc8037JWKS = `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`
)

var vectors = []struct {
	name, jws, jwks, alg string
}{
	{"RFC 7515 A.2 RS256", rfc7515A2JWS, rfc7515A2JWKS, "RS256"},
	{"RFC 7515 A.3 ES256", rfc7515A3JWS, rfc7515A3JWKS, "ES256"},
	{"RFC 7515 A.4 ES512", rfc7515A4JWS, rfc7515A4JWKS, "ES512"},
	{"RFC 8037 A.4 Ed25519", rfc8037JWS, rfc8037JWKS, "EdDSA"},
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			ks, err := jose.ParseKeySet([]byte(v.jwks))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := jose.ParseJWS(v.jws)
			if err != nil {
				t.Fatal(err)
			}
			if tok.Header.Alg != v.alg {
				t.Fatalf("alg %q, want %q", tok.Header.Alg, v.alg)
			}
			if _, err := tok.Verify(ks, []string{v.alg}); err != nil {
				t.Fatalf("the RFC's own token does not verify: %v", err)
			}
			// The same token under an allow-list without its algorithm is refused.
			if _, err := tok.Verify(ks, []string{"PS256"}); !errors.Is(err, jose.ErrAlgNotAllowed) {
				t.Fatalf("with another allow-list: %v", err)
			}
			// One changed bit of the payload is a bad signature.
			parts := strings.Split(v.jws, ".")
			parts[1] = flipFirst(parts[1])
			bad, err := jose.ParseJWS(strings.Join(parts, "."))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := bad.Verify(ks, []string{v.alg}); !errors.Is(err, jose.ErrBadSignature) {
				t.Fatalf("tampered payload: %v", err)
			}
		})
	}
}

// flipFirst changes the first base64url character to another valid one.
func flipFirst(s string) string {
	c := byte('A')
	if s[0] == 'A' {
		c = 'B'
	}
	return string(c) + s[1:]
}

// The first RFC example is an HMAC token: this verifier refuses it with its
// own reason, whatever key file it is given, and never reads an "oct" key.
func TestVectorsHMACIsRefused(t *testing.T) {
	ks, err := jose.ParseKeySet([]byte(rfc7515A1JWKS))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.Keys) != 0 || len(ks.Notes) != 1 {
		t.Fatalf("an oct key must be left out with a note: %+v", ks)
	}
	tok, err := jose.ParseJWS(rfc7515A1JWS)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tok.Verify(ks, jose.SupportedAlgs())
	if !errors.Is(err, jose.ErrAlgHMAC) || jose.Reason(err) != "alg-hmac" {
		t.Fatalf("got %v (%s)", err, jose.Reason(err))
	}
}
