package jose_test

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

// hs256 makes a token the way an attacker does who has only the public key:
// alg HS256, signed with a secret.
func hs256(t *testing.T, secret []byte, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "k1", "typ": "JWT"})
	cb, _ := json.Marshal(claims)
	input := b64(hb) + "." + b64(cb)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + b64(mac.Sum(nil))
}

func publicPEM(t *testing.T) []byte {
	t.Helper()
	initKeys(t)
	der, err := x509.MarshalPKIXPublicKey(&keys.rsa1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// TestNegative covers the six ways a token must fail, each with its own
// reason, and the other refusals of the verifier.
func TestNegative(t *testing.T) {
	rsaSigner := signerFor(t, "RS256", "k1")
	ks := jwksOf(t, rsaSigner)
	opts := func(mod func(*jose.Options)) jose.Options {
		o := jose.Options{Profile: jose.ProfileJWTSVID, At: base, Audience: "https://gateway.example"}
		if mod != nil {
			mod(&o)
		}
		return o
	}
	good := sign(t, "RS256", rsaSigner, nil, svidClaims())
	if _, err := jose.VerifyToken(good, ks, opts(nil)); err != nil {
		t.Fatalf("the good token: %v", err)
	}

	expired := svidClaims()
	expired["exp"] = at(-time.Hour)
	future := svidClaims()
	future["nbf"] = at(time.Hour)
	futureIAT := svidClaims()
	futureIAT["iat"] = at(time.Hour)
	noExp := svidClaims()
	delete(noExp, "exp")
	badSub := svidClaims()
	badSub["sub"] = "https://example.org/agent"
	noAud := svidClaims()
	delete(noAud, "aud")
	stringExp := svidClaims()
	stringExp["exp"] = "tomorrow"

	cases := []struct {
		name   string
		token  string
		keys   *jose.KeySet
		opts   jose.Options
		want   error
		reason string
	}{
		{"wrong audience", good, ks, opts(func(o *jose.Options) { o.Audience = "https://other.example" }), jose.ErrAudience, "audience"},
		{"expired", sign(t, "RS256", rsaSigner, nil, expired), ks, opts(nil), jose.ErrExpired, "expired"},
		{"not yet valid (nbf)", sign(t, "RS256", rsaSigner, nil, future), ks, opts(nil), jose.ErrNotYetValid, "not-yet-valid"},
		{"issued in the future (iat)", sign(t, "RS256", rsaSigner, nil, futureIAT), ks, opts(nil), jose.ErrNotYetValid, "not-yet-valid"},
		{"kid not in the set", sign(t, "RS256", signer{"other", rsaSigner.priv}, nil, svidClaims()), jwksOf(t, rsaSigner, signerFor(t, "ES256", "k2")), opts(nil), jose.ErrKeyNotFound, "kid-not-found"},
		{"alg none", noneToken(t, svidClaims()), ks, opts(nil), jose.ErrAlgNone, "alg-none"},
		{"alg None, any case", noneTokenAlg(t, "None", svidClaims()), ks, opts(nil), jose.ErrAlgNone, "alg-none"},
		{"alg none with a signature", noneTokenAlg(t, "none", svidClaims()) + "AAAA", ks, opts(nil), jose.ErrAlgNone, "alg-none"},
		{"alg swapped to HS256 with the public key as the secret", hs256(t, publicPEM(t), svidClaims()), ks, opts(nil), jose.ErrAlgHMAC, "alg-hmac"},
		{"alg swapped to HS256 with the modulus as the secret", hs256(t, keys.rsa1.N.Bytes(), svidClaims()), ks, opts(nil), jose.ErrAlgHMAC, "alg-hmac"},
		{"key of the wrong type (ES256 token, RSA key of the same kid)", sign(t, "ES256", signer{"k1", keys.p256}, nil, svidClaims()), ks, opts(nil), jose.ErrKeyType, "key-type"},
		{"key of the wrong type (RS256 token, EC key)", good, jwksOf(t, signer{"k1", keys.p256}), opts(nil), jose.ErrKeyType, "key-type"},
		{"key of the wrong curve (ES256 token, P-384 key)", sign(t, "ES256", signer{"k1", keys.p256}, nil, svidClaims()), jwksOf(t, signer{"k1", keys.p384}), opts(nil), jose.ErrKeyType, "key-type"},
		{"EdDSA token, RSA key", sign(t, "EdDSA", signer{"k1", keys.ed}, nil, svidClaims()), ks, opts(func(o *jose.Options) { o.Algs = []string{"EdDSA"} }), jose.ErrKeyType, "key-type"},
		{"signed by another key of the same kid", good, jwksOf(t, signer{"k1", keys.rsa2}), opts(nil), jose.ErrBadSignature, "bad-signature"},
		{"kid required for a set of two", sign(t, "RS256", signer{"", keys.rsa1}, nil, svidClaims()), jwksOf(t, rsaSigner, signerFor(t, "ES256", "k2")), opts(nil), jose.ErrKIDRequired, "kid-required"},
		{"algorithm outside the profile", sign(t, "ES256", signer{"k1", keys.p256}, nil, entraClaims()), jwksOf(t, signer{"k1", keys.p256}), opts(func(o *jose.Options) { o.Profile = jose.ProfileEntra }), jose.ErrAlgNotAllowed, "alg-not-allowed"},
		{"algorithm the verifier does not implement", sign(t, "RS256", rsaSigner, map[string]any{"alg": "ES256K"}, svidClaims()), ks, opts(nil), jose.ErrAlgNotAllowed, "alg-not-allowed"},
		{"Override cannot allow HMAC", hs256(t, publicPEM(t), svidClaims()), ks, opts(func(o *jose.Options) { o.Algs = []string{"HS256", "RS256"} }), jose.ErrAlgHMAC, "alg-hmac"},
		{"wrong issuer", good, ks, opts(func(o *jose.Options) { o.Issuer = "https://spire.example" }), jose.ErrIssuer, "issuer"},
		{"no expiry", sign(t, "RS256", rsaSigner, nil, noExp), ks, opts(nil), jose.ErrClaim, "claim"},
		{"expiry that is not a number", sign(t, "RS256", rsaSigner, nil, stringExp), ks, opts(nil), jose.ErrClaim, "claim"},
		{"sub that is not a SPIFFE ID", sign(t, "RS256", rsaSigner, nil, badSub), ks, opts(nil), jose.ErrClaim, "claim"},
		{"no audience in a JWT-SVID", sign(t, "RS256", rsaSigner, nil, noAud), ks, opts(func(o *jose.Options) { o.Audience = "" }), jose.ErrClaim, "claim"},
		{"typ of another kind", sign(t, "RS256", rsaSigner, map[string]any{"typ": "at+jwt"}, svidClaims()), ks, opts(nil), jose.ErrType, "typ"},
		{"critical header", sign(t, "RS256", rsaSigner, map[string]any{"crit": []string{"exp"}}, svidClaims()), ks, opts(nil), jose.ErrCritical, "crit"},
		{"no keys", good, &jose.KeySet{}, opts(nil), jose.ErrNoKeys, "no-keys"},
		{"an encrypted token", "a.b.c.d.e", ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"two parts", "a.b", ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"padding in a segment", strings.Replace(good, ".", "=.", 1), ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"a newline inside a segment", good[:10] + "\n" + good[10:], ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"no alg", sign(t, "RS256", rsaSigner, map[string]any{"alg": ""}, svidClaims()), ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"a header that is not an object", b64([]byte(`["RS256"]`)) + "." + b64([]byte(`{}`)) + ".AA", ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"a repeated claim", dupToken(t, rsaSigner), ks, opts(nil), jose.ErrMalformed, "malformed"},
		{"longer than the limit", strings.Repeat("a", jose.MaxTokenSize+1), ks, opts(nil), jose.ErrMalformed, "malformed"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := jose.VerifyToken(c.token, c.keys, c.opts)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if got := jose.Reason(err); got != c.reason {
				t.Fatalf("reason %q, want %q (%v)", got, c.reason, err)
			}
		})
		seen[c.reason] = true
	}
	// The six classes of the acceptance criteria, each with a reason of its own.
	for _, r := range []string{"audience", "expired", "not-yet-valid", "kid-not-found", "alg-hmac", "alg-none", "key-type"} {
		if !seen[r] {
			t.Errorf("no negative case for %q", r)
		}
	}
}

func noneToken(t *testing.T, claims map[string]any) string { return noneTokenAlg(t, "none", claims) }

// noneTokenAlg is a token whose header says alg is "none" in some spelling,
// with an empty signature.
func noneTokenAlg(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	cb, _ := json.Marshal(claims)
	return b64([]byte(`{"alg":"`+alg+`","typ":"JWT"}`)) + "." + b64(cb) + "."
}

// dupToken has two aud members: a parser that keeps the first and one that
// keeps the last would read different tokens.
func dupToken(t *testing.T, s signer) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": s.kid})
	cb := `{"sub":"` + spiffeID + `","aud":"a","aud":"b","exp":` + "9999999999" + `}`
	input := b64(hb) + "." + b64([]byte(cb))
	return input + "." + b64(rawSignature(t, "RS256", s, []byte(input)))
}

// Profile rules: each of the other profiles refuses a token that lacks what
// its document requires, with the claim reason.
func TestNegativeProfileClaimRules(t *testing.T) {
	cases := []struct {
		name    string
		profile string
		alg     string
		typ     string
		mod     func(map[string]any)
		want    error
	}{
		{"entra: not an agent (xms_act_fct without 11)", jose.ProfileEntra, "RS256", "", func(c map[string]any) { c["xms_act_fct"] = "3 9" }, jose.ErrClaim},
		{"entra: no agent facet at all", jose.ProfileEntra, "RS256", "", func(c map[string]any) { delete(c, "xms_act_fct") }, jose.ErrClaim},
		{"entra: issuer of another tenant than tid", jose.ProfileEntra, "RS256", "", func(c map[string]any) {
			c["iss"] = "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"
		}, jose.ErrIssuer},
		{"entra: tid is not a GUID", jose.ProfileEntra, "RS256", "", func(c map[string]any) { c["tid"] = "contoso" }, jose.ErrClaim},
		{"entra: no azp or appid", jose.ProfileEntra, "RS256", "", func(c map[string]any) { delete(c, "azp") }, jose.ErrClaim},
		{"aws: no namespace claim", jose.ProfileAWS, "RS256", "", func(c map[string]any) { delete(c, "https://sts.amazonaws.com/") }, jose.ErrClaim},
		{"aws: no sub", jose.ProfileAWS, "RS256", "", func(c map[string]any) { delete(c, "sub") }, jose.ErrClaim},
		{"id-jag: no typ", jose.ProfileIDJAG, "RS256", "-", nil, jose.ErrType},
		{"id-jag: typ of a txn token", jose.ProfileIDJAG, "RS256", "txntoken+jwt", nil, jose.ErrType},
		{"id-jag: no client_id", jose.ProfileIDJAG, "RS256", "oauth-id-jag+jwt", func(c map[string]any) { delete(c, "client_id") }, jose.ErrClaim},
		{"id-jag: two audiences", jose.ProfileIDJAG, "RS256", "oauth-id-jag+jwt", func(c map[string]any) { c["aud"] = []string{"a", "b"} }, jose.ErrClaim},
		{"id-jag: scope that is not a string", jose.ProfileIDJAG, "RS256", "oauth-id-jag+jwt", func(c map[string]any) { c["scope"] = []string{"a"} }, jose.ErrClaim},
		{"txn: no txn", jose.ProfileTxnToken, "RS256", "txntoken+jwt", func(c map[string]any) { delete(c, "txn") }, jose.ErrClaim},
		{"txn: no req_wl", jose.ProfileTxnToken, "RS256", "txntoken+jwt", func(c map[string]any) { delete(c, "req_wl") }, jose.ErrClaim},
		{"txn: tctx that is not an object", jose.ProfileTxnToken, "RS256", "txntoken+jwt", func(c map[string]any) { c["tctx"] = "x" }, jose.ErrClaim},
		{"txn: typ missing", jose.ProfileTxnToken, "RS256", "-", nil, jose.ErrType},
	}
	fixtures := map[string]func() map[string]any{
		jose.ProfileEntra: entraClaims, jose.ProfileAWS: awsClaims, jose.ProfileIDJAG: idjagClaims, jose.ProfileTxnToken: txnClaims,
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := signerFor(t, c.alg, "k")
			claims := fixtures[c.profile]()
			if c.mod != nil {
				c.mod(claims)
			}
			var hdr map[string]any
			switch c.typ {
			case "-":
			case "":
			default:
				hdr = map[string]any{"typ": c.typ}
			}
			tok := sign(t, c.alg, s, hdr, claims)
			_, err := jose.VerifyToken(tok, jwksOf(t, s), jose.Options{Profile: c.profile, At: base})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// An RSA key below 2048 bits is a key of the wrong kind for any RSA algorithm.
func TestNegativeWeakRSAKey(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	s := signer{"w", weak}
	tok := sign(t, "RS256", s, nil, svidClaims())
	_, err = jose.VerifyToken(tok, jwksOf(t, s), jose.Options{Profile: jose.ProfileJWTSVID, At: base})
	if jose.Reason(err) != "key-type" {
		t.Fatalf("got %v", err)
	}
}

// A key file is not trusted blindly either.
func TestNegativeKeySetRefusals(t *testing.T) {
	good := `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"`
	for name, data := range map[string]string{
		"private member":      `{"keys":[` + good + `,"d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}]}`,
		"two keys, one kid":   `{"keys":[` + good + `,"kid":"a"},` + good + `,"kid":"a"}]}`,
		"point off the curve": `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"}]}`,
		"short Ed25519 key":   `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAA"}]}`,
		"not JSON":            `-----BEGIN PUBLIC KEY-----`,
		"no keys member":      `{"a":1}`,
		"no kty":              `{"keys":[{"kid":"a"}]}`,
		"bundle without kid":  `{"spiffe_sequence":1,"keys":[` + good + `,"use":"jwt-svid"},{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"jwt-svid"}]}`,
		"padded base64":       `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := jose.ParseKeySet([]byte(data)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// A SPIFFE bundle gives only its JWT authorities; a JWKS gives its signature
// keys; both say what they left out.
func TestProfilesKeySetSPIFFEBundle(t *testing.T) {
	data := `{"spiffe_sequence":7,"spiffe_refresh_hint":300,"keys":[` +
		`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"x509-svid"},` +
		`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"jwt-svid","kid":"authority-1"}]}`
	ks, err := jose.ParseKeySet([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if !ks.SPIFFE || len(ks.Keys) != 1 || ks.Keys[0].KID != "authority-1" || len(ks.Notes) != 1 {
		t.Fatalf("%+v", ks)
	}
	enc := `{"keys":[{"kty":"oct","k":"AA","kid":"s"},{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"},` +
		`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"sig"}]}`
	ks, err = jose.ParseKeySet([]byte(enc))
	if err != nil || len(ks.Keys) != 1 || ks.Keys[0].KID != "sig" || len(ks.Notes) != 2 {
		t.Fatalf("%v %+v", err, ks)
	}
}
