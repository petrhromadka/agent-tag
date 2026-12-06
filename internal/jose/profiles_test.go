package jose_test

import (
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/jose"
)

const (
	tenantID    = "11111111-2222-3333-4444-555555555555"
	agentAppID  = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	blueprintID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	agentOID    = "cccccccc-dddd-eeee-ffff-000000000000"
	spiffeID    = "spiffe://example.org/agents/coder"
)

func svidClaims() map[string]any {
	return map[string]any{"sub": spiffeID, "aud": []string{"https://gateway.example"}, "exp": at(time.Hour), "iat": at(-time.Minute)}
}

func entraClaims() map[string]any {
	return map[string]any{
		"iss": "https://login.microsoftonline.com/" + tenantID + "/v2.0", "aud": "api://tools", "tid": tenantID,
		"azp": agentAppID, "xms_act_fct": "3 11", "xms_par_app_azp": blueprintID, "idtyp": "app", "oid": agentOID,
		"sub": agentOID, "exp": at(time.Hour), "iat": at(-time.Minute), "nbf": at(-time.Minute),
	}
}

func awsClaims() map[string]any {
	return map[string]any{
		"iss": "https://abc123.tokens.sts.global.api.aws", "sub": "arn:aws:iam::123456789012:role/AgentRole",
		"aud": "https://api.example.com", "iat": at(-time.Minute), "exp": at(5 * time.Minute), "jti": "x1",
		"https://sts.amazonaws.com/": map[string]any{
			"aws_account": "123456789012", "source_region": "us-east-1", "org_id": "o-abc1234567",
			"principal_tags": map[string]any{"team": "data"},
		},
	}
}

func idjagClaims() map[string]any {
	return map[string]any{
		"iss": "https://acme.idp.example/", "sub": "U019488227", "aud": "https://acme.chat.example/",
		"client_id": "f53f191f9311af35", "jti": "9e43f81b64a33f20116179", "exp": at(5 * time.Minute), "iat": at(-time.Minute),
		"resource": "https://acme.chat.example/api", "scope": "chat.read chat.history",
	}
}

func txnClaims() map[string]any {
	return map[string]any{
		"iat": at(-time.Minute), "aud": "trust-domain.example", "exp": at(2 * time.Minute), "txn": "97053963-771d-49cc-a4e3-20aad399c312",
		"sub": "user-bob", "scope": "payments.approve", "req_wl": "payments-gw",
		"tctx": map[string]any{"amount": 500, "currency": "USD"}, "purp": "trade.stocks",
	}
}

func factOf(r *jose.Result, name string) string {
	for _, f := range r.Facts {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func TestProfiles(t *testing.T) {
	cases := []struct {
		profile string
		alg     string
		typ     string
		claims  map[string]any
		check   func(t *testing.T, r *jose.Result)
	}{
		{jose.ProfileJWTSVID, "ES256", "JWT", svidClaims(), func(t *testing.T, r *jose.Result) {
			if r.Identity.SPIFFEID != spiffeID || factOf(r, "trust domain") != "example.org" {
				t.Fatalf("%+v", r)
			}
		}},
		{jose.ProfileEntra, "RS256", "JWT", entraClaims(), func(t *testing.T, r *jose.Result) {
			id := r.Identity
			if id.AgentID != agentAppID || id.Blueprint != blueprintID || id.Tenant != tenantID || id.ObjectID != agentOID {
				t.Fatalf("%+v", id)
			}
			if factOf(r, "facets (xms_act_fct)") != "3 11" {
				t.Fatalf("%+v", r.Facts)
			}
		}},
		{jose.ProfileAWS, "ES384", "JWT", awsClaims(), func(t *testing.T, r *jose.Result) {
			if factOf(r, "principal (sub)") != "arn:aws:iam::123456789012:role/AgentRole" || factOf(r, "AWS account") != "123456789012" ||
				factOf(r, "principal_tags") != `{"team":"data"}` {
				t.Fatalf("%+v", r.Facts)
			}
		}},
		{jose.ProfileIDJAG, "RS256", "oauth-id-jag+jwt", idjagClaims(), func(t *testing.T, r *jose.Result) {
			if factOf(r, "client_id") != "f53f191f9311af35" || factOf(r, "resource") != "https://acme.chat.example/api" ||
				factOf(r, "scope") != "chat.read chat.history" {
				t.Fatalf("%+v", r.Facts)
			}
		}},
		{jose.ProfileTxnToken, "EdDSA", "txntoken+jwt", txnClaims(), func(t *testing.T, r *jose.Result) {
			if factOf(r, "txn") != "97053963-771d-49cc-a4e3-20aad399c312" || factOf(r, "purp (earlier drafts)") != "trade.stocks" ||
				factOf(r, "tctx") != `{"amount":500,"currency":"USD"}` || factOf(r, "requesting workload (req_wl)") != "payments-gw" {
				t.Fatalf("%+v", r.Facts)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.profile, func(t *testing.T) {
			s := signerFor(t, c.alg, "k1")
			ks := jwksOf(t, s)
			var hdr map[string]any
			if c.typ != "" {
				hdr = map[string]any{"typ": c.typ}
			}
			tok := sign(t, c.alg, s, hdr, c.claims)
			for _, profile := range []string{c.profile, jose.ProfileAuto, ""} {
				r, err := jose.VerifyToken(tok, ks, jose.Options{Profile: profile, At: base})
				if err != nil {
					t.Fatalf("profile %q: %v", profile, err)
				}
				if r.Profile != c.profile || r.KeyID != "k1" || r.Doc == "" {
					t.Fatalf("profile %q: %+v", profile, r)
				}
				c.check(t, r)
			}
		})
	}
}

// Every algorithm the verifier implements verifies a token a test signed,
// under a profile that lists it and under no other.
func TestProfilesEveryAlgorithm(t *testing.T) {
	for _, alg := range jose.SupportedAlgs() {
		t.Run(alg, func(t *testing.T) {
			s := signerFor(t, alg, "k")
			ks := jwksOf(t, s)
			tok := sign(t, alg, s, nil, svidClaims())
			r, err := jose.VerifyToken(tok, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base})
			if alg == "EdDSA" {
				// A JWT-SVID may not use EdDSA (its spec lists RSA, ECDSA and PSS); the
				// override is how an operator who knows better says so.
				if err == nil {
					t.Fatal("EdDSA passed the jwt-svid allow-list")
				}
				if r, err = jose.VerifyToken(tok, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base, Algs: []string{"EdDSA"}}); err != nil {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r.Header.Alg != alg {
				t.Fatalf("alg %q", r.Header.Alg)
			}
		})
	}
}

// Detect picks each profile from the token alone.
func TestProfilesAutoDetection(t *testing.T) {
	s := signerFor(t, "RS256", "k")
	ks := jwksOf(t, s)
	for profile, claims := range map[string]map[string]any{
		jose.ProfileJWTSVID: svidClaims(), jose.ProfileEntra: entraClaims(), jose.ProfileAWS: awsClaims(),
	} {
		alg := "RS256"
		r, err := jose.VerifyToken(sign(t, alg, s, nil, claims), ks, jose.Options{At: base})
		if err != nil || r.Profile != profile {
			t.Fatalf("%s: %v %+v", profile, err, r)
		}
	}
	// A token that is none of them cannot be told.
	_, err := jose.VerifyToken(sign(t, "RS256", s, nil, map[string]any{"sub": "x", "exp": at(time.Hour)}), ks, jose.Options{At: base})
	if jose.Reason(err) != "profile" || !strings.Contains(err.Error(), "pass one of") {
		t.Fatalf("got %v", err)
	}
	if _, err := jose.VerifyToken(sign(t, "RS256", s, nil, svidClaims()), ks, jose.Options{Profile: "nope", At: base}); jose.Reason(err) != "profile" {
		t.Fatalf("got %v", err)
	}
}

func TestProfilesAudienceIssuerAndLeeway(t *testing.T) {
	s := signerFor(t, "ES256", "k")
	ks := jwksOf(t, s)
	claims := svidClaims()
	claims["iss"] = "https://spire.example"
	tok := sign(t, "ES256", s, nil, claims)
	r, err := jose.VerifyToken(tok, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base, Audience: "https://gateway.example", Issuer: "https://spire.example"})
	if err != nil || !r.AudienceChecked || !r.IssuerChecked {
		t.Fatalf("%v %+v", err, r)
	}
	// The lifetime has leeway at both ends and none by default.
	claims["exp"], claims["nbf"] = at(-30*time.Second), at(time.Minute)
	edge := sign(t, "ES256", s, nil, claims)
	if _, err := jose.VerifyToken(edge, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base}); jose.Reason(err) != "expired" {
		t.Fatalf("no leeway: %v", err)
	}
	// exp is 30 s ago, inside a minute of leeway; nbf is a minute ahead, on the edge of it.
	if _, err := jose.VerifyToken(edge, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base, Leeway: time.Minute}); err != nil {
		t.Fatalf("inside the leeway: %v", err)
	}
	// One second less leeway puts nbf outside it.
	if _, err := jose.VerifyToken(edge, ks, jose.Options{Profile: jose.ProfileJWTSVID, At: base, Leeway: 59 * time.Second}); jose.Reason(err) != "not-yet-valid" {
		t.Fatalf("outside the leeway: %v", err)
	}
}
