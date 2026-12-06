package ssf_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/jose"
	"github.com/petrhromadka/agent-tag/internal/ssf"
)

// The unsecured Security Event Token of RFC 8417, Figure 6 (the SCIM create
// event of section 2.2, alg none).
const rfc8417Figure6 = "eyJ0eXAiOiJzZWNldmVudCtqd3QiLCJhbGciOiJub25lIn0" +
	"." +
	"eyJpc3MiOiJodHRwczovL3NjaW0uZXhhbXBsZS5jb20iLCJpYXQiOjE0NTg0OTY0" +
	"MDQsImp0aSI6IjRkMzU1OWVjNjc1MDRhYWJhNjVkNDBiMDM2M2ZhYWQ4IiwiYXVk" +
	"IjpbImh0dHBzOi8vc2NpbS5leGFtcGxlLmNvbS9GZWVkcy85OGQ1MjQ2MWZhNWJi" +
	"Yzg3OTU5M2I3NzU0IiwiaHR0cHM6Ly9zY2ltLmV4YW1wbGUuY29tL0ZlZWRzLzVk" +
	"NzYwNDUxNmIxZDA4NjQxZDc2NzZlZTciXSwiZXZlbnRzIjp7InVybjppZXRmOnBh" +
	"cmFtczpzY2ltOmV2ZW50OmNyZWF0ZSI6eyJyZWYiOiJodHRwczovL3NjaW0uZXhh" +
	"bXBsZS5jb20vVXNlcnMvNDRmNjE0MmRmOTZiZDZhYjYxZTc1MjFkOSIsImF0dHJp" +
	"YnV0ZXMiOlsiaWQiLCJuYW1lIiwidXNlck5hbWUiLCJwYXNzd29yZCIsImVtYWls" +
	"cyJdfX19" +
	"."

// compactOf makes an unsecured token of a claims set, as RFC 8417 shows them.
func compactOf(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"typ":"secevent+jwt","alg":"none"}`)) + "." + enc([]byte(claims)) + "."
}

func TestSETRFC8417Examples(t *testing.T) {
	t.Run("figure 6 token", func(t *testing.T) {
		set, err := ssf.ParseSET(rfc8417Figure6)
		if err != nil {
			t.Fatal(err)
		}
		if set.Issuer != "https://scim.example.com" || set.JTI != "4d3559ec67504aaba65d40b0363faad8" || set.IssuedAt.Unix() != 1458496404 {
			t.Errorf("claims: %q %q %v", set.Issuer, set.JTI, set.IssuedAt)
		}
		if len(set.Audience) != 2 || set.Header.Typ != "secevent+jwt" || set.Header.Alg != "none" {
			t.Errorf("aud %v, header %+v", set.Audience, set.Header)
		}
		uri, payload, many := set.Single()
		if uri != "urn:ietf:params:scim:event:create" || many || !strings.Contains(string(payload), `"ref"`) {
			t.Errorf("event %q %s %v", uri, payload, many)
		}
	})
	// The claims sets of sections 2.1 and 2.2 (Figures 1, 2, 4 and 5).
	claims := map[string]string{
		"figure 1 password reset": `{"iss":"https://scim.example.com","iat":1458496025,"jti":"3d0c3cf797584bd193bd0fb1bd4e7d30","aud":["https://jhub.example.com/Feeds/98d52461fa5bbc879593b7754","https://jhub.example.com/Feeds/5d7604516b1d08641d7676ee7"],"sub":"https://scim.example.com/Users/44f6142df96bd6ab61e7521d9","events":{"urn:ietf:params:scim:event:passwordReset":{"id":"44f6142df96bd6ab61e7521d9"},"https://example.com/scim/event/passwordResetExt":{"resetAttempts":5}}}`,
		"figure 2 logout":         `{"iss":"https://server.example.com","sub":"248289761001","aud":"s6BhdRkqt3","iat":1471566154,"jti":"bWJq","sid":"08a5019c-17e1-4977-8f42-65a12843ea02","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}`,
		"figure 4 risc event":     `{"iss":"https://idp.example.com/","jti":"756E69717565206964656E746966696572","iat":1508184845,"aud":"636C69656E745F6964","events":{"https://schemas.openid.net/secevent/risc/event-type/account-disabled":{"subject":{"subject_type":"iss-sub","iss":"https://idp.example.com/","sub":"7375626A656374"},"reason":"hijacking"}}}`,
	}
	for name, c := range claims {
		t.Run(name, func(t *testing.T) {
			set, err := ssf.ParseSET(compactOf(c))
			if err != nil {
				t.Fatal(err)
			}
			if len(set.Events) == 0 || set.JTI == "" {
				t.Errorf("parsed %+v", set)
			}
		})
	}
	t.Run("an unsecured token is never accepted", func(t *testing.T) {
		w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
		_ = w
		cfg := trustIssuer(t, "https://scim.example.com", "s6BhdRkqt3")
		_, err := cfg.Verify(rfc8417Figure6)
		var rej *ssf.RejectError
		if !errors.As(err, &rej) || rej.Code != ssf.RejectAlg {
			t.Fatalf("got %v, want an alg rejection", err)
		}
	})
}

// trustIssuer builds a receiver that trusts one issuer with a throw-away key.
func trustIssuer(t *testing.T, issuer, aud string) *ssf.Receiver {
	t.Helper()
	home := ssf.Home{Root: t.TempDir()}
	jwks, _ := ssf.JWKS(edSigner(t))
	write(t, home.Root, "k.json", string(jwks))
	cfg, _ := json.Marshal(map[string]any{"v": 1, "receiver": map[string]any{"transmitters": []map[string]any{{"issuer": issuer, "audience": aud, "keys": "k.json"}}}})
	c, err := ssf.LoadConfig(write(t, home.Root, ssf.ConfigFile, string(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ssf.NewReceiver(home, c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSETMalformed(t *testing.T) {
	for name, c := range map[string]string{
		"no issuer": `{"jti":"a","iat":1,"events":{"x":{}}}`,
		"no jti":    `{"iss":"i","iat":1,"events":{"x":{}}}`,
		"no iat":    `{"iss":"i","jti":"a","events":{"x":{}}}`,
		"no events": `{"iss":"i","jti":"a","iat":1}`,
		"empty":     `{"iss":"i","jti":"a","iat":1,"events":{}}`,
		"flat":      `{"iss":"i","jti":"a","iat":1,"events":{"x":"y"}}`,
		"bad aud":   `{"iss":"i","jti":"a","iat":1,"aud":[1],"events":{"x":{}}}`,
		"bad sub":   `{"iss":"i","jti":"a","iat":1,"sub_id":{"format":"opaque"},"events":{"x":{}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ssf.ParseSET(compactOf(c)); !errors.Is(err, ssf.ErrMalformed) {
				t.Errorf("got %v, want ErrMalformed", err)
			}
		})
	}
	if _, err := ssf.ParseSET("not.a.token.at.all"); err == nil {
		t.Error("a five part token parsed")
	}
}

// TestBuildClaims pins the shape of the SETs: SSF 1.0 requires explicit typing,
// no sub, no exp, the subject in sub_id and one event.
func TestBuildClaims(t *testing.T) {
	signer := edSigner(t)
	tr := &ssf.Transmitter{Issuer: testIssuer, SubjectFormat: ssf.FormatComplex}
	st := ssf.Stream{Name: "idp", Audience: testAudience, Delivery: ssf.DeliverFile}
	res, err := tr.Build(signer, st, ssf.Occurrence{Kind: ssf.KindStop, TagID: testTag, LaunchID: testLaunch, Reason: "revoked", At: base, ID: "txn1"}, base)
	if err != nil {
		t.Fatal(err)
	}
	set, err := ssf.ParseSET(res.Compact)
	if err != nil {
		t.Fatal(err)
	}
	if set.Header.Typ != "secevent+jwt" || set.Header.Alg != "EdDSA" || set.Header.KID != signer.KID {
		t.Errorf("header %+v", set.Header)
	}
	for _, banned := range []string{"sub", "exp"} {
		if _, ok := set.Claims[banned]; ok {
			t.Errorf("a SET has a %s claim", banned)
		}
	}
	if set.TxN != "txn1" || set.Issuer != testIssuer || len(set.Audience) != 1 || set.Audience[0] != testAudience {
		t.Errorf("claims %+v", set)
	}
	if set.Subject.Format != ssf.FormatComplex || set.Subject.Members[ssf.MemberApplication].ID != testTag || set.Subject.Members[ssf.MemberSession].ID != testLaunch {
		t.Errorf("subject %s", set.Subject)
	}
	uri, payload, many := set.Single()
	if uri != ssf.EventSessionRevoked || many {
		t.Fatalf("event %s (many %v)", uri, many)
	}
	var p map[string]any
	_ = json.Unmarshal(payload, &p)
	if p["initiating_entity"] != "policy" || p["event_timestamp"] == nil || p["reason_admin"].(map[string]any)["en"] == "" {
		t.Errorf("payload %v", p)
	}
}

func TestEventChoice(t *testing.T) {
	tr := &ssf.Transmitter{Issuer: testIssuer}
	caep := ssf.Stream{Name: "a", Audience: testAudience, Delivery: ssf.DeliverFile}
	wise := ssf.Stream{Name: "b", Audience: testAudience, Delivery: ssf.DeliverFile, Profile: ssf.ProfileWISE}
	cases := []struct {
		name   string
		st     ssf.Stream
		occ    ssf.Occurrence
		event  string
		change string
	}{
		{"revoke", caep, ssf.Occurrence{Kind: ssf.KindRevoke, Reason: "rotated"}, ssf.NameCredentialChange, "revoke"},
		{"revoke for compromise", caep, ssf.Occurrence{Kind: ssf.KindRevoke, Reason: "API key leaked"}, ssf.NameCredentialCompromise, ""},
		{"status flip", caep, ssf.Occurrence{Kind: ssf.KindStatusFlip}, ssf.NameCredentialChange, "revoke"},
		{"expiry", caep, ssf.Occurrence{Kind: ssf.KindExpiry}, ssf.NameSessionRevoked, ""},
		{"stop", caep, ssf.Occurrence{Kind: ssf.KindStop, Reason: "revoked"}, ssf.NameSessionRevoked, ""},
		{"verdict", caep, ssf.Occurrence{Kind: ssf.KindVerdict}, ssf.NameSessionRevoked, ""},
		{"wise revoke", wise, ssf.Occurrence{Kind: ssf.KindRevoke}, ssf.NameWISECredentialRevoke, ""},
		{"wise stop", wise, ssf.Occurrence{Kind: ssf.KindStop}, ssf.NameWISEWorkloadDisabled, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.occ.TagID = testTag
			res, err := tr.Build(edSigner(t), c.st, c.occ, base)
			if err != nil {
				t.Fatal(err)
			}
			if res.Event != c.event {
				t.Errorf("event %s, want %s", res.Event, c.event)
			}
			set, _ := ssf.ParseSET(res.Compact)
			_, payload, _ := set.Single()
			if c.change != "" && !strings.Contains(string(payload), `"change_type":"`+c.change+`"`) {
				t.Errorf("payload %s lacks change_type %s", payload, c.change)
			}
		})
	}
	t.Run("a stream's events list leaves an event out", func(t *testing.T) {
		st := caep
		st.Events = []string{ssf.NameSessionRevoked}
		if _, err := tr.Build(edSigner(t), st, ssf.Occurrence{Kind: ssf.KindRevoke, TagID: testTag}, base); !errors.Is(err, ssf.ErrSkipped) {
			t.Errorf("got %v, want ErrSkipped", err)
		}
	})
	t.Run("wise subject is a uri", func(t *testing.T) {
		res, _ := tr.Build(edSigner(t), wise, ssf.Occurrence{Kind: ssf.KindRevoke, TagID: testTag, Links: map[string]string{"spiffe_id": "spiffe://example.org/agent"}}, base)
		if res.Subject.Format != ssf.FormatURI || res.Subject.URI != "spiffe://example.org/agent" {
			t.Errorf("subject %s", res.Subject)
		}
	})
}

func TestRS256Signer(t *testing.T) {
	signer := ssf.NewRSASigner(testRSA(t))
	tr := &ssf.Transmitter{Issuer: testIssuer}
	st := ssf.Stream{Name: "idp", Audience: testAudience, Delivery: ssf.DeliverFile}
	res, err := tr.Build(signer, st, ssf.Occurrence{Kind: ssf.KindRevoke, TagID: testTag}, base)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, signer, []ssf.Stream{fileStream(t)}, false)
	acc, err := w.rx.Verify(res.Compact)
	if err != nil {
		t.Fatal(err)
	}
	if acc.SET.Header.Alg != "RS256" || acc.Revokes != ssf.RevokesCredential {
		t.Errorf("accepted %+v", acc.SET.Header)
	}
	if _, err := jose.ParseKeySet(mustJWKS(t, signer)); err != nil {
		t.Errorf("the JWKS of the RSA key does not parse: %v", err)
	}
}

func mustJWKS(t *testing.T, s *ssf.Signer) []byte {
	t.Helper()
	b, err := ssf.JWKS(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
