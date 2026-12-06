package e2e

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// mustRead returns the text of a file without its trailing newline.
func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// With --require-identity-token a request needs an identity token beside the signed proof: a JWT-SVID in
// "Authorization: Bearer" (or Agent-Tag-Identity-Token) that verifies offline against --identity-keys and names the
// SPIFFE ID the tag links. Each way it can fail is refused with its own reason.
func TestGatewayIdentityToken(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	f.id, f.token = f.e.issue("--spiffe-id", e2eSPIFFE, "--ttl", "1h")
	owner := f.ownerKey()
	iss := newIDIssuer(t)
	good := mustRead(t, iss.token("svid.jwt", nil))

	gw := startGateway(t, f.e, f.up.srv.URL, "require",
		"--require-identity-token", "--identity-keys", iss.keys, "--identity-aud", "https://gateway.example")
	target := gw.url + "/anthropic/v1/messages"
	send := func(mod func(http.Header)) (status int, code string) {
		req := f.request(craft{signer: owner, cert: f.validCert("")}, target)
		if mod != nil {
			mod(req.Header)
		}
		status, _, body := post(t, req)
		if status != 200 {
			code = errorCode(t, body)
		}
		return status, code
	}

	// A valid proof and a JWT-SVID of the tag's SPIFFE ID in Authorization: allowed, logged as verified.
	if status, code := send(func(h http.Header) { h.Set("Authorization", "Bearer "+good) }); status != 200 {
		t.Fatalf("a valid proof and identity token: %d %s", status, code)
	}
	// The same token in the dedicated field: allowed, and the gateway does not pass the field on.
	if status, code := send(func(h http.Header) {
		h.Set("Agent-Tag-Identity-Token", good)
		h.Set("Authorization", "Bearer sk-ant-api-key")
	}); status != 200 {
		t.Fatalf("the token in Agent-Tag-Identity-Token: %d %s", status, code)
	}
	for _, r := range f.up.seen() {
		if r.Header.Get("Agent-Tag-Identity-Token") != "" {
			t.Fatalf("the upstream saw the identity token field: %v", r.Header)
		}
	}

	for _, c := range []struct {
		name   string
		mod    func(http.Header)
		code   string
		reason string
	}{
		{"no token", nil, "agent_tag_identity_token_missing", "identity-token-missing"},
		{"an API key in Authorization", func(h http.Header) { h.Set("Authorization", "Bearer sk-ant-api-key") }, "agent_tag_identity_token_missing", "identity-token-missing"},
		{"a token of another audience", func(h http.Header) {
			h.Set("Authorization", "Bearer "+mustRead(t, iss.token("aud.jwt", func(c map[string]any) { c["aud"] = []string{"https://other.example"} })))
		}, "agent_tag_identity_token_invalid", "identity-token-invalid"},
		{"an expired token", func(h http.Header) {
			h.Set("Authorization", "Bearer "+mustRead(t, iss.token("old.jwt", func(c map[string]any) {
				c["exp"], c["iat"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-2*time.Hour).Unix()
			})))
		}, "agent_tag_identity_token_invalid", "identity-token-invalid"},
		{"a token of a foreign key", func(h http.Header) {
			h.Set("Authorization", "Bearer "+mustRead(t, newIDIssuer(t).token("foreign.jwt", nil)))
		}, "agent_tag_identity_token_invalid", "identity-token-invalid"},
		{"a valid token of another SPIFFE ID", func(h http.Header) {
			h.Set("Authorization", "Bearer "+mustRead(t, iss.token("other.jwt", func(c map[string]any) { c["sub"] = "spiffe://example.org/agents/other" })))
		}, "agent_tag_identity_link_mismatch", "identity-link-mismatch"},
	} {
		status, code := send(c.mod)
		if status != 403 || code != c.code {
			t.Errorf("%s: status %d, code %q (want 403 %s)", c.name, status, code, c.code)
		}
	}

	// The records of requests that were forwarded are written when the response is done, so
	// their order against the refusals that follow is not fixed: compare as a set.
	recs := gw.wait(8)
	var reasons, verified []string
	for _, r := range recs {
		if r.Verdict == "verified" {
			verified = append(verified, r.IdentityToken+" "+r.IdentityID+" "+r.IdentityProfile)
			continue
		}
		reasons = append(reasons, r.Reason)
		if r.Verdict != "claim-invalid" || r.Decision != "rejected" {
			t.Errorf("a refused record: %+v", r)
		}
	}
	slices.Sort(reasons)
	if got := strings.Join(reasons, " "); got != "identity-link-mismatch identity-token-invalid identity-token-invalid identity-token-invalid identity-token-missing identity-token-missing" {
		t.Errorf("reasons %q", got)
	}
	want := "verified " + e2eSPIFFE + " jwt-svid"
	if len(verified) != 2 || verified[0] != want || verified[1] != want {
		t.Errorf("the verified records say %q, want two of %q", verified, want)
	}
	if raw, err := os.ReadFile(gw.log); err != nil || strings.Contains(string(raw), good) || strings.Contains(string(raw), "sk-ant-api-key") {
		t.Errorf("the log is unreadable or carries a token or an API key: %v", err)
	}
}

// The identity flags check each other, and a bad key file stops the gateway before it serves.
func TestGatewayIdentityTokenFlags(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	iss := newIDIssuer(t)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"keys without the requirement": {[]string{"--identity-keys", iss.keys}, "need --require-identity-token"},
		"the requirement without keys": {[]string{"--require-identity-token"}, "needs --identity-keys"},
		"a URL for the keys":           {[]string{"--require-identity-token", "--identity-keys", "https://login.example/keys"}, "never fetched"},
		"an unknown profile":           {[]string{"--require-identity-token", "--identity-keys", iss.keys, "--identity-profile", "saml"}, "--identity-profile"},
	} {
		_, errs, code := e.do(append([]string{"gateway", "--check"}, c.args...)...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: code %d, stderr %q", name, code, errs)
		}
	}
	if out, errs, code := e.do("gateway", "--check", "--require-identity-token", "--identity-keys", iss.keys); code != 0 {
		t.Errorf("a good configuration: code %d, stdout %q, stderr %q", code, out, errs)
	}
}
