package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	e2eSPIFFE = "spiffe://example.org/agents/release-bot"
	e2eEntra  = "6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10"
)

// idIssuer signs the identity tokens of the tests: a SPIFFE-style issuer with one ES256 key.
type idIssuer struct {
	t    *testing.T
	key  *ecdsa.PrivateKey
	kid  string
	dir  string
	keys string
}

func newIDIssuer(t *testing.T) *idIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	u := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	jwks, _ := json.Marshal(map[string]any{
		"spiffe_sequence": 1,
		"keys": []map[string]any{{
			"kty": "EC", "crv": "P-256", "kid": "authority-1", "use": "jwt-svid",
			"x": u(key.X.FillBytes(make([]byte, 32))), "y": u(key.Y.FillBytes(make([]byte, 32))),
		}},
	})
	keys := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(keys, jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	return &idIssuer{t: t, key: key, kid: "authority-1", dir: dir, keys: keys}
}

// token signs claims (JWT-SVID shaped by default) and returns the path of the file that holds it.
func (i *idIssuer) token(name string, mod func(map[string]any)) string {
	i.t.Helper()
	now := time.Now()
	claims := map[string]any{"sub": e2eSPIFFE, "aud": []string{"https://gateway.example"}, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix()}
	if mod != nil {
		mod(claims)
	}
	u := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	hb, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": i.kid, "typ": "JWT"})
	cb, _ := json.Marshal(claims)
	input := u(hb) + "." + u(cb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, sum[:])
	if err != nil {
		i.t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	path := filepath.Join(i.dir, name)
	if err := os.WriteFile(path, []byte(input+"."+u(sig)+"\n"), 0o600); err != nil {
		i.t.Fatal(err)
	}
	return path
}

// startFor returns the start record of a tag's launch.
func (e *env) startFor(id string) launchRecord {
	e.t.Helper()
	for _, r := range e.launchLog() {
		if r.Event == "start" && r.TagID == id {
			return r
		}
	}
	e.t.Fatalf("no start record for %s", id)
	return launchRecord{}
}

// 'token verify' prints the normalised claims of a JWT-SVID, offline, and compares it with a tag's link.
func TestTokenVerifyCommand(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	iss := newIDIssuer(t)
	id, _ := e.issue("--spiffe-id", e2eSPIFFE)
	tok := iss.token("svid.jwt", nil)

	out := e.mustDo("token", "verify", tok, "--keys", iss.keys, "--aud", "https://gateway.example", "--tag", id)
	for _, want := range []string{"valid", "jwt-svid", e2eSPIFFE, "example.org", "authority-1", "linked identity of tag " + id + ": verified", "[verified]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("token verify output lacks %q:\n%s", want, out)
		}
	}
	var res struct {
		Valid    bool   `json:"valid"`
		Profile  string `json:"profile"`
		Identity struct {
			SPIFFEID string `json:"spiffe_id"`
		} `json:"identity"`
		AudienceChecked bool `json:"audience_checked"`
		Link            struct {
			State string `json:"state"`
		} `json:"link"`
	}
	if err := json.Unmarshal([]byte(e.mustDo("token", "verify", tok, "--keys", iss.keys, "--aud", "https://gateway.example", "--tag", id, "--json")), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Profile != "jwt-svid" || res.Identity.SPIFFEID != e2eSPIFFE || !res.AudienceChecked || res.Link.State != "verified" {
		t.Fatalf("token verify --json: %+v", res)
	}

	// Each failure exits 1 with its own reason.
	for _, c := range []struct {
		name, reason string
		args         []string
	}{
		{"audience", "audience", []string{tok, "--aud", "https://other.example"}},
		{"future", "expired", []string{tok, "--at", time.Now().Add(48 * time.Hour).Format(time.RFC3339)}},
		{"past", "not-yet-valid", []string{tok, "--at", time.Now().Add(-48 * time.Hour).Format(time.RFC3339)}},
	} {
		stdout, _, code := e.do(append(append([]string{"token", "verify"}, c.args...), "--keys", iss.keys, "--json")...)
		var r struct {
			Valid  bool
			Reason string
		}
		_ = json.Unmarshal([]byte(stdout), &r)
		if code != 1 || r.Valid || r.Reason != c.reason {
			t.Fatalf("%s: code %d, %s", c.name, code, stdout)
		}
	}
	// Keys are never fetched.
	if _, errs, code := e.do("token", "verify", tok, "--keys", "https://login.example/keys"); code == 0 || !strings.Contains(errs, "never fetched") {
		t.Fatalf("a URL for --keys: code %d, stderr %q", code, errs)
	}
}

// A tag whose spiffe_id differs from the token's sub gives link: mismatch; the tag's own id matches.
func TestIdentityLinkInLaunchLog(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.keygen()
	iss := newIDIssuer(t)
	tok := iss.token("svid.jwt", nil)

	match, _ := e.issue("--spiffe-id", e2eSPIFFE)
	e.mustDo("run", "--tag", match, "--identity-token", tok, "--identity-keys", iss.keys, "--identity-aud", "https://gateway.example", "--", selfExe(t))
	if r := e.startFor(match); r.Link != "verified" || r.LinkID != e2eSPIFFE || r.LinkProfile != "jwt-svid" {
		t.Fatalf("a matching token: %+v", r)
	}

	other, _ := e.issue("--spiffe-id", "spiffe://example.org/agents/someone-else")
	_, errs, code := e.do("run", "--tag", other, "--identity-token", tok, "--identity-keys", iss.keys, "--", selfExe(t))
	if code != 0 || !strings.Contains(errs, "identity link mismatch") {
		t.Fatalf("a mismatching token without the binding: code %d, stderr %q", code, errs)
	}
	if r := e.startFor(other); r.Link != "mismatch" || r.LinkID != e2eSPIFFE {
		t.Fatalf("a mismatching token: %+v", r)
	}

	// A token that does not verify leaves the link claimed, with the reason.
	expired := iss.token("old.jwt", func(c map[string]any) {
		c["exp"] = time.Now().Add(-time.Hour).Unix()
		c["iat"] = time.Now().Add(-2 * time.Hour).Unix()
	})
	plain, _ := e.issue("--spiffe-id", e2eSPIFFE)
	if _, errs, code := e.do("run", "--tag", plain, "--identity-token", expired, "--identity-keys", iss.keys, "--", selfExe(t)); code != 0 || !strings.Contains(errs, "not accepted (expired)") {
		t.Fatalf("an expired token without the binding: code %d, stderr %q", code, errs)
	}
	if r := e.startFor(plain); r.Link != "claimed" || r.LinkProblem != "expired" {
		t.Fatalf("an expired token: %+v", r)
	}

	// Without a token nothing is recorded, and the flags check each other.
	if _, errs, code := e.do("run", "--tag", plain, "--identity-token", tok, "--", selfExe(t)); code != 2 || !strings.Contains(errs, "--identity-keys") {
		t.Fatalf("a token without keys: code %d, stderr %q", code, errs)
	}
}

// 'identity: required' refuses a launch without a verified token, with exit 125, and lets a verified one start.
func TestIdentityRequiredBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.keygen()
	iss := newIDIssuer(t)
	tok := iss.token("svid.jwt", nil)

	if _, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--identity", "required"); code == 0 || !strings.Contains(errs, "needs a spiffe_id or entra_agent_id link") {
		t.Fatalf("issue --identity required without a link: code %d, stderr %q", code, errs)
	}
	if _, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--identity", "optional", "--spiffe-id", e2eSPIFFE); code == 0 || !strings.Contains(errs, "identity") {
		t.Fatalf("issue --identity optional: code %d, stderr %q", code, errs)
	}
	id, _ := e.issue("--spiffe-id", e2eSPIFFE, "--identity", "required")
	if v := e.mustDo("verify", id); !strings.Contains(v, "identity") || !strings.Contains(v, "required") || !strings.Contains(v, "[claimed]") {
		t.Fatalf("verify does not show the binding and the claimed link:\n%s", v)
	}
	if v := e.mustDo("verify", id, "--identity-token", tok, "--identity-keys", iss.keys); !strings.Contains(v, "[verified]") {
		t.Fatalf("verify with a token does not show the verified link:\n%s", v)
	}

	// No token: refused with 125, and the agent never started.
	stdout, errs, code := e.do("run", "--tag", id, "--", selfExe(t))
	if code != 125 || !strings.Contains(errs, "identity: required") || exists(out) {
		t.Fatalf("no token: code %d, stdout %q, stderr %q", code, stdout, errs)
	}
	if r := e.refusedFor(id); len(r) != 1 || !strings.Contains(r[0].Reason, "identity") {
		t.Fatalf("refused records: %+v", r)
	}
	// A token for another identity, an expired one and one the keys do not verify: refused.
	for name, tokFile := range map[string]string{
		"other identity": iss.token("other.jwt", func(c map[string]any) { c["sub"] = "spiffe://example.org/agents/x" }),
		"expired": iss.token("old.jwt", func(c map[string]any) {
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			c["iat"] = time.Now().Add(-2 * time.Hour).Unix()
		}),
		"foreign key": newIDIssuer(t).token("foreign.jwt", nil),
	} {
		if _, errs, code := e.do("run", "--tag", id, "--identity-token", tokFile, "--identity-keys", iss.keys, "--", selfExe(t)); code != 125 || exists(out) {
			t.Fatalf("%s: code %d, stderr %q", name, code, errs)
		}
	}
	// A verified token starts the agent and is recorded.
	e.mustDo("run", "--tag", id, "--identity-token", tok, "--identity-keys", iss.keys, "--", selfExe(t))
	if !exists(out) {
		t.Fatal("the verified launch did not run the agent")
	}
	if r := e.startFor(id); r.Link != "verified" {
		t.Fatalf("start record: %+v", r)
	}
}

// A running agent launched with a verified identity token shows its link as verified in 'scan'; the same tag
// launched without one stays claimed, and a launch with another identity's token is a mismatch.
func TestScanShowsLinkStates(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	iss := newIDIssuer(t)
	tok := iss.token("svid.jwt", nil)
	claude := fakeAgent(t, "claude")
	s := newStubs(t)
	pids := map[string]int{}
	for name, spiffe := range map[string]string{"verified": e2eSPIFFE, "mismatch": "spiffe://example.org/agents/someone-else", "claimed": e2eSPIFFE} {
		id, _ := e.issue("--kind", "claude-code", "--purpose", name, "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run", "--spiffe-id", spiffe)
		args := []string{"run", "--tag", id}
		if name != "claimed" {
			args = append(args, "--identity-token", tok, "--identity-keys", iss.keys)
		}
		pids[name] = s.start(name, e.cmd(append(args, "--", claude)...))
	}
	var rep struct {
		Processes []struct {
			PID  int    `json:"pid"`
			Link string `json:"link"`
		} `json:"processes"`
	}
	if err := json.Unmarshal([]byte(e.mustDo("scan", "--json")), &rep); err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, p := range rep.Processes {
		got[p.PID] = p.Link
	}
	for name, pid := range pids {
		// A launch without a token has no link member: the tag's link stays claimed.
		want := name
		if name == "claimed" {
			want = ""
		}
		if got[pid] != want {
			t.Errorf("the %s launch (pid %d) has link %q, want %q", name, pid, got[pid], want)
		}
	}
	text := e.mustDo("scan")
	for _, w := range []string{e2eSPIFFE + " [verified]", "spiffe://example.org/agents/someone-else [mismatch]", e2eSPIFFE + " [claimed]"} {
		if !strings.Contains(text, w) {
			t.Errorf("scan output lacks %q:\n%s", w, text)
		}
	}
}
