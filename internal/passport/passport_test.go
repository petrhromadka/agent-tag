package passport

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The worked example of docs/spec.md section 15.3. The tag is the one of
// section 4.5; the owner key is the seed 0x00..0x1f key and the holder key
// the seed 0x40..0x5f key. Ed25519 is deterministic, so any conforming
// implementation must produce exactly this token.
const (
	vectorTag = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZytqd3QiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyJ9.eyJ2IjoyLCJpZCI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3Iiwib3duZXIiOiJFeGFtcGxlIFRlYW0iLCJhZ2VudCI6InJlbGVhc2UtYm90Iiwia2luZCI6ImNsYXVkZS1jb2RlIiwicHVycG9zZSI6ImN1dCByZWxlYXNlcyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODA3Nzc2MDAwLCJob3N0cyI6WyJidWlsZC0xLmV4YW1wbGUuY29tIl0sInVzZXJzIjpbInVpZDoxMDAwIl0sImV4ZSI6WyJzaWduZXI6QW50aHJvcGljLCBQQkMiLCJzaGEyNTY6YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYiJdLCJsYXVuY2giOlsicnVuIl0sImxpbmtzIjp7InNwaWZmZV9pZCI6InNwaWZmZTovL2V4YW1wbGUuY29tL2FnZW50cy9yZWxlYXNlLWJvdCJ9fQ.NqaXAijzaRQcgtlLag9wgV1bSp5l9LrLxFLrFQ-CP4698VtH64EFiz734BiOm6O68qx5vCM1UKAkTAUuiaGjBg"

	vectorHolderX      = "JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"
	vectorThumbprint   = "WeVHjIQTOLKu-P74oC-WL-MNn_sLM5CvrzuMjDFC3-s"
	vectorConfig       = `{"agent":"release-bot","exe":["signer:Anthropic, PBC","sha256:abababababababababababababababababababababababababababababababab"],"hosts":["build-1.example.com"],"kind":"claude-code","launch":["run"],"owner":"Example Team","purpose":"cut releases","users":["uid:1000"]}`
	vectorConfigDigest = "EbEuMtyPApD_CjcWDLKpzSJIdIp7gxJZcxo0V3FECuQ"
	vectorBuildDigest  = "4C8vzjwO3ZJaLJOLIAgB7amfQsXtBULO5HNRJYmXs1Q"
	vectorClaims       = `{"iss":"https://issuer.example.com","sub":"urn:ietf:params:oauth:jwk-thumbprint:sha-256:WeVHjIQTOLKu-P74oC-WL-MNn_sLM5CvrzuMjDFC3-s","cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"}},"agent_controller":"https://example.com","agent_build":{"model":"examplevendor/model-2026-09","config":{"alg":"sha-256","val":"EbEuMtyPApD_CjcWDLKpzSJIdIp7gxJZcxo0V3FECuQ"},"tools":[{"id":"io.github.example/ledger-mcp"}],"code":{"alg":"sha-256","val":"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"}},"agent_aliases":["agent-tag:agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","spiffe://example.com/agents/release-bot"],"iat":1800000100,"exp":1800003700,"jti":"vector-jti-0001","agent_tag":{"tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef","kid":"56475aa75463474c0285df5dbf2bcab7","owner":"Example Team","agent":"release-bot","kind":"claude-code","launch_id":"0123456789abcdef0123456789abcdef","host":"build-1.example.com","launch":"run"}}`
	vectorPassport     = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXBhc3Nwb3J0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVybjppZXRmOnBhcmFtczpvYXV0aDpqd2stdGh1bWJwcmludDpzaGEtMjU2OldlVkhqSVFUT0xLdS1QNzRvQy1XTC1NTm5fc0xNNUN2cnp1TWpERkMzLXMiLCJjbmYiOnsiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiSlVPNUxfRUpWUkZIYXR5RGFkdHQzSk0yWmFFWmVOMmhRRTdoQm15cFZaMCJ9fSwiYWdlbnRfY29udHJvbGxlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20iLCJhZ2VudF9idWlsZCI6eyJtb2RlbCI6ImV4YW1wbGV2ZW5kb3IvbW9kZWwtMjAyNi0wOSIsImNvbmZpZyI6eyJhbGciOiJzaGEtMjU2IiwidmFsIjoiRWJFdU10eVBBcERfQ2pjV0RMS3B6U0pJZElwN2d4SlpjeG8wVjNGRUN1USJ9LCJ0b29scyI6W3siaWQiOiJpby5naXRodWIuZXhhbXBsZS9sZWRnZXItbWNwIn1dLCJjb2RlIjp7ImFsZyI6InNoYS0yNTYiLCJ2YWwiOiJxNnVycTZ1cnE2dXJxNnVycTZ1cnE2dXJxNnVycTZ1cnE2dXJxNnVycTZzIn19LCJhZ2VudF9hbGlhc2VzIjpbImFnZW50LXRhZzphZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJzcGlmZmU6Ly9leGFtcGxlLmNvbS9hZ2VudHMvcmVsZWFzZS1ib3QiXSwiaWF0IjoxODAwMDAwMTAwLCJleHAiOjE4MDAwMDM3MDAsImp0aSI6InZlY3Rvci1qdGktMDAwMSIsImFnZW50X3RhZyI6eyJ0YWdfaWQiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJraWQiOiI1NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiNyIsIm93bmVyIjoiRXhhbXBsZSBUZWFtIiwiYWdlbnQiOiJyZWxlYXNlLWJvdCIsImtpbmQiOiJjbGF1ZGUtY29kZSIsImxhdW5jaF9pZCI6IjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiaG9zdCI6ImJ1aWxkLTEuZXhhbXBsZS5jb20iLCJsYXVuY2giOiJydW4ifX0.-06_iWeTS7A69GwlYKLmqr3OTBUvNWVvGtKPFDcexBAMWjN9avodSacj2DiCK1QQf88b1NK1t602vlSsP899DQ"
)

func seedKey(first byte) ed25519.PrivateKey {
	b := make([]byte, 32)
	for i := range b {
		b[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(b)
}

func vectorOptions() Options {
	return Options{
		Issuer: "https://issuer.example.com", Controller: "https://example.com", Model: "examplevendor/model-2026-09",
		Holder: seedKey(0x40).Public().(ed25519.PublicKey), TTL: time.Hour, Now: time.Unix(1800000100, 0), JTI: "vector-jti-0001",
		Tools: []Tool{{ID: "io.github.example/ledger-mcp"}},
		Facts: &Facts{LaunchID: "0123456789abcdef0123456789abcdef", Host: "build-1.example.com", Launch: "run", ExeSHA256: strings.Repeat("ab", 32)},
	}
}

func vectorTagParsed(t *testing.T) *tag.Tag {
	t.Helper()
	tg, err := tag.Parse(vectorTag)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestSpecVector(t *testing.T) {
	owner := seedKey(0)
	tg := vectorTagParsed(t)

	if got := Thumbprint(seedKey(0x40).Public().(ed25519.PublicKey)); got != vectorThumbprint {
		t.Errorf("thumbprint %s, want %s", got, vectorThumbprint)
	}
	raw, _ := json.Marshal(ConfigObject(tg))
	canon, err := Canonicalize(raw)
	if err != nil || string(canon) != vectorConfig {
		t.Fatalf("configuration object: %s (%v), want %s", canon, err, vectorConfig)
	}
	if d, err := ConfigDigest(tg); err != nil || d.Val != vectorConfigDigest || d.Alg != DigestSHA256 {
		t.Errorf("config digest %+v (%v), want %s", d, err, vectorConfigDigest)
	}

	claims, err := BuildClaims(tg, vectorOptions())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(claims)
	if string(body) != vectorClaims {
		t.Fatalf("claims differ from the spec vector:\n%s", body)
	}
	if d, err := claims.AgentBuild.Digest(); err != nil || d.Val != vectorBuildDigest {
		t.Errorf("build digest %+v (%v), want %s", d, err, vectorBuildDigest)
	}
	token, err := Sign(owner, claims)
	if err != nil {
		t.Fatal(err)
	}
	if token != vectorPassport {
		t.Fatalf("passport differs from the spec vector:\n%s", token)
	}

	// The vector parses and verifies, and every offline check passes.
	tok, err := Parse(vectorPassport)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.VerifySignature(owner.Public().(ed25519.PublicKey)) {
		t.Error("the vector's signature does not verify")
	}
	if tok.VerifySignature(seedKey(0x40).Public().(ed25519.PublicKey)) {
		t.Error("the vector verifies with another key")
	}
	for _, c := range tok.Checks(time.Unix(1800000200, 0)) {
		if c.State != OK {
			t.Errorf("check %s: %s %s", c.Name, c.State, c.Detail)
		}
	}
	if id := tok.Claims.AliasTagID(); id != tg.ID {
		t.Errorf("alias tag id %q", id)
	}

	// docs/spec.md quotes the vector.
	spec, err := os.ReadFile("../../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{vectorPassport, vectorClaims, vectorConfig, vectorConfigDigest, vectorThumbprint, vectorBuildDigest} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("docs/spec.md lacks %.60q", want)
		}
	}
}

func TestCanonicalize(t *testing.T) {
	// RFC 8785 section 3.2.3: names sort by UTF-16 code units, so the
	// emoji (a surrogate pair starting D83D) sorts before U+FB33.
	got, err := Canonicalize([]byte(`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	if string(got) != want {
		t.Errorf("sorted members:\n got %q\nwant %q", got, want)
	}

	// RFC 8785 section 3.2.2: string escapes of the example.
	got, err = Canonicalize([]byte(`{"string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false], "n": [ 1, -20, 0 ]}`))
	if err != nil {
		t.Fatal(err)
	}
	want = "{\"literals\":[null,true,false],\"n\":[1,-20,0],\"string\":\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"
	if string(got) != want {
		t.Errorf("escapes:\n got %q\nwant %q", got, want)
	}

	for _, bad := range []string{`{"a":1.5}`, `{"a":1e30}`, `{"a":9007199254740993}`, `{"a":1} {"b":2}`, `{`, ``} {
		if _, err := Canonicalize([]byte(bad)); err == nil {
			t.Errorf("%q was canonicalized", bad)
		}
	}
	if got, err := Canonicalize([]byte(`{"a":2.0,"b":1E2}`)); err != nil || string(got) != `{"a":2,"b":100}` {
		t.Errorf("integral floats: %s %v", got, err)
	}
}

func TestBuildClaimsLimits(t *testing.T) {
	tg := vectorTagParsed(t)
	try := func(mod func(*Options)) error {
		o := vectorOptions()
		mod(&o)
		_, err := BuildClaims(tg, o)
		return err
	}
	cases := map[string]func(*Options){
		"issuer":       func(o *Options) { o.Issuer = "http://issuer.example.com" },
		"issuerq":      func(o *Options) { o.Issuer = "https://issuer.example.com/?a=b" },
		"controller":   func(o *Options) { o.Controller = "https://example.com/agents" },
		"controllhttp": func(o *Options) { o.Controller = "example.com" },
		"model":        func(o *Options) { o.Model = "model-without-vendor" },
		"ttl":          func(o *Options) { o.TTL = 25 * time.Hour },
		"zero ttl":     func(o *Options) { o.TTL = 0 },
		"holder":       func(o *Options) { o.Holder = nil },
		"expired":      func(o *Options) { o.Now = time.Unix(1807776000, 0) },
		"exe digest":   func(o *Options) { o.Facts.ExeSHA256 = "nothex" },
		"config":       func(o *Options) { o.Config = json.RawMessage(`{"temperature":0.7}`) },
	}
	for name, mod := range cases {
		if err := try(mod); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	// A tag that expires within the passport's lifetime caps it.
	o := vectorOptions()
	o.Now = time.Unix(1807776000-600, 0)
	c, err := BuildClaims(tg, o)
	if err != nil || c.Exp != 1807776000 {
		t.Errorf("exp %v, %v; want the tag's expiry", c, err)
	}

	// An own configuration object replaces the tag's policy.
	o = vectorOptions()
	o.Config = json.RawMessage(`{"system":"be brief", "tools":["a","b"]}`)
	c, err = BuildClaims(tg, o)
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := Canonicalize(o.Config)
	if c.AgentBuild.Config != SHA256Digest(canon) || c.AgentBuild.Config.Val == vectorConfigDigest {
		t.Errorf("config digest %+v", c.AgentBuild.Config)
	}
}

func TestChecks(t *testing.T) {
	now := time.Unix(1800000200, 0)
	base := func() *Token {
		tok, err := Parse(vectorPassport)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	failing := func(tok *Token) string {
		var names []string
		for _, c := range tok.Checks(now) {
			if c.State == Fail {
				names = append(names, c.Name)
			}
		}
		return strings.Join(names, ",")
	}
	if got := failing(base()); got != "" {
		t.Fatalf("the vector fails %s", got)
	}
	cases := map[string]struct {
		mod  func(*Token)
		want string
	}{
		"lifetime over 24h": {func(k *Token) { k.Claims.Exp = k.Claims.Iat + 86401 }, "lifetime"},
		"expired":           {func(k *Token) { k.Claims.Exp = 1800000150 }, "lifetime"},
		"future":            {func(k *Token) { k.Claims.Iat = 1800000400; k.Claims.Exp = 1800000500 }, "lifetime"},
		"no jti":            {func(k *Token) { k.Claims.JTI = "" }, "claims"},
		"sub differs":       {func(k *Token) { k.Claims.Sub = ThumbprintURI("AAAA") }, "holder-key"},
		"sub not a URI":     {func(k *Token) { k.Claims.Sub = vectorThumbprint }, "holder-key"},
		"rsa holder":        {func(k *Token) { k.Claims.Cnf.JWK.Kty = "RSA" }, "holder-key"},
		"http issuer":       {func(k *Token) { k.Claims.Iss = "http://issuer.example.com" }, "issuer"},
		"controller path":   {func(k *Token) { k.Claims.AgentController = "https://example.com/x" }, "issuer"},
		"bad model":         {func(k *Token) { k.Claims.AgentBuild.Model = "gpt" }, "build"},
		"bad digest":        {func(k *Token) { k.Claims.AgentBuild.Config.Val = "AAAA" }, "build"},
		"unknown member": {func(k *Token) {
			k.Raw["agent_build"].(map[string]any)["memory"] = "x"
		}, "build"},
		"typ": {func(k *Token) { k.Typ = "JWT" }, "header"},
		"alg": {func(k *Token) { k.Alg = "none" }, "header"},
		"kid": {func(k *Token) { k.Kid = "" }, "header"},
	}
	for name, c := range cases {
		tok := base()
		c.mod(tok)
		if got := failing(tok); got != c.want {
			t.Errorf("%s: failing checks %q, want %q", name, got, c.want)
		}
	}
}

func TestParseForms(t *testing.T) {
	if tok, err := Parse(vectorClaims); err != nil || tok.Signed || tok.Claims.JTI != "vector-jti-0001" {
		t.Errorf("claim set: %+v %v", tok, err)
	} else if tok.VerifySignature(seedKey(0).Public().(ed25519.PublicKey)) {
		t.Error("an unsigned claim set verified")
	}
	for _, bad := range []string{"", "abc", "a.b", "!!!.e30.e30", "e30.!!!.e30", "e30.e30.!!!", "e30.bm90LWpzb24.e30", `{"iss":1}`, `["x"]`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	// A header with crit is refused: an extension this code does not know.
	hdr := "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXBhc3Nwb3J0K2p3dCIsImtpZCI6IngiLCJjcml0IjpbImV4cCJdfQ" // {"alg":"EdDSA","typ":"agent-passport+jwt","kid":"x","crit":["exp"]}
	if _, err := Parse(hdr + ".e30.e30"); err == nil || !strings.Contains(err.Error(), "crit") {
		t.Errorf("crit: %v", err)
	}
}

func TestCheckController(t *testing.T) {
	tok, _ := Parse(vectorPassport)
	doc := func(issuers ...string) []byte {
		b, _ := json.Marshal(map[string]any{"issuers": issuers, "max_age": 600})
		return b
	}
	if c := tok.CheckController(doc("https://issuer.example.com")); c.State != OK {
		t.Errorf("listed issuer: %+v", c)
	}
	if c := tok.CheckController(doc("https://other.example")); c.State != Fail || !strings.Contains(c.Detail, "not enough") {
		t.Errorf("unlisted issuer: %+v", c)
	}
	tok.Claims.Iss = tok.Claims.AgentController
	if c := tok.CheckController(doc()); c.State != OK {
		t.Errorf("the controller as its own issuer: %+v", c)
	}
	if c := tok.CheckController([]byte("{")); c.State != Fail {
		t.Errorf("bad document: %+v", c)
	}
}

func TestDigestFromHex(t *testing.T) {
	d, err := DigestFromHex(strings.Repeat("ab", 32))
	if err != nil || d.Val != "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s" {
		t.Errorf("%+v %v", d, err)
	}
	for _, bad := range []string{"", "ab", strings.Repeat("zz", 32), strings.Repeat("a", 63)} {
		if _, err := DigestFromHex(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAliases(t *testing.T) {
	tg := vectorTagParsed(t)
	if got := Aliases(tg); len(got) != 2 || got[0] != "agent-tag:"+tg.ID || got[1] != "spiffe://example.com/agents/release-bot" {
		t.Errorf("aliases %v", got)
	}
	tg.Links = map[string]string{"entra_agent_id": "ABCDEF00-0000-0000-0000-00000000C0DE", "spiffe_id": "not-spiffe"}
	if got := Aliases(tg); len(got) != 2 || got[1] != "entra-agent-id:abcdef00-0000-0000-0000-00000000c0de" {
		t.Errorf("aliases %v (an invalid SPIFFE ID is not an alias)", got)
	}
}

// The agent BOM digest travels as the tool agent-tag:bom: the draft's strict agent_build has no
// member for it, the build digest covers it, and a passport without one is unchanged.
func TestBOMDigestIsAnAttestedTool(t *testing.T) {
	tg := vectorTagParsed(t)
	plain, err := BuildClaims(tg, vectorOptions())
	if err != nil {
		t.Fatal(err)
	}
	if plain.AgentBuild.BOMDigest() != nil {
		t.Fatal("a passport without a BOM lists a BOM digest")
	}
	d := SHA256Digest([]byte("a bill of materials"))
	o := vectorOptions()
	o.BOM = &d
	c, err := BuildClaims(tg, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.AgentBuild.BOMDigest(); got == nil || *got != d {
		t.Fatalf("BOM digest %+v", got)
	}
	if len(c.AgentBuild.Tools) != 2 || c.AgentBuild.Tools[0].ID != "io.github.example/ledger-mcp" || c.AgentBuild.Tools[1].ID != ToolBOM {
		t.Errorf("tools %+v", c.AgentBuild.Tools)
	}
	a, _ := plain.AgentBuild.Digest()
	b, _ := c.AgentBuild.Digest()
	if a == b {
		t.Error("the build digest does not cover the BOM digest")
	}
	raw, _ := json.Marshal(c)
	tok, err := Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range tok.Checks(time.Unix(1800000200, 0)) {
		if ch.Name == "build" && ch.State != OK {
			t.Errorf("build check: %s %s", ch.State, ch.Detail)
		}
	}
	// The BOM tool is not a tool the caller may list by hand, and a bad digest is refused.
	o = vectorOptions()
	o.Tools = append(o.Tools, Tool{ID: ToolBOM})
	if _, err := BuildClaims(tg, o); err == nil {
		t.Error("a hand-listed agent-tag:bom tool is accepted")
	}
	o = vectorOptions()
	o.BOM = &Digest{Alg: "sha-256", Val: "AAAA"}
	if _, err := BuildClaims(tg, o); err == nil {
		t.Error("a short BOM digest is accepted")
	}
}
