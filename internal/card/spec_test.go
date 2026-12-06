package card

import (
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
)

// The worked example of docs/spec.md section 15.8: the owner key of section 4.5 (seed 0x00..0x1f)
// signs the Agent Card of the agent that tag describes. Ed25519 is deterministic, so any
// conforming implementation must produce exactly this signature.
const (
	exampleKid       = "1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y"
	examplePayload   = `{"capabilities":{"streaming":false},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"description":"Cuts releases for Example Team.","name":"release-bot","provider":{"organization":"Example Team","url":"https://example.com"},"skills":[{"description":"Cuts a release.","id":"release","name":"Release","tags":["release"]}],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"https://agents.example.com/a2a/v1"}],"version":"1.0.0"}`
	exampleProtected = `eyJhbGciOiJFZERTQSIsImtpZCI6IjFJRzJ0TUg3SjJ3Ykpabk9mOExKelFpdEtmN0xNdm9BRWxzdURNVk01NFkiLCJ0eXAiOiJKT1NFIn0`
	exampleSignature = `bRXb7WqHfrn9eh7l-B79bmzUb_B32eOeASKITDbkhGMdodsLByfpEQuTPeEobVjjRyI57p4gIIMlE-8AdamLBQ`
	exampleSigAgent  = `{
  "client_id": "https://agents.example.com/.well-known/signature-agent-card",
  "client_name": "release-bot (Example Team)",
  "contacts": ["mailto:bots@example.com"],
  "jwks_uri": "https://agents.example.com/.well-known/http-message-signatures-directory",
  "token_endpoint_auth_method": "private_key_jwt",
  "web_bot_auth": {
    "trigger": "fetcher",
    "purpose": "cut releases"
  }
}
`
)

func exampleSigAgentCard() SigAgent {
	return SigAgent{
		ClientID: "https://agents.example.com/.well-known/signature-agent-card", ClientName: "release-bot (Example Team)",
		Contacts: []string{"mailto:bots@example.com"}, JWKSURI: "https://agents.example.com/.well-known/http-message-signatures-directory",
		WebBotAuth: WebBotAuth{Trigger: "fetcher", Purpose: "cut releases"},
	}
}

func TestSpecWorkedExample(t *testing.T) {
	raw := readFile(t, "spec-card.json")
	d := mustParse(t, raw)
	owner := seedKey()
	pub := owner.Public().(ed25519.PublicKey)

	payload, err := d.Payload()
	if err != nil || string(payload) != examplePayload {
		t.Fatalf("payload %s, %v", payload, err)
	}
	sig, err := Sign(d, owner, exampleKid, "")
	if err != nil {
		t.Fatal(err)
	}
	if sig.Protected != exampleProtected || sig.Signature != exampleSignature {
		t.Errorf("signature:\n protected %s\n signature %s", sig.Protected, sig.Signature)
	}
	signed, err := d.WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	res := mustParse(t, signed).Verify(trust(exampleKid, pub))
	if len(res) != 1 || res[0].Err != nil {
		t.Fatalf("the signed card does not verify: %+v", res)
	}

	got, err := exampleSigAgentCard().Build()
	if err != nil || string(got) != exampleSigAgent {
		t.Errorf("signature agent card %v:\n%s", err, got)
	}
	if problems, _ := CheckSigAgent(got, "https://agents.example.com/.well-known/signature-agent-card"); len(problems) > 0 {
		t.Errorf("the example card is not valid: %v", problems)
	}

	// docs/spec.md quotes all of it.
	spec, err := os.ReadFile("../../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		strings.TrimRight(string(raw), "\n"), examplePayload, exampleProtected, exampleSignature, exampleSigAgent, exampleKid,
		`{"alg":"EdDSA","kid":"` + exampleKid + `","typ":"JOSE"}`,
	} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("docs/spec.md lacks %.80q", want)
		}
	}
}

// The example of the registry draft (section 3), as published, is a valid Signature Agent Card.
func TestDraftExampleIsValid(t *testing.T) {
	const draft = `{
  "client_id": "https://example.com/bot",
  "client_name": "Example Bot",
  "client_uri": "https://example.com/bot/about.html",
  "logo_uri": "https://example.com/logo.png",
  "contacts": ["mailto:bot-support@example.com"],
  "jwks_uri": "https://example.com/.well-known/http-message-signatures-directory",
  "web_bot_auth": {
    "expected-user-agent": "Mozilla/5.0 ExampleBot",
    "rfc9309-product-token": "ExampleBot",
    "rfc9309-compliance": false,
    "trigger": "fetcher",
    "purpose": "search",
    "targeted-content": "Cat pictures",
    "rate-control": "429",
    "rate-expectation": "avg=10rps;max=100rps",
    "known-urls": ["/", "/robots.txt", "*.png"],
    "ips_uri": "https://example.com/ips.json"
  }
}`
	if problems, notes := CheckSigAgent([]byte(draft), "https://example.com/bot"); len(problems) > 0 || len(notes) > 0 {
		t.Errorf("problems %v, notes %v", problems, notes)
	}
	// And Build writes the same members in the same order.
	f := false
	built, err := SigAgent{
		ClientID: "https://example.com/bot", ClientName: "Example Bot", ClientURI: "https://example.com/bot/about.html",
		LogoURI: "https://example.com/logo.png", Contacts: []string{"mailto:bot-support@example.com"},
		JWKSURI: "https://example.com/.well-known/http-message-signatures-directory",
		WebBotAuth: WebBotAuth{
			ExpectedUserAgent: "Mozilla/5.0 ExampleBot", RFC9309Token: "ExampleBot", RFC9309Compliance: &f, Trigger: "fetcher",
			Purpose: "search", TargetedContent: "Cat pictures", RateControl: "429", RateExpectation: "avg=10rps;max=100rps",
			KnownURLs: []string{"/", "/robots.txt", "*.png"}, IPsURI: "https://example.com/ips.json",
		},
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	// The built card adds token_endpoint_auth_method, which the draft's example has not.
	want := strings.Replace(draft, `  "web_bot_auth"`, `  "token_endpoint_auth_method": "private_key_jwt",`+"\n"+`  "web_bot_auth"`, 1) + "\n"
	if string(built) != want {
		t.Errorf("built:\n%s\nwant:\n%s", built, want)
	}
}

func TestSigAgentRefuses(t *testing.T) {
	good := exampleSigAgentCard()
	for name, edit := range map[string]func(*SigAgent){
		"http client_id":       func(s *SigAgent) { s.ClientID = "http://agents.example.com/bot" },
		"no path":              func(s *SigAgent) { s.ClientID = "https://agents.example.com/" },
		"dot segment":          func(s *SigAgent) { s.ClientID = "https://agents.example.com/a/../bot" },
		"fragment":             func(s *SigAgent) { s.ClientID = "https://agents.example.com/bot#x" },
		"userinfo":             func(s *SigAgent) { s.ClientID = "https://u:p@agents.example.com/bot" },
		"http jwks_uri":        func(s *SigAgent) { s.JWKSURI = "http://agents.example.com/keys" },
		"http ips_uri":         func(s *SigAgent) { s.WebBotAuth.IPsURI = "http://agents.example.com/ips.json" },
		"bad trigger":          func(s *SigAgent) { s.WebBotAuth.Trigger = "spider" },
		"contact without uri":  func(s *SigAgent) { s.Contacts = []string{"bots@example.com"} },
		"redirect with anchor": func(s *SigAgent) { s.RedirectURIs = []string{"https://agents.example.com/cb#x"} },
		"invalid utf-8":        func(s *SigAgent) { s.ClientName = "bot \xb5" },
		"no web_bot_auth":      func(s *SigAgent) { s.WebBotAuth = WebBotAuth{} },
	} {
		c := good
		edit(&c)
		if _, err := c.Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckSigAgentRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ doc, want string }{
		"both jwks":      {`{"client_id":"https://a.example/bot","jwks_uri":"https://a.example/k","jwks":{"keys":[]},"web_bot_auth":{"purpose":"x"}}`, "both present"},
		"private key":    {`{"client_id":"https://a.example/bot","jwks":{"keys":[{"kty":"OKP","d":"x"}]},"web_bot_auth":{"purpose":"x"}}`, "private key"},
		"secret":         {`{"client_id":"https://a.example/bot","client_secret":"s","web_bot_auth":{"purpose":"x"}}`, "client_secret"},
		"shared secret":  {`{"client_id":"https://a.example/bot","token_endpoint_auth_method":"client_secret_basic","web_bot_auth":{"purpose":"x"}}`, "shared-secret"},
		"no client_id":   {`{"web_bot_auth":{"purpose":"x"}}`, "client_id is required"},
		"id mismatch":    {`{"client_id":"https://a.example/other","web_bot_auth":{"purpose":"x"}}`, "not the URL the card is served from"},
		"no web_bot":     {`{"client_id":"https://a.example/bot"}`, "web_bot_auth is required"},
		"bool as string": {`{"client_id":"https://a.example/bot","web_bot_auth":{"rfc9309-compliance":"no"}}`, "rfc9309-compliance is not a bool"},
		"bad trigger":    {`{"client_id":"https://a.example/bot","web_bot_auth":{"trigger":"x"}}`, "neither fetcher nor crawler"},
		"duplicate":      {`{"client_id":"https://a.example/bot","client_id":"https://b.example/bot","web_bot_auth":{"purpose":"x"}}`, "twice"},
		"not an object":  {`[]`, "not a JSON object"},
	} {
		problems, _ := CheckSigAgent([]byte(tc.doc), "https://a.example/bot")
		if !strings.Contains(strings.Join(problems, "|"), tc.want) {
			t.Errorf("%s: problems %v lack %q", name, problems, tc.want)
		}
	}
	// A member the draft does not define is ignored, with a note.
	problems, notes := CheckSigAgent([]byte(`{"client_id":"https://a.example/bot","web_bot_auth":{"purpose":"x","future":1}}`), "")
	if len(problems) != 0 || !strings.Contains(strings.Join(notes, "|"), "web_bot_auth.future") {
		t.Errorf("problems %v, notes %v", problems, notes)
	}
}
