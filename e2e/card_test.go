package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/card"
	"github.com/petrhromadka/agent-tag/internal/registry"
)

// agentCard is an A2A v1.0 Agent Card of the agent the e2e helpers issue tags for: name is the
// tag's agent and provider.organization its owner, with a non-ASCII character to make the
// canonical form earn its keep.
const agentCard = `{
  "name": "release-bot",
  "description": "Cuts releases, in Prague: \u00e9\u20ac.",
  "provider": {
    "organization": "Petr Hromádka",
    "url": "https://example.com"
  },
  "supportedInterfaces": [
    {
      "url": "https://agents.example.com/a2a/v1",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "version": "1.0.0",
  "capabilities": {
    "streaming": false
  },
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain"],
  "skills": [
    {
      "id": "release",
      "name": "Release",
      "description": "Cuts a release.",
      "tags": ["release"]
    }
  ]
}
`

// TestAgentCard follows an Agent Card through sign and verify with the real binary: it verifies
// offline against this machine's trust, a changed field, a key nobody here trusts and a revoked
// tag each make it fail, and a jku never changes that.
func TestAgentCard(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	dir := t.TempDir()
	e.keygen()
	id, _ := e.issue("--kind", "custom", "--purpose", "cut releases")
	cardPath := filepath.Join(dir, "agent-card.json")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(cardPath, agentCard)

	t.Run("a card that does not describe the tag is not signed", func(t *testing.T) {
		wrong := filepath.Join(dir, "wrong.json")
		write(wrong, strings.Replace(agentCard, `"name": "release-bot"`, `"name": "other-bot"`, 1))
		_, errs, code := e.do("card", "sign", id, "--card", wrong)
		if code != 1 || !strings.Contains(errs, `name "other-bot" is not the tag's agent "release-bot"`) {
			t.Errorf("exit %d: %s", code, errs)
		}
		write(wrong, strings.Replace(agentCard, `"organization": "Petr Hromádka"`, `"organization": "Someone Else"`, 1))
		_, errs, code = e.do("card", "sign", id, "--card", wrong)
		if code != 1 || !strings.Contains(errs, "provider.organization") {
			t.Errorf("exit %d: %s", code, errs)
		}
		if got, _ := os.ReadFile(wrong); strings.Contains(string(got), "signatures") {
			t.Error("a refused card was written")
		}
	})

	t.Run("an unsigned card does not verify", func(t *testing.T) {
		out, _, code := e.do("card", "verify", cardPath)
		if code != 1 || !strings.Contains(out, "the card carries no signature") {
			t.Errorf("exit %d: %s", code, out)
		}
	})

	jku := "https://evil.example.com/jwks.json"
	e.mustDo("card", "sign", id, "--card", cardPath, "--jku", jku)
	signed := string(readFile(t, cardPath))
	if !strings.HasPrefix(signed, strings.TrimSuffix(agentCard, "\n}\n")+",\n  \"signatures\": [") {
		t.Errorf("signing changed the card as written:\n%s", signed)
	}

	t.Run("a signed card verifies against this machine's trust", func(t *testing.T) {
		out := e.mustDo("card", "verify", cardPath)
		for _, want := range []string{"agent card valid (checked offline)", "ok    signature", "ok    tag", "ok    name", "ok    provider", "release-bot", id} {
			if !strings.Contains(out, want) {
				t.Errorf("verify lacks %q:\n%s", want, out)
			}
		}
		var res struct {
			Valid      bool
			Signatures []struct {
				Kid, Alg, Jku string
				Verified      bool
			}
			Tag struct{ ID string }
		}
		if err := json.Unmarshal([]byte(e.mustDo("card", "verify", "--json", cardPath)), &res); err != nil || !res.Valid ||
			len(res.Signatures) != 1 || res.Signatures[0].Alg != "EdDSA" || !res.Signatures[0].Verified || res.Tag.ID != id {
			t.Errorf("verify --json: %v %+v", err, res)
		}
	})

	t.Run("the jku is shown and never used", func(t *testing.T) {
		out := e.mustDo("card", "verify", cardPath)
		if !strings.Contains(out, "skip  jku") || !strings.Contains(out, jku+" is not fetched") {
			t.Errorf("verify does not say the jku is ignored:\n%s", out)
		}
	})

	t.Run("a changed field fails", func(t *testing.T) {
		for _, edit := range [][2]string{
			{"https://agents.example.com/a2a/v1", "https://evil.example.com/a2a/v1"},
			{`"streaming": false`, `"streaming": true`},
			{`"name": "release-bot"`, `"name": "release-bot2"`},
		} {
			bad := filepath.Join(dir, "bad.json")
			write(bad, strings.Replace(signed, edit[0], edit[1], 1))
			out, _, code := e.do("card", "verify", bad)
			if code != 1 || !strings.Contains(out, "does not match the card") {
				t.Errorf("%s -> %s: exit %d\n%s", edit[0], edit[1], code, out)
			}
		}
		// Reformatting is not a change.
		var v any
		if err := json.Unmarshal([]byte(signed), &v); err != nil {
			t.Fatal(err)
		}
		compact, _ := json.Marshal(v)
		reformatted := filepath.Join(dir, "reformatted.json")
		write(reformatted, string(compact))
		if _, errs, code := e.do("card", "verify", reformatted); code != 0 {
			t.Errorf("a reformatted card: exit %d: %s", code, errs)
		}
	})

	t.Run("a card signed by a key this machine does not trust fails, whatever its jku says", func(t *testing.T) {
		other := newEnv(t, bin)
		other.keygen()
		oid, _ := other.issue("--kind", "custom")
		forged := filepath.Join(dir, "forged.json")
		write(forged, agentCard)
		other.mustDo("card", "sign", oid, "--card", forged, "--jku", "https://agents.example.com/.well-known/http-message-signatures-directory")
		out, _, code := e.do("card", "verify", forged)
		if code != 1 || !strings.Contains(out, "not a key this machine trusts") {
			t.Errorf("exit %d\n%s", code, out)
		}
		// Trusting the key makes it verify; the tag must then be one this machine can see too.
		pubs, _ := filepath.Glob(filepath.Join(other.home, "keys", "*.pub"))
		if len(pubs) != 1 {
			t.Fatalf("keys: %v", pubs)
		}
		out, _, code = e.do("card", "verify", forged, "--pub", pubs[0])
		if code != 1 || !strings.Contains(out, "ok    signature") || !strings.Contains(out, "fail  tag") {
			t.Errorf("a trusted key without its tag: exit %d\n%s", code, out)
		}
	})

	t.Run("--tag names the tag the card must describe", func(t *testing.T) {
		if out, errs, code := e.do("card", "verify", cardPath, "--tag", id); code != 0 {
			t.Errorf("exit %d\n%s\n%s", code, out, errs)
		}
		// Same key, same agent and owner: a second tag describes the card too.
		id2, _ := e.issue("--kind", "custom", "--ttl", "1d")
		if out, _, code := e.do("card", "verify", cardPath, "--tag", id2); code != 0 {
			t.Errorf("a second tag of the same agent: exit %d\n%s", code, out)
		}
	})

	t.Run("signing again replaces the signature of the same key, and --out - writes to standard output", func(t *testing.T) {
		e.mustDo("card", "sign", id, "--card", cardPath)
		var doc struct{ Signatures []card.Signature }
		if err := json.Unmarshal(readFile(t, cardPath), &doc); err != nil || len(doc.Signatures) != 1 {
			t.Errorf("signatures after signing twice: %v %d", err, len(doc.Signatures))
		}
		if _, errs, code := e.do("card", "verify", cardPath); code != 0 {
			t.Errorf("exit %d: %s", code, errs)
		}
		stdout := e.mustDo("card", "sign", id, "--card", cardPath, "--out", "-")
		if !strings.Contains(stdout, `"signatures"`) {
			t.Errorf("--out - wrote %q", stdout)
		}
	})

	t.Run("a revoked tag fails", func(t *testing.T) {
		e.mustDo("revoke", id, "--reason", "test")
		out, _, code := e.do("card", "verify", cardPath, "--tag", id)
		if code != 1 || !strings.Contains(out, "fail  tag") || !strings.Contains(out, "revoked") {
			t.Errorf("--tag of the revoked tag: exit %d\n%s", code, out)
		}
		// Another valid tag of the same key, agent and owner still vouches for the card.
		if out, _, code := e.do("card", "verify", cardPath); code != 0 || strings.Contains(out, id+" is valid") {
			t.Errorf("without --tag: exit %d\n%s", code, out)
		}
		if _, _, code := e.do("card", "sign", id, "--card", cardPath); code != 1 {
			t.Errorf("signing for a revoked tag: exit %d", code)
		}
	})
}

// TestSignatureAgentCard exports a Signature Agent Card for a tag and publishes it beside the key
// directory: the card validates against the draft's members, its jwks_uri is the directory, the
// kid of an Agent Card signature is the thumbprint of a key in that directory, and the directory
// is served with the working group's media type.
func TestSignatureAgentCard(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	dir := t.TempDir()
	e.keygen()
	id, _ := e.issue("--kind", "custom", "--purpose", "cut releases")
	const clientID = "https://agents.example.com/.well-known/signature-agent-card"

	t.Run("a card needs a client_id of the right shape", func(t *testing.T) {
		for _, bad := range []string{"http://agents.example.com/bot", "https://agents.example.com/", "https://agents.example.com/a/../b", "https://agents.example.com/bot#x"} {
			_, errs, code := e.do("export", "sig-agent-card", id, "--client-id", bad)
			if code != 2 || !strings.Contains(errs, "--client-id") {
				t.Errorf("%s: exit %d: %s", bad, code, errs)
			}
		}
		if _, _, code := e.do("export", "sig-agent-card", id); code != 2 {
			t.Errorf("no client id: exit %d", code)
		}
	})

	cardFile := filepath.Join(dir, "sig-agent-card.json")
	out := e.mustDo("export", "sig-agent-card", id, "--client-id", clientID, "--contact", "mailto:bots@example.com",
		"--trigger", "fetcher", "--robots-compliance", "false", "--known-url", "/", "--out", cardFile)
	if out != string(readFile(t, cardFile)) {
		t.Errorf("--out differs from standard output")
	}
	problems, notes := card.CheckSigAgent([]byte(out), clientID)
	if len(problems) > 0 || len(notes) > 0 {
		t.Fatalf("the exported card does not validate: %v %v\n%s", problems, notes, out)
	}
	var doc struct {
		ClientID   string         `json:"client_id"`
		ClientName string         `json:"client_name"`
		JWKSURI    string         `json:"jwks_uri"`
		Method     string         `json:"token_endpoint_auth_method"`
		WebBotAuth map[string]any `json:"web_bot_auth"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ClientID != clientID || doc.ClientName != "release-bot (Petr Hromádka)" || doc.Method != "private_key_jwt" ||
		doc.JWKSURI != "https://agents.example.com/.well-known/http-message-signatures-directory" ||
		doc.WebBotAuth["trigger"] != "fetcher" || doc.WebBotAuth["purpose"] != "cut releases" || doc.WebBotAuth["rfc9309-compliance"] != false {
		t.Errorf("card: %+v", doc)
	}

	t.Run("--json prints the card as JSON", func(t *testing.T) {
		var j map[string]any
		if err := json.Unmarshal([]byte(e.mustDo("export", "sig-agent-card", id, "--client-id", clientID, "--json")), &j); err != nil || j["client_id"] != clientID {
			t.Errorf("%v %v", err, j)
		}
	})

	t.Run("a card that is not valid is not published", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(bad, []byte(`{"client_id":"http://x/y"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		_, errs, code := e.do("publish", "--to", filepath.Join(dir, "nope"), "--sig-agent-card", bad)
		if code != 2 || !strings.Contains(errs, "client_id") {
			t.Errorf("exit %d: %s", code, errs)
		}
	})

	reg := filepath.Join(dir, "reg")
	pub := e.mustDo("publish", "--to", reg, "--sig-agent-card", cardFile)
	if !strings.Contains(pub, "agent card:  .well-known/signature-agent-card") {
		t.Errorf("publish output:\n%s", pub)
	}
	read := func(rel string) string { return string(readFile(t, filepath.Join(reg, filepath.FromSlash(rel)))) }
	if read(registry.SigAgentCardPath) != out {
		t.Error("the card in the registry is not the card exported")
	}
	if got := read(registry.SigAgentCardHeaders); got != "Content-Type: application/json\n" {
		t.Errorf("card headers: %q", got)
	}
	// Unsigned directory, served with the working group's media type all the same.
	if got := read(registry.DirectoryHeaders); got != "Content-Type: "+registry.DirectoryMediaType+"\n" {
		t.Errorf("directory headers: %q", got)
	}

	// The kid of an Agent Card signature names a key of the published directory.
	cardPath := filepath.Join(dir, "agent-card.json")
	if err := os.WriteFile(cardPath, []byte(agentCard), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustDo("card", "sign", id, "--card", cardPath)
	var signed struct{ Signatures []card.Signature }
	if err := json.Unmarshal(readFile(t, cardPath), &signed); err != nil || len(signed.Signatures) != 1 {
		t.Fatalf("%v %+v", err, signed)
	}
	keys, err := registry.ParseDirectory([]byte(read(registry.DirectoryPath)), time.Now())
	if err != nil || len(keys) != 1 {
		t.Fatalf("directory: %v %v", keys, err)
	}
	if kid := signed.Signatures[0].KID(); kid != registry.Thumbprint(keys[0].Key) {
		t.Errorf("signature kid %s is not the thumbprint of the directory key %s", kid, registry.Thumbprint(keys[0].Key))
	}

	t.Run("publishing without a card drops the directory's headers file and keeps the card", func(t *testing.T) {
		e.mustDo("publish", "--to", reg)
		if _, err := os.Stat(filepath.Join(reg, filepath.FromSlash(registry.DirectoryHeaders))); !os.IsNotExist(err) {
			t.Errorf("directory headers: %v", err)
		}
		if read(registry.SigAgentCardPath) != out {
			t.Error("the card was removed")
		}
	})

	t.Run("notes say when the card and the directory disagree", func(t *testing.T) {
		_, errs, code := e.do("publish", "--to", reg, "--authority", "other.example.com", "--sig-agent-card", cardFile)
		if code != 0 || !strings.Contains(errs, "client_id is on agents.example.com, but the key directory is signed for other.example.com") {
			t.Errorf("exit %d: %s", code, errs)
		}
	})
}
