package e2e

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const (
	spiffeID = "spiffe://example.org/agent/release-bot"
	entraID  = "00000000-0000-0000-0000-00000000c0de"
)

// TestPassportExport follows a tag with SPIFFE and Entra links through a real
// launch: the links show where people read the tag, the agent's OpenTelemetry
// carries gen_ai.agent.id, and the launch becomes an Agent Passport that
// `export verify` accepts, then refuses once the tag is tampered with, revoked
// or foreign.
func TestPassportExport(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	scratch := t.TempDir()
	e.keygen()
	id, _ := e.issue("--kind", "custom", "--purpose", "interop test", "--exe-file", selfExe(t),
		"--spiffe-id", spiffeID, "--entra-agent-id", strings.ToUpper(entraID), "--link", "oidc_sub=release-bot")

	t.Run("links of the wrong shape are refused when issuing", func(t *testing.T) {
		for _, bad := range [][]string{
			{"--spiffe-id", "https://example.org/a"}, {"--spiffe-id", "spiffe://Example.org/a"},
			{"--entra-agent-id", "release-bot"}, {"--link", "spiffe_id=nope"},
		} {
			out, errs, code := e.do(append([]string{"issue", "--owner", "x", "--agent", "y"}, bad...)...)
			if code != 2 || out != "" || !strings.Contains(errs, "is not valid") {
				t.Errorf("issue %v: exit %d, stdout %q, stderr %q", bad, code, out, errs)
			}
		}
	})

	t.Run("verify shows the links", func(t *testing.T) {
		out := e.mustDo("verify", id)
		for _, want := range []string{"  spiffe:   " + spiffeID + "\n", "  entra:    " + strings.ToUpper(entraID) + "\n", "  link:     oidc_sub=release-bot\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("verify lacks %q:\n%s", want, out)
			}
		}
		var res struct {
			Tag struct {
				Identity []struct {
					Kind, Name, Value string
					Valid             bool
					TrustDomain       string `json:"trust_domain"`
				}
			}
		}
		if err := json.Unmarshal([]byte(e.mustDo("verify", "--json", id)), &res); err != nil || len(res.Tag.Identity) != 2 ||
			res.Tag.Identity[0].Kind != "spiffe" || res.Tag.Identity[0].TrustDomain != "example.org" || !res.Tag.Identity[1].Valid {
			t.Errorf("verify --json identity: %v %+v", err, res)
		}
	})

	// A real launch, with the OpenTelemetry attributes of the agent.
	out := filepath.Join(scratch, "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.mustDo("run", "--tag", id, "--", selfExe(t))
	var snap snapshot
	if err := json.Unmarshal(readFile(t, out), &snap); err != nil {
		t.Fatal(err)
	}
	launchID := snap.Env["AGENT_TAG_LAUNCH_ID"]
	if launchID == "" {
		t.Fatalf("no launch id in %+v", snap.Env)
	}
	otel := snap.Env["OTEL_RESOURCE_ATTRIBUTES"]
	for _, want := range []string{"gen_ai.agent.id=" + id, "gen_ai.agent.name=release-bot", "agent_tag.id=" + id} {
		if !strings.Contains(otel, want) {
			t.Errorf("OTEL_RESOURCE_ATTRIBUTES = %q lacks %q", otel, want)
		}
	}

	pubFile := filepath.Join(scratch, "holder.pub")
	holderPub, _, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubFile, []byte(tag.EncodePublicKey(holderPub)), 0o644); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--issuer", "https://issuer.example.com", "--controller", "https://example.com", "--model", "examplevendor/model-2026-09",
		"--holder", pubFile, "--launch", launchID, "--tool", "io.github.example/ledger-mcp"}

	t.Run("export an unsigned claim set", func(t *testing.T) {
		stdout, stderr, code := e.do(append([]string{"export", "passport", id}, flags...)...)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		var c passport.Claims
		if err := json.Unmarshal([]byte(stdout), &c); err != nil {
			t.Fatalf("stdout is not a claim set: %v\n%s", err, stdout)
		}
		if c.Sub != passport.ThumbprintURI(passport.Thumbprint(holderPub)) || c.AgentTag.LaunchID != launchID ||
			c.AgentBuild.Code == nil || len(c.AgentAliases) != 3 || c.AgentAliases[2] != "entra-agent-id:"+entraID {
			t.Errorf("claims: %+v", c)
		}
		if !strings.Contains(stderr, "unsigned claim set") || !strings.Contains(stderr, "not signed") {
			t.Errorf("summary:\n%s", stderr)
		}
		if _, _, code := e.do("export", "verify", "-"); code != 2 && code != 1 {
			t.Errorf("verify of nothing: exit %d", code)
		}
		file := filepath.Join(scratch, "claims.json")
		if err := os.WriteFile(file, []byte(stdout), 0o644); err != nil {
			t.Fatal(err)
		}
		vout, _, vcode := e.do("export", "verify", file)
		if vcode != 1 || !strings.Contains(vout, "not valid: unsigned claim set") || !strings.Contains(vout, "fail  signature") {
			t.Errorf("unsigned claim set: exit %d\n%s", vcode, vout)
		}
	})

	passportFile := filepath.Join(scratch, "passport.jwt")
	t.Run("export and verify a signed passport", func(t *testing.T) {
		e.mustDo(append([]string{"export", "passport", id, "--sign", "--out", passportFile}, flags...)...)
		vout := e.mustDo("export", "verify", passportFile)
		for _, want := range []string{"passport valid (checked offline)", "ok    signature", "ok    tag", "ok    config", "skip  controller", "skip  status",
			"alias:       agent-tag:" + id, "alias:       " + spiffeID} {
			if !strings.Contains(vout, want) {
				t.Errorf("verify lacks %q:\n%s", want, vout)
			}
		}
		// The check lines are one aligned table.
		if lines := regexp.MustCompile(`(?m)^    (ok|fail|skip)\s+\S+\s+`).FindAllString(vout, -1); len(lines) < 10 {
			t.Errorf("check table:\n%s", vout)
		}
		doc := filepath.Join(scratch, "controller.json")
		if err := os.WriteFile(doc, []byte(`{"issuers":["https://issuer.example.com"],"max_age":600}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if out := e.mustDo("export", "verify", "--controller-doc", doc, passportFile); !strings.Contains(out, "ok    controller") {
			t.Errorf("controller document:\n%s", out)
		}
		if err := os.WriteFile(doc, []byte(`{"issuers":["https://other.example"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, _, code := e.do("export", "verify", "--controller-doc", doc, passportFile); code != 1 || !strings.Contains(out, "fail  controller") {
			t.Errorf("foreign issuer: exit %d\n%s", code, out)
		}
		var res struct {
			Valid  bool `json:"valid"`
			Signed bool `json:"signed"`
			Checks []struct{ Name, State string }
		}
		if err := json.Unmarshal([]byte(e.mustDo("export", "verify", "--json", passportFile)), &res); err != nil || !res.Valid || !res.Signed || len(res.Checks) < 10 {
			t.Errorf("--json: %v %+v", err, res)
		}
		// The token alone, on the command line and on stdin, also works.
		token := strings.TrimSpace(string(readFile(t, passportFile)))
		e.mustDo("export", "verify", token)
	})

	t.Run("a tampered passport, a foreign key and a revoked tag fail", func(t *testing.T) {
		token := strings.TrimSpace(string(readFile(t, passportFile)))
		parts := strings.Split(token, ".")
		sig := parts[2]
		flip := byte('A')
		if sig[10] == 'A' {
			flip = 'B'
		}
		tampered := parts[0] + "." + parts[1] + "." + sig[:10] + string(flip) + sig[11:]
		if out, _, code := e.do("export", "verify", tampered); code != 1 || !strings.Contains(out, "fail  signature") || !strings.Contains(out, "does not verify") {
			t.Errorf("tampered: exit %d\n%s", code, out)
		}

		stranger := newEnv(t, bin)
		stranger.keygen()
		if out, _, code := stranger.do("export", "verify", passportFile); code != 1 || !strings.Contains(out, "is not a trusted key") {
			t.Errorf("foreign key: exit %d\n%s", code, out)
		}

		e.mustDo("revoke", id)
		if out, _, code := e.do("export", "verify", passportFile); code != 1 || !strings.Contains(out, "fail  tag") || !strings.Contains(out, "revoked") {
			t.Errorf("revoked tag: exit %d\n%s", code, out)
		}
		if _, errs, code := e.do(append([]string{"export", "passport", id}, flags...)...); code != 1 || !strings.Contains(errs, "revoked") {
			t.Errorf("export of a revoked tag: exit %d: %s", code, errs)
		}
	})

	t.Run("usage errors", func(t *testing.T) {
		for _, args := range [][]string{
			{"export"}, {"export", "nothing"}, {"export", "passport", id}, {"export", "passport", id, "--issuer", "http://x.example", "--controller", "https://example.com", "--model", "a/b"},
			{"export", "passport", id, "--issuer", "https://x.example", "--controller", "https://example.com/p", "--model", "a/b"},
			{"export", "passport", id, "--issuer", "https://x.example", "--controller", "https://example.com", "--model", "nomodel"},
			{"export", "verify"},
		} {
			if _, _, code := e.do(args...); code == 0 {
				t.Errorf("%v succeeded", args)
			}
		}
	})
}

// TestKeyDirectory publishes a registry with a delegated device and checks the
// key directory a gateway would read: the keys, the possession proof, and that
// a revoked delegation leaves the directory on the next publication.
func TestKeyDirectory(t *testing.T) {
	bin := buildBinary(t)
	owner, device := newEnv(t, bin), newEnv(t, bin)
	kid := owner.keygen()
	owner.issue("--exe-file", selfExe(t), "--ttl", "1h")
	device.mustDo("device", "init")
	devPub := filepath.Join(device.home, "device", "device.pub")
	_, errs, code := owner.do("delegate", "--device", devPub, "--host", "build-1.example.com")
	if code != 0 {
		t.Fatalf("delegate: %s", errs)
	}
	delegationID := regexp.MustCompile(`agd_[0-9a-f]{32}_[0-9a-f]{16}`).FindString(errs)
	if delegationID == "" {
		t.Fatalf("no delegation id in %q", errs)
	}

	reg := filepath.Join(t.TempDir(), "reg")
	out := owner.mustDo("publish", "--to", reg, "--authority", "agents.example.com")
	for _, want := range []string{"directory:    .well-known/http-message-signatures-directory (owner key and 1 device keys)", "proof:        .well-known/http-message-signatures-directory.headers, signed for agents.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("publish output lacks %q:\n%s", want, out)
		}
	}

	read := func(rel string) []byte { return readFile(t, filepath.Join(reg, filepath.FromSlash(rel))) }
	keys, err := registry.ParseDirectory(read(registry.DirectoryPath), time.Now())
	if err != nil || len(keys) != 2 || keys[0].Role != registry.RoleOwner || keys[1].Role != registry.RoleDevice || keys[1].Delegation != delegationID {
		t.Fatalf("directory: %+v %v", keys, err)
	}
	ownerPub, err := tag.ParsePublicKey(string(readFile(t, filepath.Join(owner.home, "keys", kid[:12]+".pub"))))
	if err != nil {
		t.Fatal(err)
	}
	if keys[0].Key.Equal(ownerPub) == false || tag.Fingerprint(keys[0].Key) != kid {
		t.Errorf("the first key is not the owner key")
	}
	devKey, err := tag.ParsePublicKey(string(readFile(t, devPub)))
	if err != nil || !keys[1].Key.Equal(ed25519.PublicKey(devKey)) {
		t.Errorf("the second key is not the device key: %v", err)
	}

	headers := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(read(registry.DirectoryHeaders))), "\n") {
		k, v, _ := strings.Cut(line, ": ")
		headers[k] = v
	}
	if headers["Content-Type"] != registry.DirectoryMediaType {
		t.Errorf("headers: %v", headers)
	}
	if err := registry.VerifyDirectoryProof(keys, read(registry.DirectoryPath), "agents.example.com",
		headers["Content-Digest"], headers["Signature-Input"], headers["Signature"], time.Now()); err != nil {
		t.Errorf("the proof does not verify: %v", err)
	}
	if err := registry.VerifyDirectoryProof(keys, read(registry.DirectoryPath), "evil.example.com",
		headers["Content-Digest"], headers["Signature-Input"], headers["Signature"], time.Now()); err == nil {
		t.Error("the proof verifies for another authority")
	}
	// The registry itself is untouched by the directory: the index does not list it.
	if strings.Contains(string(read("index.jws")), "well-known") {
		t.Error("index mentions the directory")
	}

	// A revoked delegation leaves the directory; publishing without --authority drops the proof.
	owner.mustDo("revoke", delegationID)
	owner.mustDo("publish", "--to", reg)
	keys, err = registry.ParseDirectory(read(registry.DirectoryPath), time.Now())
	if err != nil || len(keys) != 1 || keys[0].Role != registry.RoleOwner {
		t.Errorf("directory after the revocation: %+v %v", keys, err)
	}
	if _, err := os.Stat(filepath.Join(reg, filepath.FromSlash(registry.DirectoryHeaders))); !os.IsNotExist(err) {
		t.Errorf("stale proof: %v", err)
	}
	if _, errs, code := owner.do("publish", "--to", reg, "--authority", "Agents.Example.com/x"); code == 0 || !strings.Contains(errs, "authority") {
		t.Errorf("bad authority: exit %d %s", code, errs)
	}
}
