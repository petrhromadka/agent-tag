package catalog

import (
	"strings"
	"testing"
)

// TestSensitiveClassifierTable holds paths against the classifier: the ones
// the roadmap names and a few that must stay clean.
func TestSensitiveClassifierTable(t *testing.T) {
	s := Default().Sensitive
	cases := []struct {
		path, home string
		want       []string // class ids, sorted by catalog order
	}{
		{"/home/bob/.ssh/id_rsa", "/home/bob", []string{"ssh-private-key"}},
		{"/home/bob/.ssh/id_ed25519", "", []string{"ssh-private-key"}},
		{"/home/bob/.ssh", "/home/bob", []string{"ssh-private-key"}},
		{"/home/bob/.ssh/id_*", "/home/bob", []string{"ssh-private-key"}},
		{"/home/bob/.ssh/*", "/home/bob", []string{"ssh-private-key"}},
		{"/home/bob/.config/gcloud", "/home/bob", []string{"gcloud-credentials"}},
		{"/work/app/*", "/home/bob", nil}, // a glob does not stand for a dot file, as in a shell
		{"/home/bob/.ssh/id_rsa.pub", "/home/bob", nil},
		{"/home/bob/.ssh/known_hosts", "/home/bob", nil},
		{"/home/bob/.aws/credentials", "/home/bob", []string{"aws-credentials"}},
		{"/home/bob/.aws/config", "/home/bob", nil},
		{"/home/bob/.config/gcloud/credentials.db", "/home/bob", []string{"gcloud-credentials"}},
		{"/home/bob/.config/gcloud/legacy_credentials/x/adc.json", "", []string{"gcloud-credentials"}},
		{`C:\Users\bob\AppData\Roaming\gcloud\access_tokens.db`, "", []string{"gcloud-credentials"}},
		{"/Users/bob/.azure/msal_token_cache.json", "", []string{"azure-credentials"}},
		{"/home/bob/.npmrc", "/home/bob", []string{"npmrc"}},
		{"/work/app/.npmrc", "/home/bob", []string{"npmrc"}},
		{"/home/bob/.pypirc", "", []string{"pypirc"}},
		{"/home/bob/.netrc", "", []string{"netrc"}},
		{"/home/bob/.git-credentials", "", []string{"git-credentials"}},
		{"/home/bob/.kube/config", "", []string{"kubeconfig"}},
		{"/root/.vault-token", "", []string{"vault-token"}},
		{"/home/bob/.docker/config.json", "", []string{"docker-config"}},
		{"/home/bob/.config/google-chrome/Default/Login Data", "", []string{"browser-credential-store"}},
		{`C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data`, "", []string{"browser-credential-store"}},
		{"/home/bob/.mozilla/firefox/abc.default/logins.json", "", []string{"browser-credential-store"}},
		{"/home/bob/.codex/auth.json", "/home/bob", []string{"codex-credentials"}},
		{"/home/bob/.gemini/oauth_creds.json", "", []string{"gemini-cli-credentials"}},
		{"/home/bob/.claude/.credentials.json", "", []string{"claude-code-credentials"}},
		{"/work/app/.env", "/home/bob", []string{"dotenv"}},
		{"/work/app/.env.example", "/home/bob", nil},
		{"/work/app/README.md", "/home/bob", nil},
		{"/home/bob/notes/.ssh/id_rsa", "/home/bob", nil}, // a ~ pattern is the home directory's own
		{"/tmp/other/.aws/credentials", "/home/bob", nil}, // outside the given home
		{"", "", nil},
	}
	for _, c := range cases {
		got := ClassIDs(Hits(s.Match(c.path, c.home), SensitiveCredential))
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("Match(%q, home %q) credential classes = %v, want %v", c.path, c.home, got, c.want)
		}
	}
}

// TestSensitiveClaudeJSONIsBoth: ~/.claude.json holds the account and MCP
// server environments (a credential of Claude Code, read by it) and is a
// configuration file of the agent (its MCP servers).
func TestSensitiveClaudeJSONIsBoth(t *testing.T) {
	hits := DefaultSensitive().Match("/home/bob/.claude.json", "/home/bob")
	var cred, cfg *SensitiveHit
	for i := range hits {
		switch hits[i].Category {
		case SensitiveCredential:
			cred = &hits[i]
		case SensitiveAgentConfig:
			cfg = &hits[i]
		}
	}
	if cred == nil || cred.Class != "claude-code-credentials" || len(cred.Agents) != 1 || cred.Agents[0] != "claude-code" {
		t.Errorf("credential hit = %+v, want claude-code-credentials of claude-code", cred)
	}
	if cfg == nil || cfg.Class != "agent-config/mcp" || cfg.Kind != "mcp" {
		t.Errorf("config hit = %+v, want agent-config/mcp", cfg)
	}
}

// TestSensitiveAgentConfigFromCatalog: the configuration paths of the agent
// catalog are classified as agent configuration, whatever the operating
// system's spelling of the path.
func TestSensitiveAgentConfigFromCatalog(t *testing.T) {
	s := DefaultSensitive()
	cases := []struct {
		path, class, agent string
	}{
		{"/work/app/.claude/settings.json", "agent-config/hooks", "claude-code"},
		{`C:\work\app\.claude\settings.local.json`, "agent-config/hooks", "claude-code"},
		{"/home/bob/.claude/settings.json", "agent-config/hooks", "claude-code"},
		{"/home/bob/.claude/rules/team/style.md", "agent-config/rules", "claude-code"},
		{"/work/app/CLAUDE.md", "agent-config/rules", "claude-code"},
		{"/work/app/.mcp.json", "agent-config/mcp", "claude-code"},
		{"/etc/claude-code/managed-settings.json", "agent-config/hooks", "claude-code"},
		{`C:\Program Files\ClaudeCode\managed-settings.json`, "agent-config/hooks", "claude-code"},
		{`C:\ProgramData\OpenAI\Codex\hooks.json`, "agent-config/hooks", "codex"},
		{"/work/app/.vscode/tasks.json", "vscode-tasks", "vscode"},
	}
	for _, c := range cases {
		var found *SensitiveHit
		for _, h := range s.Match(c.path, "") {
			if h.Category == SensitiveAgentConfig && h.Class == c.class {
				found = &h
				break
			}
		}
		if found == nil {
			t.Errorf("%s: no %s hit (got %v)", c.path, c.class, s.Match(c.path, ""))
			continue
		}
		has := false
		for _, a := range found.Agents {
			has = has || a == c.agent
		}
		if !has {
			t.Errorf("%s: agents %v, want %s among them", c.path, found.Agents, c.agent)
		}
	}
	for _, p := range []string{"/work/app/README.md", "/work/app/src/settings.json", "/work/app/.claude/commands/x.md"} {
		if h := Hits(s.Match(p, ""), SensitiveAgentConfig); len(h) > 0 {
			t.Errorf("%s: unexpected agent configuration hit %+v", p, h)
		}
	}
}

// TestSensitiveEveryPathHasSourceOrReason: every pattern of the classifier
// names a source (a URL) or a reason, and exactly one of them.
func TestSensitiveEveryPathHasSourceOrReason(t *testing.T) {
	s := baseSensitive()
	n := 0
	for _, c := range s.Classes {
		if c.Title == "" {
			t.Errorf("class %s has no title", c.ID)
		}
		for _, p := range c.Paths {
			n++
			if (p.Source == "") == (p.Reason == "") {
				t.Errorf("%s: %q needs a source or a reason, not both and not neither", c.ID, p.Path)
			}
			if p.Source != "" && !isSource(p.Source) {
				t.Errorf("%s: %q: source %q does not start with a URL", c.ID, p.Path, p.Source)
			}
		}
	}
	if n < 40 {
		t.Errorf("the classifier has only %d paths", n)
	}
}

// TestSensitiveEveryCatalogConfigPathIsClassified: each Config path of
// every agent matches the classifier as agent configuration of that agent
// (a sample file name stands in for a glob).
func TestSensitiveEveryCatalogConfigPathIsClassified(t *testing.T) {
	cat := Default()
	for _, a := range cat.Agents {
		for _, c := range a.Config {
			sample := sampleOf(normalizeConfigPath(c.Path))
			hits := Hits(cat.Sensitive.Match(sample, ""), SensitiveAgentConfig)
			ok := false
			for _, h := range hits {
				for _, ag := range h.Agents {
					ok = ok || ag == a.Kind && h.Kind == c.Kind
				}
			}
			if !ok {
				t.Errorf("%s config %s %q (sample %q) is not classified as agent configuration of the agent: %+v", a.Kind, c.Kind, c.Path, sample, hits)
			}
		}
	}
}

// sampleOf turns a pattern into a path it matches: "~" and a relative path
// get a home or a project directory, "*" becomes a name, "**" one directory.
func sampleOf(p string) string {
	switch {
	case strings.HasPrefix(p, "~/"):
		p = "/home/bob/" + p[2:]
	case strings.HasPrefix(p, "?:"):
		p = "C:" + p[2:]
	case !strings.HasPrefix(p, "/") && !strings.Contains(p, ":/"):
		p = "/work/app/" + p
	}
	p = strings.ReplaceAll(p, "**", "deep/er")
	return strings.ReplaceAll(p, "*", "sample")
}

func TestParseSensitiveRejects(t *testing.T) {
	cases := map[string]string{
		"no source":     `{"v":1,"classes":[{"id":"a","category":"credential","title":"A","paths":[{"path":"~/.a"}]}]}`,
		"both":          `{"v":1,"classes":[{"id":"a","category":"credential","title":"A","paths":[{"path":"~/.a","source":"https://x","reason":"y"}]}]}`,
		"bad category":  `{"v":1,"classes":[{"id":"a","category":"x","title":"A","paths":[{"path":"~/.a","reason":"y"}]}]}`,
		"backslash":     `{"v":1,"classes":[{"id":"a","category":"credential","title":"A","paths":[{"path":"~\\.a","reason":"y"}]}]}`,
		"duplicate":     `{"v":1,"classes":[{"id":"a","category":"credential","title":"A","paths":[{"path":"~/.a","reason":"y"}]},{"id":"a","category":"credential","title":"A","paths":[{"path":"~/.b","reason":"y"}]}]}`,
		"unknown field": `{"v":1,"classes":[],"extra":1}`,
		"bad version":   `{"v":2,"classes":[]}`,
		"bad exclude":   `{"v":1,"classes":[{"id":"a","category":"credential","title":"A","paths":[{"path":"~/.a","reason":"y","exclude":["["]}]}]}`,
	}
	for name, in := range cases {
		if _, err := ParseSensitive([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
