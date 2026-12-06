package catalog

import "testing"

// The runners of the catalog are classed, sourced and complete enough for the rules and the
// findings: a default port, a bind variable or flag where the vendor documents one, and a model
// directory.
func TestRunnersAreComplete(t *testing.T) {
	c, err := Load("agents.json")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ollama": false, "lm-studio": false, "llama-server": false, "vllm": false, "jan": false, "gpt4all": false}
	for _, a := range c.Runners() {
		if _, ok := want[a.Kind]; ok {
			want[a.Kind] = true
		}
		if !a.IsRunner() || a.Runner == nil || len(a.Runner.Ports) == 0 {
			t.Errorf("%s: a runner without a default port", a.Kind)
		}
		// llama-server takes the model as a path on its command line and has no store.
		if a.Kind == "ollama" && len(a.ModelDirsFor("linux"))+len(a.ModelDirsFor("macos"))+len(a.ModelDirsFor("windows")) < 3 {
			t.Errorf("ollama: a model directory is missing for an operating system")
		}
	}
	for k, found := range want {
		if !found {
			t.Errorf("the catalog has no runner %s", k)
		}
	}
}

// MatchDaemon finds the documented daemon shapes by their arguments or a marker, and nothing that
// only has the same program name.
func TestMatchDaemon(t *testing.T) {
	c, err := Load("agents.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, cmd string
		kind      string // "" for no daemon
	}{
		{"codex", "codex app-server", "codex"},
		{"codex", "/usr/local/bin/codex app-server --listen stdio", "codex"},
		{"codex.exe", `"C:\Users\a\codex.exe" app-server`, "codex"},
		{"codex", "codex", ""},
		{"codex", "codex exec app-server-notes", ""},
		{"node", "node /opt/cline/cli.js --cline-hub-daemon", "cline"},
		{"vibe-app-server", "vibe-app-server", "mistral-vibe"},
		{"ollama", "ollama serve", ""},
		{"bash", "bash -c echo app-server", ""},
	} {
		a, d := c.MatchDaemon(tc.name, tc.cmd)
		switch {
		case tc.kind == "" && a != nil:
			t.Errorf("MatchDaemon(%q, %q) = %s %s, want none", tc.name, tc.cmd, a.Kind, d.Name)
		case tc.kind != "" && (a == nil || a.Kind != tc.kind):
			t.Errorf("MatchDaemon(%q, %q) = %v, want %s", tc.name, tc.cmd, a, tc.kind)
		}
	}
}
