package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// initEnv isolates init from the machine it runs on: its own state directory,
// a home directory with a Claude Code configuration, and no agent on PATH.
func initEnv(t *testing.T) (state, home string) {
	t.Helper()
	state = filepath.Join(t.TempDir(), "state")
	home = t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_TAG_HOME", state)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PATH", t.TempDir())
	return state, home
}

func runInit(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	app, out, errb := newApp()
	app.Stdin = strings.NewReader(stdin)
	code = app.Run(append([]string{"init"}, args...))
	return out.String(), errb.String(), code
}

func initJSON(t *testing.T, args ...string) initResult {
	t.Helper()
	out, errs, code := runInit(t, "", append([]string{"--yes", "--json"}, args...)...)
	if code != exitOK {
		t.Fatalf("init %v exited %d: %s", args, code, errs)
	}
	var res initResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("init --json printed no JSON: %v\n%s", err, out)
	}
	return res
}

func TestInitCreatesKeyTrustAndTag(t *testing.T) {
	state, _ := initEnv(t)
	out, errs, code := runInit(t, "", "--yes", "--owner", "Platform team", "--agent", "release-bot", "--kind", "claude-code")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"[1/5] Owner", "[2/5] Owner key", "[3/5] Trust", "[4/5] First tag", "[5/5] Agent hooks",
		"created", "issued", "verified", "Done. Next:", "agent-tag run --tag agt2_", "agent-tag list", "agent-tag scan"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	keys, _ := filepath.Glob(filepath.Join(state, "keys", "*.key"))
	if len(keys) != 1 {
		t.Fatalf("keys: %v", keys)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{keys[0]: 0o600, filepath.Join(state, "keys"): 0o700, state: 0o700} {
			if st, err := os.Stat(path); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: mode %v (%v), want %v", path, st.Mode().Perm(), err, want)
			}
		}
	}
	// the tag it issued verifies, with the key it created trusted
	res := initJSON(t)
	app, vout, verr := newApp()
	if code := app.Run([]string{"verify", res.TagID}); code != exitOK {
		t.Fatalf("verify %s: %d %s%s", res.TagID, code, vout, verr)
	}
}

func TestInitIsIdempotent(t *testing.T) {
	initEnv(t)
	first := initJSON(t, "--owner", "Platform team", "--attach", "claude-code")
	if !first.KeyCreated || !first.TagCreated || !first.Changed {
		t.Fatalf("first run: %+v", first)
	}
	second := initJSON(t, "--owner", "Platform team", "--attach", "claude-code")
	if second.KeyCreated || second.TagCreated || second.Changed {
		t.Errorf("second run changed something: %+v", second)
	}
	if second.TagID != first.TagID || second.KeyID != first.KeyID {
		t.Errorf("second run: tag %s key %s, first run: tag %s key %s", second.TagID, second.KeyID, first.TagID, first.KeyID)
	}
	out, _, _ := runInit(t, "", "--yes", "--owner", "Platform team", "--attach", "claude-code")
	if !strings.Contains(out, "Already set up, nothing changed.") || !strings.Contains(out, "reusing") || !strings.Contains(out, "unchanged") {
		t.Errorf("third run does not say it changed nothing:\n%s", out)
	}
	// another owner or agent name is another tag, with the same key
	other := initJSON(t, "--owner", "Platform team", "--agent", "second-bot")
	if other.TagID == first.TagID || other.KeyID != first.KeyID || other.KeyCreated || !other.TagCreated {
		t.Errorf("a new agent name: %+v", other)
	}
}

func TestInitWritesHooksButNotTheAgentSettings(t *testing.T) {
	state, home := initEnv(t)
	res := initJSON(t, "--owner", "Platform team", "--attach", "auto")
	if len(res.Detected) != 1 || res.Detected[0].Name != "claude-code" {
		t.Fatalf("detected: %+v", res.Detected)
	}
	if len(res.Hooks) != 1 || res.Hooks[0].Agent != "claude-code" {
		t.Fatalf("hooks: %+v", res.Hooks)
	}
	settings := filepath.Join(state, "integrations", "claude-code", "settings.json")
	data, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), res.TagID) {
		t.Errorf("settings.json does not name the tag %s:\n%s", res.TagID, data)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); err == nil {
		t.Errorf("init wrote the agent's own settings file")
	}
	// nothing is written without --attach
	state2, _ := initEnv(t)
	initJSON(t, "--owner", "Platform team")
	if _, err := os.Stat(filepath.Join(state2, "integrations")); err == nil {
		t.Errorf("hooks written without --attach")
	}
}

func TestInitAsksWhenInteractive(t *testing.T) {
	state, _ := initEnv(t)
	// owner, agent name, then yes to the hook of the one agent found
	out, errs, code := runInit(t, "Acme\nbuild-bot\ny\n", "--interactive")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"owner [", "agent name [claude-code]:", "found claude-code (~/.claude): write its hook configuration? (Y/n):", "wrote "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(state, "integrations", "claude-code", "settings.json")); err != nil {
		t.Errorf("hook not written: %v", err)
	}
	tags, _ := filepath.Glob(filepath.Join(state, "tags", "*.tag"))
	if len(tags) != 1 {
		t.Fatalf("tags: %v", tags)
	}
	app, vout, _ := newApp()
	if app.Run([]string{"list", "--tags"}); !strings.Contains(vout.String(), "Acme") || !strings.Contains(vout.String(), "build-bot") {
		t.Errorf("the tag does not carry the answers:\n%s", vout)
	}
	// the end of the input takes the defaults
	initEnv(t)
	if _, errs, code := runInit(t, "", "--interactive"); code != exitOK {
		t.Errorf("empty answers: exit %d: %s", code, errs)
	}
}

func TestInitNeedsAnAnswerOrYes(t *testing.T) {
	initEnv(t)
	_, errs, code := runInit(t, "")
	if code != exitUsage || !strings.Contains(errs, "pass --yes") {
		t.Errorf("without a terminal and --yes: exit %d, %q", code, errs)
	}
	for _, args := range [][]string{{"--yes", "--ttl", "soon"}, {"--yes", "--attach", "emacs"}, {"--yes", "extra"}, {"--yes", "--trust", filepath.Join(t.TempDir(), "missing.pub")}} {
		if _, _, code := runInit(t, "", args...); code == exitOK {
			t.Errorf("init %v succeeded", args)
		}
	}
}

func TestInitTrustsOtherOwnersKeys(t *testing.T) {
	initEnv(t)
	// another owner's key, made in another state directory
	other := filepath.Join(t.TempDir(), "other")
	app, out, _ := newApp()
	app.Run([]string{"keygen", "--home", other})
	if !strings.Contains(out.String(), "key id:") {
		t.Fatalf("keygen: %s", out)
	}
	pubs, _ := filepath.Glob(filepath.Join(other, "keys", "*.pub"))
	if len(pubs) != 1 {
		t.Fatalf("public keys: %v", pubs)
	}
	res := initJSON(t, "--owner", "Platform team", "--trust", pubs[0])
	if len(res.Trusted) != 2 {
		t.Errorf("trusted keys: %v", res.Trusted)
	}
	again := initJSON(t, "--owner", "Platform team", "--trust", pubs[0])
	if again.Changed {
		t.Errorf("trusting the same key again changed something: %+v", again)
	}
}

func TestInitBindsTheTagToThisHostAndAccountUnlessAsked(t *testing.T) {
	initEnv(t)
	bound := initJSON(t, "--owner", "Platform team")
	bapp, bout, _ := newApp()
	if code := bapp.Run([]string{"verify", "--json", bound.TagID}); code != exitOK {
		t.Fatalf("verify: %d", code)
	}
	if !strings.Contains(bout.String(), `"hosts"`) || !strings.Contains(bout.String(), `"users"`) {
		t.Errorf("the first tag is not bound to this host and account:\n%s", bout)
	}
	res := initJSON(t, "--owner", "Platform team", "--agent", "open-bot", "--any-host", "--any-user")
	if !res.TagCreated {
		t.Fatalf("%+v", res)
	}
	vapp, vout, _ := newApp()
	if code := vapp.Run([]string{"verify", "--json", res.TagID}); code != exitOK {
		t.Fatalf("verify: %d", code)
	}
	if strings.Contains(vout.String(), `"hosts"`) || strings.Contains(vout.String(), `"users"`) {
		t.Errorf("--any-host --any-user left bindings:\n%s", vout)
	}
}
