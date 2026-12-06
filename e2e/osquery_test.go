package e2e

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// osqueryRows runs one query with osqueryi and returns its rows, whose
// values osqueryi writes as strings.
func osqueryRows(t *testing.T, osqueryi, query string) []map[string]string {
	t.Helper()
	c := exec.Command(osqueryi, "--json", query)
	// osqueryi keeps its shell history under $HOME/.osquery.
	c.Env = append(os.Environ(), "HOME="+t.TempDir())
	out, err := c.Output()
	if err != nil {
		var stderr []byte
		ee := &exec.ExitError{}
		if errors.As(err, &ee) {
			stderr = ee.Stderr
		}
		t.Fatalf("osqueryi: %v\n%s", err, stderr)
	}
	var rows []map[string]string
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatalf("osqueryi --json: %v\n%s", err, out)
	}
	return rows
}

// onPlatform reports whether an osquery pack platform value covers this
// operating system.
func onPlatform(platform string) bool {
	switch platform {
	case "", "all":
		return true
	case "posix":
		return runtime.GOOS != "windows"
	}
	return platform == runtime.GOOS
}

// TestOsqueryPack runs every query of rules/osquery/agent-tag.conf that
// applies to this platform with osqueryi, while a genuine launch runs
// (roadmap v7): the agents query returns the launched stub with its claimed
// tag and hash, the launchers query the launcher with the tag and the
// launcher's hash, and on Linux the environment query the stub's
// AGENT_TAG_ID. It needs osqueryi on PATH or in $OSQUERYI; CI installs it on
// Linux and macOS and sets AGENT_TAG_REQUIRE_OSQUERY, so there it cannot be
// skipped.
func TestOsqueryPack(t *testing.T) {
	osqueryi := os.Getenv("OSQUERYI")
	if osqueryi == "" {
		osqueryi, _ = exec.LookPath("osqueryi")
	}
	if osqueryi == "" {
		if os.Getenv("AGENT_TAG_REQUIRE_OSQUERY") != "" {
			t.Fatal("osqueryi is not installed, and AGENT_TAG_REQUIRE_OSQUERY is set")
		}
		t.Skip("osqueryi is not installed")
	}
	var pack struct {
		Queries map[string]struct {
			Query    string `json:"query"`
			Platform string `json:"platform"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "rules", "osquery", "agent-tag.conf")), &pack); err != nil {
		t.Fatalf("rules/osquery/agent-tag.conf: %v", err)
	}

	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h")
	claude := fakeAgent(t, "claude")
	s := newStubs(t)
	agent := s.start("genuine", e.cmd("run", "--tag", id, "--", claude))
	// A permission bypass flag: the stub that nothing launched is a row of agent_tag_unsafe_mode, the
	// one that a launcher started for a tag with that mode is not.
	const bypassFlag = "--dangerously-skip-permissions"
	bypassClaude := fakeAgent(t, "claude")
	bypassID, _ := e.issue("--kind", "claude-code", "--ttl", "1h", "--mode", "bypass")
	allowedBypass := s.start("allowed-bypass", e.cmd("run", "--tag", bypassID, "--", bypassClaude, bypassFlag))
	untaggedBypass := s.start("untagged-bypass", detached(buildStub(t, "fake", "agent-tag"), fakeAgent(t, "claude"), bypassFlag))
	launcher := 0
	for _, r := range e.launchLog() {
		if r.Event == "start" && r.ChildPID == agent {
			launcher = r.LauncherPID
		}
	}
	if launcher == 0 {
		t.Fatalf("no start record for the agent %d", agent)
	}

	found := map[string]bool{}
	for name, q := range pack.Queries {
		if !onPlatform(q.Platform) {
			continue
		}
		rows := osqueryRows(t, osqueryi, q.Query)
		t.Logf("%s: %d rows", name, len(rows))
		for _, r := range rows {
			switch {
			case name == "agent_tag_agents" && r["pid"] == itoa(agent):
				found[name] = true
				if r["claimed_tag"] != id || r["sha256"] != sha256File(t, claude) || r["parent_pid"] != itoa(launcher) {
					t.Errorf("%s: the genuine stub's row is %v, want claimed_tag %s, its sha256 and its launcher as parent", name, r, id)
				}
			case name == "agent_tag_launchers" && r["pid"] == itoa(launcher):
				found[name] = true
				if r["tag_id"] != id || r["sha256"] != sha256File(t, bin) {
					t.Errorf("%s: the launcher's row is %v, want tag_id %s and the agent-tag sha256", name, r, id)
				}
			case name == "agent_tag_unsafe_mode" && r["pid"] == itoa(untaggedBypass):
				found[name] = true
			case name == "agent_tag_unsafe_mode" && r["pid"] == itoa(allowedBypass):
				t.Errorf("%s returns the launch that its tag allows: %v", name, r)
			case name == "agent_tag_environment" && r["pid"] == itoa(agent):
				found[name] = true
				if r["tag_id"] != id {
					t.Errorf("%s: the genuine stub's row is %v, want tag_id %s", name, r, id)
				}
			}
		}
	}
	want := []string{"agent_tag_agents", "agent_tag_launchers", "agent_tag_unsafe_mode"}
	switch runtime.GOOS {
	case "linux":
		want = append(want, "agent_tag_environment")
	case "darwin":
		// Whether osquery reads another process's environment on macOS
		// without root is not documented; the log says what it did.
		t.Logf("agent_tag_environment returned the genuine stub: %v", found["agent_tag_environment"])
	}
	for _, name := range want {
		if !found[name] {
			t.Errorf("%s does not return the genuine launch", name)
		}
	}
}
