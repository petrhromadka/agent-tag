package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of this package run on machines that may have a Wazuh agent (a developer's, a Wazuh manager's
// container): none of them looks at it unless it says so.
func init() {
	wazuhAgentDir = func() string { return "" }
}

// withWazuhAgent installs a fake Wazuh agent directory whose shared agent.conf collects the given locations.
func withWazuhAgent(t *testing.T, locations ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc", "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "<ossec_config><client><server><address>10.0.0.1</address></server></client></ossec_config>\n"
	if err := os.WriteFile(filepath.Join(dir, "etc", "ossec.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	var agentConf strings.Builder
	agentConf.WriteString("<!-- <location>/never/read</location> -->\n<agent_config os=\"Linux\">\n")
	for _, l := range locations {
		agentConf.WriteString("<localfile><log_format>json</log_format><location>" + l + "</location></localfile>\n")
	}
	agentConf.WriteString("</agent_config>\n")
	if err := os.WriteFile(filepath.Join(dir, "etc", "shared", "agent.conf"), []byte(agentConf.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	old := wazuhAgentDir
	wazuhAgentDir = func() string { return dir }
	t.Cleanup(func() { wazuhAgentDir = old })
	return dir
}

// A launch log is collected when a location of the agent's own or its shared configuration names it, exactly or as
// a glob; a commented out location does not count.
func TestWazuhCoverage(t *testing.T) {
	dir := withWazuhAgent(t, "/home/*/.local/state/agent-tag/launches.jsonl", "/var/log/agent-tag/*.jsonl")
	for _, c := range []struct {
		path string
		want bool
	}{
		{"/home/alice/.local/state/agent-tag/launches.jsonl", true},
		{"/var/log/agent-tag/gateway.jsonl", true},
		{"/root/.local/state/agent-tag/launches.jsonl", false},
		{"/home/alice/.local/state/agent-tag/other/launches.jsonl", false},
		{"/never/read", false},
	} {
		if _, _, got := wazuhCoverage(dir, c.path); got != c.want {
			t.Errorf("wazuhCoverage(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// doctor says whether the Wazuh agent collects this account's launch log, with a fix when it does not; init
// prints the same as a note.
func TestDoctorAndInitSeeWazuhAgent(t *testing.T) {
	sb := newSandbox(t)
	logPath := os.Getenv("AGENT_TAG_LAUNCH_LOG")

	withWazuhAgent(t, "/somewhere/else.jsonl")
	r := sb.run("doctor")
	if !strings.Contains(r.stdout, "Wazuh agent") || !strings.Contains(r.stdout, "no localfile") {
		t.Errorf("doctor does not warn that the Wazuh agent misses the launch log:\n%s", r.stdout)
	}
	if note := wazuhNote(); !strings.Contains(note, logPath) || !strings.Contains(note, "deploy/wazuh/agent.conf") {
		t.Errorf("init note = %q", note)
	}

	withWazuhAgent(t, logPath)
	r = sb.run("doctor")
	if !strings.Contains(r.stdout, "collects the launch log") {
		t.Errorf("doctor does not say the Wazuh agent collects the launch log:\n%s", r.stdout)
	}
	if note := wazuhNote(); note != "" {
		t.Errorf("init prints a note for a covered launch log: %q", note)
	}
}
