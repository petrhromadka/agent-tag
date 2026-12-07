package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
)

// actionRecords appends n records to the action log of the sandbox, as the
// hook of an agent does, and returns the log's path.
func (sb *sandbox) actionRecords(n int) string {
	sb.t.Helper()
	path := filepath.Join(sb.root, "actions.jsonl")
	sb.t.Setenv(audit.EnvPath, path)
	for i := range n {
		r := audit.Record{
			Time: time.Now().UTC().Format(time.RFC3339Nano), Phase: "pre", Kind: "claude-code", Host: "host-a.corp",
			TagID: "agt2_0123456789abcdef0123456789abcdef_0011223344556677", LaunchID: strings.Repeat("ab", 16),
			SessionID: "sess-1", CallID: fmt.Sprintf("toolu_%d", i), Tool: "Bash", Class: "shell", Summary: "git", Decision: "allow",
		}
		if err := audit.Append(path, r); err != nil {
			sb.t.Fatal(err)
		}
	}
	return path
}

// chainSection is the "Log chains" section of the doctor output.
func chainSection(sb *sandbox, out string) string {
	_, rest, ok := strings.Cut(out, "Log chains\n")
	if !ok {
		sb.t.Fatalf("no Log chains section in:\n%s", out)
	}
	section, _, _ := strings.Cut(rest, "\n\n")
	return sb.normalize("Log chains\n" + section + "\n")
}

// TestGoldenDoctorLogChains: doctor runs the audit verify logic on the
// action log: an intact attested log passes, records after the last
// checkpoint warn, and a log with one byte edited fails with the first
// broken link.
func TestGoldenDoctorLogChains(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	// A day ahead of the files the test creates, so ages print the same on
	// every run.
	sb.now = func() time.Time { return time.Now().Add(26 * time.Hour) }
	sb.mustRun("keygen")
	path := sb.actionRecords(4)
	sb.mustRun("audit", "seal", path)

	r := sb.run("doctor")
	if r.code != 0 {
		t.Errorf("doctor on an intact log exits %d\n%s", r.code, r.stdout)
	}
	golden(t, "doctor-chain-ok", chainSection(sb, r.stdout))

	// Two records after the last checkpoint.
	sb.actionRecords(2)
	r = sb.run("doctor")
	if r.code != 0 || !strings.Contains(r.stdout, "are not attested") {
		t.Errorf("doctor with an unattested tail: exit %d\n%s", r.code, r.stdout)
	}
	golden(t, "doctor-chain-tail", chainSection(sb, r.stdout))
	if s := sb.run("doctor", "--strict"); s.code != 1 {
		t.Errorf("doctor --strict with an unattested tail exits %d, want 1", s.code)
	}

	// One byte of the second tool call record changed: the record after it
	// no longer names its hash.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	edited := 0
	for i, l := range lines {
		if strings.Contains(l, `"Bash"`) {
			if edited++; edited == 2 {
				lines[i] = strings.Replace(l, `"Bash"`, `"Bush"`, 1)
				break
			}
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	r = sb.run("doctor")
	if r.code != 1 || !strings.Contains(r.stdout, "chain broken at seq 3") {
		t.Errorf("doctor on an edited log: exit %d\n%s", r.code, r.stdout)
	}
	golden(t, "doctor-chain-broken", chainSection(sb, r.stdout))
	var rep doctorReport
	if err := json.Unmarshal([]byte(sb.run("doctor", "--json").stdout), &rep); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "action log chain" {
			found = true
			if c.Status != checkFail || c.Fix == "" {
				t.Errorf("action log chain check: %+v", c)
			}
		}
	}
	if !found {
		t.Error("no action log chain check in --json")
	}
}

// TestDoctorChecksGatewayLog: a gateway log named with --gateway-log is
// checked like the others; a name that does not exist fails.
func TestDoctorChecksGatewayLog(t *testing.T) {
	sb := newSandbox(t)
	sb.mustRun("keygen")
	path := filepath.Join(sb.root, "gateway.jsonl")
	for i := range 3 {
		err := chain.Append(path, chain.Options{Name: "gateway", Host: "h"}, func(l chain.Link) ([]byte, error) {
			return json.Marshal(map[string]any{"event": "request", "n": i, "seq": l.Seq, "prev": l.Prev})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	r := sb.run("doctor", "--gateway-log", path)
	if r.code != 0 || !strings.Contains(r.stdout, "gateway log chain gateway.jsonl") || !strings.Contains(r.stdout, "are not attested") {
		t.Errorf("doctor --gateway-log: exit %d\n%s", r.code, r.stdout)
	}
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), `"n":0`, `"n":9`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	r = sb.run("doctor", "--gateway-log", path)
	if r.code != 1 || !strings.Contains(r.stdout, "chain broken at seq 1") {
		t.Errorf("doctor --gateway-log on an edited log: exit %d\n%s", r.code, r.stdout)
	}
	r = sb.run("doctor", "--gateway-log", filepath.Join(sb.root, "nope.jsonl"))
	if r.code != 1 || !strings.Contains(r.stdout, "no such log") {
		t.Errorf("doctor --gateway-log on a missing log: exit %d\n%s", r.code, r.stdout)
	}
}
