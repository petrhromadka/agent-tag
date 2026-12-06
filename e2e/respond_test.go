package e2e

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// TestRespond is the acceptance test of the Wazuh active response (roadmap v31), without a Wazuh manager:
// an untagged stub agent runs, 'scan --jsonl -' records its verdict, and 'respond --wazuh' reads the message
// Wazuh's execd would write for that alert. It flags the agent and leaves it running, refuses an alert whose
// executable hash is not the process's, and with --action kill stops it. scripts/validate-wazuh.sh runs the same
// through a real manager's execd.
func TestRespond(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	claude := fakeAgent(t, "claude")
	fake := buildStub(t, "fake", "agent-tag")
	s := newStubs(t)
	pid := s.start("untagged", detached(fake, claude))

	var event map[string]any
	for _, line := range strings.Split(strings.TrimSpace(e.mustDo("scan", "--jsonl", "-")), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("scan --jsonl -: %q: %v", line, err)
		}
		if int(r["agent_pid"].(float64)) == pid {
			event = r
		}
	}
	if event == nil || event["verdict"] != "untagged" {
		t.Fatalf("scan --jsonl - has no untagged record of pid %d: %v", pid, event)
	}

	// The message of Wazuh's execd: the alert's decoded fields are text.
	message := func(action string, tamper bool) string {
		data := map[string]string{}
		for k, v := range event {
			switch v := v.(type) {
			case string:
				data[k] = v
			case float64:
				data[k] = jsonNumber(v)
			}
		}
		if tamper {
			data["exe_sha256"] = strings.Repeat("0", 64)
		}
		b, err := json.Marshal(map[string]any{
			"version": 1, "origin": map[string]string{"name": "node01", "module": "wazuh-execd"}, "command": "add",
			"parameters": map[string]any{"extra_args": []string{"--action", action}, "alert": map[string]any{"rule": map[string]any{"id": "100813", "level": 7}, "data": data}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + "\n"
	}
	respond := func(msg string) (string, int) {
		c := e.cmd("respond", "--wazuh", "--log", "-", "--grace", "2s")
		c.Stdin = strings.NewReader(msg)
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		err := c.Run()
		code := 0
		if err != nil {
			code = 1
		}
		return out.String(), code
	}

	if out, code := respond(message("flag", false)); code != 0 || !strings.Contains(out, `"ar_result":"flagged"`) {
		t.Errorf("flag: exit %d, output %s", code, out)
	}
	if out, _ := respond(message("kill", true)); !strings.Contains(out, `"ar_result":"skipped"`) || !strings.Contains(out, "SHA-256") {
		t.Errorf("a message whose executable hash is not the process's was not refused: %s", out)
	}
	if !proc.Alive(pid) {
		t.Fatal("the agent was ended by a flag or a refused message")
	}
	if out, code := respond(message("kill", false)); code != 0 || !strings.Contains(out, `"ar_result":"killed"`) {
		t.Errorf("kill: exit %d, output %s", code, out)
	}
	waitFor(t, "the agent to be gone", func() bool { return !proc.Alive(pid) })
	// Once it is gone the same message names no process.
	if out, _ := respond(message("kill", false)); !strings.Contains(out, `"ar_result":"skipped"`) {
		t.Errorf("a message about a process that is gone: %s", out)
	}
}

func jsonNumber(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
