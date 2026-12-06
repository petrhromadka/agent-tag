package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/siemfmt/ocsfschema"
)

// ocsfSchemaDir is the vendored OCSF 1.10 schema.
const ocsfSchemaDir = "../internal/siemfmt/testdata/ocsf-1.10"

// nonEmptyLines splits output into its lines.
func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// TestSIEMFormats drives the real binary the way a SOC engineer does: an agent
// runs under a tag and its hooks write the action log, 'audit export' turns the
// launch and action logs into OCSF, CEF and LEEF events, 'reconcile' and
// 'report' write the verdicts in the same formats, and an evidence bundle
// carries the events with a manifest that still verifies.
func TestSIEMFormats(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	owner.extra = []string{helperEnv + "=default"}
	owner.keygen()
	owner.mustDo("device", "init")
	id, _ := owner.issue("--kind", "custom", "--ttl", "1h")
	owner.mustDo("run", "--tag", id, "--", selfExe(t))
	// the agent's hooks run in its environment, which names the tag and the launch
	launchID := owner.launchLog()[0].LaunchID
	owner.extra = append(owner.extra, "AGENT_TAG_ID="+id, "AGENT_TAG_LAUNCH_ID="+launchID)
	owner.hook("PreToolUse", toolPre)
	owner.hook("PostToolUse", toolPost)
	schema, err := ocsfschema.Load(ocsfSchemaDir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("audit export writes the action log as OCSF, CEF and LEEF", func(t *testing.T) {
		ocsf := nonEmptyLines(owner.mustDo("audit", "export", "--format", "ocsf"))
		if len(ocsf) < 2 {
			t.Fatalf("want at least the pre and the post record, got %d events", len(ocsf))
		}
		classes := map[float64]int{}
		for i, l := range ocsf {
			for _, p := range schema.Validate([]byte(l)) {
				t.Errorf("event %d: %s", i+1, p)
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				t.Fatal(err)
			}
			classes[m["class_uid"].(float64)]++
			if m["class_uid"] == float64(1007) {
				if tag := m["ai_agent"].(map[string]any)["uid"]; tag != id {
					t.Errorf("event %d: ai_agent.uid %v, want the tag %s", i+1, tag, id)
				}
			}
		}
		if classes[1007] != 2 {
			t.Errorf("the two shell calls are Process Activity events: classes %v", classes)
		}
		cef := nonEmptyLines(owner.mustDo("audit", "export", "--format", "cef"))
		leef := nonEmptyLines(owner.mustDo("audit", "export", "--format", "leef"))
		if len(cef) != len(ocsf) || len(leef) != len(ocsf) {
			t.Errorf("the formats disagree on the number of events: ocsf %d, cef %d, leef %d", len(ocsf), len(cef), len(leef))
		}
		for _, l := range cef {
			if !strings.HasPrefix(l, "CEF:0|agent-tag|agent-tag|") || !strings.Contains(l, " cs1="+id+" ") {
				t.Errorf("CEF line: %s", l)
			}
		}
		for _, l := range leef {
			if !strings.HasPrefix(l, "LEEF:2.0|agent-tag|agent-tag|") || !strings.Contains(l, "|x09|") || !strings.Contains(l, "\tcs1="+id+"\t") {
				t.Errorf("LEEF line: %q", l)
			}
		}
	})

	t.Run("a window and a file", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "events.ndjson")
		msg := owner.mustDo("audit", "export", "--format", "ocsf", "--since", "2999-01-01T00:00:00Z", "--out", out)
		if !strings.Contains(msg, "wrote 0 ocsf events") {
			t.Errorf("message %q", msg)
		}
		if data, err := os.ReadFile(out); err != nil || len(data) != 0 {
			t.Errorf("a window with no records writes an empty file: %q %v", data, err)
		}
		if _, errs, code := owner.do("audit", "export", "--format", "syslog"); code == 0 || !strings.Contains(errs, "ocsf, cef or leef") {
			t.Errorf("an unknown format: exit %d, %q", code, errs)
		}
	})

	t.Run("evidence export carries the events in a bundle that verifies", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bundle")
		owner.mustDo("evidence", "export", "--out", dir, "--format", "ocsf")
		data, err := os.ReadFile(filepath.Join(dir, "events", "events.ocsf.ndjson"))
		if err != nil {
			t.Fatal(err)
		}
		lines := nonEmptyLines(string(data))
		if len(lines) < 2 {
			t.Fatalf("events in the bundle: %d", len(lines))
		}
		for i, l := range lines {
			for _, p := range schema.Validate([]byte(l)) {
				t.Errorf("bundle event %d: %s", i+1, p)
			}
		}
		owner.mustDo("evidence", "verify", dir)
		// one changed byte in the events file fails the bundle
		if err := os.WriteFile(filepath.Join(dir, "events", "events.ocsf.ndjson"), append(data, ' '), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, code := owner.do("evidence", "verify", dir); code == 0 {
			t.Error("a changed events file verified")
		}
	})

	t.Run("reconcile and report write the verdicts as events", func(t *testing.T) {
		events := filepath.Join(t.TempDir(), "events.ndjson")
		start := "2026-12-06T10:00:00Z"
		rows := []edrEvent{
			{Source: "e2e", Device: "host-1", PID: 100, Start: start, Image: "/usr/bin/bash", CommandLine: "bash"},
			{Source: "e2e", Device: "host-1", PID: 101, Start: start, PPID: 100, ParentStart: start, Image: "/usr/local/bin/claude", CommandLine: "claude --dangerously-skip-permissions", Account: map[string]string{"name": "dev"}},
		}
		var b strings.Builder
		for _, r := range rows {
			line, _ := json.Marshal(r)
			b.Write(line)
			b.WriteByte('\n')
		}
		if err := os.WriteFile(events, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		js := owner.mustDo("reconcile", "--input", "events:"+events, "--format", "json")
		var rep struct {
			Processes []struct {
				Role     string `json:"role"`
				Findings []struct {
					Finding string `json:"finding"`
				} `json:"findings"`
			} `json:"processes"`
		}
		if err := json.Unmarshal([]byte(js), &rep); err != nil {
			t.Fatal(err)
		}
		want := 0
		for _, p := range rep.Processes {
			if p.Role == "agent" {
				want += 1 + len(p.Findings)
			}
		}
		if want < 2 {
			t.Fatalf("the fixture should give an untagged agent with an unsafe-mode finding: %s", js)
		}
		ocsf := nonEmptyLines(owner.mustDo("reconcile", "--input", "events:"+events, "--format", "ocsf"))
		if len(ocsf) != want {
			t.Errorf("reconcile --format ocsf: %d lines, the JSON report has %d agents and findings", len(ocsf), want)
		}
		var sawFinding bool
		for i, l := range ocsf {
			for _, p := range schema.Validate([]byte(l)) {
				t.Errorf("event %d: %s", i+1, p)
			}
			sawFinding = sawFinding || strings.Contains(l, `"unsafe-mode"`)
		}
		if !sawFinding {
			t.Error("no unsafe-mode finding among the events")
		}
		repFile := filepath.Join(t.TempDir(), "reconcile.json")
		if err := os.WriteFile(repFile, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		fromReport := nonEmptyLines(owner.mustDo("report", repFile, "--ocsf", "-"))
		if len(fromReport) < want {
			t.Errorf("report --ocsf: %d lines, want at least %d", len(fromReport), want)
		}
		for i, l := range fromReport {
			for _, p := range schema.Validate([]byte(l)) {
				t.Errorf("report event %d: %s", i+1, p)
			}
		}
		out := owner.mustDo("scan", "--format", "cef")
		for _, l := range nonEmptyLines(out) {
			if !strings.HasPrefix(l, "CEF:0|") {
				t.Errorf("scan --format cef: %s", l)
			}
		}
	})
}
