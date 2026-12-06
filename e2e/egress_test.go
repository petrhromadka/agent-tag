package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// egressDoc is the part of a reconcile report the egress test reads.
type egressDoc struct {
	Egress struct {
		Counts struct {
			Events       int `json:"events"`
			Matched      int `json:"matched"`
			Shared       int `json:"shared"`
			Unattributed int `json:"unattributed"`
			OutsideScope int `json:"outside_scope"`
			Relay        int `json:"relay"`
		} `json:"counts"`
		Findings []struct {
			Finding   string `json:"finding"`
			Via       string `json:"via"`
			Device    string `json:"device"`
			PID       int    `json:"pid"`
			Host      string `json:"host"`
			Verdict   string `json:"verdict"`
			TagID     string `json:"tag_id"`
			Violation string `json:"violation"`
		} `json:"findings"`
	} `json:"egress"`
}

// An owner signs a tag whose tool scope allows one model API host. An analyst
// reconciles the process telemetry of two verified launches and an untagged
// script with the network telemetry of the same processes, through the real
// binary: the agent that stays at the allowed host makes no finding, the one
// that reaches another host is outside its scope, the script is unattributed,
// and a shared host makes none.
func TestAIEgressAttribution(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	scope := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(scope, []byte(`{"hosts":{"allow":["api.anthropic.com"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	id, _ := owner.issue("--kind", "claude-code", "--ttl", "1h", "--scope", scope)
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()

	const dev = "ws-1.example.com"
	at := time.Now().UTC().Add(time.Minute).Truncate(time.Millisecond)
	ts := func(d time.Duration) string { return at.Add(d).Format(time.RFC3339Nano) }
	acct := map[string]string{"id": "1001", "name": "builder"}
	binHash := sha256File(t, bin)
	proc := func(pid, ppid int, start, parentStart time.Duration, image, sha, cmd string) edrEvent {
		e := edrEvent{Source: "edr", Device: dev, PID: pid, Start: ts(start), PPID: ppid, Image: image, SHA256: sha, CommandLine: cmd, Account: acct}
		if ppid > 1 {
			e.ParentStart = ts(parentStart)
		}
		return e
	}
	events := []edrEvent{
		proc(100, 1, 0, 0, bin, binHash, bin+" run --tag "+id+" -- claude"),
		proc(101, 100, time.Second, 0, "/opt/claude/bin/claude", strings.Repeat("c1", 32), "claude"),
		proc(110, 1, 2*time.Second, 0, bin, binHash, bin+" run --tag "+id+" -- claude"),
		proc(111, 110, 3*time.Second, 2*time.Second, "/opt/claude/bin/claude", strings.Repeat("c1", 32), "claude"),
		proc(120, 1, 4*time.Second, 0, "/usr/bin/python3", strings.Repeat("7a", 32), "python3 /home/builder/agent.py"),
		proc(130, 1, 5*time.Second, 0, "/usr/bin/python3", strings.Repeat("7a", 32), "python3 /home/builder/digest.py"),
	}
	var procLines []byte
	for _, e := range events {
		line, _ := json.Marshal(e)
		procLines = append(append(procLines, line...), '\n')
	}
	procFile := filepath.Join(t.TempDir(), "processes.ndjson")
	if err := os.WriteFile(procFile, procLines, 0o644); err != nil {
		t.Fatal(err)
	}
	type netEvent struct {
		Source string `json:"source"`
		Time   string `json:"time"`
		Kind   string `json:"kind"`
		Device string `json:"device"`
		PID    int    `json:"pid"`
		Start  string `json:"start"`
		Host   string `json:"host"`
	}
	var netLines []byte
	for _, c := range []struct {
		pid   int
		start time.Duration
		host  string
	}{{101, time.Second, "api.anthropic.com"}, {111, 3 * time.Second, "api.anthropic.com"}, {111, 3 * time.Second, "api.openai.com"},
		{120, 4 * time.Second, "api.openai.com"}, {130, 5 * time.Second, "openrouter.ai"}, {120, 4 * time.Second, "github.com"}} {
		line, _ := json.Marshal(netEvent{Source: "e2e", Time: ts(time.Minute), Kind: "dns", Device: dev, PID: c.pid, Start: ts(c.start), Host: c.host})
		netLines = append(append(netLines, line...), '\n')
	}
	netFile := filepath.Join(t.TempDir(), "network.ndjson")
	if err := os.WriteFile(netFile, netLines, 0o644); err != nil {
		t.Fatal(err)
	}

	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	args := []string{"reconcile", "--registry", srv.URL + "/reg", "--me", kid, "--input", "events:" + procFile, "--input", "network:" + netFile}
	out := analyst.mustDo(append(args, "--json")...)
	var doc egressDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("reconcile printed no JSON: %v\n%.400s", err, out)
	}
	c := doc.Egress.Counts
	if c.Events != 6 || c.Matched != 5 || c.Shared != 1 || c.Unattributed != 1 || c.OutsideScope != 1 || c.Relay != 0 {
		t.Fatalf("counts = %+v, want 6 events, 5 of them AI (1 shared), 1 unattributed, 1 outside scope", c)
	}
	if len(doc.Egress.Findings) != 2 {
		t.Fatalf("findings = %+v", doc.Egress.Findings)
	}
	for _, f := range doc.Egress.Findings {
		switch f.Finding {
		case "egress-outside-scope":
			if f.PID != 111 || f.Host != "api.openai.com" || f.Verdict != "verified" || f.TagID != id || f.Violation != "hosts allow" {
				t.Errorf("outside scope: %+v", f)
			}
		case "egress-unattributed":
			if f.PID != 120 || f.Host != "api.openai.com" || f.Via != "process" {
				t.Errorf("unattributed: %+v", f)
			}
		default:
			t.Errorf("unexpected finding %+v", f)
		}
	}

	// the summary and the one-line counts say it too
	outDir := filepath.Join(t.TempDir(), "verdicts")
	stdout := analyst.mustDo(append(args, "--out", outDir)...)
	if !strings.Contains(stdout, "2 AI egress findings: 1 unattributed, 1 outside scope, 0 relay candidates") {
		t.Errorf("reconcile printed:\n%s", stdout)
	}
	summary := string(readFile(t, filepath.Join(outDir, "summary.md")))
	for _, want := range []string{"## AI egress", "egress-outside-scope", "egress-unattributed", "openrouter.ai (shared)"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary.md has no %q", want)
		}
	}

	// the flags are checked before anything is read
	for _, bad := range [][]string{
		{"--proxy-columns", "time=ts"},
		{"--input", "proxy:" + netFile, "--proxy-columns", "when=ts"},
		{"--client-map", "10.0.0.1"},
		{"--dns-window", "soon"},
	} {
		_, errs, code := analyst.do(append([]string{"reconcile", "--input", "network:" + netFile}, bad...)...)
		if code != 2 {
			t.Errorf("reconcile %v: exit %d, want 2 (%s)", bad, code, errs)
		}
	}
	// a Zeek log needs the client to be placed: with --client-map the device is known
	zeek := filepath.Join("..", "internal", "telemetry", "network", "testdata", "zeek-dns.log")
	zout := analyst.mustDo("reconcile", "--input", "zeek:"+zeek, "--client-map", "10.0.3.13=build-3.example.com", "--json")
	var zdoc egressDoc
	if err := json.Unmarshal([]byte(zout), &zdoc); err != nil {
		t.Fatal(err)
	}
	if zdoc.Egress.Counts.Shared != 1 || zdoc.Egress.Counts.Matched != 4 {
		t.Errorf("zeek counts = %+v", zdoc.Egress.Counts)
	}
	for _, f := range zdoc.Egress.Findings {
		if f.Host == "openrouter.ai" {
			t.Errorf("a finding for the shared host: %+v", f)
		}
	}
}
