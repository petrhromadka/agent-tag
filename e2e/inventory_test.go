package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// inventoried is the part of the report this test reads.
type inventoried struct {
	Inventory struct {
		Counts struct {
			Profiles, Verified, Untagged, NoProcess, Findings int
		} `json:"counts"`
		Agents []struct {
			Name    string `json:"name"`
			Verdict string `json:"verdict"`
		} `json:"agents"`
		Findings []struct {
			Finding string `json:"finding"`
			Reason  string `json:"reason"`
			Agent   string `json:"agent"`
			Device  string `json:"device"`
		} `json:"findings"`
	} `json:"inventory"`
}

// TestReconcileInventory follows an analyst who joins Defender's inventory of
// local AI agents (AgentsInfo) with the verdicts. The owner runs an agent
// under a tag; the EDR also saw Claude Code run without one. The analyst reads
// the inventory as an exported file (--input agentsinfo:) and through the
// connector (--from, against a server that replays runHuntingQuery), and gets
// one verified and one inventoried-untagged agent, and, with an inventory that
// lacks the tagged agent, tagged-not-inventoried.
func TestReconcileInventory(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agent := selfExe(t)
	id, _ := owner.issue("--kind", "custom", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out.json")
	owner.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	owner.mustDo("run", "--tag", id, "--", agent)
	var start *launchRecord
	for _, r := range owner.launchLog() {
		if r.Event == "start" {
			r := r
			start = &r
		}
	}
	if start == nil || start.ChildPID == 0 {
		t.Fatalf("the launch log has no complete start record: %+v", start)
	}
	user := proc.CurrentUser()
	acct := map[string]string{"id": user.ID, "name": user.Name}
	launchedAt, err := time.Parse(time.RFC3339Nano, start.LauncherStart)
	if err != nil {
		t.Fatal(err)
	}
	events := []edrEvent{
		{Source: "edr", Device: host, PID: start.LauncherPID, Start: start.LauncherStart, Image: bin, SHA256: sha256File(t, bin),
			CommandLine: bin + " run --tag " + id + " -- " + agent, Account: acct},
		{Source: "edr", Device: host, PID: start.ChildPID, Start: start.ChildStart, PPID: start.LauncherPID, ParentStart: start.LauncherStart,
			Image: agent, SHA256: sha256File(t, agent), CommandLine: agent, Account: acct},
		// Claude Code started without a launcher.
		{Source: "edr", Device: host, PID: 900003, Start: launchedAt.Add(3 * time.Second).UTC().Format(time.RFC3339Nano), PPID: 1,
			Image: "/home/someone/.local/bin/claude", SHA256: strings.Repeat("cd", 32), CommandLine: "claude", Account: acct},
	}
	dir := t.TempDir()
	var lines []byte
	for _, e := range events {
		line, _ := json.Marshal(e)
		lines = append(append(lines, line...), '\n')
	}
	edr := filepath.Join(dir, "edr.ndjson")
	writeFile(t, edr, string(lines))
	launchLog := filepath.Join(filepath.Dir(owner.active), "launches.jsonl")

	// The catalog: the shipped one, and the test's agent as a product that
	// Defender lists as "E2E Helper".
	var cat map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "catalog", "agents.json")), &cat); err != nil {
		t.Fatal(err)
	}
	cat["agents"] = append(cat["agents"].([]any), map[string]any{
		"kind": "e2e-helper", "name": "E2E Helper", "process_names": []string{filepath.Base(agent)}, "defender_name": "E2E Helper",
		"llm_domains": []string{"api.example.com"},
	})
	catFile := filepath.Join(dir, "catalog.json")
	b, _ := json.Marshal(cat)
	writeFile(t, catFile, string(b))

	account := user.Name
	profile := func(i int, name, process string) map[string]any {
		return map[string]any{
			"Timestamp": "2026-12-01T09:0" + strconv.Itoa(i) + ":00Z", "AgentId": fmt.Sprintf("a1000000-0000-0000-0000-00000000000%d", i),
			"AgentName": name, "Platform": "LocalAgents", "Version": "1.0.0", "LifecycleStatus": "Active", "Vendor": "Example",
			"DeviceName": host, "AccountName": account, "RelatedProcess": process, "TrustedProcess": "true", "AutoApprove": "false",
		}
	}
	both := []map[string]any{profile(1, "E2E Helper", filepath.Base(agent)), profile(2, "Claude Code", "claude")}
	bothJSON, _ := json.Marshal(both)
	bothFile := filepath.Join(dir, "agentsinfo.json")
	writeFile(t, bothFile, string(bothJSON))
	claudeOnly, _ := json.Marshal(both[1:])
	claudeFile := filepath.Join(dir, "agentsinfo-claude-only.json")
	writeFile(t, claudeFile, string(claudeOnly))

	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	base := []string{"reconcile", "--registry", srv.URL + "/reg", "--me", kid, "--catalog", catFile,
		"--input", "launchlog:" + launchLog, "--input", "events:" + edr, "--format", "json"}
	run := func(extra ...string) inventoried {
		t.Helper()
		stdout := analyst.mustDo(append(append([]string{}, base...), extra...)...)
		var rep inventoried
		if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		return rep
	}
	check := func(what string, rep inventoried) {
		t.Helper()
		c := rep.Inventory.Counts
		if c.Profiles != 2 || c.Verified != 1 || c.Untagged != 1 || c.Findings != 1 || len(rep.Inventory.Findings) != 1 {
			t.Fatalf("%s: counts %+v, findings %+v: want 2 profiles, 1 verified, 1 untagged, 1 finding", what, c, rep.Inventory.Findings)
		}
		if f := rep.Inventory.Findings[0]; f.Finding != "inventoried-untagged" || f.Agent != "Claude Code" || f.Reason != "untagged" {
			t.Errorf("%s: finding %+v, want inventoried-untagged for Claude Code", what, f)
		}
	}

	// The exported file.
	check("file", run("--input", "agentsinfo:"+bothFile))

	// The same file as a Markdown summary has the section.
	md := analyst.mustDo("reconcile", "--registry", srv.URL+"/reg", "--me", kid, "--catalog", catFile,
		"--input", "launchlog:"+launchLog, "--input", "events:"+edr, "--input", "agentsinfo:"+bothFile)
	if !strings.Contains(md, "## Defender inventory") || !strings.Contains(md, "| inventoried-untagged |") {
		t.Errorf("the summary has no inventory section:\n%s", md)
	}

	// An inventory without the tagged agent.
	rep := run("--input", "agentsinfo:"+claudeFile)
	var found []string
	for _, f := range rep.Inventory.Findings {
		found = append(found, f.Finding+"/"+f.Reason+"/"+f.Agent)
	}
	if got, want := strings.Join(found, " "), "inventoried-untagged/untagged/Claude Code tagged-not-inventoried/agent-not-listed/E2E Helper"; got != want {
		t.Errorf("findings of an inventory without the tagged agent: %s, want %s", got, want)
	}

	// The connector: a server that replays runHuntingQuery.
	var queries int
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token_type":"Bearer","expires_in":3599,"access_token":"e2e-token"}`)
	})
	mux.HandleFunc("POST /v1.0/security/runHuntingQuery", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Query string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !strings.Contains(body.Query, "AgentsInfo") {
			http.Error(w, "not the inventory query", http.StatusBadRequest)
			return
		}
		queries++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"schema": []any{}, "results": both})
	})
	api := httptest.NewServer(mux)
	defer api.Close()
	conf := filepath.Join(dir, "connectors.json")
	cb, _ := json.Marshal(map[string]any{"v": 1, "sources": map[string]any{
		"defender-agents": map[string]any{
			"type": "defender-agentsinfo", "tenant_id": "tenant-1", "client_id": "app-1",
			"client_secret": "env:E2E_DEFENDER_SECRET", "graph_url": api.URL, "login_url": api.URL,
		}}, "targets": map[string]any{}})
	writeFile(t, conf, string(cb))
	analyst.extra = []string{"E2E_DEFENDER_SECRET=e2e-secret-value"}
	check("connector", run("--connectors", conf, "--from", "defender-agents"))
	if queries != 1 {
		t.Errorf("%d queries, want one", queries)
	}
}
