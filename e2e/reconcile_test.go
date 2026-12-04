package e2e

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// edrEvent is a process event in reconcile's normalized input format, as
// an EDR export converted to it would describe a process.
type edrEvent struct {
	Source      string            `json:"source"`
	Device      string            `json:"device"`
	PID         int               `json:"pid"`
	Start       string            `json:"start"`
	PPID        int               `json:"ppid,omitempty"`
	ParentStart string            `json:"parent_start,omitempty"`
	Image       string            `json:"image"`
	SHA256      string            `json:"sha256,omitempty"`
	CommandLine string            `json:"command_line,omitempty"`
	Account     map[string]string `json:"account,omitempty"`
}

type reconciled struct {
	Counts struct {
		Agents, Verified, Mine, ClaimInvalid, Untagged int
	} `json:"counts"`
	Processes []struct {
		PID     int      `json:"pid"`
		Role    string   `json:"role"`
		Verdict string   `json:"verdict"`
		Reason  string   `json:"reason"`
		TagID   string   `json:"tag_id"`
		Owner   string   `json:"owner"`
		Mine    bool     `json:"mine"`
		Notes   []string `json:"notes"`
		Sources []string `json:"sources"`
	} `json:"processes"`
}

// TestReconcile follows an owner and an analyst. The owner issues a tag bound
// to the agent binary, the account and the host, publishes a registry that
// vouches for the owner's agent-tag build, and runs an agent under the tag.
// The analyst, on another home, reconciles the endpoint's launch log and an
// EDR export of the same processes (built from the facts the launch log
// recorded, as an EDR would record them), plus a forged launcher and an
// untagged agent. Then the owner revokes the tag, and the launch, which
// started before the revocation, stays verified with a note.
func TestReconcile(t *testing.T) {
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
	if start == nil || start.ChildPID == 0 || start.LauncherStart == "" || start.ChildStart == "" {
		t.Fatalf("the launch log has no complete start record: %+v", start)
	}

	user := proc.CurrentUser()
	acct := map[string]string{"id": user.ID, "name": user.Name}
	launchedAt, err := time.Parse(time.RFC3339Nano, start.LauncherStart)
	if err != nil {
		t.Fatal(err)
	}
	later := func(d time.Duration) string { return launchedAt.Add(d).UTC().Format(time.RFC3339Nano) }
	events := []edrEvent{
		// What the EDR recorded about the real launch.
		{Source: "edr", Device: host, PID: start.LauncherPID, Start: start.LauncherStart, Image: bin, SHA256: sha256File(t, bin),
			CommandLine: bin + " run --tag " + id + " -- " + agent, Account: acct},
		{Source: "edr", Device: host, PID: start.ChildPID, Start: start.ChildStart, PPID: start.LauncherPID, ParentStart: start.LauncherStart,
			Image: agent, SHA256: sha256File(t, agent), CommandLine: agent, Account: acct},
		// A forged launcher: another binary that puts the tag id on its command line.
		{Source: "edr", Device: host, PID: 900001, Start: later(time.Second), Image: agent, SHA256: sha256File(t, agent),
			CommandLine: "agent-tag run --tag " + id + " -- claude", Account: acct},
		{Source: "edr", Device: host, PID: 900002, Start: later(2 * time.Second), PPID: 900001, ParentStart: later(time.Second),
			Image: "/home/someone/.local/bin/claude", SHA256: strings.Repeat("ab", 32), CommandLine: "claude", Account: acct},
		// Claude Code started without a launcher.
		{Source: "edr", Device: host, PID: 900003, Start: later(3 * time.Second), PPID: 1,
			Image: "/home/someone/.local/bin/claude", SHA256: strings.Repeat("cd", 32), CommandLine: "claude", Account: acct},
	}
	edr := filepath.Join(t.TempDir(), "edr.ndjson")
	var lines []byte
	for _, e := range events {
		line, _ := json.Marshal(e)
		lines = append(append(lines, line...), '\n')
	}
	if err := os.WriteFile(edr, lines, 0o644); err != nil {
		t.Fatal(err)
	}
	launchLog := filepath.Join(filepath.Dir(owner.active), "launches.jsonl")

	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	outDir := filepath.Join(t.TempDir(), "verdicts")
	reconcileArgs := []string{"reconcile", "--registry", srv.URL + "/reg", "--me", kid,
		"--input", "launchlog:" + launchLog, "--input", "events:" + edr}
	stdout := analyst.mustDo(append(reconcileArgs, "--out", outDir)...)
	if !strings.Contains(stdout, "3 agents: 1 verified (1 mine), 0 other owner, 1 claim invalid, 1 untagged") {
		t.Errorf("reconcile printed:\n%s", stdout)
	}
	var rep reconciled
	if err := json.Unmarshal(readFile(t, filepath.Join(outDir, "reconcile.json")), &rep); err != nil {
		t.Fatal(err)
	}
	byPID := map[int]int{}
	for i, p := range rep.Processes {
		byPID[p.PID] = i
	}
	expect := func(pid int, verdict, reason string) {
		t.Helper()
		i, ok := byPID[pid]
		if !ok {
			t.Errorf("pid %d: no verdict", pid)
			return
		}
		if p := rep.Processes[i]; p.Verdict != verdict || p.Reason != reason {
			t.Errorf("pid %d: got %s %s, want %s %s", pid, p.Verdict, p.Reason, verdict, reason)
		}
	}
	expect(start.LauncherPID, "verified", "")
	expect(start.ChildPID, "verified", "")
	expect(900002, "claim-invalid", "launcher-not-genuine")
	expect(900003, "untagged", "")
	if p := rep.Processes[byPID[start.ChildPID]]; !p.Mine || p.Owner != "Petr Hromádka" || strings.Join(p.Sources, ",") != "edr,launchlog" {
		t.Errorf("the launched agent: %+v, want mine, the owner, and both sources", p)
	}

	rows, err := csv.NewReader(strings.NewReader(string(readFile(t, filepath.Join(outDir, "lookup.csv"))))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 || strings.Join(rows[0], ",") != "device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine" {
		t.Errorf("lookup.csv has %d rows, header %v", len(rows), rows[0])
	}
	if summary := string(readFile(t, filepath.Join(outDir, "summary.md"))); !strings.Contains(summary, "## Claims that do not hold") || !strings.Contains(summary, id) {
		t.Errorf("summary.md:\n%s", summary)
	}

	// The owner revokes the tag after the launch: the launch stays verified,
	// with a note. Revocation times have a resolution of one second and a
	// revocation within the second the agent started counts as before it, so
	// the owner revokes in a later second.
	childStart, err := time.Parse(time.RFC3339Nano, start.ChildStart)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the second after the launch", func() bool { return time.Now().Unix() > childStart.Unix() })
	owner.mustDo("revoke", id, "--reason", "rotated")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	stdout = analyst.mustDo(append(reconcileArgs, "--format", "json")...)
	rep = reconciled{}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	p := rep.Processes[byPID[start.ChildPID]]
	if p.PID != start.ChildPID || p.Verdict != "verified" || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "revoked") {
		t.Errorf("after the revocation the launched agent is %+v, want verified with a note about the revocation", p)
	}

	// Without the owner's registry the analyst knows no launcher build and
	// no tag: nothing verifies, and reconcile says why.
	_, errs, code := analyst.do("reconcile", "--input", "launchlog:"+launchLog, "--input", "events:"+edr)
	if code != 0 || !strings.Contains(errs, "no genuine agent-tag launcher builds are known") {
		t.Errorf("reconcile without a registry exited %d:\n%s", code, errs)
	}
}
