package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFleetScenario is the whole life of an agent fleet through the real
// binary, the scenario that CI runs on Linux, macOS and Windows (roadmap
// v30): an owner issues a tag bound to an agent binary and publishes a
// registry; an analyst, on another home, pulls it and checks the tag; agents
// run (a genuine launch, a fake launcher that claims the same tag, an agent
// nobody launched); the analyst scans the machine, reconciles the scan with
// the owner's launch log, and builds the fleet report from the scan, the
// reconcile report and a gateway log.
func TestFleetScenario(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ := owner.issue("--kind", "claude-code", "--purpose", "release automation", "--ttl", "1h",
		"--this-user", "--exe-file", claude, "--host", host, "--launch", "run")

	// Publish, and serve the registry the way an owner would on a web server.
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()

	// The analyst trusts the owner's key, pulls the registry and resolves the
	// tag by id from it.
	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	if out := analyst.mustDo("pull", srv.URL+"/reg"); !strings.Contains(out, "1 tags") {
		t.Fatalf("pull printed:\n%s", out)
	}
	if out := analyst.mustDo("verify", id); !strings.Contains(out, "valid") {
		t.Fatalf("verify by id from the registry:\n%s", out)
	}

	// Agents run: genuine, forged and untagged.
	fake := buildStub(t, "fake", "agent-tag")
	s := newStubs(t)
	genuine := s.start("genuine", owner.cmd("run", "--tag", id, "--", claude))
	forged := s.start("forged", exec.Command(fake, "run", "--tag", id, "--", claude))
	untagged := s.start("untagged", detached(fake, claude))

	work := t.TempDir()
	scanJSON := filepath.Join(work, "scan.json")
	events := filepath.Join(work, "events.ndjson")
	scanArgs := []string{"scan", "--json", "--me", kid, "--events", events}
	if err := os.WriteFile(scanJSON, []byte(analyst.mustDo(scanArgs...)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reconcile the scan's process snapshot with the owner's launch log.
	launchLog := filepath.Join(filepath.Dir(owner.active), "launches.jsonl")
	reconcileJSON := filepath.Join(work, "reconcile.json")
	out := analyst.mustDo("reconcile", "--registry", srv.URL+"/reg", "--me", kid,
		"--input", "events:"+events, "--input", "launchlog:"+launchLog, "--format", "json")
	if err := os.WriteFile(reconcileJSON, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	var rec scanReport
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("reconcile --format json: %v", err)
	}
	verdicts := map[int]string{}
	for _, p := range rec.Processes {
		if p.Role == "agent" {
			verdicts[p.PID] = p.Verdict + " " + p.Reason
		}
	}
	for pid, want := range map[int]string{
		genuine:  "verified ",
		forged:   "claim-invalid launcher-not-genuine",
		untagged: "untagged ",
	} {
		if verdicts[pid] != want {
			t.Errorf("reconcile: pid %d is %q, want %q", pid, verdicts[pid], want)
		}
	}

	// The gateway log of the reconcile fixtures stands for the model API side.
	gatewayLog := filepath.Join("..", "internal", "reconcile", "testdata", "gateway.jsonl")

	t.Run("report from scan, reconcile and gateway log", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "fleet")
		if d := os.Getenv("AGENT_TAG_REPORT_DIR"); d != "" { // CI attaches the report to the run
			dir = d
		}
		stdout := analyst.mustDo("report", scanJSON, reconcileJSON, gatewayLog, "--out", dir, "--generated-at", "2026-12-05T09:00:00Z")
		for _, w := range []string{" agents on ", "claim invalid", "untagged", "report.html", "report.md"} {
			if !strings.Contains(stdout, w) {
				t.Errorf("report printed %q, want it to contain %q", stdout, w)
			}
		}
		md := string(readFile(t, filepath.Join(dir, "report.md")))
		page := string(readFile(t, filepath.Join(dir, "report.html")))
		for _, w := range []string{
			"# Fleet report", "Generated 2026-12-05 09:00 UTC",
			"## Needs attention", "## What to do", "## By owner", "## By host", "## Timeline of launches", "## Model API traffic", "## Verified agents",
			"launcher-not-genuine", fmt.Sprintf("(pid %d)", forged), fmt.Sprintf("(pid %d)", untagged),
			"Petr Hromádka", "release-bot",
		} {
			if !strings.Contains(md, w) {
				t.Errorf("report.md lacks %q:\n%s", w, md)
			}
		}
		if !strings.Contains(md, "`"+id+"`") {
			t.Errorf("report.md lacks the tag id %s", id)
		}
		for _, w := range []string{"<!doctype html>", "Content-Security-Policy", "<svg", `id="attention"`, `id="actions"`, `id="timeline"`, `id="traffic"`, "Fleet report"} {
			if !strings.Contains(page, w) {
				t.Errorf("report.html lacks %q", w)
			}
		}
		checkSelfContained(t, page)
	})

	t.Run("report from stdin, to stdout, and the exit code", func(t *testing.T) {
		c := analyst.cmd("report", "-", "--format", "html", "--fail")
		c.Stdin = strings.NewReader(string(readFile(t, scanJSON)))
		var stdout strings.Builder
		c.Stdout = &stdout
		err := c.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Errorf("report --fail with a forged launch and an untagged agent: %v, want exit 1", err)
		}
		if !strings.HasPrefix(stdout.String(), "<!doctype html>") {
			t.Errorf("report --format html printed %.60q", stdout.String())
		}
		// Without --fail the same report exits 0, and --md - keeps the
		// summary off stdout so that a pipe carries only the report.
		stdoutOnly, errs, code := analyst.do("report", scanJSON, "--md", "-")
		if code != 0 || !strings.HasPrefix(stdoutOnly, "# Fleet report") || !strings.Contains(errs, " agents on ") {
			t.Errorf("report --md -: exit %d, stdout %.40q, stderr %q", code, stdoutOnly, errs)
		}
	})

	t.Run("report as JSON", func(t *testing.T) {
		var doc struct {
			V      int `json:"v"`
			Totals struct {
				Agents       int `json:"agents"`
				ClaimInvalid int `json:"claim_invalid"`
				Untagged     int `json:"untagged"`
			} `json:"totals"`
			Agents  []struct{ PID int }      `json:"agents"`
			Actions []struct{ Title string } `json:"actions"`
		}
		out := analyst.mustDo("report", scanJSON, "--json")
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("report --json: %v\n%.300s", err, out)
		}
		if doc.V != 1 || doc.Totals.Agents != len(doc.Agents) || doc.Totals.ClaimInvalid < 1 || doc.Totals.Untagged < 1 || len(doc.Actions) == 0 {
			t.Errorf("report --json: %+v", doc)
		}
	})

	t.Run("report without files scans this machine", func(t *testing.T) {
		stdout := analyst.mustDo("report", "--me", kid, "--format", "md")
		if !strings.HasPrefix(stdout, "# Fleet report") || !strings.Contains(stdout, "## What to do") {
			t.Errorf("report without files printed:\n%.300s", stdout)
		}
		if !strings.Contains(stdout, fmt.Sprintf("(pid %d)", forged)) {
			t.Errorf("the scan inside report misses the forged launch (pid %d)", forged)
		}
	})

	t.Run("refuses what is not a report", func(t *testing.T) {
		junk := filepath.Join(t.TempDir(), "junk.json")
		if err := os.WriteFile(junk, []byte(`{"hello":"world"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, errs, code := analyst.do("report", junk); code != 1 || !strings.Contains(errs, "not a reconcile report") {
			t.Errorf("report of a stray JSON file: exit %d, %q", code, errs)
		}
		if _, errs, code := analyst.do("report", scanJSON, "--me", kid); code != 2 || !strings.Contains(errs, "only apply when the report scans this machine") {
			t.Errorf("report with files and --me: exit %d, %q", code, errs)
		}
	})
}

// TestReportEscapesTelemetry feeds a reconcile report whose strings were
// written by an attacker (a process name, an owner, a detail, a device) and
// checks that neither output lets them through as markup.
func TestReportEscapesTelemetry(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	evil := `<img src=x onerror=alert(1)>"><script>alert(2)</script>`
	rep := map[string]any{
		"v":      1,
		"inputs": []map[string]any{{"format": "events", "file": evil, "events": 1}},
		"counts": map[string]any{"agents": 1, "claim_invalid": 1},
		"processes": []map[string]any{{
			"device": evil, "pid": 7, "start": "2026-12-01T10:00:00Z", "role": "agent", "verdict": "claim-invalid",
			"reason": "launcher-not-genuine", "detail": evil + "\n| injected | row |", "owner": evil, "agent": evil,
			"name": "[click](https://evil.example/)", "tag_id": evil, "sources": []string{"events"},
		}},
		"problems": []string{evil},
	}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "evil.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	page := e.mustDo("report", file, "--format", "html")
	if strings.Contains(page, "<img src=x") || strings.Contains(page, "<script>alert") {
		t.Errorf("report.html lets attacker markup through")
	}
	if !strings.Contains(page, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("report.html does not show the escaped text")
	}
	checkSelfContained(t, page)
	md := e.mustDo("report", file, "--format", "md")
	// Code spans show their text literally; outside them every `<` must be escaped.
	outside := regexp.MustCompile("`[^`\n]*`").ReplaceAllString(md, "")
	if m := regexp.MustCompile(`(^|[^\\])<(img|script)`).FindString(outside); m != "" {
		t.Errorf("report.md lets markup through outside a code span: %q", m)
	}
	for _, bad := range []string{"[click](https://evil.example/)", "\n| injected"} {
		if strings.Contains(md, bad) {
			t.Errorf("report.md lets %q through:\n%s", bad, md)
		}
	}
}

// selfContainedBad lists what a self-contained page must not hold: a script,
// a stylesheet or an image from elsewhere, a frame, an import, or a link that
// leaves the page.
var selfContainedBad = regexp.MustCompile(`(?i)<script|<link |<iframe|<img |<object|<embed|@import|url\(|<[^>]*\bsrc=|\bhref="(https?:|//)`)

func checkSelfContained(t *testing.T, page string) {
	t.Helper()
	if m := selfContainedBad.FindString(page); m != "" {
		t.Errorf("report.html is not self-contained: found %q", m)
	}
	if !strings.Contains(page, "default-src 'none'") {
		t.Errorf("report.html has no Content-Security-Policy that blocks every load")
	}
}
