package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cloudDoc is the part of the cloud section of a reconcile report the tests read.
type cloudDoc struct {
	Cloud struct {
		Counts struct {
			Sessions     int `json:"sessions"`
			Verified     int `json:"verified"`
			ClaimInvalid int `json:"claim_invalid"`
			Untagged     int `json:"untagged"`
			Findings     int `json:"findings"`
			Commits      int `json:"commits"`
		} `json:"counts"`
		Sessions []struct {
			Session string `json:"session"`
			Verdict string `json:"verdict"`
			Reason  string `json:"reason"`
		} `json:"sessions"`
		Commits []struct {
			Verdict string `json:"verdict"`
			Reason  string `json:"reason"`
			Author  string `json:"author"`
		} `json:"commits"`
	} `json:"cloud"`
}

// A tag that names the Copilot cloud agent, its repositories and the people
// who may ask it, and the audit log export of a GitHub organisation: the
// command line reads the export and gives each session its verdict. A tag
// with a wildcard identity is refused before it is signed.
func TestCloudAgentAuditLogVerdicts(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()

	if _, errs, code := e.do("issue", "--owner", "Platform team", "--agent", "bad", "--cloud-identity", "github-app:*"); code == 0 || !strings.Contains(errs, "wildcard") {
		t.Fatalf("a wildcard identity was signed (exit %d): %s", code, errs)
	}
	if _, errs, code := e.do("issue", "--owner", "Platform team", "--agent", "bad", "--repo", "acme/web"); code == 0 || !strings.Contains(errs, "identities") {
		t.Fatalf("repos without identities were signed (exit %d): %s", code, errs)
	}
	id, _ := e.issue("--kind", "copilot-cloud-agent", "--agent", "copilot-web", "--cloud-identity", "github-actor-agent:Copilot",
		"--repo", "acme/web", "--requester", "github-user:alice", "--ttl", "30d")
	if shown := e.mustDo("verify", id); !strings.Contains(shown, "github-actor-agent:Copilot") || !strings.Contains(shown, "acme/web") || !strings.Contains(shown, "github-user:alice") {
		t.Fatalf("verify does not list the cloud claims:\n%s", shown)
	}

	// The fixture's sessions are re-dated to just after the tag was issued: a tag does not vouch for what
	// happened before it existed.
	raw, err := os.ReadFile(filepath.Join("..", "internal", "reconcile", "testdata", "cloud.audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(2 * time.Minute).UnixMilli()
	for i, ev := range events {
		ev["@timestamp"] = base + int64(i)*1000
	}
	redated, _ := json.Marshal(events)
	audit := filepath.Join(t.TempDir(), "audit.json")
	if err := os.WriteFile(audit, redated, 0o600); err != nil {
		t.Fatal(err)
	}
	out := e.mustDo("reconcile", "--input", "github-audit:"+audit, "--json")
	var doc cloudDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("reconcile printed no JSON: %v\n%.400s", err, out)
	}
	c := doc.Cloud.Counts
	// The fixture has six sessions: Copilot twice in acme/web (asked by alice: verified; by mallory: a
	// requester the tag does not allow), once in another organisation, and three agents no tag names.
	if c.Sessions != 6 || c.Verified != 1 || c.ClaimInvalid != 2 || c.Untagged != 3 {
		t.Fatalf("cloud counts %+v", c)
	}
	reasons := map[string]string{}
	for _, s := range doc.Cloud.Sessions {
		if s.Verdict == "claim-invalid" {
			reasons[s.Session[len(s.Session)-1:]] = s.Reason
		}
	}
	if reasons["3"] != "binding-mismatch:repo" || reasons["6"] != "binding-mismatch:requester" {
		t.Errorf("reasons of the invalid sessions: %v", reasons)
	}
	if _, errs, code := e.do("reconcile", "--input", "github-audit:"+filepath.Join(t.TempDir(), "missing.json"), "--json"); code == 0 {
		t.Errorf("a missing export is read without an error: %s", errs)
	}
}

// The commits of a repository: the author a platform sets is evidence, a
// trailer a person typed is a claim and never verifies.
func TestCloudAgentGitTrailers(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	e.issue("--kind", "copilot-cloud-agent", "--agent", "copilot-web", "--cloud-identity", "github-actor-agent:Copilot", "--ttl", "30d")
	e.issue("--kind", "claude-code", "--agent", "claude-bot", "--cloud-identity", "github-bot:claude[bot]", "--ttl", "30d")

	repo := t.TempDir()
	git := func(env []string, args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", repo, "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		c.Env = append(os.Environ(), "HOME="+repo, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
		c.Env = append(c.Env, env...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(nil, "init", "-q")
	git(nil, "remote", "add", "origin", "https://github.com/acme/web.git")
	when := time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
	commit := func(name, email, msg string) {
		git([]string{"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email,
			"GIT_AUTHOR_DATE=" + when, "GIT_COMMITTER_DATE=" + when}, "commit", "-q", "--allow-empty", "--no-verify", "-m", msg)
	}
	commit("Copilot", "198982749+Copilot@users.noreply.github.com", "Fix the build\n\nCo-authored-by: Alice <alice@example.com>\nAgent-Logs-Url: https://github.com/acme/web/pull/1/agent-sessions/0a1b2c3d-0000-4000-8000-000000000001")
	commit("Mallory", "mallory@example.com", "Pretend\n\nCo-Authored-By: Claude <noreply@anthropic.com>\nClaude-Session: 0a1b2c3d-0000-4000-8000-0000000000f1")
	commit("Alice", "alice@example.com", "A change by a person")

	out := e.mustDo("reconcile", "--input", "git:"+repo, "--json")
	var doc cloudDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("reconcile printed no JSON: %v\n%.400s", err, out)
	}
	verdicts := map[string]int{}
	for _, c := range doc.Cloud.Commits {
		verdicts[c.Verdict+"/"+c.Reason]++
	}
	// The Copilot commit is authored by the agent's own address: verified by the tag. The trailer under a
	// human author is only attributed, never verified. The human commit is not listed.
	if verdicts["verified/"] != 1 || len(doc.Cloud.Commits) != 2 {
		t.Fatalf("commits %+v", doc.Cloud.Commits)
	}
	for _, c := range doc.Cloud.Commits {
		if c.Author == "Mallory" && c.Verdict == "verified" {
			t.Fatal("a trailer under a human author verified")
		}
	}
	if _, errs, code := e.do("reconcile", "--input", "git:"+filepath.Join(t.TempDir(), "nothing-here"), "--json"); code == 0 {
		t.Errorf("a directory that is no repository is read without an error: %s", errs)
	}
}
