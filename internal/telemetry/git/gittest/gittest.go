// Package gittest builds throwaway git repositories for the tests of the
// readers and of the reconciler. It runs the real git program with a
// configuration of its own (no user or system configuration, no signing, a
// fixed clock), and skips the test when git is not installed.
package gittest

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Commit is one empty commit. Its message ends in the trailers the test wants.
type Commit struct {
	Author, AuthorEmail       string
	Committer, CommitterEmail string
	Message                   string
	// Date is the author and committer date.
	Date time.Time
}

// Repo creates a repository in a new temporary directory with the commits
// on branch main, in order, and an origin remote with the URL remote (none
// when empty). It returns the directory.
func Repo(t testing.TB, remote string, commits []Commit) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	home := t.TempDir()
	run := func(env []string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...) //nolint:gosec // test helper: git with arguments of the test
		cmd.Env = append(os.Environ(),
			"HOME="+home, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		)
		cmd.Env = append(cmd.Env, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run(nil, "init", "-q")
	if remote != "" {
		run(nil, "remote", "add", "origin", remote)
	}
	for _, c := range commits {
		when := c.Date.UTC().Format(time.RFC3339)
		committer, committerEmail := c.Committer, c.CommitterEmail
		if committer == "" {
			committer, committerEmail = c.Author, c.AuthorEmail
		}
		run([]string{
			"GIT_AUTHOR_NAME=" + c.Author, "GIT_AUTHOR_EMAIL=" + c.AuthorEmail, "GIT_AUTHOR_DATE=" + when,
			"GIT_COMMITTER_NAME=" + committer, "GIT_COMMITTER_EMAIL=" + committerEmail, "GIT_COMMITTER_DATE=" + when,
		}, "commit", "-q", "--allow-empty", "--no-verify", "-m", c.Message)
	}
	return dir
}

// The fixture repository of Scenario: acme/web with one commit of each shape
// an agent leaves behind, in the order the commits were made.
const (
	// Remote is the origin of the Scenario repository.
	Remote = "https://github.com/acme/web.git"
	// SessionCopilot is the session of the Copilot cloud agent's commit; it is
	// also the session S1 of the audit log fixture of the reconciler's tests.
	SessionCopilot = "0a1b2c3d-0000-4000-8000-000000000001"
	// SessionForged is the session named by the forged trailer.
	SessionForged = "0a1b2c3d-0000-4000-8000-0000000000f1"
	// SessionCopilotCLI is the session of the Copilot CLI trailer.
	SessionCopilotCLI = "77433a88-b4a0-4544-a037-95cd38bc23e3"
)

// ScenarioCommits are the commits of the Scenario repository.
func ScenarioCommits() []Commit {
	day := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	return []Commit{
		{ // 1: the Copilot cloud agent: it is the author, the person who gave the task is co-author, the session is linked
			Author: "Copilot", AuthorEmail: "198982749+Copilot@users.noreply.github.com",
			Committer: "GitHub", CommitterEmail: "noreply@github.com", Date: day,
			Message: "Fix the build\n\nCo-authored-by: Alice <1111+alice@users.noreply.github.com>\nAgent-Logs-Url: https://github.com/acme/web/pull/7/agent-sessions/" + SessionCopilot,
		},
		{ // 2: Cursor Cloud Agents commit under an address of their own
			Author: "Cursor Agent", AuthorEmail: "cursoragent@cursor.com", Date: day.Add(time.Hour),
			Message: "Add retries\n\nCo-authored-by: Bob <2222+bob@users.noreply.github.com>",
		},
		{ // 3: a forged trailer: a person writes the agent's trailers under their own name
			Author: "Mallory", AuthorEmail: "mallory@example.com", Date: day.Add(2 * time.Hour),
			Message: "Pretend an agent did this\n\nCo-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>\nAgent-Logs-Url: https://github.com/acme/web/pull/9/agent-sessions/" + SessionForged,
		},
		{ // 4: Claude Code, local or remote: a trailer of an agent that also runs on endpoints
			Author: "Alice", AuthorEmail: "1111+alice@users.noreply.github.com", Date: day.Add(3 * time.Hour),
			Message: "Refactor the loader\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\nClaude-Session: https://claude.ai/code/session_01ABCDEF",
		},
		{ // 5: a person's own commit
			Author: "Alice", AuthorEmail: "1111+alice@users.noreply.github.com", Date: day.Add(4 * time.Hour),
			Message: "Update the docs",
		},
		{ // 6: the Copilot CLI or app: the trailers are in two blocks (github/copilot-cli#5032)
			Author: "Alice", AuthorEmail: "1111+alice@users.noreply.github.com", Date: day.Add(5 * time.Hour),
			Message: "Tidy the tests\n\nCo-authored-by: Copilot App <223556219+Copilot@users.noreply.github.com>\n\nCopilot-Session: " + SessionCopilotCLI,
		},
		{ // 7: a dependency bot, which is no agent of any tag or catalog entry
			Author: "dependabot[bot]", AuthorEmail: "49699333+dependabot[bot]@users.noreply.github.com", Date: day.Add(6 * time.Hour),
			Message: "Bump the lock file",
		},
	}
}

// Scenario creates the repository of ScenarioCommits with the origin Remote.
func Scenario(t testing.TB) string {
	t.Helper()
	return Repo(t, Remote, ScenarioCommits())
}
