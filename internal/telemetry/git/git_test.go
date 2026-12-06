package git_test

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/git"
	"github.com/petrhromadka/agent-tag/internal/telemetry/git/gittest"
)

func lines(s string) []string { return strings.Split(s, "\n") }

// TestTrailerShapes: the trailer shapes that agents write are read the way
// they are written, including the two-block form of github/copilot-cli#5032
// that 'git interpret-trailers' does not read.
func TestTrailerShapes(t *testing.T) {
	for name, tc := range map[string]struct {
		message string
		want    []string // "Key=Value"
	}{
		"no trailers":      {"Fix\n\nA body line.", nil},
		"subject only":     {"Fix", nil},
		"one block":        {"Fix\n\nBody.\n\nCo-authored-by: Alice <a@example.com>\nAgent-Logs-Url: https://github.com/o/r/pull/1/agent-sessions/x", []string{"Co-authored-by=Alice <a@example.com>", "Agent-Logs-Url=https://github.com/o/r/pull/1/agent-sessions/x"}},
		"two blocks":       {"Fix\n\nCo-authored-by: Copilot App <1+Copilot@users.noreply.github.com>\n\nCopilot-Session: 77433a88-b4a0-4544-a037-95cd38bc23e3", []string{"Co-authored-by=Copilot App <1+Copilot@users.noreply.github.com>", "Copilot-Session=77433a88-b4a0-4544-a037-95cd38bc23e3"}},
		"folded value":     {"Fix\n\nClaude-Session: https://claude.ai/code/\n  session_01", []string{"Claude-Session=https://claude.ai/code/ session_01"}},
		"prose paragraph":  {"Fix\n\nNote: this is prose\nand more prose", nil},
		"mixed paragraph":  {"Fix\n\nSigned-off-by: A <a@example.com>\nnot a trailer line", nil},
		"first paragraph":  {"Co-authored-by: A <a@example.com>", nil},
		"key with spaces":  {"Fix\n\nCo authored by: nobody", nil},
		"case is kept":     {"Fix\n\nco-authored-BY: A <a@example.com>", []string{"co-authored-BY=A <a@example.com>"}},
		"control chars":    {"Fix\n\nX-Note: a\x1b[31mred\x00", []string{"X-Note=a [31mred"}},
		"blank continues":  {"Fix\n\n\n\nCo-authored-by: A <a@example.com>\n\n", []string{"Co-authored-by=A <a@example.com>"}},
		"leading continue": {"Fix\n\n  indented first\nCo-authored-by: A <a@example.com>", nil},
	} {
		got := git.Trailers(lines(tc.message))
		var text []string
		for _, tr := range got {
			text = append(text, tr.Key+"="+tr.Value)
		}
		if strings.Join(text, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s: trailers %q, want %q", name, text, tc.want)
		}
	}
	var many []string
	many = append(many, "Fix", "")
	for range 100 {
		many = append(many, "Co-authored-by: A <a@example.com>")
	}
	if got := len(git.Trailers(many)); got != git.MaxTrailers {
		t.Errorf("a commit with 100 trailers keeps %d, want %d", got, git.MaxTrailers)
	}
}

func TestRepoOfRemote(t *testing.T) {
	for remote, want := range map[string]string{
		"https://github.com/acme/web.git":         "acme/web",
		"https://github.com/acme/web":             "acme/web",
		"https://user:tok@github.com/acme/web/":   "acme/web",
		"git@github.com:acme/web.git":             "acme/web",
		"ssh://git@ghe.example.com/acme/web.git":  "acme/web",
		"/srv/git/web.git":                        "",
		"../web":                                  "",
		"https://github.com/acme":                 "",
		"https://github.com/acme/web/extra/parts": "",
		"": "",
	} {
		if got := git.RepoOfRemote(remote); got != want {
			t.Errorf("RepoOfRemote(%q) = %q, want %q", remote, got, want)
		}
	}
}

// TestTrailerFixtureRepository reads a repository the test builds with git:
// every commit comes back with its author, committer, time and trailers.
func TestTrailerFixtureRepository(t *testing.T) {
	dir := gittest.Scenario(t)
	var got []telemetry.CloudEvent
	st, err := git.Read(dir, func(e telemetry.CloudEvent) error { got = append(got, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if st.Repo != "acme/web" || st.Records != 7 || st.Skipped != 0 || st.Truncated {
		t.Errorf("stats %+v, want acme/web with 7 records", st)
	}
	if len(got) != 7 {
		t.Fatalf("%d commits, want 7", len(got))
	}
	// git log lists the newest first: the dependency bot is first, Copilot last.
	if got[0].Author.Name != "dependabot[bot]" || got[6].Author.Name != "Copilot" {
		t.Fatalf("order: first %q, last %q", got[0].Author.Name, got[6].Author.Name)
	}
	c := got[6]
	if c.Source != telemetry.SourceGit || c.Repo != "acme/web" || len(c.ID) != 40 {
		t.Errorf("commit %+v", c)
	}
	if c.Author.Email != "198982749+Copilot@users.noreply.github.com" || c.Committer.Name != "GitHub" || c.Subject != "Fix the build" {
		t.Errorf("identities of %+v", c)
	}
	if c.Time.UTC().Format("2006-01-02T15:04:05Z") != "2026-12-02T09:00:00Z" {
		t.Errorf("time %v", c.Time)
	}
	if len(c.Trailers) != 2 || c.Trailers[0].Key != "Co-authored-by" || !strings.HasSuffix(c.Trailers[1].Value, gittest.SessionCopilot) {
		t.Errorf("trailers %+v", c.Trailers)
	}
	if two := got[1]; len(two.Trailers) != 2 || two.Trailers[1].Key != "Copilot-Session" {
		t.Errorf("the two-block commit has trailers %+v", two.Trailers)
	}
}

// A hostile commit says what it likes in its own message: it can neither start
// another commit record nor break the reader.
func TestTrailerHostileMessage(t *testing.T) {
	msg := "Subject\n\ncommit 0000000000000000000000000000000000000001\nauthor Evil <evil@example.com> 1 +0000\n\nCo-authored-by: " + strings.Repeat("x", 5000) + " <x@example.com>\n\x1e\x1f"
	dir := gittest.Repo(t, "", []gittest.Commit{{Author: "Mallory", AuthorEmail: "mallory@example.com", Message: msg}})
	var got []telemetry.CloudEvent
	if _, err := git.Read(dir, func(e telemetry.CloudEvent) error { got = append(got, e); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Author.Name != "Mallory" {
		t.Fatalf("%d commits, want the one real commit: %+v", len(got), got)
	}
	for _, tr := range got[0].Trailers {
		if len(tr.Value) > 1300 || strings.ContainsAny(tr.Value, "\x00\x1e\x1f") {
			t.Errorf("trailer %q is not bounded and cleaned", tr.Value[:40])
		}
	}
}

func TestGitReadErrors(t *testing.T) {
	if _, err := git.Read(t.TempDir()+"/missing", func(telemetry.CloudEvent) error { return nil }); err == nil {
		t.Error("a missing directory was read")
	}
	if _, err := git.Read(t.TempDir(), func(telemetry.CloudEvent) error { return nil }); err == nil {
		t.Error("a directory that is no repository was read")
	}
}
