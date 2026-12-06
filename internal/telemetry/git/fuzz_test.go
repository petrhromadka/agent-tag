package git

import (
	"io"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

// FuzzParse: for any output of 'git log --format=raw', which is text a
// repository's authors wrote, the commit reader never panics, reads the same
// bytes the same way twice, stops at the error of the function it emits to,
// never counts more skipped commits than commits, and emits only events of its
// source whose id is a commit hash, with at most MaxTrailers trailers, and
// whose names, addresses, subject and trailers are cut to 300 runes and hold no
// control or bidirectional control character. It reads a pipe, so it writes no
// file, and a commit's claims are not a verdict.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"commit " + sha + "\ntree " + sha + "\nauthor Alice <a@example.com> 1796202000 +0100\ncommitter Bob <b@example.com> 1796202000 +0000\n\n    Fix\n\n    Co-authored-by: Copilot <1+Copilot@users.noreply.github.com>\n\n    Copilot-Session: 77433a88\n",
		"commit " + sha + "\nauthor A <a@b> 1 +0000\n\n    s\n    X-Long: " + strings.Repeat("y", 2000) + "\n",
		"commit " + sha + "\nauthor no signature\n\n",
		"commit not-a-hash\nauthor A <a@b> 1 +0000\n",
		"commit " + sha + "\n\n    no author\n",
		"commit " + sha + "\nauthor \u202eevil\x07 <e\x1b[31m@x> 99999999999999999999 +0100\n\n    \u202esubject\n",
		"author A <a@b> 1 +0000\n",
	} {
		f.Add([]byte(s))
	}
	for _, s := range fuzzcheck.Malformed() {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.Body(t, data, func(r io.Reader, emit func(telemetry.CloudEvent) error) error {
			var st telemetry.CloudStats
			n, _, err := parse(r, "acme/web", emit, &st)
			if st.Skipped > n {
				t.Fatalf("%d commits, %d skipped", n, st.Skipped)
			}
			return err
		}, func(t *testing.T, e telemetry.CloudEvent) {
			t.Helper()
			if e.Source != telemetry.SourceGit || !shaPattern.MatchString(e.ID) || len(e.Trailers) > MaxTrailers {
				t.Fatalf("an event of source %q, id %q, %d trailers", e.Source, e.ID, len(e.Trailers))
			}
			checkPerson(t, "author", e.Author)
			checkPerson(t, "committer", e.Committer)
			fuzzcheck.CheckText(t, "subject", e.Subject, maxText)
			for _, tr := range e.Trailers {
				fuzzcheck.CheckText(t, "trailer key", tr.Key, maxText)
				fuzzcheck.CheckText(t, "trailer value", tr.Value, maxText)
			}
		})
	})
}

func checkPerson(t *testing.T, who string, p telemetry.Person) {
	t.Helper()
	fuzzcheck.CheckText(t, who+" name", p.Name, maxText)
	fuzzcheck.CheckText(t, who+" email", p.Email, maxText)
}

// FuzzTrailers: for any commit message, Trailers never panics, returns at most
// MaxTrailers trailers, and every key and value is cut to 300 runes and holds
// no control or bidirectional control character; the key starts with a letter.
func FuzzTrailers(f *testing.F) {
	for _, s := range []string{
		"Fix\n\nCo-authored-by: A <a@example.com>\n\nCopilot-Session: 77433a88",
		"Fix\n\nClaude-Session: https://claude.ai/code/\n  session_01",
		"Fix\n\nX-Note: a\x1b[31mred\x00",
		"Fix\n\n  indented first\nCo-authored-by: A <a@example.com>",
		"\n\n\n",
		"A: b\n\nC: d\n\n",
		"Fix\n\nK: " + strings.Repeat("v", 5000),
		strings.Repeat("Fix\n\nA: b\n", 100),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, message string) {
		got := Trailers(strings.Split(message, "\n"))
		if len(got) > MaxTrailers {
			t.Fatalf("%d trailers", len(got))
		}
		for _, tr := range got {
			fuzzcheck.CheckText(t, "key", tr.Key, maxText)
			fuzzcheck.CheckText(t, "value", tr.Value, maxText)
			if tr.Key == "" {
				t.Fatalf("a trailer without a key: %+v", tr)
			}
		}
	})
}

// FuzzParsePerson: for any value of a Co-authored-by trailer, ParsePerson
// never panics and gives a name and an address cut to 300 runes without a
// control or bidirectional control character.
func FuzzParsePerson(f *testing.F) {
	for _, s := range []string{"Alice <a@example.com>", "Copilot", "<>", "<", ">", "A <b", "A <b@c> <d@e>", "\u202e<\x00>", strings.Repeat("<", 5000), ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		checkPerson(t, "person", ParsePerson(v))
	})
}

// FuzzRepoOfRemote: for any remote URL, RepoOfRemote never panics and gives
// either nothing or an "owner/name" of two non-empty parts without a control
// or bidirectional control character.
func FuzzRepoOfRemote(f *testing.F) {
	for _, s := range []string{"https://github.com/acme/web.git", "git@github.com:acme/web.git", "ssh://git@github.com/acme/web", "https://user:tok@github.com/acme/web/",
		"/srv/git/repo.git", "https://github.com//", "git@x:/a/b", "https://[::1", "://", "a@b:c/d/e", "https://h/a\u202e/b\x07"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, remote string) {
		got := RepoOfRemote(remote)
		if got == "" {
			return
		}
		fuzzcheck.CheckText(t, "repo", got, maxText)
		owner, name, ok := strings.Cut(got, "/")
		if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(name) == "" || strings.Contains(name, "/") {
			t.Fatalf("RepoOfRemote(%q) = %q, not owner/name", remote, got)
		}
	})
}
