package github_test

import (
	"io"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/github"
)

// FuzzRead: for any bytes, the GitHub audit log reader (a JSON array, NDJSON,
// pages from 'gh api --paginate', an array of pages) never panics, reads the
// same bytes the same way twice, stops at the error of the function it emits
// to, counts at most as many skipped records as records, and emits only events
// of its source that name an action and keep every text within 300 runes
// without a control or bidirectional control character, however hostile the
// record. An event is a platform's claim about an actor, not a verdict, and
// the reader takes an io.Reader, so it writes no file.
func FuzzRead(f *testing.F) {
	events := []string{agentEvent, humanEvent, botEvent, sessionEv}
	for _, s := range []string{
		"[" + strings.Join(events, ",") + "]",
		strings.Join(events, "\n"),
		strings.Join(events, "\r\n") + "\r\n",
		"[[" + strings.Join(events[:2], ",") + "],[" + strings.Join(events[2:], ",") + "]]",
		"\xef\xbb\xbf[" + strings.Join(events, ",") + "]",
		`[{"@timestamp":"2026-12-02T09:00:00Z","action":"x","actor":"Copilot","actor_is_agent":"true","user":42,"token_scopes":["repo","workflow"]}]`,
		`{"action":"x","actor":"` + strings.Repeat("A", 5000) + `","actor_is_agent":true,"user":"a\u202eb\u0007c","repo":"o/r"}`,
		`[[[[{"action":"x"}]]]]`,
		`{"action":"x","actor_is_bot":true,"@timestamp":1e999,"created_at":"-1"}`,
	} {
		f.Add([]byte(s))
	}
	for _, s := range fuzzcheck.Malformed() {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.Body(t, data, func(r io.Reader, emit func(telemetry.CloudEvent) error) error {
			st, err := github.Read(r, emit)
			if st.Skipped > st.Records || st.Records < 0 {
				t.Fatalf("%d records, %d skipped", st.Records, st.Skipped)
			}
			return err
		}, func(t *testing.T, e telemetry.CloudEvent) {
			t.Helper()
			if e.Source != telemetry.SourceGitHubAudit || e.Action == "" {
				t.Fatalf("an event of source %q without an action: %+v", e.Source, e)
			}
			for field, s := range map[string]string{"id": e.ID, "repo": e.Repo, "action": e.Action, "actor": e.Actor, "session": e.AgentSession,
				"user": e.Requester, "org": e.Org, "scopes": e.TokenScopes, "access": e.AccessType} {
				fuzzcheck.CheckText(t, field, s, 300)
			}
		})
	})
}

// FuzzGrantsWorkflowWrite: for any scope text, GrantsWorkflowWrite never
// panics and is true only for text that names a workflow scope.
func FuzzGrantsWorkflowWrite(f *testing.F) {
	for _, s := range []string{"repo,workflow", "workflows:read", "contents:write,workflows:write", "workflows=write", "", "WORKFLOW", "\x00workflow"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, scopes string) {
		if github.GrantsWorkflowWrite(scopes) && !strings.Contains(strings.ToLower(scopes), "workflow") {
			t.Fatalf("%q grants workflow write without naming workflow", scopes)
		}
	})
}
