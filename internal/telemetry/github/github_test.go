package github_test

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/github"
)

// The members of an agent event are those of GitHub's documentation of the
// audit log events for agents: actor_is_agent, agent_session_id and user.
const (
	agentEvent = `{"@timestamp":1796202000000,"_document_id":"d1","action":"pull_request.create","actor":"Copilot","actor_id":198982749,` +
		`"actor_is_agent":true,"actor_is_bot":true,"agent_session_id":"0a1b2c3d-0000-4000-8000-000000000001","org":"acme","repo":"acme/web","user":"alice",` +
		`"programmatic_access_type":"GitHub App server-to-server token","token_scopes":"repo,workflow"}`
	humanEvent = `{"@timestamp":1796202300000,"action":"repo.create","actor":"alice","actor_is_bot":false,"repo":"acme/web"}`
	botEvent   = `{"@timestamp":1796202600000,"action":"pull_request.create","actor":"dependabot[bot]","actor_is_bot":true,"repo":"acme/web"}`
	sessionEv  = `{"@timestamp":1796202900000,"action":"git.push","actor":"someone","agent_session_id":"s-9","repository":"acme/api"}`
)

func read(t *testing.T, input string) ([]telemetry.CloudEvent, telemetry.CloudStats, error) {
	t.Helper()
	var got []telemetry.CloudEvent
	st, err := github.Read(strings.NewReader(input), func(e telemetry.CloudEvent) error { got = append(got, e); return nil })
	return got, st, err
}

// TestGitHubAuditFormats: every way 'gh api' and the export write an audit log
// reads the same events.
func TestGitHubAuditFormats(t *testing.T) {
	events := []string{agentEvent, humanEvent, botEvent, sessionEv}
	cases := map[string]string{
		"one array":              "[" + strings.Join(events, ",") + "]",
		"ndjson":                 strings.Join(events, "\n"),
		"ndjson with CRLF":       strings.Join(events, "\r\n") + "\r\n",
		"pages (paginate)":       "[" + strings.Join(events[:2], ",") + "]\n[" + strings.Join(events[2:], ",") + "]",
		"array of pages":         "[[" + strings.Join(events[:2], ",") + "],[" + strings.Join(events[2:], ",") + "]]",
		"with a byte order mark": "\xef\xbb\xbf[" + strings.Join(events, ",") + "]",
	}
	for name, input := range cases {
		got, st, err := read(t, input)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// the human event and the plain bot (no agent flag, no session id) are
		// counted and dropped; the bot is a candidate, so it is kept
		if st.Records != 4 || st.Skipped != 0 {
			t.Errorf("%s: %d records, %d skipped, want 4 and 0", name, st.Records, st.Skipped)
		}
		if len(got) != 3 {
			t.Errorf("%s: %d events, want 3 (the agent, the bot and the session)", name, len(got))
			continue
		}
		a := got[0]
		if a.Source != telemetry.SourceGitHubAudit || a.Actor != "Copilot" || !a.ActorIsAgent || !a.ActorIsBot ||
			a.AgentSession != "0a1b2c3d-0000-4000-8000-000000000001" || a.Requester != "alice" || a.Repo != "acme/web" ||
			a.Org != "acme" || a.Action != "pull_request.create" || a.ID != "d1" {
			t.Errorf("%s: agent event %+v", name, a)
		}
		if a.Time.UTC().Format("2006-01-02T15:04:05Z") != "2026-12-02T09:00:00Z" {
			t.Errorf("%s: time %v", name, a.Time)
		}
		if !a.WorkflowWrite || a.TokenScopes != "repo,workflow" {
			t.Errorf("%s: the workflow scope was not read: %+v", name, a)
		}
		if got[1].Actor != "dependabot[bot]" || got[1].ActorIsAgent {
			t.Errorf("%s: bot event %+v", name, got[1])
		}
		if got[2].AgentSession != "s-9" || got[2].Repo != "acme/api" {
			t.Errorf("%s: session event %+v (repository is read when repo is absent)", name, got[2])
		}
	}
}

func TestGitHubAuditFlexibleValues(t *testing.T) {
	got, _, err := read(t, `[{"@timestamp":"2026-12-02T09:00:00Z","action":"x","actor":"Copilot","actor_is_agent":"true","user":42,"token_scopes":["repo","workflow"]},
		{"created_at":1796202000,"action":"y","actor":"Copilot","actor_is_agent":true,"token_scopes":null}]`)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v, %d events", err, len(got))
	}
	if !got[0].ActorIsAgent || got[0].Requester != "42" || !got[0].WorkflowWrite || got[0].Time.Year() != 2026 {
		t.Errorf("string flags, number user, array scopes: %+v", got[0])
	}
	if got[1].Time.IsZero() || got[1].WorkflowWrite {
		t.Errorf("created_at in seconds: %+v", got[1])
	}
}

func TestGitHubWorkflowWriteScopes(t *testing.T) {
	for scopes, want := range map[string]bool{
		"repo,workflow":                  true,
		"workflow":                       true,
		"repo workflow gist":             true,
		"WORKFLOW":                       true,
		"contents:write,workflows:write": true,
		"workflows=write":                true,
		"repo,write:packages":            false,
		"workflows:read":                 false,
		"workflow-runs":                  false,
		"":                               false,
	} {
		if got := github.GrantsWorkflowWrite(scopes); got != want {
			t.Errorf("GrantsWorkflowWrite(%q) = %v, want %v", scopes, got, want)
		}
	}
}

// Records that are not events are counted and skipped, and input that is no
// export is an error.
func TestGitHubAuditBadInput(t *testing.T) {
	got, st, err := read(t, agentEvent+"\n"+`"just a string"`+"\n"+`{"no":"action"}`+"\n"+`[1,2]`+"\n"+agentEvent)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || st.Records != 6 || st.Skipped != 4 || st.SkippedWhy == "" {
		t.Errorf("%d events, %+v", len(got), st)
	}
	for name, in := range map[string]string{
		"empty":        "",
		"not json":     "action,actor\npull_request.create,Copilot\n",
		"truncated":    `[{"action":"x","actor":"Copilot"`,
		"deep nesting": `[[[[{"action":"x"}]]]]`,
	} {
		if _, _, err := read(t, in); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

// A hostile record is bounded and cleaned.
func TestGitHubAuditHostileText(t *testing.T) {
	huge := strings.Repeat("A", 100000)
	got, _, err := read(t, `{"action":"x","actor":"`+huge+`","actor_is_agent":true,"user":"a\u202eb\u0007c","repo":"o/r"}`)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v, %d", err, len(got))
	}
	if n := len([]rune(got[0].Actor)); n > 301 {
		t.Errorf("actor of %d characters is not bounded", n)
	}
	if strings.ContainsAny(got[0].Requester, "\u202e\a") || got[0].Requester != "ab c" {
		t.Errorf("requester %q", got[0].Requester)
	}
}
