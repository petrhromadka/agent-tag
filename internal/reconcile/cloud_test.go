package reconcile_test

import (
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry/git"
	"github.com/petrhromadka/agent-tag/internal/telemetry/git/gittest"
	"github.com/petrhromadka/agent-tag/internal/telemetry/github"
)

// cloudRun reconciles an audit log export (a file of testdata, "" for none)
// and the repository at repo ("" for none) with the scenario's tags, after
// edit changed the configuration.
func cloudRun(t *testing.T, audit, repo string, edit func(*reconcile.Config)) *reconcile.Report {
	t.Helper()
	cfg := scenario.Config()
	if edit != nil {
		edit(&cfg)
	}
	r := reconcile.New(cfg)
	if audit != "" {
		f, err := os.Open(audit)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		ci := r.AddCloud(reconcile.AuditFormat, audit)
		st, err := github.Read(f, ci.Add)
		if err != nil {
			t.Fatal(err)
		}
		ci.Done(st, "")
	}
	if repo != "" {
		ci := r.AddCloud(reconcile.GitFormat, repo)
		st, err := git.Read(repo, ci.Add)
		if err != nil {
			t.Fatal(err)
		}
		ci.Done(st.CloudStats, "")
	}
	return r.Finish()
}

func session(t *testing.T, rep *reconcile.Report, id string) reconcile.CloudSession {
	t.Helper()
	for _, s := range rep.Cloud.Sessions {
		if s.Session == id {
			return s
		}
	}
	t.Fatalf("no session %s in %+v", id, rep.Cloud.Sessions)
	return reconcile.CloudSession{}
}

func sid(n string) string { return "0a1b2c3d-0000-4000-8000-00000000000" + n }

// TestCloudAgentAuditVerdicts: the audit log fixture, built from GitHub's
// documented event shape, gives the four verdicts, and exactly the seeded
// counts.
func TestCloudAgentAuditVerdicts(t *testing.T) {
	rep := cloudRun(t, "testdata/cloud.audit.json", "", nil)
	c := rep.Cloud
	if c == nil {
		t.Fatal("no cloud section")
	}
	n := c.Counts
	// S1 and S2 verified, S5 of the other owner, S3 outside the repos and S6
	// asked for by someone the tag does not allow, S4 untagged.
	if n.Sessions != 6 || n.Verified != 2 || n.Mine != 2 || n.OtherOwner != 1 || n.ClaimInvalid != 2 || n.Untagged != 1 {
		t.Errorf("counts %+v, want 6 sessions: 2 verified (2 mine), 1 other owner, 2 claim invalid, 1 untagged", n)
	}
	if n.Events != 7 || n.Ignored != 1 || n.Repos != 3 || n.Commits != 0 {
		t.Errorf("counts %+v: want 7 agent events, the dependabot event ignored, 3 repositories", n)
	}
	if in := rep.Inputs[0]; in.Format != reconcile.AuditFormat || in.Events != 9 || in.Skipped != 0 {
		t.Errorf("input %+v: nine records were read", in)
	}
	for _, tc := range []struct {
		n, verdict, reason, tagID string
	}{
		{"1", reconcile.Verified, "", scenario.C1},
		{"2", reconcile.Verified, "", scenario.C2},
		{"3", reconcile.ClaimInvalid, "binding-mismatch:repo", scenario.C1},
		{"4", reconcile.Untagged, "", ""},
		{"5", reconcile.OtherOwner, "", scenario.C3},
		{"6", reconcile.ClaimInvalid, "binding-mismatch:requester", scenario.C1},
	} {
		s := session(t, rep, sid(tc.n))
		if s.Verdict != tc.verdict || s.Reason != tc.reason || s.TagID != tc.tagID {
			t.Errorf("session %s: %s %s tag %s, want %s %s tag %s (%s)", tc.n, s.Verdict, s.Reason, s.TagID, tc.verdict, tc.reason, tc.tagID, s.Detail)
		}
		if s.Evidence != reconcile.EvidenceAudit {
			t.Errorf("session %s: evidence %s", tc.n, s.Evidence)
		}
	}
	s1 := session(t, rep, sid("1"))
	if s1.Events != 2 || s1.Actor != "Copilot" || len(s1.Repos) != 1 || s1.Repos[0] != "acme/web" || s1.Requesters[0] != "github-user:alice" ||
		s1.Owner != "Platform team" || !s1.Mine || s1.CatalogAgent != "GitHub Copilot cloud agent" {
		t.Errorf("session 1: %+v", s1)
	}
	if s := session(t, rep, sid("3")); !strings.Contains(s.Detail, "other-org/site") || !strings.Contains(s.Detail, "acme/*") {
		t.Errorf("session 3 detail %q names neither the repository nor the tag's repos", s.Detail)
	}
	if s := session(t, rep, sid("6")); !strings.Contains(s.Detail, "github-user:mallory") {
		t.Errorf("session 6 detail %q", s.Detail)
	}
	// findings: the untagged session and the session whose token can write workflows
	var untagged, workflow int
	for _, f := range c.Findings {
		switch f.Finding {
		case reconcile.FindingCloudUntagged:
			untagged++
			if f.Session != sid("4") || f.Frameworks == nil {
				t.Errorf("untagged finding %+v", f)
			}
		case reconcile.FindingCloudWorkflowWrite:
			workflow++
			if f.Session != sid("2") || f.Frameworks == nil || !strings.Contains(f.Detail, "workflow") {
				t.Errorf("workflow finding %+v", f)
			}
		}
	}
	if untagged != 1 || workflow != 1 || n.Findings != 2 {
		t.Errorf("findings: %d untagged, %d workflow write, %d in all", untagged, workflow, n.Findings)
	}
	// worst first: claim-invalid, untagged, other-owner, verified
	var order []string
	for _, s := range c.Sessions {
		order = append(order, s.Verdict)
	}
	if got := strings.Join(order, " "); got != "claim-invalid claim-invalid untagged other-owner verified verified" {
		t.Errorf("sessions are ordered %s", got)
	}
	// the catalog's cloud agents that document nothing are listed as such
	if got := strings.Join(c.NoIdentity, ", "); got != "Devin, Jules, Codex cloud" {
		t.Errorf("no identity documented: %s", got)
	}
	scenario.Golden(t, rep, "cloud")
}

// TestCloudAgentGitTrailers: a repository with a commit of each trailer shape
// is attributed as expected, and a forged trailer under a person's name is a
// claim, not verified.
func TestCloudAgentGitTrailers(t *testing.T) {
	repo := gittest.Scenario(t)
	rep := cloudRun(t, "", repo, nil)
	c := rep.Cloud
	n := c.Counts
	if n.Commits != 5 || n.CommitsVerified != 1 || n.CommitsInvalid != 2 || n.CommitsUntagged != 1 || n.CommitsOther != 0 || n.Attributed != 1 {
		t.Errorf("counts %+v, want 5 commits: 1 verified, 2 claim invalid, 1 untagged, 1 attributed", n)
	}
	if n.Sessions != 3 || n.Verified != 1 || n.ClaimInvalid != 2 {
		t.Errorf("counts %+v, want 3 sessions: 1 verified, 2 claim invalid", n)
	}
	by := map[string]reconcile.CloudCommit{}
	for _, cm := range c.Commits {
		by[cm.Subject] = cm
	}
	cop := by["Fix the build"]
	if cop.Verdict != reconcile.Verified || cop.Evidence != reconcile.EvidenceAuthor || cop.TagID != scenario.C1 || !cop.Mine ||
		cop.Session != gittest.SessionCopilot || cop.Requester != "github-user:alice" || cop.CatalogAgent != "GitHub Copilot cloud agent" || cop.Repo != "acme/web" {
		t.Errorf("the Copilot commit: %+v", cop)
	}
	cur := by["Add retries"]
	if cur.Verdict != reconcile.Untagged || cur.Evidence != reconcile.EvidenceAuthor || cur.CatalogAgent != "Cursor Cloud Agents" || cur.Requester != "github-user:bob" {
		t.Errorf("the Cursor commit: %+v", cur)
	}
	forged := by["Pretend an agent did this"]
	if forged.Verdict != reconcile.ClaimInvalid || forged.Reason != reconcile.ReasonTrailerOnly || forged.Evidence != reconcile.EvidenceTrailer || forged.TagID != scenario.C1 ||
		!strings.Contains(forged.Detail, "Mallory") || !strings.Contains(forged.Detail, "trailer") {
		t.Errorf("the forged trailer is a claim and nothing verifies it: %+v", forged)
	}
	cli := by["Tidy the tests"]
	if cli.Verdict != reconcile.ClaimInvalid || cli.Reason != reconcile.ReasonTrailerOnly || cli.Session != gittest.SessionCopilotCLI {
		t.Errorf("the two-block Copilot CLI commit: %+v", cli)
	}
	cl := by["Refactor the loader"]
	if cl.Verdict != "" || cl.Evidence != reconcile.EvidenceTrailer || cl.Kind != "claude-code" {
		t.Errorf("a trailer of an agent that also runs locally is attributed, not judged: %+v", cl)
	}
	if _, ok := by["Update the docs"]; ok {
		t.Error("a person's commit was attributed to an agent")
	}
	if _, ok := by["Bump the lock file"]; ok {
		t.Error("a dependency bot no tag or catalog entry names was attributed to an agent")
	}
	forgedSession := session(t, rep, gittest.SessionForged)
	if forgedSession.Verdict != reconcile.ClaimInvalid || forgedSession.Reason != reconcile.ReasonTrailerOnly || forgedSession.Evidence != reconcile.EvidenceTrailer {
		t.Errorf("the forged session: %+v", forgedSession)
	}
	if s := session(t, rep, gittest.SessionCopilot); s.Verdict != reconcile.Verified || s.Evidence != reconcile.EvidenceAuthor || s.Commits != 1 || s.Events != 1 {
		t.Errorf("the Copilot session: %+v", s)
	}
	var note bool
	for _, x := range c.Notes {
		note = note || strings.Contains(x, "does not authenticate")
	}
	if !note {
		t.Errorf("no note says that git does not authenticate authors: %v", c.Notes)
	}
}

// The audit log and the commits of one session are one session, judged on the
// platform's records.
func TestCloudAgentAuditAndGitJoin(t *testing.T) {
	repo := gittest.Scenario(t)
	rep := cloudRun(t, "testdata/cloud.audit.json", repo, nil)
	s := session(t, rep, gittest.SessionCopilot)
	if s.Verdict != reconcile.Verified || s.Evidence != reconcile.EvidenceAudit || s.Commits != 1 || s.Events != 2 || strings.Join(s.Sources, ",") != "git,github-audit" {
		t.Errorf("the joined session: %+v", s)
	}
	if n := rep.Cloud.Counts; n.Sessions != 8 {
		t.Errorf("%d sessions, want the 6 of the audit log and the 2 only commits name", n.Sessions)
	}
}

// auditOf is an audit log export of one Copilot session at 2026-12-02 09:00 UTC.
func auditOf(repo, user string) string {
	return `[{"@timestamp":1796202000000,"_document_id":"d","action":"pull_request.create","actor":"Copilot","actor_is_agent":true,` +
		`"agent_session_id":"s-1","repo":"` + repo + `","user":"` + user + `"}]`
}

func cloudRunAudit(t *testing.T, audit string, edit func(*reconcile.Config)) *reconcile.Report {
	t.Helper()
	cfg := scenario.Config()
	edit(&cfg)
	r := reconcile.New(cfg)
	ci := r.AddCloud(reconcile.AuditFormat, "inline.json")
	st, err := github.Read(strings.NewReader(audit), ci.Add)
	if err != nil {
		t.Fatal(err)
	}
	ci.Done(st, "")
	return r.Finish()
}

// onlyTags makes the given tags the only ones the reconciler may name an agent
// by.
func onlyTags(tokens ...string) func(*reconcile.Config) {
	return func(c *reconcile.Config) {
		c.Tags = func() []reconcile.TagSource {
			var out []reconcile.TagSource
			for _, tok := range tokens {
				out = append(out, reconcile.TagSource{Token: tok, Source: "test"})
			}
			return out
		}
	}
}

// A tag that is not valid when the session happened does not hold, with the
// reason the process verdicts give; a tag of a key nobody trusts names no one.
func TestCloudAgentTagLifecycle(t *testing.T) {
	session := time.UnixMilli(1796202000000).UTC()
	sign := func(key ed25519.PrivateKey, id string, edit func(*tag.Payload)) (string, string) {
		t.Helper()
		fp := tag.Fingerprint(key.Public().(ed25519.PublicKey))
		p := tag.Payload{V: tag.Version, ID: "agt2_" + fp + "_" + id, KID: fp, Owner: "Platform team", Agent: "copilot-web", Kind: "copilot-cloud-agent",
			IssuedAt: session.Add(-48 * time.Hour).Unix(), ExpiresAt: session.Add(48 * time.Hour).Unix(),
			Identities: []string{"github-actor-agent:Copilot"}, Repos: []string{"acme/*"}}
		if edit != nil {
			edit(&p)
		}
		tok, err := tag.Sign(key, p)
		if err != nil {
			t.Fatal(err)
		}
		return tok, p.ID
	}
	revoke := func(id string, at time.Time) func(*reconcile.Config) {
		return func(c *reconcile.Config) {
			tok, err := tag.SignRevocationList(scenario.Mine, tag.RevocationList{Seq: 9, IssuedAt: at.Unix(), Updated: at.Unix(),
				Revoked: []tag.Revocation{{ID: id, At: at.Unix(), Reason: "retired"}}})
			if err != nil {
				t.Fatal(err)
			}
			rl, err := tag.ParseRevocationList(tok, c.Trust)
			if err != nil {
				t.Fatal(err)
			}
			c.Revocations = tag.Revocations{rl}
		}
	}
	good, goodID := sign(scenario.Mine, "00000000000000a1", nil)
	expired, _ := sign(scenario.Mine, "00000000000000a2", func(p *tag.Payload) { p.ExpiresAt = session.Add(-time.Hour).Unix() })
	future, _ := sign(scenario.Mine, "00000000000000a3", func(p *tag.Payload) { p.IssuedAt = session.Add(time.Hour).Unix() })
	stranger, _ := sign(scenario.Stranger, "00000000000000a4", nil)
	other, _ := sign(scenario.Other, "00000000000000a5", nil)
	for _, tc := range []struct {
		name    string
		audit   string
		cfg     func(*reconcile.Config)
		verdict string
		reason  string
		note    string
	}{
		{"valid", auditOf("acme/web", "alice"), onlyTags(good), reconcile.Verified, "", ""},
		{"repository names compare without regard to case", auditOf("ACME/Web", "alice"), onlyTags(good), reconcile.Verified, "", ""},
		{"owner/* is not a prefix", auditOf("acmecorp/web", "alice"), onlyTags(good), reconcile.ClaimInvalid, "binding-mismatch:repo", ""},
		{"owner/* is not a suffix", auditOf("evil-acme/web", "alice"), onlyTags(good), reconcile.ClaimInvalid, "binding-mismatch:repo", ""},
		{"expired before the session", auditOf("acme/web", "alice"), onlyTags(expired), reconcile.ClaimInvalid, reconcile.ReasonExpired, ""},
		{"issued after the session", auditOf("acme/web", "alice"), onlyTags(future), reconcile.ClaimInvalid, reconcile.ReasonNotYetValid, ""},
		{"revoked before the session", auditOf("acme/web", "alice"), func(c *reconcile.Config) { onlyTags(good)(c); revoke(goodID, session.Add(-time.Hour))(c) }, reconcile.ClaimInvalid, reconcile.ReasonRevoked, ""},
		{"revoked after the session", auditOf("acme/web", "alice"), func(c *reconcile.Config) { onlyTags(good)(c); revoke(goodID, session.Add(time.Hour))(c) }, reconcile.Verified, "", "revoked at"},
		{"another tag that holds wins over one that expired", auditOf("acme/web", "alice"), onlyTags(expired, good), reconcile.Verified, "", ""},
		{"a tag of a key nobody trusts names no agent", auditOf("acme/web", "alice"), onlyTags(stranger), reconcile.Untagged, "", ""},
		{"a trusted key of another owner", auditOf("acme/web", "alice"), onlyTags(other), reconcile.OtherOwner, "", ""},
		{"a tag of mine wins over one of another owner", auditOf("acme/web", "alice"), onlyTags(other, good), reconcile.Verified, "", ""},
		{"no tags", auditOf("acme/web", "alice"), onlyTags(), reconcile.Untagged, "", ""},
	} {
		rep := cloudRunAudit(t, tc.audit, tc.cfg)
		if len(rep.Cloud.Sessions) != 1 {
			t.Errorf("%s: %d sessions", tc.name, len(rep.Cloud.Sessions))
			continue
		}
		s := rep.Cloud.Sessions[0]
		if s.Verdict != tc.verdict || s.Reason != tc.reason {
			t.Errorf("%s: %s %s (%s), want %s %s", tc.name, s.Verdict, s.Reason, s.Detail, tc.verdict, tc.reason)
		}
		if tc.note != "" && !strings.Contains(strings.Join(s.Notes, "; "), tc.note) {
			t.Errorf("%s: notes %v lack %q", tc.name, s.Notes, tc.note)
		}
	}
}

func TestCloudAgentNoTags(t *testing.T) {
	rep := cloudRun(t, "testdata/cloud.audit.json", "", func(c *reconcile.Config) { c.Tags = nil })
	if n := rep.Cloud.Counts; n.Untagged != 6 || n.Verified != 0 || n.ClaimInvalid != 0 {
		t.Errorf("without tags every agent is untagged: %+v", n)
	}
}

// A session whose events carry no id is grouped by actor, repository and
// requester; an event without a time is judged as of now.
func TestCloudAgentSessionWithoutID(t *testing.T) {
	audit := `[{"action":"pull_request.create","actor":"Copilot","actor_is_agent":true,"repo":"acme/web","user":"alice"},
		{"action":"git.push","actor":"Copilot","actor_is_agent":true,"repo":"acme/web","user":"alice"},
		{"action":"git.push","actor":"Copilot","actor_is_agent":true,"repo":"acme/web","user":"bob"}]`
	rep := cloudRunAudit(t, audit, func(*reconcile.Config) {})
	if n := rep.Cloud.Counts; n.Sessions != 2 || n.Verified != 2 {
		t.Errorf("counts %+v, want two sessions without an id, both verified", n)
	}
	if s := rep.Cloud.Sessions[0]; s.Session != "" || !strings.Contains(strings.Join(s.Notes, ";"), "no time") {
		t.Errorf("session %+v", s)
	}
}

// Merging one section gives it back, and merging two that name one session
// lists it once with the worse verdict.
func TestCloudAgentMerge(t *testing.T) {
	audit := cloudRun(t, "testdata/cloud.audit.json", "", nil).Cloud
	again := reconcile.MergeCloud(audit)
	if again.Counts.Sessions != audit.Counts.Sessions || again.Counts.Verified != audit.Counts.Verified ||
		again.Counts.ClaimInvalid != audit.Counts.ClaimInvalid || again.Counts.Untagged != audit.Counts.Untagged || again.Counts.Findings != audit.Counts.Findings ||
		again.Counts.Repos != audit.Counts.Repos {
		t.Errorf("merging one section changed it: %+v, was %+v", again.Counts, audit.Counts)
	}
	// the same audit log, read with no tags: every session is untagged, and the
	// merge keeps the worse verdict of each (a claim that fails over untagged,
	// untagged over verified)
	none := cloudRun(t, "testdata/cloud.audit.json", "", func(c *reconcile.Config) { c.Tags = nil }).Cloud
	both := reconcile.MergeCloud(audit, none)
	if both.Counts.Sessions != 6 || both.Counts.Verified != 0 || both.Counts.ClaimInvalid != 2 || both.Counts.Untagged != 4 || both.Counts.OtherOwner != 0 {
		t.Errorf("merged counts %+v", both.Counts)
	}
	if reconcile.MergeCloud(nil, nil) != nil {
		t.Error("merging nothing gives a section")
	}
}
