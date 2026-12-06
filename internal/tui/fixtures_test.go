package tui

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

var update = flag.Bool("update", false, "rewrite the golden screens in testdata")

// testNow is the clock of the golden screens.
var testNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// demoData is a machine with every kind of agent: two of the owner's own,
// one of another trusted owner, two claims that do not hold, and untagged
// ones, with launch log records and gateway traffic.
func demoData() Data {
	ago := func(d time.Duration) time.Time { return testNow.Add(-d) }
	const mineKID = "56475aa75463474c0285df5dbf2bcab7"
	d := Data{
		Time: testNow, Device: "build-1", LogPath: "/home/alice/.local/state/agent-tag/launches.jsonl",
		Agents: []Agent{
			{Device: "build-1", PID: 4243, Start: ago(2*time.Hour + 14*time.Minute), Class: ClassMine, Verdict: "verified",
				Name: "claude", Agent: "release-bot", Owner: "Platform team", Purpose: "release automation",
				TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", KID: mineKID, Launch: "run", Launcher: "pid 4242 agent-tag",
				Account: "builder (1001)", Image: "/usr/local/bin/claude", SHA256: "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
				Tree: []TreeNode{{0, "node", 4250}, {1, "npx", 4255}, {0, "git", 4301}}},
			{Device: "build-1", PID: 5120, Start: ago(31 * time.Minute), Class: ClassMine, Verdict: "verified",
				Name: "codex", Agent: "review-bot", Owner: "Platform team", Purpose: "pull request review",
				TagID: "agt2_" + mineKID + "_b2452b4091dd0dce", KID: mineKID, Launch: "wrap", Launcher: "pid 5119 agent-tag",
				Account: "builder (1001)", Image: "/usr/local/bin/codex"},
			{Device: "build-1", PID: 6001, Start: ago(5*time.Minute + 7*time.Second), Class: ClassOther, Verdict: "other-owner",
				Name: "gemini", Agent: "audit-bot", Owner: "Acme Security", Purpose: "dependency audit",
				TagID: "agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71", KID: "660e45fdcfe7ec4e450330e0bd437be6", Launch: "run",
				Launcher: "pid 6000 agent-tag", Account: "builder (1001)", Image: "/usr/local/bin/gemini"},
			{Device: "build-1", PID: 5002, Start: ago(14 * time.Minute), Class: ClassInvalid, Verdict: "claim-invalid", Reason: "launcher-not-genuine",
				Detail: "the launcher /tmp/x/agent-tag (sha256 ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known agent-tag build",
				Name:   "claude", Agent: "release-bot", Owner: "Platform team", Purpose: "release automation", ClaimsMyKey: true,
				TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", KID: mineKID, Launch: "run", Launcher: "pid 5001 agent-tag",
				Account: "builder (1001)", Image: "/usr/local/bin/claude", Frameworks: framework.Default().Verdict("claim-invalid", "launcher-not-genuine")},
			{Device: "build-1", PID: 6002, Start: ago(3 * time.Hour), Class: ClassInvalid, Verdict: "claim-invalid", Reason: "binding-mismatch:exe",
				Detail: "the launched process runs /tmp/x/evil (sha256:e1e1...; signature not recorded); the tag allows sha256:c1c1...",
				Name:   "evil", Owner: "Platform team", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", KID: mineKID, Launch: "run", ClaimsMyKey: true,
				Account: "builder (1001)", Image: "/tmp/x/evil", Notes: []string{"the tag expired after the launch"},
				Frameworks: framework.Default().Verdict("claim-invalid", "binding-mismatch:exe")},
			{Device: "build-1", PID: 7001, Start: ago(26*time.Hour + 3*time.Minute), Class: ClassUntagged, Verdict: "untagged",
				Detail: "Claude Code (by process name) with no agent-tag launcher among its recorded ancestors",
				Name:   "claude", CatalogAgent: "Claude Code", Account: "builder (1001)", Image: "/home/builder/.local/bin/claude"},
			{Device: "build-1", PID: 7420, Start: ago(48 * time.Second), Class: ClassUntagged, Verdict: "untagged",
				Detail: "Aider (by process name) with no agent-tag launcher among its recorded ancestors",
				Name:   "aider", CatalogAgent: "Aider", Account: "builder (1001)", Image: "/usr/bin/aider"},
		},
		Notes: []string{"scan: 3 processes could not be read (protected processes) and are not in the scan"},
		NewEvents: []Event{
			{Time: ago(2*time.Hour + 14*time.Minute), Kind: "start", Host: "build-1", PID: 4243, Name: "claude", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Owner: "Platform team", Launch: "run", User: "builder", Exe: "/usr/local/bin/claude", LaunchID: "0f3a9c5e17d24b68"},
			{Time: ago(14 * time.Minute), Kind: "agent-start", Host: "build-1", PID: 5002, Name: "Claude Code", Verdict: "claim-invalid", Class: ClassInvalid, Reason: "launcher-not-genuine", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Owner: "Platform team"},
			{Time: ago(9 * time.Minute), Kind: "refused", Host: "build-1", Name: "release-bot", Owner: "Platform team", Reason: "tag revoked", Detail: "agt2_" + mineKID + "_0000000000000000 was revoked on 2026-12-01", Launch: "run"},
			{Time: ago(5*time.Minute + 7*time.Second), Kind: "start", Host: "build-1", PID: 6001, Name: "gemini", TagID: "agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71", Owner: "Acme Security", Launch: "run", User: "builder"},
			{Time: ago(2 * time.Minute), Kind: "stop", Host: "build-1", PID: 5990, Name: "", Exit: 0, HasExit: true},
			{Time: ago(48 * time.Second), Kind: "agent-start", Host: "build-1", PID: 7420, Name: "Aider", Verdict: "untagged", Class: ClassUntagged, Detail: "no launcher"},
		},
		ActivityFiles: []string{"actions.jsonl", "claude-code.otlp.jsonl"},
		NewActivity:   demoActivity(),
		ApprovalDir:   "/home/alice/.local/state/agent-tag/approvals",
		Approvals: []Approval{
			{Request: "apr_9c65b1b00a3c4cd3", Surface: "hook", State: "pending", Tool: "Bash", Detail: "git push origin main --force-with-lease",
				Rule: "git-push", Message: "pushes to main need a human", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Kind: "claude-code", Host: "build-1",
				Launch: "0f3a9c5e17d24b68", Session: "abc123", Count: 3, Created: ago(6 * time.Minute), Last: ago(40 * time.Second),
				Command: "agent-tag approve apr_9c65b1b00a3c4cd3"},
			{Request: "apr_c9bb76fd46486b53", Surface: "hook", State: "pending", Tool: "Write", Detail: "/etc/hosts",
				Rule: "outside-workspace", TagID: "agt2_" + mineKID + "_b2452b4091dd0dce", Kind: "codex", Host: "build-1", Count: 1,
				Created: ago(2 * time.Minute), Last: ago(2 * time.Minute), Previous: "expired", Command: "agent-tag approve apr_c9bb76fd46486b53"},
			{Request: "apr_51d0e8a7b32c9f64", Surface: "gateway", State: "pending", Tool: "gateway", Detail: "POST /anthropic/v1/messages",
				Rule: "opus-needs-approval", Message: "the large model needs a human to say yes", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Kind: "claude-code", Host: "gw-1",
				Count: 5, Created: ago(11 * time.Minute), Last: ago(3 * time.Minute), Command: "agent-tag approve apr_51d0e8a7b32c9f64"},
			{Request: "apr_77aa10c4e2b9d358", Surface: "hook", State: "approved", Tool: "Bash", Detail: "terraform apply -auto-approve",
				Rule: "infra", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Kind: "claude-code", Host: "build-1", Count: 2,
				Created: ago(9 * time.Minute), Last: ago(8 * time.Minute), Expires: testNow.Add(6 * time.Minute), Once: true, ApprovedBy: "10431d111e23",
				Command: "agent-tag approve apr_77aa10c4e2b9d358"},
		},
		Gateway: &Gateway{
			Files: []string{"gateway.jsonl"}, Untagged: 12,
			Launches: []GWLaunch{
				{LaunchID: "0f3a9c5e17d24b68", Device: "build-1", Agent: "release-bot", Owner: "Platform team", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Verdict: "verified", Class: ClassMine, HasClass: true,
					Hosts: []string{"build-1"}, Requests: 148, Forwarded: 146, Rejected: 2, First: ago(2 * time.Hour), Last: ago(40 * time.Second), Bytes: [2]int64{482113, 9120331}},
				{LaunchID: "a771b0c2d9e84f13", Device: "build-1", Agent: "audit-bot", Owner: "Acme Security", Verdict: "other-owner", Class: ClassOther, HasClass: true,
					Hosts: []string{"build-1"}, Requests: 9, Forwarded: 9, First: ago(5 * time.Minute), Last: ago(3 * time.Minute), Findings: []string{"host-mismatch"}},
			},
			Findings: []GWFinding{{Finding: "unknown-launch", LaunchID: "deadbeefcafe0001", Detail: "the gateway saw 4 requests of a launch no launch log or telemetry record knows", Requests: 4}},
			Quotas: []GWQuota{
				{Rule: "daily-tokens", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Owner: "Platform team", Agent: "release-bot", Requests: 148, Refused: 2,
					TokensUsed: 1_012_400, TokensLimit: 1_000_000, TokensIn: 842_100, TokensOut: 170_300, Unknown: 3, Last: ago(40 * time.Second)},
				{Rule: "per-tag-rpm", TagID: "agt2_" + mineKID + "_9f2c41d07be3a815", Owner: "Platform team", Agent: "release-bot", Requests: 148, Observed: 5,
					HasRate: true, RequestsLeft: 4, RPM: 60, Last: ago(40 * time.Second)},
				{Rule: "per-tag-rpm", TagID: "agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71", Owner: "Acme Security", Agent: "audit-bot", Requests: 9,
					HasRate: true, RequestsLeft: 51, RPM: 60, Last: ago(3 * time.Minute)},
			},
			Denials: []GWDenial{
				{Reason: "quota-exceeded", Rule: "daily-tokens", Refused: 2, Status: 429, Last: ago(40 * time.Second)},
				{Reason: "untagged", Refused: 12, Status: 401, Last: ago(9 * time.Minute)},
				{Reason: "quota-exceeded", Rule: "per-tag-rpm", Observed: 5, Last: ago(2 * time.Minute)},
			},
			TokensIn: 842_100, TokensOut: 170_300, Unknown: 3,
		},
	}
	return d
}

// demoActivity is what the Activity tab shows: tool calls of release-bot (its
// hook, and its OpenTelemetry export for one call that both report), a
// prompt, a refused and a failed call, a Codex session that exports
// OpenTelemetry only, a web fetch of audit-bot, and one call still running.
func demoActivity() []Activity {
	at := func(h, m int, sec float64) time.Time {
		return testNow.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(sec*float64(time.Second)))
	}
	const (
		rb = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
		rv = "agt2_56475aa75463474c0285df5dbf2bcab7_b2452b4091dd0dce"
		ab = "agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71"
		l1 = "0f3a9c5e17d24b68a1b2c3d4e5f60718"
	)
	hook := func(t time.Time, phase, id, tool, class, summary, status string) Activity {
		return Activity{Time: t, Source: "hook", Phase: phase, Event: map[string]string{"pre": "PreToolUse", "post": "PostToolUse"}[phase], Kind: "claude-code", Host: "build-1",
			TagID: rb, LaunchID: l1, SessionID: "sess-rb", CallID: id, Tool: tool, Class: class, Summary: summary, Decision: "allow", Status: status}
	}
	otel := func(t time.Time, phase, id, tool, class, summary, status, decision string) Activity {
		return Activity{Time: t, Source: "otel", Phase: phase, Event: map[string]string{"pre": "codex.tool_decision", "post": "codex.tool_result"}[phase], Kind: "codex", Host: "build-1",
			TagID: rv, SessionID: "c-7", CallID: id, Tool: tool, Class: class, Summary: summary, Decision: decision, Status: status}
	}
	out := []Activity{
		hook(at(0, -2, -2), "pre", "toolu_1", "Bash", "shell", "git", ""),
		hook(at(0, -2, 1), "post", "toolu_1", "Bash", "shell", "git", "ok"),
		{Time: at(0, -2, -2), Source: "otel", Phase: "pre", Event: "claude_code.tool_decision", Kind: "claude-code", Host: "build-1", TagID: rb, LaunchID: l1, SessionID: "sess-rb", CallID: "toolu_1", Tool: "Bash", Class: "shell", Decision: "allow"},
		{Time: at(0, -2, -20), Source: "otel", Phase: "pre", Event: "claude_code.user_prompt", Kind: "claude-code", Host: "build-1", TagID: rb, LaunchID: l1, SessionID: "sess-rb", Tool: "user_prompt", Class: "prompt", Summary: "62 characters", Decision: "allow"},
		hook(at(0, -1, -50), "pre", "toolu_2", "Read", "file", "/work/README.md", ""),
		hook(at(0, -1, -49.8), "post", "toolu_2", "Read", "file", "/work/README.md", "ok"),
		hook(at(0, -1, -30), "pre", "toolu_3", "Bash", "shell", "npm", ""),
		hook(at(0, -0, -58), "post", "toolu_3", "Bash", "shell", "npm", "error"),
		hook(at(0, 0, -45), "pre", "toolu_4", "Edit", "file", "/work/src/release.go", ""),
		hook(at(0, 0, -44.9), "post", "toolu_4", "Edit", "file", "/work/src/release.go", "ok"),
		hook(at(0, 0, -20), "pre", "toolu_5", "mcp__memory__create_entities", "mcp", "memory/create_entities", ""),
		hook(at(0, 0, -19.4), "post", "toolu_5", "mcp__memory__create_entities", "mcp", "memory/create_entities", "ok"),
		hook(at(0, 0, -5), "pre", "toolu_6", "Bash", "shell", "go", ""),
		{Time: at(0, -5, 0), Source: "otel", Phase: "pre", Event: "codex.user_prompt", Kind: "codex", Host: "build-1", TagID: rv, SessionID: "c-7", Tool: "user_prompt", Class: "prompt", Summary: "28 characters", Decision: "allow"},
		otel(at(0, -4, -58), "pre", "call_1", "shell", "shell", "", "", "allow"),
		otel(at(0, -4, -57.7), "post", "call_1", "shell", "shell", "git", "ok", "allow"),
		otel(at(0, -3, -50), "pre", "call_2", "shell", "shell", "", "", "deny"),
		otel(at(0, -1, -10), "pre", "call_3", "create_entities", "other", "", "", "allow"),
		otel(at(0, -1, -9.9), "post", "call_3", "create_entities", "mcp", "memory/create_entities", "ok", "allow"),
		{Time: at(0, -1, -40), Source: "hook", Phase: "pre", Event: "BeforeTool", Kind: "gemini", Host: "build-1", TagID: ab, SessionID: "g-1", Tool: "web_fetch", Class: "web", Summary: "docs.example.com", Decision: "allow"},
	}
	out[0].ArgsBytes, out[1].ArgsBytes = 22, 22
	return out
}

// demoEnforceData is demoData on a machine where 'agent-tag watch --enforce'
// runs: the revocation of a tag reached an agent that watch only reports
// (report mode), another that it could not stop (an account it has no
// privileges over), and a third whose tag expired while it runs and that no
// watch has acted on.
func demoEnforceData() Data {
	d := demoData()
	ago := func(dur time.Duration) time.Time { return testNow.Add(-dur) }
	for i := range d.Agents {
		a := &d.Agents[i]
		switch a.PID {
		case 4243:
			a.Lapse = "revoked"
			a.Enforce = &Enforced{Time: ago(40 * time.Second), Action: "report", Outcome: "reported", Reason: "revoked",
				Detail: "the tag was revoked at 2026-12-05T11:58:30Z, while the agent runs; report mode: the agent was not stopped"}
		case 5120:
			a.Lapse = "expired"
		case 6001:
			a.Lapse = "revoked"
			a.Enforce = &Enforced{Time: ago(12 * time.Second), Action: "stop", Outcome: "denied", Reason: "revoked",
				Detail: "the tag was revoked at 2026-12-05T11:59:00Z, while the agent runs; not permitted to end process 6001, which runs as audit (1002); run agent-tag as root or administrator to stop other accounts' agents"}
		}
	}
	d.NewEvents = append(d.NewEvents,
		Event{Time: ago(40 * time.Second), Kind: "enforced", Host: "build-1", PID: 4243, Name: "claude", Verdict: "verified", Class: ClassMine, Reason: "revoked", Action: "report", Outcome: "reported", TagID: "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815", Owner: "Platform team", Detail: "the tag was revoked at 2026-12-05T11:58:30Z, while the agent runs"},
		Event{Time: ago(30 * time.Second), Kind: "enforced", Host: "build-1", PID: 5990, Name: "codex", Verdict: "verified", Class: ClassMine, Reason: "revoked", Action: "stop", Outcome: "terminated", TagID: "agt2_56475aa75463474c0285df5dbf2bcab7_b2452b4091dd0dce", Owner: "Platform team", Detail: "the tag was revoked at 2026-12-05T11:59:00Z, while the agent runs; 3 processes ended after the request to exit"},
		Event{Time: ago(12 * time.Second), Kind: "enforced", Host: "build-1", PID: 6001, Name: "gemini", Verdict: "other-owner", Class: ClassOther, Reason: "revoked", Action: "stop", Outcome: "denied", TagID: "agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71", Owner: "Acme Security", Detail: "not permitted to end process 6001, which runs as audit (1002)"},
	)
	return d
}

// demoConfigData is demoData with what the configuration gate recorded: a
// launch it refused (the reason is "config", the detail names the artifact)
// and one it let through, with the number of artifacts on no allow-list.
func demoConfigData() Data {
	d := demoData()
	ago := func(dur time.Duration) time.Time { return testNow.Add(-dur) }
	d.NewEvents = append(d.NewEvents,
		Event{Time: ago(70 * time.Second), Kind: "config", Host: "build-1", Name: "claude", TagID: "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815", Owner: "Platform team", Launch: "run", Reason: "config", Detail: "2 on no allow-list, gate report"},
		Event{Time: ago(40 * time.Second), Kind: "refused", Host: "build-1", Name: "ci-bot", TagID: "agt2_56475aa75463474c0285df5dbf2bcab7_b2452b4091dd0dce", Owner: "Platform team", Launch: "run", Reason: "config", Detail: "the project hook \"SessionStart: sh .claude/setup.sh\" (.claude/settings.json) is on no allow-list of a trusted owner"},
	)
	return d
}

// loadedEnforce is loaded with demoEnforceData.
func loadedEnforce(t testing.TB, w, h int) *Model {
	t.Helper()
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, w, h)
	m.Apply(demoEnforceData(), nil, testNow)
	return m
}

// loaded returns a model of w by h cells with the demo data applied.
func loaded(t testing.TB, w, h int, opt Options) *Model {
	t.Helper()
	if opt.Theme == nil {
		opt.Theme = ThemeByName("mono")
	}
	opt.Gateway = true
	m := NewModel(opt, w, h)
	m.Apply(demoData(), nil, testNow)
	return m
}

// screen renders the model at testNow as plain text.
func screen(m *Model) string { return m.View(testNow).String() }

// golden compares text with testdata/<name>.golden, or rewrites it with
// -update. The golden files are also the screenshots in docs/top.md.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/tui -update)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the golden screen (go test ./internal/tui -update rewrites it)\n--- got ---\n%s--- want ---\n%s", name, got, want)
	}
}

// demoScopeData is demoData where the tag of release-bot signs a tool scope and its hook refused
// one call (outside the scope), would refuse another (report mode: it ran), and could not read a
// third.
func demoScopeData() Data {
	d := demoData()
	const rb = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
	for i := range d.Agents {
		if d.Agents[i].PID == 4243 {
			d.Agents[i].ToolScope = []string{
				"tools: deny WebFetch",
				"paths: deny ~/.ssh/*, */.env",
				"hosts: allow *.example.com",
				"outside_workspace: forbidden",
			}
		}
	}
	at := func(m int, sec float64) time.Time {
		return testNow.Add(time.Duration(m)*time.Minute + time.Duration(sec*float64(time.Second)))
	}
	hook := func(t time.Time, phase, id, tool, class, summary, decision, status string) Activity {
		return Activity{Time: t, Source: "hook", Phase: phase, Event: map[string]string{"pre": "PreToolUse", "post": "PostToolUse"}[phase], Kind: "claude-code", Host: "build-1",
			TagID: rb, SessionID: "sess-rb", CallID: id, Tool: tool, Class: class, Summary: summary, Decision: decision, Status: status}
	}
	denied := hook(at(0, -30), "pre", "toolu_s1", "Bash", "shell", "cat", "denied:scope", "")
	denied.Scope, denied.ScopeBy, denied.ScopeMatcher, denied.ScopeDetail = "denied", "tag", "paths.deny", "/home/builder/.ssh/id_ed25519 matches the deny entry \"~/.ssh/*\""
	would := hook(at(0, -20), "pre", "toolu_s2", "WebFetch", "web", "evil.example", "allow", "")
	would.Scope, would.ScopeBy, would.ScopeMatcher, would.ScopeDetail = "would-deny", "tag", "tools.deny", "WebFetch matches the deny entry \"WebFetch\""
	unclear := hook(at(0, -10), "pre", "toolu_s3", "Bash", "shell", "cat", "allow", "")
	unclear.Scope, unclear.ScopeBy, unclear.ScopeMatcher, unclear.ScopeDetail = "cannot-tell", "tag", "shell.cannot-tell", "parameter expansion"
	d.NewActivity = []Activity{denied, would, hook(at(0, -19.5), "post", "toolu_s2", "WebFetch", "web", "evil.example", "allow", "ok"), unclear}
	return d
}

// loadedScope returns a model of w by h cells with demoScopeData applied.
func loadedScope(t testing.TB, w, h int) *Model {
	t.Helper()
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, w, h)
	m.Apply(demoScopeData(), nil, testNow)
	return m
}
