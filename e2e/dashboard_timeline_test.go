package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
)

// TestDashboardTimelineApprovals runs a stub agent whose hook has an enforce-mode policy with three
// require_approval rules (the seeded policy of docs/approvals.md): three calls are held, one plain call
// runs. A person approves one of them with the real 'agent-tag approve'. The timeline of the launch must
// then say Approved for that call and Waiting for the other two (never "denied"), each with the request id,
// the rule, its message and the call as 'approve' prints it, and the Approvals page must name the owner and
// the agent of each request and the launch it belongs to, so that each side links to the other.
func TestDashboardTimelineApprovals(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	owner.keygen()
	owner.mustDo("keygen", "--approver")
	writeFile(t, filepath.Join(owner.home, approval.PolicyFileName), approvalPolicyDoc)
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agent := selfExe(t)
	id, _ := owner.issue("--kind", "claude-code", "--purpose", "approvals e2e", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")

	call := func(n int, tool, input string) string {
		return fmt.Sprintf(`{"session_id":"s","cwd":"/work","hook_event_name":"PreToolUse","tool_name":%q,"tool_input":%s,"tool_use_id":"toolu_%d"}`, tool, input, n)
	}
	var specs []hookSpec
	for _, in := range []string{
		call(1, "Bash", `{"command":"go test ./..."}`),
		call(2, "Bash", `{"command":"git push origin main"}`),
		call(3, "Read", `{"file_path":"/etc/hosts"}`),
		call(4, "mcp__prod-db__query", `{"sql":"select 1"}`),
	} {
		specs = append(specs, hookSpec{Args: []string{bin, "hook", "PreToolUse", "--agent", "claude-code"}, Input: in})
	}
	enc, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, stop := filepath.Join(dir, "hooks.json"), filepath.Join(dir, "stop")
	writeFile(t, stop, "")
	owner.extra = []string{approval.EnvDir + "=" + filepath.Join(dir, "approvals"), helperEnv + "=hook", "E2E_HOOKS=" + string(enc), "E2E_OUT=" + out, "E2E_STOP=" + stop}
	owner.mustDo("run", "--tag", id, "--", agent)
	owner.extra = owner.extra[:1] // the approvals directory only: the dashboard reads it too

	var rep hookReport
	if err := json.Unmarshal(readFile(t, out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 4 {
		t.Fatalf("the agent ran %d hooks, want 4", len(rep.Results))
	}
	var requests []string
	for i, want := range []int{0, 2, 2, 2} {
		if rep.Results[i].Code != want {
			t.Fatalf("hook %d exited %d, want %d\n%s", i, rep.Results[i].Code, want, rep.Results[i].Stderr)
		}
		if want == 2 {
			rid := requestID.FindString(rep.Results[i].Stderr)
			if rid == "" {
				t.Fatalf("hook %d printed no request id:\n%s", i, rep.Results[i].Stderr)
			}
			requests = append(requests, rid)
		}
	}
	pushRequest := requests[0]
	owner.mustDo("approve", pushRequest, "--ttl", "2h", "--yes")

	var launch string
	for _, r := range owner.launchLog() {
		if r.Event == "start" {
			launch = r.LaunchID
		}
	}
	if !launchIDRe.MatchString(launch) {
		t.Fatalf("no launch id in the launch log")
	}

	addr, token := serveDashboard(t, owner)
	client := &http.Client{Timeout: 30 * time.Second}
	get := func(path string, v any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d\n%s", path, res.StatusCode, body)
		}
		if err := json.Unmarshal(body, v); err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
	}

	var tl struct {
		Events []struct {
			Kind, Tool, Decision, Tone string
			Approval                   *struct {
				Gate, State, Request, Rule, Message, Call, Until, Command string
			} `json:"approval"`
		} `json:"events"`
	}
	get("/api/timeline?launch="+launch, &tl)
	states := map[string]int{}
	calls := 0
	for _, e := range tl.Events {
		if e.Kind != "tool" {
			continue
		}
		calls++
		if e.Approval == nil {
			if e.Tool != "Bash" || e.Decision != "allow" {
				t.Errorf("a call no rule holds: %+v", e)
			}
			continue
		}
		a := e.Approval
		states[a.State]++
		if a.Gate != "required" || a.Request == "" || a.Rule == "" || a.Call == "" {
			t.Errorf("approval of %s: %+v", e.Tool, a)
		}
		// The record's word for a held call is "deny"; the page must not show a held call as a denial,
		// so its tone is a warning while it waits and none once a person approved it.
		switch a.State {
		case "waiting":
			if e.Tone != "warn" || !strings.Contains(a.Command, "agent-tag approve "+a.Request) {
				t.Errorf("waiting call: tone %q, command %q", e.Tone, a.Command)
			}
		case "approved":
			if e.Tone != "" || a.Request != pushRequest || a.Call != "Bash: git push origin main" || a.Rule != "git-push" || a.Message != "pushes need a human" {
				t.Errorf("approved call: tone %q, %+v", e.Tone, a)
			}
			if until, err := time.Parse(time.RFC3339, a.Until); err != nil || time.Until(until) < time.Hour {
				t.Errorf("approved until %q (%v), want about two hours from now", a.Until, err)
			}
		}
	}
	if calls != 4 || states["approved"] != 1 || states["waiting"] != 2 || len(states) != 2 {
		t.Errorf("%d tool calls, states %v; want 4 calls, 1 approved and 2 waiting", calls, states)
	}

	var ap struct {
		Requests []struct {
			Request string `json:"request"`
			State   string `json:"state"`
			Owner   string `json:"owner"`
			Agent   string `json:"agent"`
			Launch  string `json:"launch_id"`
		} `json:"requests"`
	}
	get("/api/approvals", &ap)
	if len(ap.Requests) != 3 {
		t.Fatalf("%d requests: %+v", len(ap.Requests), ap.Requests)
	}
	for _, r := range ap.Requests {
		if r.Owner != "Petr Hromádka" || r.Agent != "release-bot" || r.Launch != launch {
			t.Errorf("request %s names owner %q, agent %q, launch %q; want the tag's owner and agent and launch %s", r.Request, r.Owner, r.Agent, r.Launch, launch)
		}
		if (r.State == "approved") != (r.Request == pushRequest) {
			t.Errorf("request %s is %s", r.Request, r.State)
		}
	}
}

// TestDashboardTimeline runs a stub agent under 'agent-tag run' that calls the tool hook the way an agent does,
// then starts the real dashboard on the same state and reads the activity timeline of the launch from its API:
// the launch and its stop come from the launch log, the two tool calls (a before and an after record are one
// call) from the action log that sits next to it, and the sources that were not set up (a gateway log, an
// inventory baseline, watch) are not recorded, each with the command that records it.
func TestDashboardTimeline(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agent := selfExe(t)
	id, _ := owner.issue("--kind", "claude-code", "--purpose", "timeline e2e", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")

	hook := func(event, input string) hookSpec {
		return hookSpec{Args: []string{bin, "hook", event, "--agent", "claude-code"}, Input: input}
	}
	specs, err := json.Marshal([]hookSpec{hook("PreToolUse", toolPre), hook("PostToolUse", toolPost), hook("PostToolUseFailure", toolFail)})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, stop := filepath.Join(dir, "hooks.json"), filepath.Join(dir, "stop")
	if err := os.WriteFile(stop, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	owner.extra = []string{helperEnv + "=hook", "E2E_HOOKS=" + string(specs), "E2E_OUT=" + out, "E2E_STOP=" + stop}
	owner.mustDo("run", "--tag", id, "--", agent)
	var launch string
	for _, r := range owner.launchLog() {
		if r.Event == "start" {
			launch = r.LaunchID
		}
	}
	if !launchIDRe.MatchString(launch) {
		t.Fatalf("no launch id in the launch log")
	}
	owner.extra = nil

	c := owner.cmd("dashboard", "--listen", "127.0.0.1:0")
	outb, errb := &lockedBuffer{}, &lockedBuffer{}
	c.Stdout, c.Stderr = outb, errb
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = c.Wait(); close(exited) }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = c.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("dashboard stdout:\n%s\nstderr:\n%s", outb.String(), errb.String())
		}
	})
	var link string
	waitFor(t, "the dashboard to print its URL", func() bool {
		if m := regexp.MustCompile(`Open\s+(http://\S+)`).FindStringSubmatch(outb.String()); m != nil {
			link = m[1]
			return true
		}
		return false
	})
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	token := u.Query().Get("token")
	client := &http.Client{Timeout: 30 * time.Second}
	get := func(path string, v any) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+u.Host+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if v != nil && res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, v); err != nil {
				t.Fatalf("GET %s: %v\n%s", path, err, body)
			}
		}
		return res.StatusCode
	}

	var tl struct {
		LaunchID string `json:"launch_id"`
		Card     struct {
			Owner   string `json:"owner"`
			Purpose string `json:"purpose"`
			State   string `json:"state"`
			TagID   string `json:"tag_id"`
			Kind    string `json:"kind"`
			Launch  string `json:"launch"`
		} `json:"card"`
		Sources []struct {
			Kind    string `json:"kind"`
			State   string `json:"state"`
			Count   int    `json:"count"`
			Command string `json:"command"`
		} `json:"sources"`
		Events []struct {
			Time, Kind, Event, Tool, Summary, Status, Decision, Class string
			MCPServer                                                 string `json:"mcp_server"`
		} `json:"events"`
	}
	if code := get("/api/timeline?launch="+launch, &tl); code != http.StatusOK {
		t.Fatalf("GET /api/timeline = %d", code)
	}
	if tl.LaunchID != launch || tl.Card.TagID != id || tl.Card.Launch != "run" || tl.Card.Kind != "claude-code" || tl.Card.State != "ended" || tl.Card.Purpose != "timeline e2e" {
		t.Errorf("card %+v", tl.Card)
	}
	var kinds []string
	for i, e := range tl.Events {
		kinds = append(kinds, e.Kind)
		if i > 0 && e.Time < tl.Events[i-1].Time {
			t.Errorf("event %d is before the one ahead of it", i)
		}
	}
	// start, the two tool calls in the order they were made (the before and after record of toolu_1 are one
	// call), stop. The tool calls were made after the launch started and before it stopped.
	if got := strings.Join(kinds, " "); got != "launch tool tool launch" {
		t.Fatalf("events: %s", got)
	}
	if e := tl.Events[1]; e.Tool != "Bash" || e.Summary != "git" || e.Status != "ok" || e.Decision != "allow" {
		t.Errorf("first call %+v", e)
	}
	if e := tl.Events[2]; e.Class != "mcp" || e.MCPServer != "memory" || e.Status != "error" {
		t.Errorf("second call %+v", e)
	}
	by := map[string]struct {
		state, command string
		count          int
	}{}
	for _, s := range tl.Sources {
		by[s.Kind] = struct {
			state, command string
			count          int
		}{s.State, s.Command, s.Count}
	}
	if s := by["tool"]; s.state != "recorded" || s.count != 2 {
		t.Errorf("tool source %+v", s)
	}
	for kind, cmd := range map[string]string{"gateway": "agent-tag dashboard --gateway-log", "config": "agent-tag inventory baseline", "verdict": "agent-tag watch"} {
		if s := by[kind]; s.state != "not-recorded" || !strings.Contains(s.command, cmd) {
			t.Errorf("%s source %+v, want not recorded with %q", kind, s, cmd)
		}
	}
	if code := get("/api/timeline?launch="+strings.Repeat("0", 32), nil); code != http.StatusNotFound {
		t.Errorf("an unknown launch: %d", code)
	}
	if code := get("/api/timeline?launch=../x", nil); code != http.StatusBadRequest {
		t.Errorf("a malformed launch id: %d", code)
	}
}
