package e2e

// End-to-end tests of the human approval attestations (docs/approvals.md): the real agent-tag binary
// as the hook of an agent, as 'agent-tag approve', and as a gateway in front of a fake model API with a
// require_approval rule. The approver key is made by 'agent-tag keygen --approver' and signs for real;
// nothing is mocked but the model API.

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

var requestID = regexp.MustCompile(`apr_[0-9a-f]{16}`)

// hookRun runs 'agent-tag hook pre' as an agent does, with the call on stdin, and returns the exit code
// and what the hook said on stderr.
func hookRun(t *testing.T, e *env, input string) (int, string) {
	t.Helper()
	var errb strings.Builder
	var outb strings.Builder
	c := e.cmd("hook", "pre", "--agent", "claude-code")
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(input), &outb, &errb
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if outb.Len() != 0 {
		t.Errorf("the hook wrote to stdout: %q", outb.String())
	}
	return code, errb.String()
}

const approvalPolicyDoc = `{"v":1,"mode":"enforce","require_approval":[
 {"id":"git-push","commands":["git push"],"message":"pushes need a human"},
 {"id":"outside","outside_workspace":true},
 {"id":"prod-mcp","mcp_servers":["prod-*"]}]}`

// TestApprovalHook runs the whole flow with the binary: a gated call is refused with the command to
// approve it, the approval makes the retry pass, an approval for one use passes once, an approval that
// ran out of time refuses, an approval replayed for another call or signed by an untrusted key refuses.
func TestApprovalHook(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.mustDo("keygen", "--approver")
	writeFile(t, filepath.Join(e.home, approval.PolicyFileName), approvalPolicyDoc)
	dir := filepath.Join(t.TempDir(), "approvals")
	e.extra = []string{approval.EnvDir + "=" + dir}

	const push = `{"session_id":"s","cwd":"/work","tool_name":"Bash","tool_input":{"command":"cd app && git push origin main"}}`
	const other = `{"session_id":"s","cwd":"/work","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`

	if code, stderr := hookRun(t, e, `{"cwd":"/work","tool_name":"Bash","tool_input":{"command":"git status"}}`); code != 0 || stderr != "" {
		t.Fatalf("a call no rule holds: exit %d %s", code, stderr)
	}
	code, stderr := hookRun(t, e, push)
	id := requestID.FindString(stderr)
	if code != 2 || id == "" || !strings.Contains(stderr, "agent-tag approve "+id) || !strings.Contains(stderr, "pushes need a human") {
		t.Fatalf("the gated call was not refused: exit %d\n%s", code, stderr)
	}

	t.Run("an approval lets the retry pass", func(t *testing.T) {
		out := e.mustDo("approve", id, "--ttl", "10m", "--yes")
		if !strings.Contains(out, "approved "+id) {
			t.Errorf("approve:\n%s", out)
		}
		for i := range 2 {
			if code, stderr := hookRun(t, e, push); code != 0 || stderr != "" {
				t.Fatalf("retry %d: exit %d\n%s", i+1, code, stderr)
			}
		}
	})

	t.Run("an approval is for that call", func(t *testing.T) {
		code, stderr := hookRun(t, e, other)
		otherID := requestID.FindString(stderr)
		if code != 2 || otherID == "" || otherID == id {
			t.Fatalf("another command passed on the approval of the first: exit %d\n%s", code, stderr)
		}
		// Its own approval, copied over the grant of the first call: the digest does not fit.
		e.mustDo("approve", otherID, "--yes")
		data := readFile(t, filepath.Join(dir, "grants", otherID+".jws"))
		writeFile(t, filepath.Join(dir, "grants", id+".jws"), string(data))
		if code, stderr := hookRun(t, e, push); code != 2 || !strings.Contains(stderr, "another request") {
			t.Errorf("a replayed approval: exit %d\n%s", code, stderr)
		}
		e.mustDo("approve", id, "--yes") // sign the right one again
		if code, stderr := hookRun(t, e, push); code != 0 {
			t.Errorf("after approving it again: exit %d\n%s", code, stderr)
		}
	})

	t.Run("one use", func(t *testing.T) {
		e.mustDo("approve", id, "--once", "--yes")
		if code, stderr := hookRun(t, e, push); code != 0 {
			t.Fatalf("the use: exit %d\n%s", code, stderr)
		}
		if code, stderr := hookRun(t, e, push); code != 2 || !strings.Contains(stderr, "used up") {
			t.Errorf("the second use: exit %d\n%s", code, stderr)
		}
	})

	t.Run("after its time", func(t *testing.T) {
		// Real time, as the binary has no clock to set: the approval lasts at least its ttl and
		// less than a second more (its end is rounded up to a whole second), so a 3s approval
		// leaves the retry 3s however slow the machine is, and 4.2s is past its end however it
		// was rounded. A 1s ttl left a slow Windows runner no margin at all.
		e.mustDo("approve", id, "--ttl", "3s", "--yes")
		if code, stderr := hookRun(t, e, push); code != 0 {
			t.Fatalf("within the ttl: exit %d\n%s", code, stderr)
		}
		time.Sleep(4200 * time.Millisecond)
		if code, stderr := hookRun(t, e, push); code != 2 || !strings.Contains(stderr, "expired") {
			t.Errorf("after the ttl: exit %d\n%s", code, stderr)
		}
	})

	t.Run("a key nobody trusts", func(t *testing.T) {
		req, err := approval.Find(dir, id)
		if err != nil {
			t.Fatal(err)
		}
		_, priv, err := tag.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		apID, _ := tag.NewApprovalID()
		now := time.Now()
		tok, err := tag.SignApproval(priv, tag.Approval{ID: apID, Request: req.ID, Digest: req.Digest, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "grants", id+".jws"), tok+"\n")
		if code, stderr := hookRun(t, e, push); code != 2 || !strings.Contains(stderr, "not trusted") {
			t.Errorf("an approver that is not trusted: exit %d\n%s", code, stderr)
		}
	})

	t.Run("the action log says what happened", func(t *testing.T) {
		data := readFile(t, filepath.Join(filepath.Dir(e.active), "actions.jsonl"))
		var granted, denied int
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var r struct {
				Decision string `json:"decision"`
				Approval string `json:"approval"`
				ByKey    string `json:"approved_by"`
				Request  string `json:"approval_request"`
			}
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			switch {
			case r.Approval == "granted" && r.Decision == "allow" && r.ByKey != "":
				granted++
			case r.Approval == "required" && r.Decision == "deny" && r.Request != "":
				denied++
			}
		}
		if granted < 5 || denied < 5 {
			t.Errorf("%d granted and %d denied records\n%s", granted, denied, data)
		}
	})
}

// TestApprovalHookWorkspaceAndMCP runs the other kinds of rule: a file outside the workspace and an MCP
// server, each refused, and the same tools inside the rules' limits left alone.
func TestApprovalHookWorkspaceAndMCP(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.mustDo("keygen", "--approver")
	writeFile(t, filepath.Join(e.home, approval.PolicyFileName), approvalPolicyDoc)
	e.extra = []string{approval.EnvDir + "=" + filepath.Join(t.TempDir(), "approvals")}
	ws := t.TempDir()
	for name, c := range map[string]struct {
		input string
		code  int
	}{
		"a file in the workspace":    {`{"cwd":` + q(ws) + `,"tool_name":"Write","tool_input":{"file_path":"src/a.go","content":"x"}}`, 0},
		"a file outside it":          {`{"cwd":` + q(ws) + `,"tool_name":"Write","tool_input":{"file_path":"/etc/hosts","content":"x"}}`, 2},
		"a production MCP server":    {`{"cwd":` + q(ws) + `,"tool_name":"mcp__prod-db__query","tool_input":{"sql":"select 1"}}`, 2},
		"another MCP server":         {`{"cwd":` + q(ws) + `,"tool_name":"mcp__staging-db__query","tool_input":{"sql":"select 1"}}`, 0},
		"the same call as post hook": {`{"cwd":` + q(ws) + `,"tool_name":"Write","tool_input":{"file_path":"/etc/hosts"}}`, -1},
	} {
		if c.code < 0 { // the after-tool hook never holds a call
			cmd := e.cmd("hook", "post", "--agent", "claude-code")
			cmd.Stdin = strings.NewReader(c.input)
			if err := cmd.Run(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if code, stderr := hookRun(t, e, c.input); code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, c.code, stderr)
		}
	}
}

func q(s string) string { b, _ := json.Marshal(s); return string(b) }

// gatedPolicy gates two routes: /anthropic/v1/messages by the rule "messages", /anthropic/v1/other by "other".
const gatedPolicy = `{"version":1,"require_approval":[
 {"id":"messages","routes":["/anthropic/v1/messages"],"message":"the large model needs a human to say yes"},
 {"id":"other","routes":["/anthropic/v1/other"]}]}`

func gwRecords(t *testing.T, g *gwProc, n int) []map[string]any {
	t.Helper()
	read := func() []map[string]any {
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(string(readFile(t, g.log))), "\n") {
			var r map[string]any
			if json.Unmarshal([]byte(line), &r) != nil || r["event"] != nil { // a checkpoint of the log's chain
				continue
			}
			out = append(out, r)
		}
		return out
	}
	waitFor(t, "gateway log records", func() bool { return len(read()) >= n })
	return read()
}

// TestGatewayRequireApproval puts the real gateway in front of a fake model API with a policy that
// holds a route until a person approves it: the request is refused with the command to approve it,
// passes with the approval (from the gateway's approvals directory or from the Agent-Tag-Approval
// field), passes once for --once, and is refused again for an approval that ran out, one for another
// rule, or one from a key that is not trusted.
func TestGatewayRequireApproval(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	f.e.mustDo("keygen", "--approver")
	up := newUsageUpstream(t)
	dir := filepath.Join(t.TempDir(), "approvals")
	pol := writePolicy(t, gatedPolicy)
	gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol, "--approvals", dir)
	target := gw.url + "/anthropic/v1/messages"
	otherTarget := gw.url + "/anthropic/v1/other"
	approve := func(id string, args ...string) string {
		return f.e.mustDo(append([]string{"approve", id, "--dir", dir, "--yes"}, args...)...)
	}

	// 1. refused, with the command to approve it
	status, hdr, body := post(t, f.valid(target, []byte(postBody)))
	d := wantDeny(t, "the gated route", status, hdr, body, 403, "approval-required", "verified", "messages")
	id := requestID.FindString(d.Error.Message)
	if id == "" || !strings.Contains(d.Fix, "agent-tag approve "+id) || !strings.Contains(d.Error.Message, "the large model needs a human to say yes") {
		t.Fatalf("the refusal does not name the request and the note: %+v", d)
	}
	if n := len(up.seen()); n != 0 {
		t.Errorf("the upstream saw %d requests of a request that was refused", n)
	}

	// 2. a route no rule holds is not asked
	if status, _, body := post(t, f.valid(gw.url+"/anthropic/v1/free", []byte(postBody))); status != 200 {
		t.Fatalf("an ungated route: %d %s", status, body)
	}

	// 3. approved: the gateway finds the approval in its directory
	out := approve(id, "--ttl", "10m")
	if !strings.Contains(out, "Agent-Tag-Approval: ") {
		t.Errorf("approve does not print the field a client sends:\n%s", out)
	}
	for i := range 2 {
		if status, _, body := post(t, f.valid(target, []byte(postBody))); status != 200 {
			t.Fatalf("approved request %d: %d %s", i+1, status, body)
		}
	}

	// 4. the approval is for that rule: the same token on the other rule's route is refused
	tokFile := filepath.Join(t.TempDir(), "tok")
	approve(id, "--ttl", "10m", "--out", tokFile)
	token := strings.TrimSpace(string(readFile(t, tokFile)))
	req := f.valid(otherTarget, []byte(postBody))
	req.Header.Set("Agent-Tag-Approval", token)
	status, hdr, body = post(t, req)
	d = wantDeny(t, "a replayed approval", status, hdr, body, 403, "approval-required", "verified", "other")
	if !strings.Contains(d.Error.Message, "another request") {
		t.Errorf("the refusal does not say that the approval is for another request: %s", d.Error.Message)
	}

	// 5. the field carries an approval to a gateway that does not share the directory: only the token counts
	if err := os.RemoveAll(filepath.Join(dir, "grants")); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := post(t, f.valid(target, []byte(postBody))); status != 403 {
		t.Fatalf("with no grant on disk the request passed: %d", status)
	}
	req = f.valid(target, []byte(postBody))
	req.Header.Set("Agent-Tag-Approval", token)
	if status, _, body := post(t, req); status != 200 {
		t.Fatalf("with the token in the field: %d %s", status, body)
	}
	for _, r := range up.seen() {
		if r.Header.Get("Agent-Tag-Approval") != "" {
			t.Error("the approval was forwarded to the upstream")
		}
	}

	// 6. one request
	approve(id, "--once", "--out", tokFile)
	once := strings.TrimSpace(string(readFile(t, tokFile)))
	send := func() int {
		req := f.valid(target, []byte(postBody))
		req.Header.Set("Agent-Tag-Approval", once)
		status, hdr, body := post(t, req)
		if status == 403 {
			if d := decodeReply(t, body); d.Reason != "approval-required" || hdr.Get("Agent-Tag-Deny-Reason") != "approval-required" {
				t.Errorf("refusal: %+v", d)
			}
		}
		return status
	}
	if first, second := send(), send(); first != 200 || second != 403 {
		t.Errorf("a one-use approval: %d then %d, want 200 then 403", first, second)
	}

	// 7. an approval that ran out
	approve(id, "--ttl", "1s", "--out", tokFile)
	short := strings.TrimSpace(string(readFile(t, tokFile)))
	time.Sleep(2200 * time.Millisecond)
	req = f.valid(target, []byte(postBody))
	req.Header.Set("Agent-Tag-Approval", short)
	status, _, body = post(t, req)
	if status != 403 || !strings.Contains(string(body), "expired") {
		t.Errorf("an expired approval: %d %s", status, body)
	}

	// 8. a key nobody trusts
	_, priv, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := approval.RouteDigest(f.id, "messages")
	apID, _ := tag.NewApprovalID()
	now := time.Now()
	forged, err := tag.SignApproval(priv, tag.Approval{ID: apID, Request: tag.RequestID(digest), Digest: digest, Subject: f.id, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	req = f.valid(target, []byte(postBody))
	req.Header.Set("Agent-Tag-Approval", forged)
	status, _, body = post(t, req)
	if status != 403 || !strings.Contains(string(body), "not trusted") {
		t.Errorf("an approver that is not trusted: %d %s", status, body)
	}

	// 9. the log and the metrics
	recs := gwRecords(t, gw, 11)
	var granted, required int
	for _, r := range recs {
		switch r["approval"] {
		case "granted":
			granted++
			if r["approved_by"] == "" || r["approval_id"] == "" || r["approval_rule"] != "messages" {
				t.Errorf("a granted record: %v", r)
			}
		case "required":
			required++
			if r["deny_reason"] != "approval-required" || !requestID.MatchString(r["approval_request"].(string)) {
				t.Errorf("a refused record: %v", r)
			}
		}
	}
	if granted != 4 || required != 6 {
		t.Errorf("%d granted and %d refused records, want 4 and 6", granted, required)
	}
	wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_denials_total{reason="approval-required"} 6`)

	// The pending list shows what is waiting.
	list := f.e.mustDo("approve", "--list", "--dir", dir, "--json")
	var l struct {
		Requests []struct{ Request, Surface, State, Rule string }
	}
	if err := json.Unmarshal([]byte(list), &l); err != nil || len(l.Requests) == 0 {
		t.Fatalf("%v\n%s", err, list)
	}
	for _, r := range l.Requests {
		if r.Surface != "gateway" {
			t.Errorf("a request of the surface %q", r.Surface)
		}
	}
}

// Observe mode logs what a rule would hold and holds nothing.
func TestGatewayRequireApprovalObserve(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	f.e.mustDo("keygen", "--approver")
	up := newUsageUpstream(t)
	dir := filepath.Join(t.TempDir(), "approvals")
	gw := startGateway(t, f.e, up.srv.URL, "observe", "--policy", writePolicy(t, gatedPolicy), "--approvals", dir)
	for i := range 2 {
		if status, _, body := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody))); status != 200 {
			t.Fatalf("request %d: %d %s", i+1, status, body)
		}
	}
	for _, r := range gwRecords(t, gw, 2) {
		if r["approval"] != "required" || r["decision"] != "forwarded" || r["deny_reason"] != nil {
			t.Errorf("%v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "requests")); err == nil {
		t.Error("observe mode wrote a request")
	}
	if n := len(up.seen()); n != 2 {
		t.Errorf("the upstream saw %d requests", n)
	}
}

var _ = http.StatusOK
