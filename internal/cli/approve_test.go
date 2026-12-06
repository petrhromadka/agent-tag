package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// approvalEnv is a user with an approver key and a hook policy in enforce mode, running the real
// command line in process: the hook of an agent, 'agent-tag approve', and the lists.
type approvalEnv struct {
	sb   *sandbox
	dir  string // the approvals directory
	logs string // the action log
}

func newApprovalEnv(t *testing.T, policyDoc string) *approvalEnv {
	t.Helper()
	sb := newSandbox(t)
	e := &approvalEnv{sb: sb, dir: filepath.Join(sb.root, "approvals"), logs: filepath.Join(sb.root, "actions.jsonl")}
	t.Setenv(approval.EnvDir, e.dir)
	t.Setenv(audit.EnvPath, e.logs)
	t.Setenv("AGENT_TAG_ID", "")
	t.Setenv("AGENT_TAG_LAUNCH_ID", "")
	if policyDoc != "" {
		if err := os.MkdirAll(sb.home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sb.home, approval.PolicyFileName), []byte(policyDoc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sb.mustRun("keygen", "--approver")
	return e
}

const gitPushPolicy = `{"v":1,"mode":"enforce","require_approval":[{"id":"git-push","commands":["git push"],"message":"pushes need a human"}]}`

const pushCall = `{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"git push origin main"}}`

func (e *approvalEnv) hook(input string, args ...string) (code int, stderr string) {
	e.sb.t.Helper()
	var out, errb bytes.Buffer
	app := &App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &errb, Version: "test", now: e.sb.now}
	code = app.Run(append([]string{"hook", "pre", "--agent", "claude-code", "--tag", testTagID}, args...))
	if out.Len() != 0 {
		e.sb.t.Errorf("the hook wrote to stdout: %q", out.String())
	}
	return code, errb.String()
}

const testTagID = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"

var reRequest = regexp.MustCompile(`apr_[0-9a-f]{16}`)

// refused runs the call and fails the test unless the hook refuses it; it returns the request id.
func (e *approvalEnv) refused(input string) string {
	e.sb.t.Helper()
	code, stderr := e.hook(input)
	id := reRequest.FindString(stderr)
	if code != 2 || id == "" || !strings.Contains(stderr, "agent-tag approve "+id) {
		e.sb.t.Fatalf("the call was not refused with the command to approve it: exit %d\n%s", code, stderr)
	}
	return id
}

func (e *approvalEnv) allowed(input string) {
	e.sb.t.Helper()
	if code, stderr := e.hook(input); code != 0 || stderr != "" {
		e.sb.t.Fatalf("the call was refused: exit %d\n%s", code, stderr)
	}
}

func (e *approvalEnv) records() []audit.Record {
	e.sb.t.Helper()
	data, err := os.ReadFile(e.logs)
	if err != nil {
		e.sb.t.Fatal(err)
	}
	var out []audit.Record
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		r, _, err := audit.Decode([]byte(l))
		if err != nil {
			e.sb.t.Fatalf("%q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

// A gated call is refused without an approval, passes with one, passes again while it lasts, and is
// refused again after its time is over or, for --once, after one use.
func TestApprovalGatesTheHook(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	// The call the policy does not gate is not touched.
	e.allowed(`{"tool_name":"Bash","tool_input":{"command":"git status"}}`)

	id := e.refused(pushCall)
	// A retry is the same request, counted twice.
	if again := e.refused(pushCall); again != id {
		t.Errorf("the retry is request %s, the first was %s", again, id)
	}
	list := e.sb.mustRun("approve", "--list", "--json").stdout
	var l struct {
		Requests []struct {
			Request, State, Command, Tool, Detail, Rule string
			Count                                       int
		}
	}
	if err := json.Unmarshal([]byte(list), &l); err != nil || len(l.Requests) != 1 {
		t.Fatalf("list: %v\n%s", err, list)
	}
	if r := l.Requests[0]; r.Request != id || r.State != "pending" || r.Count != 2 || r.Tool != "Bash" || r.Detail != "git push origin main" || r.Rule != "git-push" || r.Command != "agent-tag approve "+id {
		t.Errorf("pending request: %+v", r)
	}

	// Approve it: the retry passes, and again, as the approval is for repeated use.
	r := e.sb.mustRun("approve", id, "--ttl", "5m", "--yes")
	if !strings.Contains(r.stdout, "approved "+id) {
		t.Errorf("approve output:\n%s", r.stdout)
	}
	e.allowed(pushCall)
	e.allowed(pushCall)
	// A different command is another request and is refused.
	if other := e.refused(`{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`); other == id {
		t.Error("another command got the request of the approved one")
	}

	recs := e.records()
	var granted, denied int
	for _, rec := range recs {
		switch {
		case rec.Approval == audit.ApprovalGranted && rec.Decision == audit.Allow && rec.ApprovalID != "" && rec.ApprovedBy != "" && rec.ApprovalRule == "git-push":
			granted++
		case rec.Approval == audit.ApprovalRequired && rec.Decision == audit.Deny && rec.ApprovalRequest != "":
			denied++
		}
	}
	if granted != 2 || denied != 3 {
		t.Errorf("%d granted and %d denied records, want 2 and 3:\n%+v", granted, denied, recs)
	}
}

func TestApprovalOnceIsUsedUp(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	id := e.refused(pushCall)
	e.sb.mustRun("approve", id, "--once", "--yes")
	e.allowed(pushCall)
	code, stderr := e.hook(pushCall)
	if code != 2 || !strings.Contains(stderr, "used up") || !strings.Contains(stderr, "agent-tag approve "+id) {
		t.Errorf("the second use: exit %d\n%s", code, stderr)
	}
	// Approving again gives one more use.
	e.sb.mustRun("approve", id, "--once", "--yes")
	e.allowed(pushCall)
	e.refused(pushCall)
}

// The clock is the test's, so nothing here sleeps or depends on how slow the machine is: the approval
// is signed at a fixed time, a point of the second where truncating its end used to leave it almost
// nothing, and the hook is run at chosen times after it.
func TestApprovalEndsAfterItsTime(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	signed := time.Date(2026, 12, 6, 12, 0, 0, 950*int(time.Millisecond), time.UTC)
	e.sb.now = func() time.Time { return signed }
	id := e.refused(pushCall)
	e.sb.mustRun("approve", id, "--ttl", "1s", "--yes")
	for _, after := range []time.Duration{0, 400 * time.Millisecond, 999 * time.Millisecond} {
		at := signed.Add(after)
		e.sb.now = func() time.Time { return at }
		if code, stderr := e.hook(pushCall); code != 0 || stderr != "" {
			t.Errorf("%s into a 1s approval: exit %d\n%s", after, code, stderr)
		}
	}
	// It is not good for more than it was given for plus the rounding of its end to the next second.
	at := signed.Add(1950 * time.Millisecond)
	e.sb.now = func() time.Time { return at }
	code, stderr := e.hook(pushCall)
	if code != 2 || !strings.Contains(stderr, "expired") {
		t.Errorf("after the ttl: exit %d\n%s", code, stderr)
	}
}

// --ttl is the least an approval lasts: the token counts whole seconds, and rounding its end down
// ended a 1s approval signed late in a second within a few milliseconds, which a slow machine turned
// into a refused retry.
func TestApprovalWindowIsAtLeastTheTTL(t *testing.T) {
	longest := tag.MaxApprovalLifetime
	for _, c := range []struct {
		name       string
		now        time.Time
		ttl        time.Duration
		wantExpiry time.Time
	}{
		{"on the second", time.Unix(1000, 0), time.Second, time.Unix(1001, 0)},
		{"late in the second", time.Unix(1000, 950_000_000), time.Second, time.Unix(1002, 0)},
		{"early in the second", time.Unix(1000, 10_000_000), time.Second, time.Unix(1002, 0)},
		{"less than a second", time.Unix(1000, 600_000_000), 500 * time.Millisecond, time.Unix(1002, 0)},
		{"whole seconds off the second", time.Unix(1000, 250_000_000), 10 * time.Minute, time.Unix(1601, 0)},
		{"the longest it may be", time.Unix(1000, 250_000_000), longest, time.Unix(1000, 0).Add(longest)},
	} {
		t.Run(c.name, func(t *testing.T) {
			issued, expires := approvalWindow(c.now, c.ttl)
			if issued != c.now.Unix() || expires != c.wantExpiry.Unix() {
				t.Errorf("window %d..%d, want %d..%d", issued, expires, c.now.Unix(), c.wantExpiry.Unix())
			}
			if end := time.Unix(expires, 0); end.Before(c.now.Add(c.ttl)) && c.ttl < longest {
				t.Errorf("ends %s, %s before the %s asked for", end.Format(time.RFC3339Nano), c.now.Add(c.ttl).Sub(end), c.ttl)
			}
			ap := tag.Approval{IssuedAt: issued, ExpiresAt: expires}
			if time.Duration(ap.ExpiresAt-ap.IssuedAt)*time.Second > tag.MaxApprovalLifetime {
				t.Errorf("a lifetime of %ds is more than a token may claim", ap.ExpiresAt-ap.IssuedAt)
			}
		})
	}
}

// An approval signed for another call, or by a key this machine does not trust, does not let the call pass.
func TestApprovalOfAnotherCallOrAnUntrustedKeyFails(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	id := e.refused(pushCall)
	req, err := approval.Find(e.dir, id)
	if err != nil {
		t.Fatal(err)
	}
	other := e.refused(`{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`)
	e.sb.mustRun("approve", other, "--yes")
	// The approval of the forced push, copied over the grant of the plain push.
	grants := filepath.Join(e.dir, "grants")
	data, err := os.ReadFile(filepath.Join(grants, other+".jws"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(grants, id+".jws"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stderr := e.hook(pushCall); code != 2 || !strings.Contains(stderr, "another request") {
		t.Errorf("a replayed approval: exit %d\n%s", code, stderr)
	}

	// A key that no one trusts signs a perfect approval for the call.
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signAs(t, e, priv, req)
	if code, stderr := e.hook(pushCall); code != 2 || !strings.Contains(stderr, "not trusted") {
		t.Errorf("an approver that is not trusted: exit %d\n%s", code, stderr)
	}
	// An owner key cannot approve: it is not an approver key.
	ownerKey := e.sb.keygenJSON()
	_ = ownerKey
	r := e.sb.run("approve", id, "--yes", "--key", filepath.Join(e.sb.home, "keys", ownerKey+".key"))
	if r.code == 0 || !strings.Contains(r.stderr, "approver") {
		t.Errorf("approve with an owner key: exit %d\n%s", r.code, r.stderr)
	}
	// Trusting the key as an approver makes the same approval count.
	e.trustApprover(priv)
	e.allowed(pushCall)
}

// signAs writes an approval of the request signed by priv as the grant.
func signAs(t *testing.T, e *approvalEnv, priv ed25519.PrivateKey, req approval.Request) {
	t.Helper()
	apID, _ := tag.NewApprovalID()
	now := time.Now()
	tok, err := tag.SignApproval(priv, tag.Approval{ID: apID, Request: req.ID, Digest: req.Digest, Subject: req.Tag, IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	a, err := tag.ParseApproval(tok, tag.TrustSet{tag.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.WriteGrant(e.dir, a); err != nil {
		t.Fatal(err)
	}
}

// trustApprover writes the public key of priv as an approver public key file and trusts it.
func (e *approvalEnv) trustApprover(priv ed25519.PrivateKey) {
	e.sb.t.Helper()
	f := filepath.Join(e.sb.root, "other-approver.pub")
	if err := os.WriteFile(f, []byte(tag.EncodeApproverPublicKey(priv.Public().(ed25519.PublicKey))), 0o644); err != nil {
		e.sb.t.Fatal(err)
	}
	e.sb.mustRun("trust", "--approver", f)
}

// An approval signed on another machine is installed with --install and then counts like any other; a
// token that does not verify is refused.
func TestApproveInstall(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	id := e.refused(pushCall)
	out := filepath.Join(e.sb.root, "approval.jws")
	e.sb.mustRun("approve", id, "--yes", "--out", out)
	// Forget the grant, as on a machine that never had it, and bring it back with --install.
	if err := os.Remove(filepath.Join(e.dir, "grants", id+".jws")); err != nil {
		t.Fatal(err)
	}
	e.refused(pushCall)
	if r := e.sb.run("approve", "--install", out); r.code != 0 || !strings.Contains(r.stdout, "installed") {
		t.Fatalf("install: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	e.allowed(pushCall)
	bad := filepath.Join(e.sb.root, "bad.jws")
	if err := os.WriteFile(bad, []byte("eyJhbGciOiJFZERTQSJ9.e30.AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.sb.run("approve", "--install", bad); r.code == 0 {
		t.Errorf("a token that does not verify was installed:\n%s", r.stdout)
	}
}

func TestApproveNeedsConfirmationOrYes(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	id := e.refused(pushCall)
	if r := e.sb.run("approve", id); r.code != exitUsage || !strings.Contains(r.stderr, "no terminal") {
		t.Errorf("approve without a terminal and without --yes: exit %d\n%s", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "grants", id+".jws")); err == nil {
		t.Error("an approval was written without a confirmation")
	}
	for _, args := range [][]string{{"approve"}, {"approve", "nope", "--yes"}, {"approve", id, "--ttl", "48h", "--yes"}, {"approve", id, "--ttl", "x", "--yes"},
		{"approve", "--list", id}, {"approve", id, "--install", "x"}, {"approve", "apr_ffffffffffffffff", "--yes"}} {
		if r := e.sb.run(args...); r.code == 0 {
			t.Errorf("%v: accepted", args)
		}
	}
}

// Without enforce mode a rule only says what it would hold: the call runs, the record says so, and no
// request is written.
func TestApprovalReportModeHoldsNothing(t *testing.T) {
	e := newApprovalEnv(t, `{"v":1,"require_approval":[{"id":"git-push","commands":["git push"]}]}`)
	e.allowed(pushCall)
	recs := e.records()
	if len(recs) != 1 || recs[0].Decision != audit.Allow || recs[0].Approval != audit.ApprovalRequired || recs[0].ApprovalRule != "git-push" || !reRequest.MatchString(recs[0].ApprovalRequest) {
		t.Errorf("%+v", recs)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "requests")); err == nil {
		t.Error("report mode wrote a request")
	}
	// A post record is never held.
	var out, errb bytes.Buffer
	app := &App{Stdin: strings.NewReader(pushCall), Stdout: &out, Stderr: &errb, Version: "test"}
	if code := app.Run([]string{"hook", "post", "--agent", "claude-code"}); code != 0 {
		t.Errorf("post: exit %d", code)
	}
}

// A hook policy that cannot be read does not stop the agent (the hook fails open) and says so.
func TestApprovalBrokenPolicyFailsOpen(t *testing.T) {
	e := newApprovalEnv(t, `{"v":1,"mode":"enforce","require_approval":[{"id":"x"}]}`)
	code, stderr := e.hook(pushCall)
	if code != 0 || !strings.Contains(stderr, "hook policy was not applied") {
		t.Errorf("exit %d\n%s", code, stderr)
	}
	if recs := e.records(); len(recs) != 1 || recs[0].Decision != audit.Allow || recs[0].Approval != "" {
		t.Errorf("%+v", recs)
	}
}

func TestKeygenApproverAndTrust(t *testing.T) {
	sb := newSandbox(t)
	r := sb.mustRun("keygen", "--approver", "--json")
	var k struct {
		Kind       string `json:"kind"`
		KeyID      string `json:"key_id"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &k); err != nil || k.Kind != "approver" || len(k.KeyID) != 12 {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	for _, f := range []string{k.PrivateKey, k.PublicKey} {
		if !strings.Contains(f, "approver-keys") {
			t.Errorf("%s is not in the approver key directory", f)
		}
	}
	if data, _ := os.ReadFile(k.PublicKey); !strings.HasPrefix(string(data), "agent-tag-approver-public-key-v1 ") {
		t.Errorf("public key file: %q", data)
	}
	if fi, err := os.Stat(k.PrivateKey); err != nil || runtimeNotWindows() && fi.Mode().Perm() != 0o600 {
		t.Errorf("private key mode: %v %v", fi, err)
	}
	// The approver key is trusted here already, as an approver, and is not an owner key.
	if _, err := os.Stat(filepath.Join(sb.home, "approvers", k.KeyID+".pub")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(sb.home, "trusted", k.KeyID+".pub")); err == nil {
		t.Error("an approver key was trusted as an owner key")
	}
	if r := sb.run("issue", "--owner", "o", "--agent", "a"); r.code == 0 {
		t.Error("an approver key issued a tag")
	}
	// An owner public key is refused where an approver key is expected, and the other way round.
	sb.mustRun("keygen")
	owner := filepath.Join(sb.home, "keys")
	entries, _ := os.ReadDir(owner)
	var ownerPub string
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".pub") {
			ownerPub = filepath.Join(owner, ent.Name())
		}
	}
	if r := sb.run("trust", "--approver", ownerPub); r.code == 0 {
		t.Error("an owner public key was trusted as an approver")
	}
	if r := sb.run("trust", k.PublicKey); r.code == 0 {
		t.Error("an approver public key was trusted as an owner key")
	}
	if r := sb.run("trust", "--org", "--approver", k.PublicKey); r.code != exitUsage {
		t.Errorf("--org with --approver: exit %d", r.code)
	}
}

func runtimeNotWindows() bool { return os.PathSeparator == '/' }

// An org trust bundle can list approver keys; a machine that follows the bundle accepts their approvals,
// and a bundle that expired makes none of them count.
func TestBundleApproversCount(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	sb := e.sb
	id := e.refused(pushCall)
	// Another person's approver key, known to this machine only through an org bundle.
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(sb.root, "peer-approver.pub")
	if err := os.WriteFile(pubFile, []byte(tag.EncodeApproverPublicKey(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
	req, err := approval.Find(e.dir, id)
	if err != nil {
		t.Fatal(err)
	}
	signAs(t, e, priv, req)
	if code, _ := e.hook(pushCall); code != 2 {
		t.Fatal("an approver nobody trusts let the call pass")
	}
	// The org key signs a bundle that lists the approver; this machine trusts the org key and pulls the bundle.
	orgHome := filepath.Join(sb.root, "org")
	orgKey := sb.mustRun("keygen", "--home", orgHome, "--json").stdout
	var ok struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(orgKey), &ok); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(sb.root, "bundle.jws")
	sb.mustRun("bundle", "--home", orgHome, "--name", "acme", "--approver", pubFile, "--out", bundle)
	sb.mustRun("trust", "--org", ok.PublicKey)
	sb.mustRun("pull", bundle)
	if code, stderr := e.hook(pushCall); code != 0 {
		t.Errorf("the approver of the bundle was not accepted: exit %d\n%s", code, stderr)
	}
	if r := sb.run("bundle", "--home", orgHome, "--approver", ok.PublicKey, "--out", bundle); r.code == 0 {
		t.Error("an owner public key was put into a bundle as an approver")
	}
}

// postCall runs the agent's after-tool hook for a call that finished with the exit code (nil: the
// tool response says nothing about one).
func (e *approvalEnv) postCall(command string, exit *int) {
	e.sb.t.Helper()
	resp := `"done"`
	if exit != nil {
		resp = `{"exit_code":` + strconv.Itoa(*exit) + `}`
	}
	input := `{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":` + strconv.Quote(command) + `},"tool_response":` + resp + `}`
	var out, errb bytes.Buffer
	app := &App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &errb, Version: "test", now: e.sb.now}
	if code := app.Run([]string{"hook", "post", "--agent", "claude-code", "--tag", testTagID}); code != 0 || errb.Len() != 0 {
		e.sb.t.Fatalf("post hook: exit %d\n%s", code, errb.String())
	}
}

// 'approve --list' joins an approval to what the agent did with it: the post record of the same call
// says whether it ran and how it ended, and a run from before the approval does not count.
func TestApproveListSaysWhetherTheApprovedCallRan(t *testing.T) {
	e := newApprovalEnv(t, gitPushPolicy)
	call := func(branch string) string {
		return `{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"git push origin ` + branch + `"}}`
	}
	ranID, skippedID, failedID, openID := e.refused(call("main")), e.refused(call("dev")), e.refused(call("feature")), e.refused(call("open"))
	// A run of the call from before it was approved is not a run of the approval.
	old := audit.Record{Time: marker.Precise(time.Now().Add(-time.Hour)), Phase: audit.Post, Tool: "Bash", Decision: audit.Allow, TagID: testTagID,
		ArgsSHA256: argsDigestOf(t, call("dev")), Status: audit.StatusOK}
	if err := audit.Append(e.logs, old); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{ranID, skippedID, failedID} {
		e.sb.mustRun("approve", id, "--yes")
	}
	zero, one := 0, 1
	e.postCall("git push origin main", &zero)
	e.postCall("git push origin feature", &one)

	var l struct {
		Requests []struct {
			Request, State string
			Ran            *struct {
				Outcome, Text string
				Runs          int
				ExitCode      *int `json:"exit_code"`
			}
		}
	}
	list := e.sb.mustRun("approve", "--list", "--json").stdout
	if err := json.Unmarshal([]byte(list), &l); err != nil || len(l.Requests) != 4 {
		t.Fatalf("list: %v\n%s", err, list)
	}
	want := map[string]string{
		ranID:     "approved, ran (exit 0)",
		skippedID: "approved, not run",
		failedID:  "approved, ran, failed (exit 1)",
		openID:    "",
	}
	for _, r := range l.Requests {
		got := ""
		if r.Ran != nil {
			got = r.Ran.Text
		}
		if got != want[r.Request] {
			t.Errorf("request %s (%s): outcome %q, want %q", r.Request, r.State, got, want[r.Request])
		}
	}

	text := e.sb.mustRun("approve", "--list").stdout
	for _, w := range []string{"approved, ran (exit 0)", "approved, not run", "approved, ran, failed (exit 1)"} {
		if !strings.Contains(text, w) {
			t.Errorf("the list does not say %q:\n%s", w, text)
		}
	}
	if strings.Contains(text, "approved, ran (exit 0), 2 runs") {
		t.Errorf("a run from before the approval was counted:\n%s", text)
	}

	// Without an action log nothing is claimed: not run is a statement about a log that was read.
	r := e.sb.mustRun("approve", "--list", "--json", "--action-log", filepath.Join(e.sb.root, "elsewhere.jsonl"))
	if !strings.Contains(r.stdout, `"outcome": "unknown"`) || strings.Contains(r.stdout, "not-run") {
		t.Errorf("with no action log:\n%s", r.stdout)
	}
}

// argsDigestOf returns the digest of the arguments of a hook input, as the hook records it.
func argsDigestOf(t *testing.T, input string) string {
	t.Helper()
	call := audit.Parse(audit.Options{Kind: "claude-code", Phase: audit.Pre}, []byte(input), true)
	return call.Record(audit.Options{Kind: "claude-code", Phase: audit.Pre}).ArgsSHA256
}
