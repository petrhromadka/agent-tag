package e2e

// End-to-end tests of Shared Signals (docs/shared-signals.md): the real agent-tag binary as the
// receiver of a SET that stops a running agent ('watch --enforce=stop'), as a gateway that refuses a
// revoked tag, as the transmitter of 'revoke' (pushed, written as a file and queued for polling)
// and as 'ssf serve' for a receiver that polls. The identity provider that signs the SETs of the
// receiver tests is a key of the test; the push receiver of the transmitter test is the package's
// own receiver behind an httptest server that fails once.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/ssf"
)

const (
	idpIssuer   = "https://idp.example.com/"
	idpAudience = "https://machine.example.com/ssf"
)

// idp is an identity provider that transmits SETs: a signing key and the receiver configuration that
// trusts it, which it writes into the state directory of a machine.
type idp struct {
	t      *testing.T
	signer *ssf.Signer
	jwks   []byte
}

func newIdP(t *testing.T) *idp {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := ssf.NewEd25519Signer(priv)
	jwks, err := ssf.JWKS(signer)
	if err != nil {
		t.Fatal(err)
	}
	return &idp{t: t, signer: signer, jwks: jwks}
}

// trustedBy writes the receiver section of ssf.json of e: it trusts this provider.
func (p *idp) trustedBy(e *env, extra map[string]any) {
	p.t.Helper()
	writeFile(p.t, filepath.Join(e.home, "idp-jwks.json"), string(p.jwks))
	recv := map[string]any{"transmitters": []map[string]any{{"name": "idp", "issuer": idpIssuer, "audience": idpAudience, "keys": "idp-jwks.json"}}}
	for k, v := range extra {
		recv[k] = v
	}
	cfg, _ := json.Marshal(map[string]any{"v": 1, "receiver": recv})
	writeFile(p.t, filepath.Join(e.home, "ssf.json"), string(cfg))
}

// set signs a SET of the provider about a subject.
func (p *idp) set(event string, payload map[string]any, subject map[string]any, at time.Time) string {
	p.t.Helper()
	jti := make([]byte, 8)
	_, _ = rand.Read(jti)
	payload["event_timestamp"] = at.Unix()
	claims, _ := json.Marshal(map[string]any{
		"iss": idpIssuer, "aud": idpAudience, "iat": at.Unix(), "jti": hexOf(jti), "sub_id": subject,
		"events": map[string]any{event: payload},
	})
	c, err := p.signer.Sign(claims)
	if err != nil {
		p.t.Fatal(err)
	}
	return c
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// drop writes a SET file into a directory the way a transport does: whole, or not at all.
func drop(t *testing.T, dir, name, set string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, []byte(set+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func opaque(id string) map[string]any { return map[string]any{"format": "opaque", "id": id} }

// ssfRecords returns the ssf-emit and ssf-receive records of the launch log of e.
func (e *env) ssfRecords(event string) []map[string]any {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["event"] == event {
			out = append(out, r)
		}
	}
	return out
}

// TestSSFSessionRevokedStopsAgent is the acceptance test of the receiver: a CAEP session-revoked SET
// for a running tagged agent, delivered as a file, leads 'watch --enforce=stop' to end the agent and its
// child within the interval plus the grace period. The enforced record says where it came from, and a
// launch after the event is left alone.
func TestSSFSessionRevokedStopsAgent(t *testing.T) {
	f := newEnforceFixture(t)
	provider := newIdP(t)
	provider.trustedBy(f.owner, nil)
	inbox := filepath.Join(t.TempDir(), "inbox")

	a := startTree(t, f.owner, f.id, f.claude, f.child, false)
	const grace, interval = 2 * time.Second, time.Second
	f.owner.startEnforceWatch("--enforce=stop", "--grace", grace.String())
	if r := f.owner.waitRecord("agent-start", a.pid); r.Verdict != "verified" || r.TagID != f.id {
		t.Fatalf("before the signal: %+v", r)
	}
	time.Sleep(2500 * time.Millisecond)
	if !a.alive() {
		t.Fatal("the agent was stopped without a signal")
	}

	written := time.Now()
	drop(t, inbox, "session-revoked.jws", provider.set(ssf.EventSessionRevoked, map[string]any{"initiating_entity": "policy", "reason_admin": map[string]string{"en": "Land speed violation"}}, opaque(f.id), written))
	out := f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once")
	if !strings.Contains(out, "accepted") || !strings.Contains(out, "session-revoked") || !strings.Contains(out, idpIssuer) {
		t.Fatalf("ssf receive:\n%s", out)
	}
	waitFor(t, "the agent and its child to be gone", a.gone)
	took := time.Since(written)
	t.Logf("the agent and its child were gone %s after the SET was written", took.Round(time.Millisecond))
	if limit := interval + grace + time.Second + enforceSlack; took > limit {
		t.Errorf("the agent was gone %s after the SET was written, want within the interval, the grace period and 1s (%s, plus %s slack)", took, interval+grace+time.Second, enforceSlack)
	}

	rec := f.owner.waitEnforced(a.pid, 1)
	wantOutcome := "terminated"
	if runtime.GOOS == "windows" {
		wantOutcome = "killed"
	}
	if rec.Action != "stop" || rec.Outcome != wantOutcome || rec.Reason != "ssf:session-revoked" || rec.TagID != f.id {
		t.Errorf("enforced record: %+v", rec)
	}
	if !strings.Contains(rec.Detail, "SSF: session-revoked from "+idpIssuer) || !strings.Contains(rec.Detail, "Land speed violation") {
		t.Errorf("the record does not say where the stop came from: %q", rec.Detail)
	}
	if got := f.owner.ssfRecords("ssf-receive"); len(got) != 1 || got[0]["outcome"] != "accepted" || got[0]["issuer"] != idpIssuer {
		t.Errorf("ssf-receive records: %v", got)
	}
	for _, name := range []string{"accepted/session-revoked.jws"} {
		if _, err := os.Stat(filepath.Join(inbox, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A session revocation covers the sessions that started before it: a launch after it runs.
	time.Sleep(1500 * time.Millisecond)
	b := startTree(t, f.owner, f.id, f.claude, f.child, false)
	time.Sleep(3500 * time.Millisecond)
	if !b.alive() {
		t.Errorf("a launch after the session-revoked event was stopped (pid %d, running %v; its child %d, running %v; started %s, the event was written %s)",
			b.pid, proc.Running(b.pid, b.pidStart), b.child, proc.Running(b.child, b.childStart), b.pidStart.Format(time.RFC3339Nano), written.Format(time.RFC3339Nano))
	}
	if n := len(f.owner.enforceRecords(b.pid)); n != 0 {
		t.Errorf("%d enforced records for a launch after the event", n)
	}
}

// TestSSFReceiverRefusals: nothing a receiver refuses reaches an agent, and each refusal is in the
// launch log with its reason.
func TestSSFReceiverRefusals(t *testing.T) {
	f := newEnforceFixture(t)
	provider := newIdP(t)
	provider.trustedBy(f.owner, nil)
	a := startTree(t, f.owner, f.id, f.claude, f.child, false)
	f.owner.startEnforceWatch("--enforce=stop", "--grace", "1s")
	f.owner.waitRecord("agent-start", a.pid)
	inbox := filepath.Join(t.TempDir(), "inbox")
	now := time.Now()

	good := provider.set(ssf.EventSessionRevoked, map[string]any{}, opaque(f.id), now)
	stranger := newIdP(t)
	drop(t, inbox, "1-untrusted-key.jws", stranger.set(ssf.EventSessionRevoked, map[string]any{}, opaque(f.id), now))
	drop(t, inbox, "2-garbage.jws", "not a SET")
	out, errs, code := f.owner.do("ssf", "receive", "--dir", inbox, "--once")
	if code != 0 {
		t.Fatalf("ssf receive: exit %d\n%s%s", code, out, errs)
	}
	for _, want := range []string{"rejected 1-untrusted-key.jws (signature)", "rejected 2-garbage.jws (malformed)"} {
		if !strings.Contains(out, want) {
			t.Errorf("ssf receive lacks %q:\n%s", want, out)
		}
	}
	time.Sleep(3500 * time.Millisecond)
	if !a.alive() {
		t.Fatal("a SET that was refused stopped the agent")
	}

	// The good SET is accepted once; the same SET again is a replay.
	drop(t, inbox, "3-good.jws", good)
	if out := f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once"); !strings.Contains(out, "accepted 3-good.jws") {
		t.Fatalf("the good SET:\n%s", out)
	}
	drop(t, inbox, "4-replay.jws", good)
	if out := f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once"); !strings.Contains(out, "rejected 4-replay.jws (replay)") {
		t.Errorf("the replay:\n%s", out)
	}
	waitFor(t, "the agent to be gone", a.gone)
	rejected := f.owner.ssfRecords("ssf-receive")
	reasons := map[string]bool{}
	for _, r := range rejected {
		if r["outcome"] == "rejected" {
			reasons[r["reason"].(string)] = true
		}
	}
	for _, want := range []string{"signature", "malformed", "replay"} {
		if !reasons[want] {
			t.Errorf("no rejected ssf-receive record with the reason %s: %v", want, rejected)
		}
	}
}

// TestSSFSubjects: an Entra agent id and a SPIFFE ID link name the agent as the tag id does.
func TestSSFSubjects(t *testing.T) {
	const entra, spiffe = "11111111-2222-3333-4444-555555555555", "spiffe://example.org/ns/prod/agent"
	f := newEnforceFixture(t)
	id, _ := f.owner.issue("--kind", "claude-code", "--ttl", "1h", "--launch", "run", "--entra-agent-id", entra, "--spiffe-id", spiffe)
	provider := newIdP(t)
	provider.trustedBy(f.owner, nil)
	inbox := filepath.Join(t.TempDir(), "inbox")
	a := startTree(t, f.owner, id, f.claude, f.child, false)
	f.owner.startEnforceWatch("--enforce=stop", "--grace", "1s")
	f.owner.waitRecord("agent-start", a.pid)

	// Another agent's SPIFFE ID is not this agent's.
	drop(t, inbox, "1.jws", provider.set(ssf.EventSessionRevoked, map[string]any{}, map[string]any{"format": "uri", "uri": "spiffe://example.org/ns/prod/other"}, time.Now()))
	f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once")
	time.Sleep(2500 * time.Millisecond)
	if !a.alive() {
		t.Fatal("the SPIFFE ID of another agent stopped this one")
	}
	drop(t, inbox, "2.jws", provider.set(ssf.EventSessionRevoked, map[string]any{}, map[string]any{"format": "uri", "uri": spiffe}, time.Now()))
	f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once")
	waitFor(t, "the agent of the SPIFFE ID to be gone", a.gone)

	// A session event covers the sessions that started up to a second after it (the slack of clocks that
	// differ by less): start the next agent clear of that.
	time.Sleep(2 * time.Second)
	b := startTree(t, f.owner, id, f.claude, f.child, false)
	f.owner.waitRecord("agent-start", b.pid)
	drop(t, inbox, "3.jws", provider.set(ssf.EventCredentialChange, map[string]any{"credential_type": "agent-tag", "change_type": "revoke"}, opaque(entra), time.Now()))
	f.owner.mustDo("ssf", "receive", "--dir", inbox, "--once")
	waitFor(t, "the agent of the Entra agent id to be gone", b.gone)
	if rec := f.owner.waitEnforced(b.pid, 1); rec.Reason != "ssf:credential-change" {
		t.Errorf("enforced record: %+v", rec)
	}
}

// TestSSFGatewayRefusesRevokedTag: the gateway honours a received credential revocation within a
// second, in observe mode as in require mode, and lets the agent through again once it is cleared.
func TestSSFGatewayRefusesRevokedTag(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	e := f.e
	provider := newIdP(t)
	provider.trustedBy(e, nil)
	up := newUsageUpstream(t)
	gw := startGateway(t, e, up.srv.URL, "observe")
	target := gw.url + "/anthropic/v1/messages"
	send := func() (int, http.Header, []byte) { return post(t, f.valid(target, []byte(postBody))) }
	status := func(want int) (http.Header, []byte) {
		t.Helper()
		var hdr http.Header
		var body []byte
		waitFor(t, "the gateway to answer "+http.StatusText(want), func() bool {
			var st int
			st, hdr, body = send()
			return st == want
		})
		return hdr, body
	}
	status(200)

	inbox := filepath.Join(t.TempDir(), "inbox")
	set := provider.set(ssf.EventCredentialCompromise, map[string]any{"credential_type": "agent-tag"}, opaque(f.id), time.Now())
	drop(t, inbox, "compromise.jws", set)
	e.mustDo("ssf", "receive", "--dir", inbox, "--once")
	hdr, body := status(403)
	d := wantDeny(t, "the gateway under the received event", 403, hdr, body, 403, "ssf-revoked", "verified", jtiOf(t, set))
	if !strings.Contains(d.Error.Message, "credential-compromise from "+idpIssuer) {
		t.Errorf("the refusal does not say where it came from: %+v", d.Error)
	}
	n := len(up.seen())
	send()
	if len(up.seen()) != n {
		t.Error("the upstream saw a request of a revoked tag")
	}
	waitFor(t, "the ssf-revoked record in the gateway log", func() bool { return hasGatewayDeny(gw, "ssf-revoked") })

	e.mustDo("ssf", "clear", "--all")
	status(200)
}

func jtiOf(t *testing.T, set string) string {
	t.Helper()
	parsed, err := ssf.ParseSET(set)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.JTI
}

func hasGatewayDeny(gw *gwProc, reason string) bool {
	data, err := os.ReadFile(gw.log)
	if err != nil {
		return false
	}
	return strings.Contains(string(data), `"deny_reason":"`+reason+`"`)
}

// syncBuf is a buffer that a running command writes to and a test reads.
type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// background starts a long-running command of e and stops it when the test ends.
func (e *env) background(args ...string) *syncBuf {
	e.t.Helper()
	c := e.cmd(args...)
	out := &syncBuf{}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { stopCmd(c) })
	return out
}

func stopCmd(c *exec.Cmd) {
	if c.ProcessState == nil {
		_ = c.Process.Kill()
		_ = c.Wait()
	}
}

// pushReceiver is a machine's push endpoint in front of the package's own receiver: it answers the
// first requests with the statuses of fail, as a collector that restarts does, and then lets the receiver
// answer. It records what it was sent.
type pushReceiver struct {
	srv *httptest.Server
	rx  *ssf.Receiver

	mu     sync.Mutex
	fail   []int
	bodies []string
	auths  []string
	types  []string
}

func newPushReceiver(t *testing.T, rx *ssf.Receiver, fail ...int) *pushReceiver {
	p := &pushReceiver{rx: rx, fail: fail}
	push := (&ssf.Push{Receiver: rx}).Handler()
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		p.mu.Lock()
		p.bodies = append(p.bodies, string(b))
		p.auths = append(p.auths, r.Header.Get("Authorization"))
		p.types = append(p.types, r.Header.Get("Content-Type"))
		if len(p.fail) > 0 {
			st := p.fail[0]
			p.fail = p.fail[1:]
			p.mu.Unlock()
			w.WriteHeader(st)
			return
		}
		p.mu.Unlock()
		push.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// TestSSFRevokeEmitsOneSETPerReceiver is the acceptance test of the transmitter: 'revoke' sends exactly
// one SET to each configured receiver (pushed, with a retry after a 5xx; written as a file; queued for a
// receiver that polls), each is in the launch log, a receiver that trusts the owner accepts them, a
// receiver that polls gets its SET from 'ssf serve', and 'publish' writes the metadata.
func TestSSFRevokeEmitsOneSETPerReceiver(t *testing.T) {
	bin := buildBinary(t)
	owner, machine := newEnv(t, bin), newEnv(t, bin)
	owner.keygen()
	id, _ := owner.issue("--kind", "claude-code", "--ttl", "1h")
	id2, _ := owner.issue("--kind", "codex", "--ttl", "1h")
	id3, _ := owner.issue("--kind", "gemini", "--ttl", "1h")
	const issuer, audience = "https://agents.example.com/", "https://machine.example.com/ssf"
	files := filepath.Join(t.TempDir(), "spool")

	// The machine that receives: it trusts the owner's keys, which the owner exports.
	push := func(rx *ssf.Receiver) *pushReceiver { return newPushReceiver(t, rx, http.StatusServiceUnavailable) }
	ownerCfg := func(pushURL string) {
		cfg, _ := json.Marshal(map[string]any{"v": 1, "transmitter": map[string]any{"issuer": issuer, "receivers": []map[string]any{
			{"name": "idp", "audience": audience, "delivery": "push", "target": "idp-push"},
			{"name": "files", "audience": audience, "delivery": "file", "dir": files},
			{"name": "siem", "audience": audience, "delivery": "poll", "bearer": "env:SSF_SIEM_TOKEN"},
		}}})
		writeFile(t, filepath.Join(owner.home, "ssf.json"), string(cfg))
		conn, _ := json.Marshal(map[string]any{"v": 1, "sources": map[string]any{}, "targets": map[string]any{
			"idp-push": map[string]any{"type": "ssf-push", "url": pushURL + "/ssf/events", "token": "env:SSF_PUSH_TOKEN"},
		}})
		writeFile(t, filepath.Join(owner.home, "connectors.json"), string(conn))
	}
	owner.extra = []string{"SSF_PUSH_TOKEN=push-token-5f2a9c41", "SSF_SIEM_TOKEN=poll-token-d07be3a8"}
	machine.extra = []string{"SSF_SIEM_TOKEN=poll-token-d07be3a8"}
	ownerCfg("http://127.0.0.1:1") // replaced once the push endpoint exists
	jwks := filepath.Join(machine.home, "owner-jwks.json")
	if err := os.MkdirAll(machine.home, 0o755); err != nil {
		t.Fatal(err)
	}
	owner.mustDo("ssf", "jwks", "--out", jwks)
	mcfg, _ := json.Marshal(map[string]any{"v": 1, "receiver": map[string]any{"transmitters": []map[string]any{{"name": "owner", "issuer": issuer, "audience": audience, "keys": "owner-jwks.json"}}}})
	writeFile(t, filepath.Join(machine.home, "ssf.json"), string(mcfg))
	rxCfg, err := ssf.LoadConfig(filepath.Join(machine.home, "ssf.json"))
	if err != nil {
		t.Fatal(err)
	}
	rx, err := ssf.NewReceiver(ssf.Home{Root: filepath.Join(t.TempDir(), "push-machine")}, rxCfg)
	if err != nil {
		t.Fatal(err)
	}
	pr := push(rx)
	ownerCfg(pr.srv.URL)

	// revoke: one SET per receiver.
	out := owner.mustDo("revoke", id, "--reason", "e2e: agent retired", "--json")
	var res struct {
		SSF []ssf.Delivery `json:"ssf"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.SSF) != 3 {
		t.Fatalf("revoke --json: %v\n%s", err, out)
	}
	want := map[string]string{"idp": "delivered", "files": "written", "siem": "queued"}
	jtis := map[string]bool{}
	for _, d := range res.SSF {
		if d.Outcome != want[d.Receiver] || d.Event != "credential-change" || d.JTI == "" || jtis[d.JTI] {
			t.Errorf("delivery %+v, want %s", d, want[d.Receiver])
		}
		jtis[d.JTI] = true
	}
	pr.mu.Lock()
	bodies, auths, types := append([]string(nil), pr.bodies...), append([]string(nil), pr.auths...), append([]string(nil), pr.types...)
	pr.mu.Unlock()
	if len(bodies) != 2 || bodies[0] != bodies[1] {
		t.Fatalf("the push receiver got %d requests, want a 503 and the same SET again: %q", len(bodies), bodies)
	}
	if auths[1] != "Bearer push-token-5f2a9c41" || types[1] != "application/secevent+jwt" {
		t.Errorf("push request: auth %q, content type %q", auths[1], types[1])
	}
	if st := ssf.ReadState(rx.Home, rxCfg, time.Now()); len(st.Entries) != 1 || st.Entries[0].Event != "credential-change" || st.Entries[0].Subject.ID != id {
		t.Errorf("what the push receiver kept: %+v", st)
	}
	spooled, _ := filepath.Glob(filepath.Join(files, "*.jws"))
	if len(spooled) != 1 {
		t.Fatalf("%d SET files for the file receiver, want 1", len(spooled))
	}
	if q, _ := filepath.Glob(filepath.Join(owner.home, "ssf", "out", "siem", "*.jws")); len(q) != 1 {
		t.Errorf("%d SETs queued for the polling receiver, want 1", len(q))
	}
	if out := machine.mustDo("ssf", "verify", spooled[0]); !strings.Contains(out, "valid") || !strings.Contains(out, "credential-change") || !strings.Contains(out, id) {
		t.Errorf("ssf verify of the file SET:\n%s", out)
	}
	emits := owner.ssfRecords("ssf-emit")
	if len(emits) != 3 {
		t.Fatalf("%d ssf-emit records, want 3: %v", len(emits), emits)
	}
	for _, r := range emits {
		d := want[r["receiver"].(string)]
		if r["outcome"] != d || r["tag_id"] != id || r["reason"] != "credential-change" || !jtis[r["jti"].(string)] {
			t.Errorf("ssf-emit record %v", r)
		}
	}

	// Revoking again sends nothing, and neither does --no-ssf.
	owner.mustDo("revoke", id)
	owner.mustDo("revoke", id2, "--no-ssf")
	if n := len(owner.ssfRecords("ssf-emit")); n != 3 {
		t.Errorf("%d ssf-emit records after a repeated revoke and a --no-ssf, want 3", n)
	}
	// A reason that says the credential leaked is a RISC credential-compromise.
	out = owner.mustDo("revoke", id3, "--reason", "the API key leaked", "--json")
	if !strings.Contains(out, `"event": "credential-compromise"`) {
		t.Errorf("revoke for a leaked credential:\n%s", out)
	}

	// A receiver that polls gets its SETs from 'ssf serve'.
	serve := owner.background("ssf", "serve", "--listen", "127.0.0.1:0")
	var pollURL string
	waitFor(t, "ssf serve to print its poll endpoint", func() bool {
		m := regexp.MustCompile(`poll endpoint of siem: (http://\S+)`).FindStringSubmatch(serve.String())
		if m == nil {
			return false
		}
		pollURL = m[1]
		return true
	})
	got := machine.mustDo("ssf", "receive", "--poll", pollURL, "--bearer", "env:SSF_SIEM_TOKEN", "--once")
	if strings.Count(got, "accepted") != 2 || !strings.Contains(got, "credential-change") || !strings.Contains(got, "credential-compromise") {
		t.Errorf("ssf receive --poll:\n%s", got)
	}
	if again := machine.mustDo("ssf", "receive", "--poll", pollURL, "--bearer", "env:SSF_SIEM_TOKEN", "--once"); strings.TrimSpace(again) != "" {
		t.Errorf("a second poll found something (the SETs were not acknowledged):\n%s", again)
	}
	if _, errs, code := machine.do("ssf", "receive", "--poll", pollURL, "--bearer", "env:SSF_WRONG", "--once"); code == 0 {
		t.Errorf("a poll with a token that is not set succeeded: %s", errs)
	}
	st := machine.mustDo("ssf", "status")
	if !strings.Contains(st, "credential-change") || !strings.Contains(st, "credential-compromise") || !strings.Contains(st, id) {
		t.Errorf("ssf status of the machine:\n%s", st)
	}

	// publish writes the transmitter configuration metadata and the keys.
	reg := filepath.Join(t.TempDir(), "registry")
	owner.mustDo("publish", "--to", reg)
	var meta ssf.Metadata
	if err := json.Unmarshal(readFile(t, filepath.Join(reg, ".well-known", "ssf-configuration")), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.SpecVersion != "1_0" || meta.Issuer != issuer || meta.JWKSURI != issuer+".well-known/ssf-jwks.json" || len(meta.Delivery) != 2 {
		t.Errorf("metadata %+v", meta)
	}
	if !strings.Contains(string(readFile(t, filepath.Join(reg, ".well-known", "ssf-jwks.json"))), `"kty":"OKP"`) {
		t.Error("the key set of the transmitter is not published")
	}
}

// TestSSFNothingConfigured: a machine with no ssf.json sends nothing, reads nothing and says so.
func TestSSFNothingConfigured(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--kind", "claude-code", "--ttl", "1h")
	if out := e.mustDo("revoke", id, "--json"); strings.Contains(out, `"ssf"`) {
		t.Errorf("revoke without a configuration reports signals:\n%s", out)
	}
	if _, errs, code := e.do("ssf", "status"); code == 0 || !strings.Contains(errs, "no Shared Signals configuration") {
		t.Errorf("ssf status: exit %d\n%s", code, errs)
	}
	if n := len(e.ssfRecords("ssf-emit")); n != 0 {
		t.Errorf("%d ssf-emit records", n)
	}
}
