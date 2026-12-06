package e2e

// End-to-end tests of the network side (spec section 14): the real
// agent-tag binary runs a stub agent through the signing sidecar (run
// --proxy) into the real gateway, in front of a fake model API. Everything
// listens on 127.0.0.1 with a system-chosen port.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/httpsig"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// captureEnv names a directory the capture test writes the signed requests
// it observed to, for scripts/validate-httpsig.sh.
const captureEnv = "AGENT_TAG_HTTPSIG_CAPTURE"

// proofFieldNames are the request fields the gateway consumes; the upstream
// must never see one (lowercase).
var proofFieldNames = []string{"signature", "signature-input", "content-digest",
	"agent-tag-token", "agent-tag-delegation", "agent-tag-launch", "agent-tag-receipts", "x-agent-tag"}

const postBody = `{"model":"claude-test","max_tokens":16,"messages":[{"role":"user","content":"héllo"}]}`

// ---- the stub agent ----

// gwStep is one request of the stub agent's plan.
type gwStep struct {
	Name   string
	Method string
	Path   string // appended to ANTHROPIC_BASE_URL
	Body   string
	Header map[string]string
	Stream bool // read the response incrementally and open the upstream gate after the first event
}

// gwStepResult is what the stub agent received for a step.
type gwStepResult struct {
	Name        string
	Status      int
	ContentType string
	Body        []byte
	Err         string
}

// gwAgentOut is the file the stub agent writes.
type gwAgentOut struct {
	LaunchID string
	Base     string
	Results  []gwStepResult
}

// gatewayAgent is the stub agent (helper mode "gateway-agent"): it sends the
// requests of $E2E_GW_PLAN to $ANTHROPIC_BASE_URL, the way an agent started
// with --proxy does, and records the responses in $E2E_OUT. The streaming
// step posts to $E2E_GATE_URL as soon as it has read the first event.
func gatewayAgent() int {
	var plan []gwStep
	if err := json.Unmarshal([]byte(os.Getenv("E2E_GW_PLAN")), &plan); err != nil {
		fmt.Fprintln(os.Stderr, "bad plan:", err)
		return 2
	}
	out := gwAgentOut{LaunchID: os.Getenv("AGENT_TAG_LAUNCH_ID"), Base: os.Getenv("ANTHROPIC_BASE_URL")}
	client := &http.Client{Timeout: 45 * time.Second}
	code := 0
	for _, st := range plan {
		res := gwStepResult{Name: st.Name}
		if err := gatewayStep(client, out.Base, st, &res); err != nil {
			res.Err = err.Error()
			code = 1
		}
		out.Results = append(out.Results, res)
	}
	data, _ := json.Marshal(out)
	if path := os.Getenv("E2E_OUT"); path != "" && os.WriteFile(path+".tmp", data, 0o644) == nil {
		_ = os.Rename(path+".tmp", path)
	}
	return code
}

var eventEnd = regexp.MustCompile(`\r?\n\r?\n`)

func gatewayStep(client *http.Client, base string, st gwStep, res *gwStepResult) error {
	var body io.Reader
	if st.Body != "" {
		body = strings.NewReader(st.Body)
	}
	req, err := http.NewRequest(st.Method, base+st.Path, body)
	if err != nil {
		return err
	}
	for k, v := range st.Header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	res.Status, res.ContentType = resp.StatusCode, resp.Header.Get("Content-Type")
	var got bytes.Buffer
	buf := make([]byte, 4096)
	opened := false
	for {
		n, rerr := resp.Body.Read(buf)
		got.Write(buf[:n])
		if st.Stream && !opened && eventEnd.Match(got.Bytes()) {
			opened = true
			g, err := client.Post(os.Getenv("E2E_GATE_URL"), "text/plain", nil)
			if err != nil {
				return err
			}
			g.Body.Close()
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	res.Body = got.Bytes()
	return nil
}

// ---- the fake model API ----

type seenReq struct {
	Method string
	URI    string
	Header http.Header
	Body   []byte
}

// upstream is a fake model API: it records every request (except the
// streaming gate) and answers JSON, or the SSE fixture on /v1/stream. The
// stream waits after its first event until the client has read it.
type upstream struct {
	srv          *httptest.Server
	mu           sync.Mutex
	reqs         []seenReq
	stream       []byte
	gate         chan struct{}
	gateOnce     sync.Once
	gateTimedOut atomic.Bool
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("testdata", "anthropic_stream.sse"))
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{stream: fixture, gate: make(chan struct{})}
	u.srv = httptest.NewServer(http.HandlerFunc(u.serve))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_gate" {
		u.gateOnce.Do(func() { close(u.gate) })
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.reqs = append(u.reqs, seenReq{Method: r.Method, URI: r.RequestURI, Header: r.Header.Clone(), Body: body})
	u.mu.Unlock()
	if r.URL.Path != "/v1/stream" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"bytes":%d}`, len(body))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	rc := http.NewResponseController(w)
	for i, chunk := range splitEvents(u.stream) {
		_, _ = w.Write(chunk)
		_ = rc.Flush()
		if i != 0 {
			continue
		}
		select {
		case <-u.gate:
		case <-time.After(20 * time.Second):
			u.gateTimedOut.Store(true)
		case <-r.Context().Done():
			return
		}
	}
}

// splitEvents cuts an SSE stream after each blank line.
func splitEvents(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for _, m := range eventEnd.FindAllIndex(b, -1) {
		out = append(out, b[start:m[1]])
		start = m[1]
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func (u *upstream) seen() []seenReq {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seenReq(nil), u.reqs...)
}

// assertNoProof fails when any request the upstream received carries a
// proof field, whatever the case of its name.
func (u *upstream) assertNoProof(t *testing.T) {
	t.Helper()
	for _, r := range u.seen() {
		for name := range r.Header {
			for _, p := range proofFieldNames {
				if strings.EqualFold(name, p) {
					t.Errorf("upstream saw proof field %s on %s %s", name, r.Method, r.URI)
				}
			}
		}
	}
}

// ---- the gateway process ----

// lineWatcher collects a subprocess's output and reports the address of the
// gateway's "listening on" line.
type lineWatcher struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	found chan string
	sent  bool
}

var listeningRe = regexp.MustCompile(`agent-tag gateway: listening on (http://\S+) `)

func (l *lineWatcher) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Write(p)
	if !l.sent {
		if m := listeningRe.FindSubmatch(l.buf.Bytes()); m != nil {
			l.sent = true
			l.found <- string(m[1])
		}
	}
	return len(p), nil
}

func (l *lineWatcher) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// gwRecord is the subset of a gateway log line the tests check.
type gwRecord struct {
	Decision   string `json:"decision"`
	Status     int    `json:"status"`
	Mode       string `json:"mode"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	Mine       *bool  `json:"mine"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	TagID      string `json:"tag_id"`
	KID        string `json:"kid"`
	Owner      string `json:"owner"`
	LaunchID   string `json:"launch_id"`
	Launch     string `json:"launch"`
	Host       string `json:"host"`
	Device     string `json:"device"`
	Delegation string `json:"delegation"`

	Policy       string `json:"policy"`
	PolicyRule   string `json:"policy_rule"`
	PolicyReason string `json:"policy_reason"`

	DenyReason      string `json:"deny_reason"`
	IdentityToken   string `json:"identity_token"`
	IdentityID      string `json:"identity_id"`
	IdentityProfile string `json:"identity_profile"`
	Receipt         string `json:"receipt"`
	Chain           string `json:"chain"`
	ChainDepth      int    `json:"chain_depth"`
	SubAgent        string `json:"sub_agent"`
	ReceiptRoute    string `json:"receipt_route"`
	ScopeRoute      string `json:"scope_route"`
	ScopeMatcher    string `json:"scope_matcher"`
	ScopeBy         string `json:"scope_by"`
}

// gwProc is a running `agent-tag gateway`.
type gwProc struct {
	t    *testing.T
	url  string
	log  string
	out  *lineWatcher // standard output and error of the process
	cmd  *exec.Cmd
	done chan error // the result of Wait; waitExit puts it back for the cleanup
}

// startGateway starts the real gateway on 127.0.0.1:0 with /anthropic/
// routed to upstreamURL, using the store of e as trust, and stops it when
// the test ends.
func startGateway(t *testing.T, e *env, upstreamURL, mode string, extra ...string) *gwProc {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "gateway.jsonl")
	args := append([]string{"gateway", "--listen", "127.0.0.1:0", "--mode", mode, "--route", "/anthropic/=" + upstreamURL,
		"--log", logPath, "--reload", "0"}, extra...)
	c := e.cmd(args...)
	out := &lineWatcher{found: make(chan string, 1)}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() {
		_ = c.Process.Kill()
		t.Logf("the gateway ended: %v", <-done)
	})
	select {
	case url := <-out.found:
		return &gwProc{t: t, url: url, log: logPath, out: out, cmd: c, done: done}
	case err := <-done:
		done <- err // for the cleanup
		t.Fatalf("gateway exited: %v\n%s", err, out.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("gateway did not start:\n%s", out.String())
	}
	return nil
}

func (g *gwProc) records() []gwRecord {
	data, err := os.ReadFile(g.log)
	if err != nil {
		return nil
	}
	var out []gwRecord
	for _, line := range strings.Split(string(data), "\n") {
		var r gwRecord
		if chain.IsCheckpoint([]byte(line)) {
			continue // the signed checkpoints are lines of the log, not requests
		}
		if json.Unmarshal([]byte(line), &r) == nil && line != "" {
			out = append(out, r)
		}
	}
	return out
}

// wait returns the log once it has n records.
func (g *gwProc) wait(n int) []gwRecord {
	g.t.Helper()
	waitFor(g.t, fmt.Sprintf("%d gateway log records", n), func() bool { return len(g.records()) >= n })
	return g.records()
}

// ---- the intercepting hop ----

// capturedReq is a signed request as the hop saw it.
type capturedReq struct {
	Method    string
	TargetURI string
	Header    http.Header
	Body      []byte
}

// hop sits between the sidecar and the gateway: it records every request and
// forwards it unchanged. With a mode label and $AGENT_TAG_HTTPSIG_CAPTURE
// set it also writes each request as a capture file for the Python check.
type hop struct {
	srv    *httptest.Server
	client *http.Client
	mu     sync.Mutex
	target string
	caps   []capturedReq
	mode   string            // "personal" or "delegated": the capture's mode; empty: no capture files
	owner  ed25519.PublicKey // trust material written into the capture files
}

func newHop(t *testing.T) *hop {
	t.Helper()
	h := &hop{client: &http.Client{Transport: &http.Transport{DisableCompression: true}}}
	h.srv = httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(func() {
		h.srv.Close()
		h.client.CloseIdleConnections()
	})
	return h
}

func (h *hop) setTarget(url string) {
	h.mu.Lock()
	h.target = url
	h.mu.Unlock()
}

func (h *hop) captured() []capturedReq {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]capturedReq(nil), h.caps...)
}

var hopByHop = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length"}

func (h *hop) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c := capturedReq{Method: r.Method, TargetURI: "http://" + r.Host + r.RequestURI, Header: r.Header.Clone(), Body: body}
	h.mu.Lock()
	h.caps = append(h.caps, c)
	n, target := len(h.caps), h.target
	h.mu.Unlock()
	if err := h.writeCapture(n, c); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req, err := http.NewRequest(r.Method, target+r.RequestURI, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	req.Header = r.Header.Clone()
	for _, name := range hopByHop {
		req.Header.Del(name)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// writeCapture writes a capture file, when asked to.
func (h *hop) writeCapture(n int, c capturedReq) error {
	dir := os.Getenv(captureEnv)
	if dir == "" || h.mode == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	names := make([]string, 0, len(c.Header))
	for name := range c.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	var fields [][2]string
	for _, name := range names {
		for _, v := range c.Header[name] {
			fields = append(fields, [2]string{name, v})
		}
	}
	doc := map[string]any{
		"mode":             h.mode,
		"method":           c.Method,
		"target_uri":       c.TargetURI,
		"headers":          fields,
		"body_b64":         base64.StdEncoding.EncodeToString(c.Body),
		"owner_public_key": strings.TrimSpace(tag.EncodePublicKey(h.owner)),
		"owner_jwk_x":      tag.PublicJWK(h.owner).X,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%02d-%s.json", h.mode, n, strings.ToLower(c.Method))
	return os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644)
}

// ---- fixtures and helpers ----

// gwFixture is an owner key, a tag and a fake model API.
type gwFixture struct {
	t       *testing.T
	e       *env
	kid, id string
	token   string
	up      *upstream
	// launch replaces the launcher's "--tag <id>" of runAgent, for a launch
	// under a delegation receipt ("--receipt", id).
	launch []string
}

func newGWFixture(t *testing.T, bin string) *gwFixture {
	t.Helper()
	e := newEnv(t, bin)
	e.extra = []string{helperEnv + "=gateway-agent"}
	kid, id, token := e.keygenAndIssue("1h")
	return &gwFixture{t: t, e: e, kid: kid, id: id, token: token, up: newUpstream(t)}
}

func (f *gwFixture) ownerKey() ed25519.PrivateKey {
	f.t.Helper()
	s, err := store.Open(f.e.home)
	if err != nil {
		f.t.Fatal(err)
	}
	priv, err := s.LoadPrivate("")
	if err != nil {
		f.t.Fatal(err)
	}
	return priv
}

// runAgent runs the stub agent with `agent-tag run --proxy proxyURL` and
// returns what it received and the launcher's standard error.
func (f *gwFixture) runAgent(proxyURL string, plan []gwStep) (gwAgentOut, string) {
	f.t.Helper()
	planJSON, err := json.Marshal(plan)
	if err != nil {
		f.t.Fatal(err)
	}
	outFile := filepath.Join(f.t.TempDir(), "agent-out.json")
	launch := f.launch
	if len(launch) == 0 {
		launch = []string{"--tag", f.id}
	}
	c := f.e.cmd(append(append([]string{"run"}, launch...), "--proxy", proxyURL, "--", selfExe(f.t))...)
	c.Env = append(c.Env, "E2E_GW_PLAN="+string(planJSON), "E2E_OUT="+outFile, "E2E_GATE_URL="+f.up.srv.URL+"/_gate")
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		f.t.Fatal(err)
	}
	timer := time.AfterFunc(2*time.Minute, func() { _ = c.Process.Kill() })
	defer timer.Stop()
	if err := c.Wait(); err != nil {
		f.t.Fatalf("run --proxy: %v\n%s", err, stderr.String())
	}
	var out gwAgentOut
	raw, err := os.ReadFile(outFile)
	if err != nil {
		f.t.Fatalf("the stub agent wrote no result: %v\n%s", err, stderr.String())
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		f.t.Fatal(err)
	}
	for _, r := range out.Results {
		if r.Err != "" {
			f.t.Fatalf("stub agent step %s: %s", r.Name, r.Err)
		}
	}
	return out, stderr.String()
}

// mainPlan is a JSON POST, in which the agent also tries to send proof
// fields of its own, and a GET without a body.
func mainPlan() []gwStep {
	return []gwStep{
		{Name: "post", Method: "POST", Path: "/v1/messages?beta=true", Body: postBody, Header: map[string]string{
			"Content-Type": "application/json", "anthropic-version": "2023-06-01", "x-api-key": "sk-e2e-key",
			"X-Agent-Tag": "spoofed", "Signature": "spoof=:AAAA:", "Signature-Input": `spoof=("@method");created=1`,
			"Agent-Tag-Token": "spoofed", "Agent-Tag-Delegation": "spoofed", "Agent-Tag-Launch": "spoofed",
			"Content-Digest": "sha-256=:AAAA:",
		}},
		{Name: "get", Method: "GET", Path: "/v1/models"},
	}
}

// post sends a request and returns the status, header and body of the answer.
func post(t *testing.T, req *http.Request) (int, http.Header, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableCompression: true}}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body
}

// errorCode extracts error.code from a gateway refusal.
func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("not a gateway error body: %q", body)
	}
	return e.Error.Code
}

func hostName(t *testing.T) string {
	t.Helper()
	h, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

var deviceKeyRe = regexp.MustCompile(`device key:\s+([0-9a-f]{32})`)

// delegateThisDevice runs device init, delegate and device install and
// returns the device key's fingerprint.
func delegateThisDevice(t *testing.T, e *env) string {
	t.Helper()
	m := deviceKeyRe.FindStringSubmatch(e.mustDo("device", "init"))
	if m == nil {
		t.Fatal("device init printed no device key")
	}
	file := filepath.Join(t.TempDir(), "delegation.jws")
	e.mustDo("delegate", "--device", filepath.Join(e.home, "device", "device.pub"), "--host", hostName(t), "--out", file)
	e.mustDo("device", "install", file)
	return m[1]
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// ---- crafted proofs ----

// craft describes a hand-made proof.
type craft struct {
	signer     ed25519.PrivateKey // signs the launch certificate
	delegation string             // Agent-Tag-Delegation field; empty: none
	cert       tag.LaunchCert     // tag, launch id, host, delegation id, iat, exp
}

// signLaunchCert signs a launch certificate without the checks of
// tag.SignLaunchCert, so that invalid ones can be made.
func signLaunchCert(t *testing.T, signer ed25519.PrivateKey, c tag.LaunchCert, launchPub ed25519.PublicKey) string {
	t.Helper()
	pub := signer.Public().(ed25519.PublicKey)
	c.V, c.KID, c.Cnf = tag.LaunchProofVersion, tag.Fingerprint(pub), tag.Confirmation{JWK: tag.PublicJWK(launchPub)}
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(fmt.Sprintf(`{"alg":"EdDSA","typ":"%s","kid":"%s"}`, tag.LaunchType, c.KID))) + "." + enc.EncodeToString(payload)
	return input + "." + enc.EncodeToString(ed25519.Sign(signer, []byte(input)))
}

// newDelegation signs a delegation of key to device.
func newDelegation(t *testing.T, key ed25519.PrivateKey, device ed25519.PublicKey, hosts []string) (id, token string) {
	t.Helper()
	id, err := tag.NewDelegationID(tag.Fingerprint(key.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err = tag.SignDelegation(key, tag.Delegation{ID: id, Hosts: hosts, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}, device)
	if err != nil {
		t.Fatal(err)
	}
	return id, token
}

// request builds a signed POST to target for the crafted proof: a fresh
// per-launch key, a current signature, the tag token of f.
func (f *gwFixture) request(c craft, target string) *http.Request {
	f.t.Helper()
	return f.requestBody(c, target, []byte(postBody))
}

// requestBody is request with a body of its own.
func (f *gwFixture) requestBody(c craft, target string, body []byte) *http.Request {
	f.t.Helper()
	launchPub, launchPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	c.cert.Tag, c.cert.Launch, c.cert.LaunchID = f.id, "run", randomHex(f.t, 16)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Content-Digest", httpsig.ContentDigest(body))
	h.Set("Agent-Tag-Token", f.token)
	h.Set("Agent-Tag-Launch", signLaunchCert(f.t, c.signer, c.cert, launchPub))
	if c.delegation != "" {
		h.Set("Agent-Tag-Delegation", c.delegation)
	}
	input, sig, err := httpsig.Sign(httpsig.Message{Method: "POST", TargetURI: target, Header: h}, httpsig.Label, httpsig.Components,
		httpsig.Params{Created: time.Now().Unix(), Nonce: randomHex(f.t, 16), KeyID: tag.Fingerprint(launchPub), Alg: httpsig.Alg, Tag: httpsig.ProofTag}, launchPriv)
	if err != nil {
		f.t.Fatal(err)
	}
	h.Set("Signature-Input", input)
	h.Set("Signature", sig)
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header = h
	return req
}

// validCert is a certificate that is valid at now for this host.
func (f *gwFixture) validCert(delegationID string) tag.LaunchCert {
	now := time.Now()
	return tag.LaunchCert{Host: hostName(f.t), Delegation: delegationID, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
}

// ---- the tests ----

func TestGateway(t *testing.T) {
	bin := buildBinary(t)

	t.Run("accepted and logged, proof fields stripped", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		out, stderr := f.runAgent(gw.url, mainPlan())
		if !strings.Contains(stderr, "personal mode") {
			t.Errorf("no personal mode note on stderr:\n%s", stderr)
		}
		for _, r := range out.Results {
			if r.Status != 200 || !strings.Contains(string(r.Body), `"ok":true`) {
				t.Errorf("step %s: status %d body %q", r.Name, r.Status, r.Body)
			}
		}
		seen := f.up.seen()
		if len(seen) != 2 || seen[0].URI != "/v1/messages?beta=true" || string(seen[0].Body) != postBody || seen[1].URI != "/v1/models" {
			t.Fatalf("upstream saw %+v", seen)
		}
		if got := seen[0].Header.Get("X-Api-Key"); got != "sk-e2e-key" {
			t.Errorf("x-api-key reached the upstream as %q", got)
		}
		if got := seen[0].Header.Get("Anthropic-Version"); got != "2023-06-01" {
			t.Errorf("anthropic-version reached the upstream as %q", got)
		}
		f.up.assertNoProof(t) // also the proof fields the agent tried to send itself
		recs := gw.wait(2)
		for _, r := range recs {
			if r.Decision != "forwarded" || r.Status != 200 || r.Verdict != "verified" || r.Reason != "" || r.Mine == nil || !*r.Mine {
				t.Errorf("record %+v", r)
			}
			if r.TagID != f.id || r.KID != f.kid || r.Owner != "Petr Hromádka" || r.LaunchID != out.LaunchID || !launchIDRe.MatchString(r.LaunchID) {
				t.Errorf("record claims %+v, want tag %s owner key %s launch %s", r, f.id, f.kid, out.LaunchID)
			}
			if r.Launch != "run" || r.Host != hostName(t) || r.Device != f.kid || r.Delegation != "" {
				t.Errorf("record launch fields %+v (personal mode: the owner key signs, no delegation)", r)
			}
		}
	})

	t.Run("SSE arrives byte-identical and streamed", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		out, _ := f.runAgent(gw.url, []gwStep{{Name: "stream", Method: "POST", Path: "/v1/stream", Body: postBody, Stream: true,
			Header: map[string]string{"Content-Type": "application/json"}}})
		if f.up.gateTimedOut.Load() {
			t.Fatal("the upstream waited for the client to read the first event and gave up: the stream is buffered between sidecar and gateway")
		}
		want, err := os.ReadFile(filepath.Join("testdata", "anthropic_stream.sse"))
		if err != nil {
			t.Fatal(err)
		}
		r := out.Results[0]
		if r.Status != 200 || r.ContentType != "text/event-stream" || !bytes.Equal(r.Body, want) {
			t.Errorf("status %d, content type %q, %d bytes (want %d, identical)", r.Status, r.ContentType, len(r.Body), len(want))
		}
		if rec := gw.wait(1)[0]; rec.Verdict != "verified" || rec.Decision != "forwarded" {
			t.Errorf("record %+v", rec)
		}
		f.up.assertNoProof(t)
	})

	t.Run("replay of a captured signed request is rejected", func(t *testing.T) {
		f := newGWFixture(t, bin)
		h := newHop(t)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--public-url", h.srv.URL)
		h.setTarget(gw.url)
		f.runAgent(h.srv.URL, mainPlan()[:1])
		caps := h.captured()
		if len(caps) != 1 {
			t.Fatalf("the hop captured %d requests", len(caps))
		}
		first := gw.wait(1)[0]
		if first.Verdict != "verified" || first.Decision != "forwarded" {
			t.Fatalf("the original request: %+v", first)
		}
		// The identical request again, straight to the gateway.
		req, err := http.NewRequest(caps[0].Method, gw.url+strings.TrimPrefix(caps[0].TargetURI, h.srv.URL), bytes.NewReader(caps[0].Body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header = caps[0].Header.Clone()
		status, _, body := post(t, req)
		if status != http.StatusForbidden || errorCode(t, body) != "agent_tag_replay" {
			t.Fatalf("replay answered %d %s", status, body)
		}
		second := gw.wait(2)[1]
		if second.Decision != "rejected" || second.Status != 403 || second.Verdict != "claim-invalid" || second.Reason != "replay" || second.LaunchID != first.LaunchID {
			t.Errorf("replay record %+v", second)
		}
		if n := len(f.up.seen()); n != 1 {
			t.Errorf("the upstream saw %d requests, want only the original", n)
		}
	})

	t.Run("launch proofs of undelegated devices are rejected", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		target := gw.url + "/anthropic/v1/messages"
		owner := f.ownerKey()
		device := func() (ed25519.PublicKey, ed25519.PrivateKey) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return pub, priv
		}
		host := hostName(t)

		cases := []struct {
			name   string
			make   func() craft
			status int
			reason string // empty: accepted
		}{
			{"control: a properly delegated device is accepted", func() craft {
				pub, priv := device()
				id, tok := newDelegation(t, owner, pub, []string{host})
				return craft{signer: priv, delegation: tok, cert: f.validCert(id)}
			}, 200, ""},
			{"a device with no delegation at all", func() craft {
				_, priv := device()
				return craft{signer: priv, cert: f.validCert("")}
			}, 403, "undelegated-device"},
			{"a delegation of another device", func() craft {
				otherPub, _ := device()
				id, tok := newDelegation(t, owner, otherPub, []string{host})
				_, priv := device()
				return craft{signer: priv, delegation: tok, cert: f.validCert(id)}
			}, 403, "undelegated-device"},
			{"the delegation field is missing", func() craft {
				pub, priv := device()
				id, _ := newDelegation(t, owner, pub, []string{host})
				return craft{signer: priv, cert: f.validCert(id)}
			}, 403, "undelegated-device"},
			{"a delegation that does not allow the host", func() craft {
				pub, priv := device()
				id, tok := newDelegation(t, owner, pub, []string{"elsewhere.example.com"})
				return craft{signer: priv, delegation: tok, cert: f.validCert(id)}
			}, 403, "undelegated-device"},
			{"a delegation signed by an untrusted key", func() craft {
				_, rogue := device()
				pub, priv := device()
				_, tok := newDelegation(t, rogue, pub, []string{host})
				ownerID, err := tag.NewDelegationID(f.kid)
				if err != nil {
					t.Fatal(err)
				}
				return craft{signer: priv, delegation: tok, cert: f.validCert(ownerID)}
			}, 403, "delegation-invalid"},
		}
		for i, tc := range cases {
			status, hdr, body := post(t, f.request(tc.make(), target))
			rec := gw.wait(i + 1)[i]
			if tc.reason == "" {
				if status != 200 || rec.Verdict != "verified" || rec.Device == f.kid || !strings.HasPrefix(rec.Delegation, "agd_"+f.kid+"_") {
					t.Errorf("%s: status %d, record %+v", tc.name, status, rec)
				}
				continue
			}
			if status != tc.status || errorCode(t, body) != "agent_tag_"+strings.ReplaceAll(tc.reason, "-", "_") || hdr.Get("Content-Type") != "application/json" {
				t.Errorf("%s: answered %d %s", tc.name, status, body)
			}
			if rec.Decision != "rejected" || rec.Status != 403 || rec.Verdict != "claim-invalid" || rec.Reason != tc.reason || rec.TagID != f.id {
				t.Errorf("%s: record %+v", tc.name, rec)
			}
		}
		if n := len(f.up.seen()); n != 1 {
			t.Errorf("the upstream saw %d requests, want only the control", n)
		}
		f.up.assertNoProof(t)
	})

	t.Run("expired launch certificate is rejected", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		owner := f.ownerKey()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id, tok := newDelegation(t, owner, pub, []string{hostName(t)})
		cert := f.validCert(id)
		now := time.Now()
		cert.IssuedAt, cert.ExpiresAt = now.Add(-70*time.Minute).Unix(), now.Add(-10*time.Minute).Unix()
		status, _, body := post(t, f.request(craft{signer: priv, delegation: tok, cert: cert}, gw.url+"/anthropic/v1/messages"))
		if status != http.StatusForbidden || errorCode(t, body) != "agent_tag_launch_cert_expired" {
			t.Fatalf("answered %d %s", status, body)
		}
		rec := gw.wait(1)[0]
		if rec.Decision != "rejected" || rec.Verdict != "claim-invalid" || rec.Reason != "launch-cert-expired" || rec.Delegation != id {
			t.Errorf("record %+v", rec)
		}
		if n := len(f.up.seen()); n != 0 {
			t.Errorf("the upstream saw %d requests", n)
		}
	})

	t.Run("untagged request: refused in require mode, forwarded and logged in observe mode", func(t *testing.T) {
		plain := func(url string) *http.Request {
			req, err := http.NewRequest(http.MethodPost, url+"/anthropic/v1/messages", strings.NewReader(postBody))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			return req
		}
		t.Run("require", func(t *testing.T) {
			f := newGWFixture(t, bin)
			gw := startGateway(t, f.e, f.up.srv.URL, "require")
			status, hdr, body := post(t, plain(gw.url))
			if status != http.StatusUnauthorized || hdr.Get("Accept-Signature") != httpsig.AcceptSignature() || errorCode(t, body) != "agent_tag_untagged" {
				t.Errorf("answered %d, Accept-Signature %q, %s", status, hdr.Get("Accept-Signature"), body)
			}
			rec := gw.wait(1)[0]
			if rec.Decision != "rejected" || rec.Status != 401 || rec.Verdict != "untagged" || rec.Reason != "" || rec.Mode != "require" {
				t.Errorf("record %+v", rec)
			}
			if n := len(f.up.seen()); n != 0 {
				t.Errorf("the upstream saw %d requests", n)
			}
		})
		t.Run("observe", func(t *testing.T) {
			f := newGWFixture(t, bin)
			gw := startGateway(t, f.e, f.up.srv.URL, "observe")
			status, _, body := post(t, plain(gw.url))
			if status != 200 || !strings.Contains(string(body), `"ok":true`) {
				t.Errorf("answered %d %s", status, body)
			}
			rec := gw.wait(1)[0]
			if rec.Decision != "forwarded" || rec.Status != 200 || rec.Verdict != "untagged" || rec.Mode != "observe" || rec.TagID != "" {
				t.Errorf("record %+v", rec)
			}
			if seen := f.up.seen(); len(seen) != 1 || string(seen[0].Body) != postBody {
				t.Errorf("upstream saw %+v", seen)
			}
		})
	})

	t.Run("invalid proof fields never reach the upstream, even in observe mode", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "observe")
		req, err := http.NewRequest(http.MethodPost, gw.url+"/anthropic/v1/messages", strings.NewReader(postBody))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"X-Agent-Tag": "spoofed", "Signature": "agent-tag=:AAAA:", "signature-input": `agent-tag=("@method")`,
			"Agent-Tag-Token": "garbage", "agent-tag-launch": "garbage", "Agent-Tag-Delegation": "garbage", "Content-Digest": "sha-256=:AAAA:",
			"X-Api-Key": "sk-e2e-key"} {
			req.Header[k] = []string{v} // the exact (non-canonical) name goes on the wire
		}
		if status, _, _ := post(t, req); status != 200 {
			t.Fatalf("observe mode answered %d", status)
		}
		if rec := gw.wait(1)[0]; rec.Decision != "forwarded" || rec.Verdict != "claim-invalid" {
			t.Errorf("record %+v", rec)
		}
		seen := f.up.seen()
		if len(seen) != 1 || seen[0].Header.Get("X-Api-Key") != "sk-e2e-key" {
			t.Fatalf("upstream saw %+v", seen)
		}
		f.up.assertNoProof(t)
	})

	t.Run("delegated device mode end to end", func(t *testing.T) {
		f := newGWFixture(t, bin)
		deviceFP := delegateThisDevice(t, f.e)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		out, stderr := f.runAgent(gw.url, mainPlan())
		if strings.Contains(stderr, "personal mode") {
			t.Errorf("the launcher fell back to personal mode:\n%s", stderr)
		}
		for _, r := range out.Results {
			if r.Status != 200 {
				t.Errorf("step %s: status %d %s", r.Name, r.Status, r.Body)
			}
		}
		for _, r := range gw.wait(2) {
			if r.Decision != "forwarded" || r.Verdict != "verified" || r.Device != deviceFP || r.Device == f.kid ||
				!strings.HasPrefix(r.Delegation, "agd_"+f.kid+"_") || r.LaunchID != out.LaunchID || r.TagID != f.id {
				t.Errorf("record %+v, want device %s", r, deviceFP)
			}
		}
		f.up.assertNoProof(t)
	})

	t.Run("launch refused without a delegation and without the owner key", func(t *testing.T) {
		f := newGWFixture(t, bin)
		if err := os.Remove(filepath.Join(f.e.home, "keys", tag.ShortKeyID(f.kid)+".key")); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := f.e.do("run", "--tag", f.id, "--proxy", "http://127.0.0.1:1", "--", selfExe(t))
		if code != 125 || !strings.Contains(stderr, "no delegation") {
			t.Fatalf("exit %d, stderr:\n%s", code, stderr)
		}
		var refused bool
		for _, r := range f.e.launchLog() {
			refused = refused || (r.Event == "refused" && r.TagID == f.id)
		}
		if !refused {
			t.Errorf("no refused launch log record: %+v", f.e.launchLog())
		}
	})
}

// TestGatewayHTTPSigCapture sends requests through an intercepting hop to the
// gateway in personal and delegated mode, checks that the gateway accepts
// them and, when $AGENT_TAG_HTTPSIG_CAPTURE is set, writes every signed
// request as a capture file for scripts/httpsig_verify.py.
func TestGatewayHTTPSigCapture(t *testing.T) {
	bin := buildBinary(t)
	for _, mode := range []string{"personal", "delegated"} {
		t.Run(mode, func(t *testing.T) {
			f := newGWFixture(t, bin)
			if mode == "delegated" {
				delegateThisDevice(t, f.e)
			}
			h := newHop(t)
			h.mode, h.owner = mode, f.ownerKey().Public().(ed25519.PublicKey)
			gw := startGateway(t, f.e, f.up.srv.URL, "require", "--public-url", h.srv.URL)
			h.setTarget(gw.url)
			plan := mainPlan()
			f.runAgent(h.srv.URL, plan)
			for _, r := range gw.wait(len(plan)) {
				if r.Decision != "forwarded" || r.Verdict != "verified" {
					t.Errorf("record %+v", r)
				}
			}
			caps := h.captured()
			if len(caps) != len(plan) || string(caps[0].Body) != postBody || len(caps[1].Body) != 0 || caps[1].Method != http.MethodGet {
				t.Fatalf("the hop captured %d requests: %+v", len(caps), caps)
			}
		})
	}
}
