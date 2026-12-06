package e2e

// End-to-end tests of gateway operations (spec section 14.10): the real
// agent-tag binary serves probes, metrics, a policy, reloads and a rotating
// log in front of a fake model API, with real launches through the signing
// sidecar. Everything listens on 127.0.0.1 with a system-chosen port.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// ---- helpers ----

var opsRe = regexp.MustCompile(`agent-tag gateway: ops on (http://\S+) `)

// opsURL waits for the ops listener of the gateway to be announced.
func (g *gwProc) opsURL() string {
	g.t.Helper()
	var url string
	waitFor(g.t, "the ops listener", func() bool {
		if m := opsRe.FindStringSubmatch(g.out.String()); m != nil {
			url = m[1]
			return true
		}
		return false
	})
	return url
}

// waitOutput waits until the gateway's output has n occurrences of s.
func (g *gwProc) waitOutput(s string, n int) {
	g.t.Helper()
	waitFor(g.t, fmt.Sprintf("%d x %q in the gateway output", n, s), func() bool { return strings.Count(g.out.String(), s) >= n })
}

// waitExit returns the result of the process, once it has exited.
func (g *gwProc) waitExit(d time.Duration) error {
	g.t.Helper()
	select {
	case err := <-g.done:
		g.done <- err // for the cleanup of startGateway
		return err
	case <-time.After(d):
		g.t.Fatalf("the gateway did not exit within %s:\n%s", d, g.out.String())
	}
	return nil
}

func httpDo(t *testing.T, method, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableCompression: true}}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// metrics returns the exposition at base + /metrics.
func metricsAt(t *testing.T, base string) string {
	t.Helper()
	code, body := httpDo(t, "GET", base+"/metrics")
	if code != 200 {
		t.Fatalf("GET /metrics: %d %s", code, body)
	}
	return body
}

func wantLines(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, want := range lines {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("no line %q in\n%s", want, text)
		}
	}
}

const ownerName = "Petr Hromádka"

// policyAllowing allows the fixture's tag (owner, purpose "e2e test") on the
// Anthropic route.
const policyAllowing = `{"version":1,"allow":[{"id":"e2e-owner","owners":["Petr Hromádka"],"purposes":["e2e test"],"routes":["/anthropic/"]}]}`

// policyDenying denies the same traffic with a reason.
const policyDenying = `{"version":1,"deny":[{"id":"closed","owners":["Petr Hromádka"],"reason":"the Anthropic route is closed for maintenance"}]}`

// post1 runs the stub agent for one POST and returns its status and body.
func (f *gwFixture) post1(gw *gwProc) (int, string) {
	f.t.Helper()
	out, _ := f.runAgent(gw.url, mainPlan()[:1])
	return out.Results[0].Status, string(out.Results[0].Body)
}

// ---- the tests ----

func TestGatewayOps(t *testing.T) {
	bin := buildBinary(t)

	t.Run("probes and metrics on the gateway listener", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		if code, body := httpDo(t, "GET", gw.url+"/healthz"); code != 200 || body != "ok\n" {
			t.Errorf("healthz: %d %q", code, body)
		}
		if code, body := httpDo(t, "GET", gw.url+"/readyz"); code != 200 || body != "ready\n" {
			t.Errorf("readyz: %d %q", code, body)
		}
		f.runAgent(gw.url, mainPlan())
		gw.wait(2)
		m := metricsAt(t, gw.url)
		wantLines(t, m,
			`agent_tag_gateway_requests_total{verdict="verified",owner="`+ownerName+`",route="/anthropic/",decision="forwarded"} 2`,
			`agent_tag_gateway_request_duration_seconds_count{route="/anthropic/"} 2`,
			`agent_tag_gateway_trust_loaded 1`,
			`agent_tag_gateway_requests_in_flight 0`,
			`agent_tag_gateway_info{version="dev",mode="require"} 1`,
		)
		if strings.Contains(m, "verification_failures_total{") {
			t.Errorf("a failure was counted for valid requests:\n%s", m)
		}
		// An untagged request in require mode is a refusal, not a failure of a proof.
		req, _ := http.NewRequest(http.MethodPost, gw.url+"/anthropic/v1/messages", strings.NewReader(postBody))
		if status, _, _ := post(t, req); status != 401 {
			t.Fatalf("untagged: %d", status)
		}
		wantLines(t, metricsAt(t, gw.url),
			`agent_tag_gateway_requests_total{verdict="untagged",owner="",route="/anthropic/",decision="rejected"} 1`)
		if !strings.Contains(gw.out.String(), "/healthz, /readyz and /metrics on this address") {
			t.Errorf("the banner does not say where the endpoints are:\n%s", gw.out.String())
		}
	})

	t.Run("verification failures by reason", func(t *testing.T) {
		f := newGWFixture(t, bin)
		h := newHop(t)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--public-url", h.srv.URL)
		h.setTarget(gw.url)
		f.runAgent(h.srv.URL, mainPlan()[:1])
		caps := h.captured()
		if len(caps) != 1 {
			t.Fatalf("captured %d requests", len(caps))
		}
		for i := range 2 {
			req, err := http.NewRequest(caps[0].Method, gw.url+strings.TrimPrefix(caps[0].TargetURI, h.srv.URL), strings.NewReader(string(caps[0].Body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header = caps[0].Header.Clone()
			if status, _, _ := post(t, req); status != http.StatusForbidden {
				t.Fatalf("replay %d answered %d", i, status)
			}
		}
		wantLines(t, metricsAt(t, gw.url),
			`agent_tag_gateway_verification_failures_total{reason="replay"} 2`,
			`agent_tag_gateway_requests_total{verdict="claim-invalid",owner="",route="/anthropic/",decision="rejected"} 2`,
			`agent_tag_gateway_requests_total{verdict="verified",owner="`+ownerName+`",route="/anthropic/",decision="forwarded"} 1`,
		)
	})

	t.Run("a listener of its own", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "observe", "--ops-listen", "127.0.0.1:0")
		ops := gw.opsURL()
		if code, _ := httpDo(t, "GET", ops+"/healthz"); code != 200 {
			t.Errorf("ops healthz: %d", code)
		}
		if code, _ := httpDo(t, "GET", ops+"/readyz"); code != 200 {
			t.Errorf("ops readyz: %d", code)
		}
		metricsAt(t, ops)
		// The client-facing listener serves none of it: the path is a request without a route.
		if code, body := httpDo(t, "GET", gw.url+"/metrics"); code != 404 || !strings.Contains(body, "agent_tag_no_route") {
			t.Errorf("metrics on the gateway listener: %d %s", code, body)
		}
		if code, _ := httpDo(t, "GET", ops+"/anthropic/v1/models"); code != 404 {
			t.Errorf("the ops listener forwarded a model API request: %d", code)
		}
		if !strings.Contains(gw.out.String(), "(/healthz /readyz /metrics and POST /reload)") {
			t.Errorf("banner:\n%s", gw.out.String())
		}
	})

	t.Run("policy allows, with the rule in the log", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, policyAllowing)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol)
		if status, body := f.post1(gw); status != 200 {
			t.Fatalf("allowed request: %d %s", status, body)
		}
		r := gw.wait(1)[0]
		if r.Decision != "forwarded" || r.Policy != "allow" || r.PolicyRule != "e2e-owner" || r.PolicyReason != "" {
			t.Errorf("record %+v", r)
		}
		if !strings.Contains(gw.out.String(), "policy "+pol+" (0 deny, 1 allow rules)") {
			t.Errorf("banner:\n%s", gw.out.String())
		}
	})

	t.Run("policy denies: no allow rule matches", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, `{"version":1,"allow":[{"id":"someone-else","owners":["Another team"]},{"id":"other-purpose","purposes":["deploy"]}]}`)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol)
		status, body := f.post1(gw)
		if status != 403 || errorCode(t, []byte(body)) != "agent_tag_policy_denied" {
			t.Fatalf("denied request: %d %s", status, body)
		}
		if n := len(f.up.seen()); n != 0 {
			t.Errorf("the upstream saw %d requests of a denied agent", n)
		}
		r := gw.wait(1)[0]
		if r.Decision != "rejected" || r.Status != 403 || r.Verdict != "verified" || r.Policy != "deny" || r.PolicyRule != "" ||
			!strings.Contains(r.PolicyReason, "no allow rule matches") {
			t.Errorf("record %+v", r)
		}
		wantLines(t, metricsAt(t, gw.url),
			`agent_tag_gateway_policy_denials_total{rule="",reason="no-allow-rule",enforced="true"} 1`,
			`agent_tag_gateway_requests_total{verdict="verified",owner="`+ownerName+`",route="/anthropic/",decision="rejected"} 1`)
	})

	t.Run("policy denies: a deny rule with its reason, by route", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, `{"version":1,"deny":[{"id":"no-messages","agents":["release-*"],"routes":["/anthropic/v1/messages"],"reason":"release bots may not create messages"}]}`)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol)
		out, _ := f.runAgent(gw.url, mainPlan())
		post, get := out.Results[0], out.Results[1]
		if post.Status != 403 || !strings.Contains(string(post.Body), "release bots may not create messages") {
			t.Errorf("POST /v1/messages: %d %s", post.Status, post.Body)
		}
		if get.Status != 200 {
			t.Errorf("GET /v1/models: %d %s (another path of the same route)", get.Status, get.Body)
		}
		recs := gw.wait(2)
		if recs[0].PolicyRule != "no-messages" || recs[0].PolicyReason != "release bots may not create messages" || recs[0].Decision != "rejected" {
			t.Errorf("record %+v", recs[0])
		}
		if recs[1].Policy != "allow" || recs[1].PolicyRule != "" || recs[1].Decision != "forwarded" {
			t.Errorf("record %+v", recs[1])
		}
		if seen := f.up.seen(); len(seen) != 1 || seen[0].URI != "/v1/models" {
			t.Errorf("upstream saw %+v", seen)
		}
	})

	t.Run("observe mode logs a policy denial and forwards", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, policyDenying)
		gw := startGateway(t, f.e, f.up.srv.URL, "observe", "--policy", pol)
		if status, body := f.post1(gw); status != 200 {
			t.Fatalf("observe mode refused: %d %s", status, body)
		}
		r := gw.wait(1)[0]
		if r.Decision != "forwarded" || r.Status != 200 || r.Policy != "deny" || r.PolicyRule != "closed" {
			t.Errorf("record %+v", r)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_policy_denials_total{rule="closed",reason="deny-rule",enforced="false"} 1`)
	})

	t.Run("reload by flag file: the policy changes only on request, a bad file keeps the old one", func(t *testing.T) {
		f := newGWFixture(t, bin)
		dir := t.TempDir()
		pol, flag := filepath.Join(dir, "policy.json"), filepath.Join(dir, "reload")
		writeFile(t, pol, policyAllowing)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol, "--reload-file", flag)
		reload := func(n int) {
			t.Helper()
			writeFile(t, flag, "")
			waitFor(t, "the flag file to be taken", func() bool { return !exists(flag) })
			gw.waitOutput("reload (file)", n)
		}
		if status, _ := f.post1(gw); status != 200 {
			t.Fatalf("allowed before: %d", status)
		}
		writeFile(t, pol, policyDenying)
		if status, _ := f.post1(gw); status != 200 {
			t.Errorf("the policy changed without a reload: %d", status)
		}
		reload(1)
		if !strings.Contains(gw.out.String(), "reload (file): trust ok, policy ok (1 deny, 0 allow rules), log reopened") {
			t.Errorf("no reload report:\n%s", gw.out.String())
		}
		if status, body := f.post1(gw); status != 403 || !strings.Contains(body, "the Anthropic route is closed for maintenance") {
			t.Errorf("after the reload: %d %s", status, body)
		}
		writeFile(t, pol, `{"version":1,"deny":[`) // a typo
		reload(2)
		if !strings.Contains(gw.out.String(), "policy FAILED (the previous policy stays)") {
			t.Errorf("no failure report:\n%s", gw.out.String())
		}
		if status, _ := f.post1(gw); status != 403 {
			t.Errorf("a broken policy file opened the gateway: %d", status)
		}
		if code, _ := httpDo(t, "GET", gw.url+"/readyz"); code != 200 {
			t.Errorf("readyz after a failed policy reload: %d (a typo must not take every instance out of rotation)", code)
		}
		writeFile(t, pol, policyAllowing)
		reload(3)
		if status, _ := f.post1(gw); status != 200 {
			t.Errorf("after the fix: %d", status)
		}
		wantLines(t, metricsAt(t, gw.url),
			`agent_tag_gateway_reloads_total{trigger="file",result="ok"} 2`,
			`agent_tag_gateway_reloads_total{trigger="file",result="error"} 1`,
			`agent_tag_gateway_policy_rules 1`)
	})

	t.Run("POST /reload on the loopback ops listener", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, policyAllowing)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol, "--ops-listen", "127.0.0.1:0")
		ops := gw.opsURL()
		writeFile(t, pol, policyDenying)
		if code, _ := httpDo(t, "GET", ops+"/reload"); code != 404 {
			t.Errorf("GET /reload: %d", code)
		}
		if code, body := httpDo(t, "POST", ops+"/reload"); code != 200 || body != "reloaded\n" {
			t.Fatalf("POST /reload: %d %q", code, body)
		}
		if status, _ := f.post1(gw); status != 403 {
			t.Errorf("after POST /reload: %d", status)
		}
		writeFile(t, pol, "not json")
		if code, body := httpDo(t, "POST", ops+"/reload"); code != 500 || strings.Contains(body, pol) {
			t.Errorf("a failed reload: %d %q", code, body)
		}
		wantLines(t, metricsAt(t, ops),
			`agent_tag_gateway_reloads_total{trigger="http",result="ok"} 1`,
			`agent_tag_gateway_reloads_total{trigger="http",result="error"} 1`)
	})

	t.Run("readyz follows the trust", func(t *testing.T) {
		f := newGWFixture(t, bin)
		dir := t.TempDir()
		// A revocation list, to have a file whose damage the trust load notices.
		other, _ := f.e.issue("--kind", "custom", "--purpose", "to revoke", "--ttl", "1h")
		list := filepath.Join(dir, "revoked.jws")
		f.e.mustDo("revoke", other, "--out", list)
		good, err := os.ReadFile(list)
		if err != nil {
			t.Fatal(err)
		}
		flag := filepath.Join(dir, "reload")
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--revocations", list, "--reload-file", flag)
		if code, _ := httpDo(t, "GET", gw.url+"/readyz"); code != 200 {
			t.Fatalf("readyz: %d", code)
		}
		writeFile(t, list, "damaged")
		writeFile(t, flag, "")
		gw.waitOutput("reload (file)", 1)
		if code, body := httpDo(t, "GET", gw.url+"/readyz"); code != 503 || !strings.Contains(body, "trust not loaded") || strings.Contains(body, list) {
			t.Errorf("readyz with a damaged list: %d %q", code, body)
		}
		if code, _ := httpDo(t, "GET", gw.url+"/healthz"); code != 200 {
			t.Errorf("healthz with a damaged list: %d (the process is alive)", code)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_trust_loaded 0`)
		// The agent's request is refused as unavailable, not forwarded.
		if status, body := f.post1(gw); status != 503 {
			t.Errorf("a request without trust: %d %s", status, body)
		}
		if err := os.WriteFile(list, good, 0o600); err != nil {
			t.Fatal(err)
		}
		writeFile(t, flag, "")
		gw.waitOutput("reload (file)", 2)
		if code, _ := httpDo(t, "GET", gw.url+"/readyz"); code != 200 {
			t.Errorf("readyz after the list is restored: %d", code)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_trust_loaded 1`)
	})

	t.Run("SIGHUP reloads and reopens the log", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no SIGHUP on Windows: --reload-file and POST /reload are tested above")
		}
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, policyAllowing)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", pol)
		if status, _ := f.post1(gw); status != 200 {
			t.Fatalf("before: %d", status)
		}
		gw.wait(1)
		// What logrotate does: move the file away, then signal.
		moved := gw.log + ".1"
		if err := os.Rename(gw.log, moved); err != nil {
			t.Fatal(err)
		}
		writeFile(t, pol, policyDenying)
		if err := gw.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		gw.waitOutput("reload (signal): trust ok, policy ok (1 deny, 0 allow rules), log reopened", 1)
		if status, _ := f.post1(gw); status != 403 {
			t.Errorf("after SIGHUP: %d", status)
		}
		if recs := gw.wait(1); len(recs) != 1 || recs[0].Policy != "deny" {
			t.Errorf("the new log file has %+v", recs)
		}
		if b, _ := os.ReadFile(moved); records(b) != 1 {
			t.Errorf("the moved file got more records:\n%s", b)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_reloads_total{trigger="signal",result="ok"} 1`)
	})

	t.Run("graceful shutdown: not ready while draining, requests in flight finish", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows cannot deliver SIGTERM to a process")
		}
		f := newGWFixture(t, bin)
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(entered) })
			<-release
			_, _ = w.Write([]byte("slow-answer"))
		}))
		defer slow.Close()
		gw := startGateway(t, f.e, slow.URL, "observe", "--drain-delay", "1500ms", "--shutdown-timeout", "30s")
		type answer struct {
			code int
			body string
		}
		got := make(chan answer, 1)
		go func() {
			resp, err := http.Post(gw.url+"/anthropic/v1/messages", "application/json", strings.NewReader("{}"))
			if err != nil {
				got <- answer{0, err.Error()}
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			got <- answer{resp.StatusCode, string(b)}
		}()
		<-entered
		if err := gw.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "readyz to report draining", func() bool {
			resp, err := http.Get(gw.url + "/readyz")
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			return resp.StatusCode == http.StatusServiceUnavailable
		})
		if code, _ := httpDo(t, "GET", gw.url+"/healthz"); code != 200 {
			t.Errorf("healthz while draining: %d", code)
		}
		// After the drain delay the listener closes; the request in flight is still being served.
		waitFor(t, "the listener to close", func() bool {
			resp, err := http.Get(gw.url + "/healthz")
			if err != nil {
				return true
			}
			resp.Body.Close()
			return false
		})
		select {
		case a := <-got:
			t.Fatalf("the request in flight ended before the upstream answered: %+v", a)
		default:
		}
		close(release)
		if a := <-got; a.code != 200 || a.body != "slow-answer" {
			t.Errorf("the request in flight: %+v", a)
		}
		if err := gw.waitExit(30 * time.Second); err != nil {
			t.Errorf("exit: %v\n%s", err, gw.out.String())
		}
		if !strings.Contains(gw.out.String(), "shutting down, 1 requests in flight") {
			t.Errorf("shutdown report:\n%s", gw.out.String())
		}
	})

	t.Run("the log rotates by size and keeps every record", func(t *testing.T) {
		f := newGWFixture(t, bin)
		gw := startGateway(t, f.e, f.up.srv.URL, "observe", "--log-max-size", "1KiB", "--log-keep", "50")
		const n = 30
		for i := range n {
			if code, _ := httpDo(t, "GET", fmt.Sprintf("%s/nowhere/%d", gw.url, i)); code != 404 {
				t.Fatalf("request %d: %d", i, code)
			}
		}
		waitFor(t, "every record in the log files", func() bool { return countRecords(gw.log) == n })
		files, _ := filepath.Glob(gw.log + "*")
		if len(files) < 3 {
			t.Fatalf("%d log files after %d records of about 300 bytes with a 1 KiB limit: %v", len(files), n, files)
		}
		for _, p := range files {
			if st, err := os.Stat(p); err != nil || st.Size() > 1024 {
				t.Errorf("%s: %v %v (over the limit)", p, st, err)
			}
		}
		rot := metricsAt(t, gw.url)
		wantLines(t, rot, fmt.Sprintf("agent_tag_gateway_log_rotations_total %d", len(files)-1))
	})

	t.Run("flags are checked", func(t *testing.T) {
		f := newGWFixture(t, bin)
		pol := filepath.Join(t.TempDir(), "policy.json")
		writeFile(t, pol, `{"version":1,"deny":[{"id":"d","agents":["x"]}],"allow":[{"id":"a","owners":["y"]}]}`)
		bad := filepath.Join(t.TempDir(), "bad.json")
		writeFile(t, bad, `{"version":1,"allow":[{"id":"a"}]}`)
		for _, c := range []struct {
			args []string
			code int
			want string
		}{
			{[]string{"--log-max-size", "1MiB"}, 2, "--log-max-size needs --log FILE"},
			{[]string{"--log-max-size", "lots", "--log", "x"}, 2, "--log-max-size"},
			{[]string{"--log-keep", "0"}, 2, "--log-keep"},
			{[]string{"--listen", "127.0.0.1:9", "--ops-listen", "127.0.0.1:9"}, 2, "--ops-listen must differ"},
			{[]string{"--policy", filepath.Join(t.TempDir(), "missing.json")}, 1, "--policy: policy:"},
			{[]string{"--policy", bad}, 1, "sets no owners"},
			{[]string{"--check", "--policy", pol}, 0, "gateway configuration ok (observe): 1 trusted owner keys, policy with 1 deny and 1 allow rules"},
			{[]string{"--check", "--authz", "--mode", "require"}, 0, "gateway configuration ok (authz-require): 1 trusted owner keys\n"},
		} {
			out, errs, code := f.e.do(append([]string{"gateway"}, c.args...)...)
			if code != c.code || !strings.Contains(out+errs, c.want) {
				t.Errorf("gateway %v: exit %d, want %d containing %q:\n%s%s", c.args, code, c.code, c.want, out, errs)
			}
		}
	})
}

// records counts the request records of a log: its lines but the signed
// checkpoints.
func records(b []byte) int {
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line != "" && !chain.IsCheckpoint([]byte(line)) {
			n++
		}
	}
	return n
}

// countRecords counts the JSON lines of a log file and its rotated files.
func countRecords(path string) int {
	files, _ := filepath.Glob(path + "*")
	n := 0
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		n += records(b)
	}
	return n
}
