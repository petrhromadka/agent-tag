package gateway

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func get(t *testing.T, h http.Handler, method, target, remote string) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(body), rec.Header()
}

func TestOpsHealthzAndReadyz(t *testing.T) {
	trust := new(SwapTrust)
	ops := NewOps(OpsConfig{Trust: trust})
	h := ops.Handler()

	if code, body, _ := get(t, h, "GET", "/healthz", ""); code != 200 || body != "ok\n" {
		t.Errorf("healthz: %d %q", code, body)
	}
	// No trust loaded yet: alive, not ready.
	if code, body, _ := get(t, h, "GET", "/readyz", ""); code != 503 || !strings.HasPrefix(body, "not ready: trust not loaded") {
		t.Errorf("readyz before the trust loads: %d %q", code, body)
	}
	trust.Store(&Trust{})
	if code, body, _ := get(t, h, "GET", "/readyz", ""); code != 200 || body != "ready\n" {
		t.Errorf("readyz with trust: %d %q", code, body)
	}
	// A failed reload takes the gateway out of rotation, without leaking the cause.
	trust.Fail(errors.New("open /secret/path/keys: permission denied"))
	code, body, _ := get(t, h, "GET", "/readyz", "")
	if code != 503 || strings.Contains(body, "secret") {
		t.Errorf("readyz after a failed reload: %d %q", code, body)
	}
	trust.Store(&Trust{})
	ops.SetDraining()
	if code, body, _ := get(t, h, "GET", "/readyz", ""); code != 503 || !strings.Contains(body, "shutting down") {
		t.Errorf("readyz while draining: %d %q", code, body)
	}
	// Liveness is unaffected by draining and by the trust.
	trust.Fail(errors.New("x"))
	if code, _, _ := get(t, h, "GET", "/healthz", ""); code != 200 {
		t.Errorf("healthz while draining: %d", code)
	}
	if code, _, _ := get(t, h, "HEAD", "/healthz", ""); code != 200 {
		t.Errorf("HEAD healthz: %d", code)
	}
	if code, _, _ := get(t, h, "POST", "/healthz", ""); code != 404 {
		t.Errorf("POST healthz: %d", code)
	}
	if code, _, _ := get(t, h, "GET", "/nope", ""); code != 404 {
		t.Errorf("unknown path: %d", code)
	}
}

func TestOpsMetricsEndpoint(t *testing.T) {
	m := NewMetrics("v-test", "require")
	m.Log(LogRecord{Verdict: VerdictUntagged, Decision: DecisionRejected, Route: "/anthropic/", DurationMS: 20, RequestBytes: 10, ResponseBytes: 90})
	h := NewOps(OpsConfig{Metrics: m}).Handler()
	code, body, hdr := get(t, h, "GET", "/metrics", "")
	if code != 200 || hdr.Get("Content-Type") != MetricsContentType {
		t.Fatalf("metrics: %d %q", code, hdr.Get("Content-Type"))
	}
	for _, want := range []string{
		`agent_tag_gateway_info{version="v-test",mode="require"} 1`,
		`agent_tag_gateway_requests_total{verdict="untagged",owner="",route="/anthropic/",decision="rejected"} 1`,
		`agent_tag_gateway_request_bytes_total 10`,
		`agent_tag_gateway_response_bytes_total 90`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s\n%s", want, body)
		}
	}
	// Without Metrics, or hidden, the path is not served.
	if code, _, _ := get(t, NewOps(OpsConfig{}).Handler(), "GET", "/metrics", ""); code != 404 {
		t.Errorf("metrics without a Metrics: %d", code)
	}
	if code, _, _ := get(t, NewOps(OpsConfig{Metrics: m, HideMetrics: true}).Handler(), "GET", "/metrics", ""); code != 404 {
		t.Errorf("hidden metrics: %d", code)
	}
}

func TestOpsReload(t *testing.T) {
	calls := 0
	var fail error
	ops := NewOps(OpsConfig{Reload: func() error { calls++; return fail }})
	h := ops.Handler()
	if code, body, _ := get(t, h, "POST", "/reload", "127.0.0.1:5000"); code != 200 || body != "reloaded\n" || calls != 1 {
		t.Errorf("reload from loopback: %d %q calls=%d", code, body, calls)
	}
	if code, _, _ := get(t, h, "POST", "/reload", "[::1]:5000"); code != 200 || calls != 2 {
		t.Errorf("reload from ::1: %d calls=%d", code, calls)
	}
	if code, _, _ := get(t, h, "POST", "/reload", "203.0.113.9:5000"); code != 403 || calls != 2 {
		t.Errorf("reload from a remote address: %d calls=%d", code, calls)
	}
	if code, _, _ := get(t, h, "GET", "/reload", "127.0.0.1:5000"); code != 404 || calls != 2 {
		t.Errorf("GET /reload: %d calls=%d", code, calls)
	}
	fail = errors.New("open /etc/agent-tag/secret: denied")
	code, body, _ := get(t, h, "POST", "/reload", "127.0.0.1:5000")
	if code != 500 || strings.Contains(body, "secret") {
		t.Errorf("failed reload: %d %q", code, body)
	}
	// Not enabled without a Reload function.
	if code, _, _ := get(t, NewOps(OpsConfig{}).Handler(), "POST", "/reload", "127.0.0.1:5000"); code != 404 {
		t.Errorf("reload not configured: %d", code)
	}
}

// proxyForTest returns a Proxy in front of an upstream that must never be
// reached, with the metrics and the log of its requests.
func proxyForTest(t *testing.T, mode string, extra func(*ProxyConfig)) (*Proxy, *Metrics, *bytes.Buffer) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(up.Close)
	trust := new(SwapTrust)
	trust.Store(&Trust{})
	r, err := ParseRoute("/anthropic/=" + up.URL)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMetrics("test", mode)
	var buf bytes.Buffer
	cfg := ProxyConfig{Verifier: NewVerifier(trust.Load, VerifierOptions{}), Routes: []Route{r}, Mode: mode,
		Log: MultiLogger(NewLogWriter(&buf), m), Hostname: "gw-test"}
	if extra != nil {
		extra(&cfg)
	}
	p, err := NewProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p, m, &buf
}

func metricsText(t *testing.T, m *Metrics) string {
	t.Helper()
	var b strings.Builder
	if _, err := m.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestOpsWrapServesBesideTheProxy(t *testing.T) {
	p, m, logs := proxyForTest(t, ModeRequire, nil)
	trust := new(SwapTrust)
	trust.Store(&Trust{})
	ops := NewOps(OpsConfig{Metrics: m, Trust: trust})
	srv := httptest.NewServer(ops.Wrap(p))
	defer srv.Close()

	do := func(method, path string, hdr map[string]string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := do("GET", "/healthz", nil); code != 200 {
		t.Errorf("healthz through Wrap: %d", code)
	}
	// Model API traffic still reaches the proxy: untagged is refused in require mode.
	if code, body := do("POST", "/anthropic/v1/messages", nil); code != 401 || !strings.Contains(body, "agent_tag_untagged") {
		t.Errorf("untagged request: %d %s", code, body)
	}
	// A claim that carries no proof is a failed proof, counted by reason.
	if code, body := do("POST", "/anthropic/v1/messages", map[string]string{"X-Agent-Tag": "agt2_x"}); code != 403 || !strings.Contains(body, "agent_tag_malformed") {
		t.Errorf("header-only claim: %d %s", code, body)
	}
	// No route: counted with an empty route label.
	if code, _ := do("POST", "/nowhere/x", nil); code != 404 {
		t.Errorf("no route: %d", code)
	}
	_, mbody := do("GET", "/metrics", nil)
	for _, want := range []string{
		`agent_tag_gateway_requests_total{verdict="untagged",owner="",route="/anthropic/",decision="rejected"} 1`,
		`agent_tag_gateway_requests_total{verdict="claim-invalid",owner="",route="/anthropic/",decision="rejected"} 1`,
		`agent_tag_gateway_requests_total{verdict="untagged",owner="",route="",decision="error"} 1`,
		`agent_tag_gateway_verification_failures_total{reason="malformed"} 1`,
		`agent_tag_gateway_request_duration_seconds_count{route="/anthropic/"} 2`,
		`agent_tag_gateway_request_duration_seconds_count{route=""} 1`,
		`agent_tag_gateway_requests_in_flight 0`,
	} {
		if !strings.Contains(mbody, want) {
			t.Errorf("metrics lack %s\n%s", want, mbody)
		}
	}
	if !strings.Contains(logs.String(), `"verdict":"untagged"`) {
		t.Errorf("the log lost the record:\n%s", logs.String())
	}
}

func TestInstrumentCountsInFlight(t *testing.T) {
	m := NewMetrics("test", "observe")
	ops := NewOps(OpsConfig{Metrics: m})
	enter, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h := ops.Instrument(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(enter) })
		<-release
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	done := make(chan struct{})
	go func() {
		resp, err := http.Get(srv.URL + "/anthropic/x")
		if err == nil {
			resp.Body.Close()
		}
		close(done)
	}()
	<-enter
	if n := m.InFlightNow(); n != 1 {
		t.Errorf("in flight: %d, want 1", n)
	}
	if !strings.Contains(metricsText(t, m), "agent_tag_gateway_requests_in_flight 1\n") {
		t.Errorf("gauge not exposed:\n%s", metricsText(t, m))
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not finish")
	}
	if n := m.InFlightNow(); n != 0 {
		t.Errorf("in flight after: %d, want 0", n)
	}
}
