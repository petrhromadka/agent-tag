package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/gateway"
)

// Where the operations endpoints live depends on the listener: /metrics names
// the owners, so it is not served on a client-facing (non-loopback) port, and
// nothing is served on the listener of --authz, where every path is a check.
func TestGatewayOpsPlacement(t *testing.T) {
	trust := new(gateway.SwapTrust)
	trust.Store(&gateway.Trust{})
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })

	status := func(h http.Handler, path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		_, _ = io.Copy(io.Discard, rec.Body)
		return rec.Code
	}
	cases := []struct {
		name         string
		cfg          gatewayOpsConfig
		healthz      int
		metrics      int
		noteContains string
	}{
		{"loopback listener", gatewayOpsConfig{mainLoopback: true}, 200, 200, "/healthz, /readyz and /metrics on this address; POST /reload needs --ops-listen"},
		{"public listener", gatewayOpsConfig{}, 200, http.StatusTeapot, "/metrics and /reload need --ops-listen"},
		{"authz", gatewayOpsConfig{authz: true, mainLoopback: true}, http.StatusTeapot, http.StatusTeapot, "every path is a check request"},
	}
	for _, c := range cases {
		var errb bytes.Buffer
		a := &App{Stderr: &errb, Stdout: io.Discard}
		c.cfg.metrics, c.cfg.trust = gateway.NewMetrics("t", "observe"), trust
		set, note, err := a.gatewayOps(c.cfg)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !strings.Contains(note, c.noteContains) {
			t.Errorf("%s: note %q, want it to contain %q", c.name, note, c.noteContains)
		}
		h := set.mainHandler(target)
		if got := status(h, "/healthz"); got != c.healthz {
			t.Errorf("%s: /healthz %d, want %d", c.name, got, c.healthz)
		}
		if got := status(h, "/metrics"); got != c.metrics {
			t.Errorf("%s: /metrics %d, want %d", c.name, got, c.metrics)
		}
		if got := status(h, "/anthropic/v1/messages"); got != http.StatusTeapot {
			t.Errorf("%s: a model API path %d reached the endpoints", c.name, got)
		}
		set.setDraining()
		if c.healthz == 200 {
			if got := status(h, "/readyz"); got != 503 {
				t.Errorf("%s: /readyz while draining %d", c.name, got)
			}
		}
	}
}

func TestGatewayOpsSeparateListener(t *testing.T) {
	trust := new(gateway.SwapTrust)
	trust.Store(&gateway.Trust{})
	var errb bytes.Buffer
	a := &App{Stderr: &errb, Stdout: io.Discard}
	reloads := 0
	set, note, err := a.gatewayOps(gatewayOpsConfig{listen: "127.0.0.1:0", mainLoopback: false, metrics: gateway.NewMetrics("t", "observe"), trust: trust,
		reload: func() error { reloads++; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer set.listener.Close()
	if !strings.Contains(note, "/healthz /readyz /metrics and POST /reload)") || errb.Len() != 0 {
		t.Errorf("note %q, stderr %q", note, errb.String())
	}
	// The client-facing handler serves none of the endpoints; the ops handler serves all.
	teapot := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	rec := httptest.NewRecorder()
	set.mainHandler(teapot).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusTeapot {
		t.Errorf("/metrics on the client-facing handler: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/reload", nil)
	req.RemoteAddr = "127.0.0.1:1"
	set.side.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || reloads != 1 {
		t.Errorf("POST /reload: %d, %d reloads", rec.Code, reloads)
	}
	// A listener that is not on loopback gets no /reload and a warning.
	errb.Reset()
	set2, note2, err := a.gatewayOps(gatewayOpsConfig{listen: "0.0.0.0:0", metrics: gateway.NewMetrics("t", "observe"), trust: trust, reload: func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer set2.listener.Close()
	if strings.Contains(note2, "/reload") || !strings.Contains(errb.String(), "not on a loopback address") {
		t.Errorf("non-loopback ops listener: note %q, stderr %q", note2, errb.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/reload", nil)
	req.RemoteAddr = "127.0.0.1:1"
	set2.side.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /reload on a non-loopback ops listener: %d", rec.Code)
	}
	// A listen address that is taken is an error.
	if _, _, err := a.gatewayOps(gatewayOpsConfig{listen: set.listener.Addr().String(), metrics: gateway.NewMetrics("t", "observe"), trust: trust}); err == nil {
		t.Error("a taken --ops-listen address was accepted")
	}
}
