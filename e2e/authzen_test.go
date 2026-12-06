package e2e

// End-to-end tests of the AuthZEN 1.0 policy enforcement point of the gateway
// (docs/authzen.md): the real agent-tag binary in front of a fake model API
// and a fake policy decision point (httptest) that denies one route.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/chain"
)

// routePDP is a PDP that denies every request to a route that ends with /blocked.
type routePDP struct {
	srv   *httptest.Server
	mu    sync.Mutex
	asked []authzen.Request
}

func newRoutePDP(t *testing.T) *routePDP {
	t.Helper()
	p := &routePDP{}
	h, err := authzen.NewServer(authzen.ServerConfig{Decider: authzen.DeciderFunc(func(_ context.Context, r authzen.Request) authzen.Decision {
		p.mu.Lock()
		p.asked = append(p.asked, r)
		p.mu.Unlock()
		if r.Resource.Type == "route" && strings.HasSuffix(r.Resource.ID, "/blocked") {
			return authzen.Decision{Context: map[string]any{"reason": "the route /blocked is closed by the PDP"}}
		}
		return authzen.Decision{Decision: true}
	})})
	if err != nil {
		t.Fatal(err)
	}
	p.srv = httptest.NewServer(h)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *routePDP) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

type authzenRecord struct {
	gwRecord
	AuthZEN       string `json:"authzen"`
	AuthZENReason string `json:"authzen_reason"`
	AuthZENCached bool   `json:"authzen_cached"`
	DenyReason    string `json:"deny_reason"`
}

func (g *gwProc) authzenRecords(n int) []authzenRecord {
	g.t.Helper()
	g.wait(n)
	data, err := os.ReadFile(g.log)
	if err != nil {
		g.t.Fatal(err)
	}
	var out []authzenRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if chain.IsCheckpoint([]byte(line)) {
			continue
		}
		var rec authzenRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			g.t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestAuthZENGateway(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	step := func(name, path string) gwStep {
		return gwStep{Name: name, Method: "POST", Path: path, Body: postBody, Header: map[string]string{"Content-Type": "application/json"}}
	}
	plan := []gwStep{step("open", "/v1/messages"), step("blocked", "/v1/blocked")}
	policyWith := func(url, extra string) string {
		return writePolicy(t, fmt.Sprintf(`{"version":1,"authzen":{"url":%q%s}}`, url, extra))
	}

	t.Run("require mode refuses the route the PDP denies", func(t *testing.T) {
		pdp := newRoutePDP(t)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", policyWith(pdp.srv.URL, ""))
		before := len(f.up.seen())
		out, _ := f.runAgent(gw.url, plan)
		if out.Results[0].Status != 200 {
			t.Fatalf("an open route: status %d %s", out.Results[0].Status, out.Results[0].Body)
		}
		var body struct {
			Reason string `json:"reason"`
			Error  struct {
				Code, Message string
			} `json:"error"`
		}
		if err := json.Unmarshal(out.Results[1].Body, &body); out.Results[1].Status != 403 || err != nil || body.Reason != "authzen-denied" ||
			body.Error.Code != "agent_tag_authzen_denied" || !strings.Contains(body.Error.Message, "the route /blocked is closed by the PDP") {
			t.Errorf("the denied route: status %d %s (%v)", out.Results[1].Status, out.Results[1].Body, err)
		}
		if n := len(f.up.seen()) - before; n != 1 {
			t.Errorf("the upstream saw %d requests, want only the open one", n)
		}
		recs := gw.authzenRecords(2)
		if recs[0].AuthZEN != "allow" || recs[0].Decision != "forwarded" ||
			recs[1].AuthZEN != "deny" || recs[1].AuthZENReason != "the route /blocked is closed by the PDP" || recs[1].DenyReason != "authzen-denied" || recs[1].Decision != "rejected" || recs[1].Status != 403 {
			t.Errorf("records %+v", recs)
		}
		// What the PDP was asked: the verified agent, the route, the verdict.
		asked := pdp.asked[1]
		b, _ := json.Marshal(asked)
		var got struct {
			Subject  struct{ Type, ID string }
			Action   struct{ Name string }
			Resource struct {
				Type, ID   string
				Properties map[string]any
			}
			Context map[string]any
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Subject.Type != "agent" || got.Subject.ID != f.id || got.Action.Name != "http.request" || got.Resource.Type != "route" ||
			got.Resource.ID != "/anthropic/v1/blocked" || got.Resource.Properties["host"] == "" || got.Context["source"] != "gateway" || got.Context["verdict"] != "verified" || got.Context["launch_id"] != out.LaunchID {
			t.Errorf("the request to the PDP: %s", b)
		}
	})

	t.Run("observe mode logs the denial and forwards", func(t *testing.T) {
		pdp := newRoutePDP(t)
		gw := startGateway(t, f.e, f.up.srv.URL, "observe", "--policy", policyWith(pdp.srv.URL, ""))
		out, _ := f.runAgent(gw.url, plan)
		if out.Results[0].Status != 200 || out.Results[1].Status != 200 {
			t.Fatalf("observe mode refused: %d %d", out.Results[0].Status, out.Results[1].Status)
		}
		recs := gw.authzenRecords(2)
		if recs[1].AuthZEN != "deny" || recs[1].Decision != "forwarded" || recs[1].DenyReason != "" {
			t.Errorf("record %+v", recs[1])
		}
	})

	t.Run("a PDP that is down: on_error decides, the log says error", func(t *testing.T) {
		down := httptest.NewServer(nil)
		url := down.URL
		down.Close()
		for _, c := range []struct {
			onError string
			status  int
			reason  string
		}{{"deny", 503, "authzen-error"}, {"allow", 200, ""}} {
			gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", policyWith(url, fmt.Sprintf(`,"on_error":%q,"timeout":"500ms"`, c.onError)))
			out, _ := f.runAgent(gw.url, plan[:1])
			rec := gw.authzenRecords(1)[0]
			if out.Results[0].Status != c.status || rec.AuthZEN != "error" || rec.AuthZENReason == "" || rec.DenyReason != c.reason {
				t.Errorf("on_error %s: status %d record %+v", c.onError, out.Results[0].Status, rec)
			}
		}
	})

	t.Run("cache_ttl answers the second request from the cache", func(t *testing.T) {
		pdp := newRoutePDP(t)
		gw := startGateway(t, f.e, f.up.srv.URL, "require", "--policy", policyWith(pdp.srv.URL, `,"cache_ttl":"1m"`))
		out, _ := f.runAgent(gw.url, []gwStep{step("one", "/v1/blocked"), step("two", "/v1/blocked"), step("three", "/v1/messages")})
		if out.Results[0].Status != 403 || out.Results[1].Status != 403 || out.Results[2].Status != 200 {
			t.Fatalf("statuses %d %d %d", out.Results[0].Status, out.Results[1].Status, out.Results[2].Status)
		}
		recs := gw.authzenRecords(3)
		if recs[0].AuthZENCached || !recs[1].AuthZENCached || recs[1].AuthZENReason != "the route /blocked is closed by the PDP" || recs[2].AuthZENCached {
			t.Errorf("records %+v", recs)
		}
		if pdp.count() != 2 {
			t.Errorf("the PDP was asked %d times, want 2 (the blocked route once, the open one once)", pdp.count())
		}
	})
}

// 'run' asks the PDP before it starts an agent when the hook policy says authzen.launch: a denial refuses the
// launch in enforce mode (exit 125) with the PDP's reason, and only notes it in report mode; without launch: true
// the PDP is never asked.
func TestAuthZENRunLaunch(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	_, id, _ := e.keygenAndIssue("1h")
	e.extra = []string{helperEnv + "=agent"}
	pdp := func(deny bool) *routePDP {
		p := &routePDP{}
		h, err := authzen.NewServer(authzen.ServerConfig{Decider: authzen.DeciderFunc(func(_ context.Context, r authzen.Request) authzen.Decision {
			p.mu.Lock()
			p.asked = append(p.asked, r)
			p.mu.Unlock()
			if deny {
				return authzen.Decision{Context: map[string]any{"reason": "launches are frozen"}}
			}
			return authzen.Decision{Decision: true}
		})})
		if err != nil {
			t.Fatal(err)
		}
		p.srv = httptest.NewServer(h)
		t.Cleanup(p.srv.Close)
		return p
	}
	policy := func(mode, url, extra string) {
		writeFile(t, filepath.Join(e.home, approval.PolicyFileName), fmt.Sprintf(`{"v":1,"scope_mode":%q,"authzen":{"url":%q%s}}`, mode, url, extra))
	}
	run := func() (int, string) {
		_, errs, code := e.do("run", "--tag", id, "--", selfExe(t))
		return code, errs
	}

	denying := pdp(true)
	policy("enforce", denying.srv.URL, `,"launch":true`)
	if code, errs := run(); code != 125 || !strings.Contains(errs, "launches are frozen") || !strings.Contains(errs, "AuthZEN") {
		t.Errorf("enforce, denied: exit %d\n%s", code, errs)
	}
	asked := denying.asked[0]
	if asked.Action.Name != "agent.launch" || asked.Resource.Type != "program" || asked.Subject.ID != id || asked.Context["source"] != "run" {
		t.Errorf("what the PDP was asked: %+v %+v %+v", asked.Subject, asked.Action, asked.Resource)
	}
	policy("report", denying.srv.URL, `,"launch":true`)
	if code, errs := run(); code != 0 || !strings.Contains(errs, "launches are frozen") || !strings.Contains(errs, "report mode") {
		t.Errorf("report mode: exit %d\n%s", code, errs)
	}
	policy("enforce", denying.srv.URL, "")
	n := denying.count()
	if code, errs := run(); code != 0 || denying.count() != n {
		t.Errorf("without launch: true the PDP is not asked: exit %d, asked %d times\n%s", code, denying.count()-n, errs)
	}
	policy("enforce", pdp(false).srv.URL, `,"launch":true`)
	if code, errs := run(); code != 0 {
		t.Errorf("a permitting PDP: exit %d\n%s", code, errs)
	}
	down := httptest.NewServer(nil)
	downURL := down.URL
	down.Close()
	policy("enforce", downURL, `,"launch":true,"timeout":"300ms"`)
	if code, errs := run(); code != 125 || !strings.Contains(errs, "on_error is deny") {
		t.Errorf("a PDP that is down, on_error deny: exit %d\n%s", code, errs)
	}
	policy("enforce", downURL, `,"launch":true,"timeout":"300ms","on_error":"allow"`)
	if code, errs := run(); code != 0 {
		t.Errorf("a PDP that is down, on_error allow: exit %d\n%s", code, errs)
	}
}
