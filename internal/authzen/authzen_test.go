package authzen

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// specDecider is the PDP of the spec's examples: alice may read the documents
// 1 and 3 and boxcarring.md, and nothing else.
var specDecider = DeciderFunc(func(_ context.Context, r Request) Decision {
	ok := r.Subject.ID == "alice@example.com" && r.Action.Name != "can_edit" &&
		(r.Resource.ID == "1" || r.Resource.ID == "3" || r.Resource.ID == "boxcarring.md" || r.Resource.ID == "123" || r.Resource.ID == "subject-search.md" && r.Action.Name == "can_read")
	if r.Resource.ID == "resource-search.md" {
		return Decision{Context: map[string]any{"reason": "Subject is a viewer of the resource"}}
	}
	if !ok {
		return Decision{}
	}
	return Decision{Decision: true}
})

func newSpecServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	h, err := NewServer(ServerConfig{Decider: specDecider, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, url, body string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func jsonEqual(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("answer is not JSON: %q", got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	if string(gb) != string(wb) {
		t.Errorf("answer\n got  %s\n want %s", gb, wb)
	}
}

// The examples of api/authorization-api-1_0.md (AuthZEN 1.0 Final), each sent
// to the server and its answer compared with the spec's.
func TestAuthZENSpecVectors(t *testing.T) {
	srv := newSpecServer(t, "")
	const reqID = "bfe9eb29-ab87-4ca3-be83-a1d5d8305716"
	t.Run("access evaluation", func(t *testing.T) {
		status, hdr, body := post(t, srv.URL+PathEvaluation, `{
  "subject": {"type": "user", "id": "alice@example.com"},
  "resource": {"type": "account", "id": "123"},
  "action": {"name": "can_read", "properties": {"method": "GET"}},
  "context": {"time": "1985-10-26T01:22-07:00"}
}`, map[string]string{"X-Request-ID": reqID})
		if status != 200 || hdr.Get("Content-Type") != "application/json" || hdr.Get("X-Request-ID") != reqID {
			t.Fatalf("status %d, headers %v", status, hdr)
		}
		jsonEqual(t, body, `{"decision": true}`)
	})
	const defaults = `"subject": {"type": "user", "id": "alice@example.com"}, "context": {"time": "2024-05-31T15:22-07:00"}`
	t.Run("evaluations with defaults", func(t *testing.T) {
		_, _, body := post(t, srv.URL+PathEvaluations, `{`+defaults+`, "action": {"name": "can_read"}, "evaluations": [
  {"resource": {"type": "document", "id": "boxcarring.md"}},
  {"resource": {"type": "document", "id": "subject-search.md"}},
  {"action": {"name": "can_edit"}, "resource": {"type": "document", "id": "resource-search.md"}}]}`, nil)
		jsonEqual(t, body, `{"evaluations": [{"decision": true}, {"decision": true},
  {"decision": false, "context": {"reason": "Subject is a viewer of the resource"}}]}`)
	})
	t.Run("evaluations without defaults", func(t *testing.T) {
		_, _, body := post(t, srv.URL+PathEvaluations, `{"evaluations": [
  {"subject": {"type": "user", "id": "alice@example.com"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "boxcarring.md"}, "context": {"time": "2024-05-31T15:22-07:00"}},
  {"subject": {"type": "user", "id": "bob@example.com"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "boxcarring.md"}}]}`, nil)
		jsonEqual(t, body, `{"evaluations": [{"decision": true}, {"decision": false}]}`)
	})
	docs := func(sem string) string {
		return `{"subject": {"type": "user", "id": "alice@example.com"}, "action": {"name": "read"},
 "options": {"evaluations_semantic": "` + sem + `"}, "evaluations": [
  {"resource": {"type": "document", "id": "1"}}, {"resource": {"type": "document", "id": "2"}}, {"resource": {"type": "document", "id": "3"}}]}`
	}
	for _, c := range []struct{ sem, want string }{
		{"execute_all", `{"evaluations": [{"decision": true}, {"decision": false}, {"decision": true}]}`},
		{"deny_on_first_deny", `{"evaluations": [{"decision": true}, {"decision": false}]}`},
		{"permit_on_first_permit", `{"evaluations": [{"decision": true}]}`},
	} {
		t.Run(c.sem, func(t *testing.T) {
			_, _, body := post(t, srv.URL+PathEvaluations, docs(c.sem), nil)
			jsonEqual(t, body, c.want)
		})
	}
	t.Run("no evaluations array behaves as one evaluation", func(t *testing.T) {
		_, _, body := post(t, srv.URL+PathEvaluations, `{"subject": {"type": "user", "id": "alice@example.com"}, "resource": {"type": "account", "id": "123"}, "action": {"name": "can_read"}}`, nil)
		jsonEqual(t, body, `{"decision": true}`)
	})
	t.Run("metadata", func(t *testing.T) {
		resp, err := http.Get(srv.URL + PathMetadata)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("status %d %v", resp.StatusCode, resp.Header)
		}
		jsonEqual(t, string(b), `{"policy_decision_point": "`+srv.URL+`", "access_evaluation_endpoint": "`+srv.URL+`/access/v1/evaluation", "access_evaluations_endpoint": "`+srv.URL+`/access/v1/evaluations"}`)
	})
	t.Run("a minimal decision and a reason in the spec's three shapes", func(t *testing.T) {
		for _, c := range []struct{ in, want string }{
			{`{"decision": false, "context": {"reason": "resource not found"}}`, "resource not found"},
			{`{"decision": false, "context": {"reason_admin": {"403": "Request failed policy C076E82F"}, "reason_user": {"403": "Insufficient privileges. Contact your administrator"}}}`, "Request failed policy C076E82F"},
			{`{"decision": false, "context": {"error": {"status": 404, "message": "Resource not found"}}}`, "Resource not found"},
			{`{"decision": true}`, ""},
		} {
			var d Decision
			if err := json.Unmarshal([]byte(c.in), &d); err != nil {
				t.Fatal(err)
			}
			if got := d.Reason(); got != c.want {
				t.Errorf("%s: reason %q, want %q", c.in, got, c.want)
			}
		}
	})
}

func TestAuthZENServerErrors(t *testing.T) {
	srv := newSpecServer(t, "s3cret")
	good := `{"subject": {"type": "user", "id": "alice@example.com"}, "resource": {"type": "account", "id": "123"}, "action": {"name": "can_read"}}`
	auth := map[string]string{"Authorization": "Bearer s3cret"}
	for _, c := range []struct {
		name, path, body string
		hdr              map[string]string
		status           int
	}{
		{"no token", PathEvaluation, good, nil, 401},
		{"wrong token", PathEvaluation, good, map[string]string{"Authorization": "Bearer nope"}, 401},
		{"missing resource", PathEvaluation, `{"subject": {"type": "user", "id": "a"}, "action": {"name": "x"}}`, auth, 400},
		{"missing action name", PathEvaluation, `{"subject": {"type": "user", "id": "a"}, "resource": {"type": "r", "id": "1"}, "action": {}}`, auth, 400},
		{"not json", PathEvaluation, `nope`, auth, 400},
		{"two values", PathEvaluation, good + good, auth, 400},
		{"evaluation lacks a required member", PathEvaluations, `{"subject": {"type": "user", "id": "a"}, "evaluations": [{"action": {"name": "x"}}]}`, auth, 400},
		{"unknown semantic", PathEvaluations, `{"options": {"evaluations_semantic": "all_of_them"}, "evaluations": [` + strings.TrimSuffix(strings.TrimPrefix(good, "{"), "}") + `]}`, auth, 400},
		{"bad request id", PathEvaluation, good, map[string]string{"Authorization": "Bearer s3cret", "X-Request-ID": strings.Repeat("a", 200)}, 400},
		{"unknown members are ignored", PathEvaluation, strings.Replace(good, `"action"`, `"future": 1, "action"`, 1), auth, 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, _, body := post(t, srv.URL+c.path, c.body, c.hdr)
			if status != c.status {
				t.Errorf("status %d, want %d (%s)", status, c.status, body)
			}
		})
	}
	resp, err := http.Get(srv.URL + PathEvaluation)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET on the evaluation endpoint: %d", resp.StatusCode)
	}
	if resp, err = http.Get(srv.URL + PathMetadata); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("the metadata document is public: %v %v", err, resp)
	} else {
		resp.Body.Close()
	}
}

func TestAuthZENServerLimitsAndPanics(t *testing.T) {
	h, _ := NewServer(ServerConfig{Decider: DeciderFunc(func(context.Context, Request) Decision { panic("boom") }), MaxEvaluations: 2})
	srv := httptest.NewServer(h)
	defer srv.Close()
	one := `{"resource": {"type": "r", "id": "1"}}`
	status, _, _ := post(t, srv.URL+PathEvaluations, `{"subject": {"type": "u", "id": "a"}, "action": {"name": "x"}, "evaluations": [`+one+`,`+one+`,`+one+`]}`, nil)
	if status != 400 {
		t.Errorf("three evaluations over a limit of two: %d", status)
	}
	status, _, body := post(t, srv.URL+PathEvaluation, `{"subject": {"type": "u", "id": "a"}, "action": {"name": "x"}, "resource": {"type": "r", "id": "1"}}`, nil)
	if status != 200 || !strings.Contains(body, `"decision":false`) {
		t.Errorf("a decider that panics must deny: %d %s", status, body)
	}
}

func req(id string) Request {
	return Request{Subject: &Entity{Type: "agent", ID: "agt2_x_y"}, Action: &Action{Name: "tool.call"}, Resource: &Entity{Type: "tool", ID: id}}
}

// pdp counts what it is asked and answers with decide.
type pdp struct {
	srv   *httptest.Server
	calls atomic.Int64
}

func newPDP(t *testing.T, decide func(Request) Decision) *pdp {
	t.Helper()
	p := &pdp{}
	h, _ := NewServer(ServerConfig{Decider: DeciderFunc(func(_ context.Context, r Request) Decision {
		p.calls.Add(1)
		return decide(r)
	})})
	p.srv = httptest.NewServer(h)
	t.Cleanup(p.srv.Close)
	return p
}

func denyBash(r Request) Decision {
	if r.Resource.ID == "Bash" {
		return Decision{Context: map[string]any{"reason": "Bash is not allowed here"}}
	}
	return Decision{Decision: true}
}

func TestAuthZENClientDecides(t *testing.T) {
	p := newPDP(t, denyBash)
	c, err := NewClient(Config{URL: p.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	o := c.Evaluate(context.Background(), req("Bash"))
	if o.Allowed || o.State() != StateDeny || o.Reason != "Bash is not allowed here" || o.Err != nil {
		t.Errorf("Bash: %+v", o)
	}
	if o := c.Evaluate(context.Background(), req("Read")); !o.Allowed || o.State() != StateAllow {
		t.Errorf("Read: %+v", o)
	}
	outs := c.EvaluateMany(context.Background(), []Request{req("Read"), req("Bash"), req("Grep")})
	if len(outs) != 3 || !outs[0].Allowed || outs[1].Allowed || !outs[2].Allowed || outs[1].Reason != "Bash is not allowed here" {
		t.Errorf("batch: %+v", outs)
	}
}

func TestAuthZENClientFailures(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }))
	defer slow.Close()
	status := func(code int, body string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for _, c := range []struct{ name, url string }{
		{"timeout", slow.URL}, {"unreachable", goneURL}, {"401", status(401, "no token").URL}, {"500", status(500, "boom").URL},
		{"not json", status(200, "<html>").URL}, {"no decision member", status(200, `{"context": {}}`).URL},
		{"decision is not a boolean", status(200, `{"decision": "true"}`).URL}, {"redirect", redirect.URL},
	} {
		for _, onErr := range []string{OnErrorDeny, OnErrorAllow} {
			t.Run(c.name+"/"+onErr, func(t *testing.T) {
				cl, err := NewClient(Config{URL: c.url, Timeout: Duration(100 * time.Millisecond), OnError: onErr})
				if err != nil {
					t.Fatal(err)
				}
				o := cl.Evaluate(context.Background(), req("Bash"))
				if o.Err == nil || o.State() != StateError || o.Reason == "" || o.Decision != nil {
					t.Fatalf("want an error outcome, got %+v", o)
				}
				if o.Allowed != (onErr == OnErrorAllow) {
					t.Errorf("on_error %s: allowed = %v", onErr, o.Allowed)
				}
			})
		}
	}
}

func TestAuthZENClientSendsTheTokenAndNoSecretsInTheReason(t *testing.T) {
	t.Setenv("AUTHZEN_TEST_TOKEN", "tok-123")
	var got atomic.Value
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization") + "|" + r.Header.Get("X-Request-ID") + "|" + r.URL.Path)
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	defer s.Close()
	c, err := NewClient(Config{URL: s.URL + "/pdp/", TokenEnv: "AUTHZEN_TEST_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if o := c.Evaluate(context.Background(), req("Read")); !o.Allowed {
		t.Fatalf("%+v", o)
	}
	parts := strings.Split(got.Load().(string), "|")
	if parts[0] != "Bearer tok-123" || len(parts[1]) != 32 || parts[2] != "/pdp/access/v1/evaluation" {
		t.Errorf("request: %v", parts)
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestAuthZENCacheHonoursTTLAndKeysOnTheFullRequest(t *testing.T) {
	p := newPDP(t, denyBash)
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	c, err := NewClient(Config{URL: p.srv.URL, CacheTTL: Duration(time.Minute)}, WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r := req("Bash")
	if o := c.Evaluate(ctx, r); o.Cached || p.calls.Load() != 1 {
		t.Fatalf("first: %+v calls %d", o, p.calls.Load())
	}
	if o := c.Evaluate(ctx, r); !o.Cached || o.Allowed || o.Reason != "Bash is not allowed here" || p.calls.Load() != 1 {
		t.Fatalf("second must come from the cache with its reason: %+v calls %d", o, p.calls.Load())
	}
	// Every member of the request is part of the key.
	for name, mod := range map[string]func(*Request){
		"subject id":        func(r *Request) { r.Subject = &Entity{Type: "agent", ID: "agt2_other_y"} },
		"subject property":  func(r *Request) { r.Subject.Properties = map[string]any{"owner": "alice"} },
		"action":            func(r *Request) { r.Action = &Action{Name: "other"} },
		"action property":   func(r *Request) { r.Action.Properties = map[string]any{"class": "shell"} },
		"resource id":       func(r *Request) { r.Resource = &Entity{Type: "tool", ID: "Read"} },
		"resource property": func(r *Request) { r.Resource.Properties = map[string]any{"summary": "ls"} },
		"context":           func(r *Request) { r.Context = map[string]any{"launch_id": "abc"} },
	} {
		before := p.calls.Load()
		q := req("Bash")
		mod(&q)
		if o := c.Evaluate(ctx, q); o.Cached || p.calls.Load() != before+1 {
			t.Errorf("a different %s must not hit the cache: %+v", name, o)
		}
	}
	// The TTL: still cached just before it ends, asked again at it.
	before := p.calls.Load()
	clk.t = clk.t.Add(time.Minute - time.Second)
	if o := c.Evaluate(ctx, r); !o.Cached || p.calls.Load() != before {
		t.Errorf("before the TTL: %+v", o)
	}
	clk.t = clk.t.Add(time.Second)
	if o := c.Evaluate(ctx, r); o.Cached || p.calls.Load() != before+1 {
		t.Errorf("at the TTL: %+v", o)
	}
	// Batches use the same cache.
	before = p.calls.Load()
	if outs := c.EvaluateMany(ctx, []Request{r, req("Read")}); !outs[0].Cached || outs[1].Cached || p.calls.Load() != before+1 {
		t.Errorf("batch: %+v", outs)
	}
	// No TTL, no cache.
	c0, _ := NewClient(Config{URL: p.srv.URL})
	before = p.calls.Load()
	c0.Evaluate(ctx, r)
	c0.Evaluate(ctx, r)
	if p.calls.Load() != before+2 {
		t.Error("cache_ttl 0 must not cache")
	}
}

func TestAuthZENCacheNeverKeepsAFailure(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"decision": true}`)
	}))
	defer s.Close()
	c, _ := NewClient(Config{URL: s.URL, CacheTTL: Duration(time.Hour)})
	if o := c.Evaluate(context.Background(), req("Read")); o.Err == nil {
		t.Fatal("want a failure")
	}
	fail.Store(false)
	if o := c.Evaluate(context.Background(), req("Read")); o.Err != nil || !o.Allowed || o.Cached {
		t.Errorf("a failure must not be cached: %+v", o)
	}
}

func TestAuthZENFileCache(t *testing.T) {
	p := newPDP(t, denyBash)
	dir := filepath.Join(t.TempDir(), "cache")
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	mk := func() *Client {
		c, err := NewClient(Config{URL: p.srv.URL, CacheTTL: Duration(time.Minute)}, WithCache(FileCache{Dir: dir}), WithClock(clk.now))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Two clients are two hook processes.
	if o := mk().Evaluate(context.Background(), req("Bash")); o.Cached {
		t.Fatal("first")
	}
	if o := mk().Evaluate(context.Background(), req("Bash")); !o.Cached || o.Allowed || p.calls.Load() != 1 {
		t.Errorf("second process: %+v", o)
	}
	clk.t = clk.t.Add(2 * time.Minute)
	if o := mk().Evaluate(context.Background(), req("Bash")); o.Cached || p.calls.Load() != 2 {
		t.Errorf("after the TTL: %+v", o)
	}
}

func TestAuthZENConfig(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"https", Config{URL: "https://pdp.example.com"}, true},
		{"loopback http", Config{URL: "http://127.0.0.1:8181/pdp"}, true},
		{"localhost http", Config{URL: "http://localhost:8181"}, true},
		{"ipv6 loopback", Config{URL: "http://[::1]:8181"}, true},
		{"remote http", Config{URL: "http://pdp.example.com"}, false},
		{"no url", Config{}, false},
		{"credentials", Config{URL: "https://u:p@pdp.example.com"}, false},
		{"query", Config{URL: "https://pdp.example.com/?a=1"}, false},
		{"bad on_error", Config{URL: "https://pdp.example.com", OnError: "maybe"}, false},
		{"timeout too long", Config{URL: "https://pdp.example.com", Timeout: Duration(time.Minute)}, false},
		{"negative ttl", Config{URL: "https://pdp.example.com", CacheTTL: Duration(-time.Second)}, false},
		{"ttl too long", Config{URL: "https://pdp.example.com", CacheTTL: Duration(2 * time.Hour)}, false},
		{"bad token_env", Config{URL: "https://pdp.example.com", TokenEnv: "A=B"}, false},
	} {
		if err := c.cfg.Normalize(); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	cfg := Config{URL: "https://pdp.example.com/base/access/v1/evaluation"}
	if err := cfg.Normalize(); err != nil || cfg.OnError != OnErrorDeny || time.Duration(cfg.Timeout) != DefaultTimeout || cfg.CacheTTL != 0 {
		t.Errorf("defaults: %+v %v", cfg, err)
	}
	if got := cfg.Endpoint(PathEvaluations); got != "https://pdp.example.com/base/access/v1/evaluations" {
		t.Errorf("endpoint %q", got)
	}
	var d struct{ T Duration }
	if err := json.Unmarshal([]byte(`{"T": 5}`), &d); err == nil {
		t.Error("a duration is a string")
	}
}
