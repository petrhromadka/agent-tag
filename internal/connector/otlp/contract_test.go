package otlp_test

// Contract tests of the "otlp-http" target against an httptest server that
// replays the OTLP/HTTP specification (opentelemetry.io/docs/specs/otlp):
// POST /v1/logs with Content-Type application/json and an
// ExportLogsServiceRequest; 200 with an empty or partialSuccess body; 429, 502,
// 503 and 504 are retryable, other 4xx and 5xx are not.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/otlp"
)

const authValue = "Bearer 5f2a9c41d07be3a815c0b1d2e3f4a5b6"

type exportRequest struct {
	Method, Path, ContentType, Auth string
	Body                            []byte
	ResourceLogs                    []resourceLogs
}

type resourceLogs struct {
	Resource struct {
		Attributes []kv `json:"attributes"`
	} `json:"resource"`
	ScopeLogs []struct {
		Scope      struct{ Name, Version string } `json:"scope"`
		LogRecords []logRecord                    `json:"logRecords"`
	} `json:"scopeLogs"`
}

type logRecord struct {
	TimeUnixNano   string `json:"timeUnixNano"`
	SeverityNumber int    `json:"severityNumber"`
	SeverityText   string `json:"severityText"`
	Body           struct {
		StringValue string `json:"stringValue"`
	} `json:"body"`
	Attributes []kv   `json:"attributes"`
	EventName  string `json:"eventName"`
}

type kv struct {
	Key   string `json:"key"`
	Value struct {
		StringValue *string `json:"stringValue"`
		IntValue    *string `json:"intValue"`
		BoolValue   *bool   `json:"boolValue"`
	} `json:"value"`
}

func attr(attrs []kv, key string) (kv, bool) {
	for _, a := range attrs {
		if a.Key == key {
			return a, true
		}
	}
	return kv{}, false
}

func str(attrs []kv, key string) string {
	if a, ok := attr(attrs, key); ok && a.Value.StringValue != nil {
		return *a.Value.StringValue
	}
	return ""
}

type collector struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	answers []int
	reply   string // the body of a 200
	reqs    []exportRequest
}

func newCollector(t *testing.T) *collector {
	c := &collector{t: t, reply: `{}`}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/logs", c.logs)
	c.srv = httptest.NewServer(mux)
	t.Cleanup(c.srv.Close)
	t.Setenv("OTLP_AUTH", authValue)
	return c
}

func (c *collector) logs(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	req := exportRequest{Method: r.Method, Path: r.URL.Path, ContentType: r.Header.Get("Content-Type"), Auth: r.Header.Get("Authorization"), Body: b}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.answers) > 0 {
		st := c.answers[0]
		c.answers = c.answers[1:]
		c.reqs = append(c.reqs, req)
		if st == 429 || st == 503 {
			w.Header().Set("Retry-After", "4")
		}
		w.WriteHeader(st)
		return
	}
	var x struct {
		ResourceLogs []resourceLogs `json:"resourceLogs"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	req.ResourceLogs = x.ResourceLogs
	c.reqs = append(c.reqs, req)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, c.reply)
}

func (c *collector) target(t *testing.T, extra map[string]any) (connector.EventTarget, *connectortest.Sleeps, *connector.Env) {
	t.Helper()
	env, sl := connectortest.Env(t, "otel")
	env.Version = "0.36.0"
	m := map[string]any{"url": c.srv.URL, "headers": map[string]string{"Authorization": "env:OTLP_AUTH"}}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	tg, err := otlp.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl, env
}

func (c *collector) records() []logRecord {
	var out []logRecord
	for _, r := range c.reqs {
		for _, rl := range r.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				out = append(out, sl.LogRecords...)
			}
		}
	}
	return out
}

func TestOTLPHTTPRequestShape(t *testing.T) {
	c := newCollector(t)
	tg, _, _ := c.target(t, nil)
	events := connectortest.Events(6)
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 6 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if len(c.reqs) != 1 {
		t.Fatalf("%d requests", len(c.reqs))
	}
	r := c.reqs[0]
	if r.Method != http.MethodPost || r.Path != "/v1/logs" || r.ContentType != "application/json" || r.Auth != authValue {
		t.Errorf("request %s %s type %q auth %q", r.Method, r.Path, r.ContentType, r.Auth)
	}
	if len(r.ResourceLogs) != 3 { // three devices
		t.Fatalf("%d resources, want one per device", len(r.ResourceLogs))
	}
	names := map[string]bool{}
	for _, rl := range r.ResourceLogs {
		if str(rl.Resource.Attributes, "service.name") != "agent-tag" || str(rl.Resource.Attributes, "service.version") != "0.36.0" {
			t.Errorf("resource %v", rl.Resource.Attributes)
		}
		names[str(rl.Resource.Attributes, "host.name")] = true
		if sc := rl.ScopeLogs[0].Scope; sc.Name == "" || sc.Version != "0.36.0" {
			t.Errorf("scope %+v", sc)
		}
	}
	if len(names) != 3 {
		t.Errorf("hosts %v", names)
	}
	byID := map[string]logRecord{}
	for _, rec := range c.records() {
		byID[str(rec.Attributes, "agent_tag.event_id")] = rec
	}
	if len(byID) != 6 {
		t.Fatalf("%d distinct records", len(byID))
	}
	kinds := []string{"verdict", "verdict", "finding", "action", "action", "gateway"}
	for i, e := range events {
		rec, ok := byID[e.ID()]
		if !ok {
			t.Errorf("event %d is not in the request", i)
			continue
		}
		if rec.EventName != "agent_tag."+kinds[i] || !strings.HasPrefix(rec.Body.StringValue, "agent-tag ") {
			t.Errorf("event %d: %s %q", i, rec.EventName, rec.Body.StringValue)
		}
		if rec.TimeUnixNano != strconv.FormatInt(e.Time.UnixNano(), 10) {
			t.Errorf("event %d time %s", i, rec.TimeUnixNano)
		}
		seq, ok := attr(rec.Attributes, "agent_tag.seq")
		if !ok || seq.Value.IntValue == nil || *seq.Value.IntValue != strconv.Itoa(i+1) {
			t.Errorf("event %d seq %v", i, seq)
		}
	}
	// a verified verdict is an agent with an identity ...
	v := byID[events[0].ID()]
	if str(v.Attributes, "gen_ai.agent.id") != events[0].TagID || str(v.Attributes, "gen_ai.agent.name") != "claude-code" ||
		str(v.Attributes, "agent_tag.verdict") != "verified" || v.SeverityText != "INFO" {
		t.Errorf("verified verdict: %+v", v)
	}
	if pid, ok := attr(v.Attributes, "process.pid"); !ok || *pid.Value.IntValue != "4000" {
		t.Errorf("process.pid %+v", pid)
	}
	if mine, ok := attr(v.Attributes, "agent_tag.mine"); !ok || mine.Value.BoolValue == nil || !*mine.Value.BoolValue {
		t.Errorf("agent_tag.mine %+v", mine)
	}
	// ... a claim that does not hold is not: its tag id is the claimer's word
	bad := byID[events[1].ID()]
	if _, ok := attr(bad.Attributes, "gen_ai.agent.id"); ok || str(bad.Attributes, "agent_tag.claimed_tag_id") != events[1].TagID || bad.SeverityText != "ERROR" || bad.SeverityNumber != 17 {
		t.Errorf("claim-invalid verdict: %+v", bad)
	}
	// a refused call is a warning
	if den := byID[events[4].ID()]; den.SeverityText != "WARN" || str(den.Attributes, "agent_tag.decision") != "denied:scope" {
		t.Errorf("denied call: %+v", den)
	}
}

func TestOTLPHTTPBatchLimits(t *testing.T) {
	c := newCollector(t)
	tg, _, _ := c.target(t, map[string]any{"max_batch_events": 4})
	if d, err := tg.Send(t.Context(), connectortest.Events(10)); err != nil || d.Done != 10 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	var sizes []int
	for _, r := range c.reqs {
		n := 0
		for _, rl := range r.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				n += len(sl.LogRecords)
			}
		}
		sizes = append(sizes, n)
	}
	if fmt.Sprint(sizes) != "[4 4 2]" {
		t.Errorf("request sizes %v", sizes)
	}
	c = newCollector(t)
	tg, _, _ = c.target(t, map[string]any{"max_batch_bytes": 8000})
	if d, err := tg.Send(t.Context(), connectortest.Events(30)); err != nil || d.Done != 30 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if len(c.reqs) < 3 || len(c.records()) != 30 {
		t.Errorf("%d requests carried %d records", len(c.reqs), len(c.records()))
	}
	for _, r := range c.reqs {
		if len(r.Body) > 8000 {
			t.Errorf("a request of %d bytes over max_batch_bytes", len(r.Body))
		}
	}
}

// 429, 502, 503 and 504 are retried with back-off and Retry-After; a 500 and a
// 400 are not.
func TestOTLPHTTPRetriesWithBackoff(t *testing.T) {
	c := newCollector(t)
	c.answers = []int{429, 502, 504, 503}
	tg, sl, _ := c.target(t, nil)
	if d, err := tg.Send(t.Context(), connectortest.Events(2)); err != nil || d.Done != 2 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if len(c.reqs) != 5 {
		t.Fatalf("%d requests", len(c.reqs))
	}
	w := sl.All()
	if len(w) != 4 || w[0] != 4*time.Second || w[3] != 4*time.Second {
		t.Fatalf("waits %v: Retry-After's 4s on the 429 and the 503", w)
	}
	if w[1] < time.Second || w[1] > 1300*time.Millisecond || w[2] < 2*time.Second || w[2] > 2600*time.Millisecond {
		t.Errorf("back-off %v", w[1:3])
	}
	for _, st := range []int{500, 400, 403} {
		c := newCollector(t)
		c.answers = []int{st}
		tg, sl, _ := c.target(t, nil)
		d, err := tg.Send(t.Context(), connectortest.Events(2))
		if err == nil || d.Done != 0 || len(c.reqs) != 1 || len(sl.All()) != 0 {
			t.Errorf("status %d: delivery %+v, err %v, %d requests, waits %v", st, d, err, len(c.reqs), sl.All())
		}
	}
}

// A partial success is logged and not retried.
func TestOTLPHTTPPartialSuccess(t *testing.T) {
	c := newCollector(t)
	c.reply = `{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"attribute too long"}}`
	tg, _, env := c.target(t, nil)
	var logged []string
	env.Logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	d, err := tg.Send(t.Context(), connectortest.Events(3))
	if err != nil || d.Done != 3 || len(c.reqs) != 1 {
		t.Fatalf("delivery %+v, err %v, %d requests", d, err, len(c.reqs))
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "rejected 2 log records") || !strings.Contains(logged[0], "attribute too long") {
		t.Errorf("log %q", logged)
	}
}

func TestOTLPHTTPSecretsStayOutOfLogsAndErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "denied for %s", r.Header.Get("Authorization"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("OTLP_AUTH", authValue)
	env, _ := connectortest.Env(t, "otel")
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "headers": map[string]string{"Authorization": "env:OTLP_AUTH"}})
	tg, err := otlp.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tg.Send(t.Context(), connectortest.Events(1))
	if err == nil || strings.Contains(err.Error(), "5f2a9c41d07be3a815c0b1d2e3f4a5b6") || !strings.Contains(err.Error(), connector.Redacted) {
		t.Fatalf("err %v", err)
	}
	for name, cfg := range map[string]string{
		"a literal header value": `{"url":"` + srv.URL + `","headers":{"Authorization":"Bearer abcdef0123456789"}}`,
		"content type":           `{"url":"` + srv.URL + `","headers":{"Content-Type":"env:OTLP_AUTH"}}`,
		"http to a remote":       `{"url":"http://collector.example.com:4318"}`,
		"a query":                `{"url":"https://collector.example.com:4318?x=1"}`,
		"no url":                 `{}`,
	} {
		_, err := otlp.NewTarget([]byte(cfg), env)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "abcdef0123456789") {
			t.Errorf("%s: the value is in %q", name, err)
		}
	}
}

func TestOTLPHTTPCheckSendsNoRecords(t *testing.T) {
	c := newCollector(t)
	tg, _, _ := c.target(t, nil)
	if err := tg.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(c.reqs) != 1 || len(c.records()) != 0 || c.reqs[0].Path != "/v1/logs" {
		t.Errorf("requests %+v", c.reqs)
	}
	c.answers = []int{403}
	if err := tg.Check(t.Context()); err == nil {
		t.Error("a refused check is an error")
	}
}

// A path in the base URL is kept in front of /v1/logs.
func TestOTLPHTTPKeepsAPathOfTheBaseURL(t *testing.T) {
	var got string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { got = r.URL.Path; fmt.Fprint(w, `{}`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	env, _ := connectortest.Env(t, "otel")
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/otlp/"})
	tg, err := otlp.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Send(t.Context(), connectortest.Events(1)); err != nil {
		t.Fatal(err)
	}
	if got != "/otlp/v1/logs" {
		t.Errorf("path %q", got)
	}
}
