package splunk_test

// Contract tests of the "splunk-hec" target against an httptest server that
// replays the documented HTTP Event Collector shapes:
//
//   - POST /services/collector/event, "Authorization: Splunk <token>", a body of
//     event objects stacked one after the other with the metadata keys time,
//     host, source, sourcetype, index and the event itself;
//   - answers {"text":"Success","code":0} with 200; 503 "Server is busy" (code
//     9), 403 "Invalid token" (code 4), 400 "Incorrect index" (code 7), 400
//     "Event field is required" (code 12);
//   - GET /services/collector/health answers 200 "HEC is healthy".

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/splunk"
)

const hecToken = "9f2c41d0-7be3-4a81-95c0-b1d2e3f4a5b6"

type request struct {
	Method, Path, Auth, ContentType string
	Events                          []map[string]any
	Raw                             []byte
}

// hec is a fake collector. answers are the statuses of the next requests to
// the event endpoint; once they are used up it answers 200.
type hec struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	answers   []int
	reqs      []request
	unhealthy bool
}

func newHEC(t *testing.T) *hec {
	h := &hec{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc(splunk.EventPath, h.event)
	mux.HandleFunc(splunk.HealthPath, h.health)
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	t.Setenv("HEC_TOKEN", hecToken)
	return h
}

func (h *hec) health(w http.ResponseWriter, r *http.Request) {
	if h.unhealthy {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"text":"HEC is unhealthy, queues are full","code":18}`)
		return
	}
	fmt.Fprint(w, `{"text":"HEC is healthy","code":17}`)
}

func (h *hec) event(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	req := request{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), ContentType: r.Header.Get("Content-Type"), Raw: b}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, req)
	w.Header().Set("Content-Type", "application/json")
	if req.Auth != "Splunk "+hecToken {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"text":"Invalid token","code":4}`)
		return
	}
	if string(bytes.TrimSpace(b)) == "{}" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"text":"Event field is required","code":12}`)
		return
	}
	if len(h.answers) > 0 {
		st := h.answers[0]
		h.answers = h.answers[1:]
		switch st {
		case 429:
			w.Header().Set("Retry-After", "2")
		}
		w.WriteHeader(st)
		switch st {
		case 503:
			fmt.Fprint(w, `{"text":"Server is busy","code":9}`)
		case 400:
			fmt.Fprint(w, `{"text":"Incorrect index","code":7,"invalid-event-number":0}`)
		case 500:
			fmt.Fprint(w, `{"text":"Internal server error","code":8}`)
		default:
			fmt.Fprint(w, `{"text":"error"}`)
		}
		return
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		var e map[string]any
		if err := dec.Decode(&e); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"text":"Invalid data format","code":6}`)
			return
		}
		req := &h.reqs[len(h.reqs)-1]
		req.Events = append(req.Events, e)
	}
	fmt.Fprint(w, `{"text":"Success","code":0}`)
}

func (h *hec) requests() []request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]request(nil), h.reqs...)
}

func (h *hec) target(t *testing.T, extra map[string]any) (connector.EventTarget, *connectortest.Sleeps, *connector.Env) {
	t.Helper()
	env, sl := connectortest.Env(t, "splunk")
	m := map[string]any{"url": h.srv.URL, "token": "env:HEC_TOKEN", "index": "agent_tag"}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	tg, err := splunk.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl, env
}

// The request is what the documentation says: URL, method, auth header, body of
// stacked event objects with the metadata keys and the flat record.
func TestHECRequestShape(t *testing.T) {
	h := newHEC(t)
	tg, _, _ := h.target(t, map[string]any{"source": "agent-tag-prod"})
	events := connectortest.Events(6)
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 6 || d.Dropped != 0 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	reqs := h.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want one batch", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || r.Path != "/services/collector/event" || r.Auth != "Splunk "+hecToken || r.ContentType != "application/json" {
		t.Errorf("request %s %s auth %q type %q", r.Method, r.Path, r.Auth, r.ContentType)
	}
	if len(r.Events) != 6 {
		t.Fatalf("%d events in the body", len(r.Events))
	}
	wantTypes := []string{"verdict", "verdict", "finding", "action", "action", "gateway"}
	seqs := map[float64]bool{}
	for i, e := range r.Events {
		if e["sourcetype"] != "agent-tag:"+wantTypes[i] || e["source"] != "agent-tag-prod" || e["index"] != "agent_tag" {
			t.Errorf("event %d envelope: %v", i, e)
		}
		if host, _ := e["host"].(string); !strings.HasSuffix(host, ".corp") {
			t.Errorf("event %d host %q: want the device", i, host)
		}
		ts, _ := e["time"].(float64)
		if want := float64(events[i].Time.UnixMilli()) / 1000; ts != want {
			t.Errorf("event %d time %v, want %v", i, ts, want)
		}
		body, _ := e["event"].(map[string]any)
		if body["kind"] != wantTypes[i] || body["event_id"] != events[i].ID() || body["tag_id"] == "" {
			t.Errorf("event %d body: %v", i, body)
		}
		seqs[body["seq"].(float64)] = true
	}
	if len(seqs) != 6 {
		t.Errorf("the events do not carry distinct seq: %v", seqs)
	}
	// the claim that does not hold, as a verdict a rule can read
	v := r.Events[1]["event"].(map[string]any)
	if v["verdict"] != "claim-invalid" || v["reason"] != "bad-signature" || v["severity"] != "High" || v["mine"] != false {
		t.Errorf("verdict body: %v", v)
	}
	if strings.Contains(string(r.Raw), hecToken) {
		t.Error("the token is in the body")
	}
}

// A batch is cut at max_batch_events and at max_batch_bytes.
func TestHECBatchLimits(t *testing.T) {
	h := newHEC(t)
	tg, _, _ := h.target(t, map[string]any{"max_batch_events": 4})
	if d, err := tg.Send(t.Context(), connectortest.Events(10)); err != nil || d.Done != 10 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	var sizes []int
	for _, r := range h.requests() {
		sizes = append(sizes, len(r.Events))
	}
	if fmt.Sprint(sizes) != "[4 4 2]" {
		t.Errorf("batch sizes %v, want [4 4 2]", sizes)
	}

	h = newHEC(t)
	tg, _, _ = h.target(t, map[string]any{"max_batch_bytes": 3000})
	if d, err := tg.Send(t.Context(), connectortest.Events(12)); err != nil || d.Done != 12 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	total := 0
	for _, r := range h.requests() {
		if len(r.Raw) > 3000 {
			t.Errorf("a request of %d bytes, over max_batch_bytes", len(r.Raw))
		}
		total += len(r.Events)
	}
	if len(h.requests()) < 3 || total != 12 {
		t.Errorf("%d requests carried %d events", len(h.requests()), total)
	}
}

// An event too large for any request is dropped and reported, the rest goes on.
func TestHECDropsAnEventLargerThanARequest(t *testing.T) {
	h := newHEC(t)
	tg, _, _ := h.target(t, map[string]any{"max_batch_bytes": 1500})
	events := connectortest.Events(3)
	events[1].Detail = strings.Repeat("x", 1024)
	events[1].Summary = strings.Repeat("y", 256)
	events[1].Path = strings.Repeat("z", 256)
	events[1].Route = strings.Repeat("r", 256)
	events[1].Upstream = strings.Repeat("u", 256)
	events[1].Remote = strings.Repeat("h", 256)
	events[1].DenyReason = strings.Repeat("d", 1024)
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 3 || d.Dropped != 1 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	n := 0
	for _, r := range h.requests() {
		n += len(r.Events)
	}
	if n != 2 {
		t.Errorf("%d events arrived, want 2", n)
	}
}

// 429 and 5xx are retried after the wait Retry-After names or an exponential
// back-off; a 400 and a bad token are not retried.
func TestHECRetriesWithBackoff(t *testing.T) {
	h := newHEC(t)
	h.answers = []int{429, 503, 500, 503}
	tg, sl, _ := h.target(t, nil)
	d, err := tg.Send(t.Context(), connectortest.Events(2))
	if err != nil || d.Done != 2 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if n := len(h.requests()); n != 5 {
		t.Fatalf("%d requests, want 4 failures and the success", n)
	}
	w := sl.All()
	if len(w) != 4 || w[0] != 2*time.Second {
		t.Fatalf("waits %v: the first must be the 2s of Retry-After", w)
	}
	// 1s, 2s, 4s with up to a quarter of jitter
	for i, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if w[i+1] < base || w[i+1] > base+base/4+time.Millisecond {
			t.Errorf("wait %d is %v, want about %v", i+1, w[i+1], base)
		}
	}
	// the batch was sent whole each time
	for i, r := range h.requests() {
		if string(r.Raw) != string(h.requests()[0].Raw) {
			t.Errorf("request %d differs from the first", i)
		}
	}

	h = newHEC(t)
	h.answers = []int{400}
	tg, sl, _ = h.target(t, nil)
	d, err = tg.Send(t.Context(), connectortest.Events(2))
	if err == nil || !strings.Contains(err.Error(), "Incorrect index") || d.Done != 0 || len(sl.All()) != 0 || len(h.requests()) != 1 {
		t.Fatalf("a 400: delivery %+v, err %v, waits %v, %d requests", d, err, sl.All(), len(h.requests()))
	}
}

func TestHECGivesUpAfterTheAttemptsAndReportsHowFarItGot(t *testing.T) {
	h := newHEC(t)
	tg, _, _ := h.target(t, map[string]any{"max_batch_events": 2})
	if _, err := tg.Send(t.Context(), connectortest.Events(2)); err != nil {
		t.Fatal(err)
	}
	h.answers = append([]int{}, 503, 503, 503, 503, 503, 503, 503, 503, 503, 503, 503, 503) // the second batch never gets through
	d, err := tg.Send(t.Context(), connectortest.Events(6))
	if err == nil || !strings.Contains(err.Error(), "gave up after 8 attempts") {
		t.Fatalf("err %v", err)
	}
	if d.Done != 0 {
		t.Errorf("done %d: the first batch of this call failed", d.Done)
	}
	h.answers = []int{200, 503, 503, 503, 503, 503, 503, 503, 503}
	d, err = tg.Send(t.Context(), connectortest.Events(6))
	if err == nil || d.Done != 2 {
		t.Fatalf("want the first batch accepted and the second not: delivery %+v, err %v", d, err)
	}
}

// The token never reaches a log or an error, even when the server echoes it.
func TestHECSecretsStayOutOfLogsAndErrors(t *testing.T) {
	var logged []string
	mux := http.NewServeMux()
	mux.HandleFunc(splunk.EventPath, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"text":"bad request from %s","code":6}`, r.Header.Get("Authorization"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("HEC_TOKEN", hecToken)
	env, _ := connectortest.Env(t, "splunk")
	env.Logf = func(format string, args ...any) {
		logged = append(logged, env.Redactor.Redact(fmt.Sprintf(format, args...)))
	}
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "token": "env:HEC_TOKEN"})
	tg, err := splunk.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tg.Send(t.Context(), connectortest.Events(1))
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), hecToken) || !strings.Contains(err.Error(), connector.Redacted) {
		t.Errorf("error %q", err)
	}
	for _, l := range logged {
		if strings.Contains(l, hecToken) {
			t.Errorf("log line %q", l)
		}
	}
	if _, err := splunk.NewTarget([]byte(`{"url":"`+srv.URL+`","token":"`+hecToken+`"}`), env); err == nil || strings.Contains(err.Error(), hecToken) {
		t.Errorf("a literal token must be refused without being printed: %v", err)
	}
	if _, err := splunk.NewTarget([]byte(`{"url":"`+srv.URL+`","token":"file:`+t.TempDir()+`/missing"}`), env); err == nil {
		t.Error("a token file that is not there is an error")
	}
}

func TestHECCheck(t *testing.T) {
	h := newHEC(t)
	tg, _, _ := h.target(t, nil)
	if err := tg.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(h.requests()); n != 1 || strings.TrimSpace(string(h.requests()[0].Raw)) != "{}" {
		t.Errorf("the check sends no event: %d requests", n)
	}
	h.unhealthy = true
	if err := tg.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "health") {
		t.Errorf("an unhealthy collector: %v", err)
	}
	// a wrong token is found by the check
	h.unhealthy = false
	t.Setenv("HEC_TOKEN", "00000000-0000-0000-0000-000000000000")
	tg2, _, _ := h.target(t, nil)
	if err := tg2.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "Invalid token") {
		t.Errorf("a wrong token: %v", err)
	}
}

func TestHECConfiguration(t *testing.T) {
	env, _ := connectortest.Env(t, "splunk")
	t.Setenv("HEC_TOKEN", hecToken)
	for name, cfg := range map[string]string{
		"http to a remote host": `{"url":"http://splunk.example.com:8088","token":"env:HEC_TOKEN"}`,
		"a path in the url":     `{"url":"https://splunk.example.com:8088/services/collector","token":"env:HEC_TOKEN"}`,
		"no url":                `{"token":"env:HEC_TOKEN"}`,
		"unknown option":        `{"url":"https://splunk.example.com:8088","token":"env:HEC_TOKEN","verify":false}`,
		"batch too small":       `{"url":"https://splunk.example.com:8088","token":"env:HEC_TOKEN","max_batch_bytes":10}`,
	} {
		if _, err := splunk.NewTarget([]byte(cfg), env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := splunk.NewTarget([]byte(`{"url":"https://splunk.example.com:8088","token":"env:HEC_TOKEN"}`), env); err != nil {
		t.Error(err)
	}
}

func TestHECAddonCoversTheSourcetypesAndTheAlertsModel(t *testing.T) {
	files := splunk.Addon("0.36.0")
	text := map[string]string{}
	for _, f := range files {
		text[f.Path] = f.Content
	}
	for _, p := range []string{"TA-agent-tag/default/props.conf", "TA-agent-tag/default/eventtypes.conf", "TA-agent-tag/default/tags.conf", "TA-agent-tag/default/app.conf", "TA-agent-tag/metadata/default.meta"} {
		if text[p] == "" {
			t.Errorf("%s is missing", p)
		}
	}
	for _, st := range splunk.Sourcetypes {
		if !strings.Contains(text["TA-agent-tag/default/props.conf"], "["+st+"]") {
			t.Errorf("props.conf has no stanza for %s", st)
		}
	}
	props := text["TA-agent-tag/default/props.conf"]
	// severity_id is a member of the record itself
	for _, f := range []string{"app", "dest", "id", "severity", "signature", "signature_id", "src", "type", "user", "description"} {
		if !strings.Contains(props, "EVAL-"+f+" ") && !strings.Contains(props, " AS "+f+"\n") {
			t.Errorf("props.conf maps no CIM Alerts field %s", f)
		}
	}
	if !strings.Contains(text["TA-agent-tag/default/tags.conf"], "[eventtype=agent_tag_alert]\nalert = enabled") ||
		!strings.Contains(text["TA-agent-tag/default/eventtypes.conf"], "[agent_tag_alert]\nsearch = ") ||
		!strings.Contains(text["TA-agent-tag/default/app.conf"], "version = 0.36.0") {
		t.Error("the alert tag, the eventtype or the version is missing")
	}
}
