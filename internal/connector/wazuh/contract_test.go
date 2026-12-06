package wazuh_test

// Contract tests: the wazuh source and the wazuh-cdb target against httptest
// servers that replay the documented response shapes of
//
//   - the OpenSearch 2.19 point in time API (POST /<index>/_search/point_in_time
//     returns {"pit_id": ..., "_shards": ...}; _search with "pit" and
//     "search_after" returns hits with "sort"; DELETE /_search/point_in_time),
//     https://docs.opensearch.org/latest/api-reference/search-apis/point-in-time-api/
//   - the Wazuh alert document of an eventchannel Sysmon event and of a JSON
//     decoded log line (wazuh-template.json of wazuh/wazuh v4.14.0: strings
//     are keywords, timestamp is a date; Wazuh camel-cases the Windows event
//     data names),
//   - the Wazuh server API (POST /security/user/authenticate, PUT
//     /lists/files/{filename}, PUT /manager/analysisd/reload; api/api/spec/spec.yaml
//     of wazuh/wazuh v4.14.0): answers {"data": {"affected_items": ...,
//     "total_failed_items": n, "failed_items": [...]}, "message": ..., "error": n}.
//
// Not live-tested against a Wazuh deployment.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/wazuh"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

const (
	secretPassword = "s3cr3t-Pass.word-4711"
	user           = "agent-tag-reader"
)

var window = connector.Window{
	From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	To:   time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
}

// ---- the indexer

// doc is a document of the alert index with the sort values the server
// returns for it.
type doc struct {
	ms     int64
	id     string
	agent  string
	source map[string]any
}

// sysmonDocs turns the event 1 records of the sysmon scenario fixture into
// Wazuh alert documents, as the eventchannel decoder writes them: the names
// of the event data in camel case, every value a string.
func sysmonDocs(t *testing.T) (docs []doc, wantEvents []telemetry.ProcessEvent) {
	t.Helper()
	path := filepath.Join("..", "..", "telemetry", "sysmon", "testdata", "sysmon-events.jsonl")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := sysmon.Read(f, func(e telemetry.ProcessEvent) error { wantEvents = append(wantEvents, e); return nil }); err != nil {
		t.Fatal(err)
	}
	f2, _ := os.Open(path)
	defer f2.Close()
	sc := bufio.NewScanner(f2)
	sc.Buffer(nil, 1<<20)
	for n := 0; sc.Scan(); n++ {
		var rec struct {
			Event struct {
				System struct {
					EventID     int
					Computer    string
					TimeCreated struct {
						Attr struct{ SystemTime string } `json:"#attributes"`
					}
					Provider struct {
						Attr struct{ Name string } `json:"#attributes"`
					}
				}
				EventData map[string]any
			}
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Event.System.EventID != 1 {
			continue
		}
		at, err := telemetry.ParseTime(rec.Event.System.TimeCreated.Attr.SystemTime)
		if err != nil {
			t.Fatal(err)
		}
		data := map[string]any{}
		for k, v := range rec.Event.EventData {
			data[strings.ToLower(k[:1])+k[1:]] = fmt.Sprint(v)
		}
		host, _, _ := strings.Cut(rec.Event.System.Computer, ".")
		docs = append(docs, doc{
			ms: at.UnixMilli(), id: fmt.Sprintf("%d.%d", at.Unix(), 1000+n), agent: "001",
			source: map[string]any{
				"timestamp": at.Format("2006-01-02T15:04:05.000-0700"),
				"agent":     map[string]any{"id": "001", "name": host},
				"data": map[string]any{"win": map[string]any{
					"system": map[string]any{
						"providerName": rec.Event.System.Provider.Attr.Name, "eventID": "1",
						"systemTime": rec.Event.System.TimeCreated.Attr.SystemTime,
						"computer":   rec.Event.System.Computer, "severityValue": "INFORMATION",
					},
					"eventdata": data,
				}},
			},
		})
	}
	return docs, wantEvents
}

// indexer replays the OpenSearch calls the source makes.
type indexer struct {
	t    *testing.T
	docs []doc
	// fail answers page n (from 1) instead of the real page when it returns
	// true.
	fail func(page int, w http.ResponseWriter) bool

	mu       sync.Mutex
	pages    int
	deleted  []string
	creates  int
	requests []string
	pageSize []int
}

func (ix *indexer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.requests = append(ix.requests, r.Method+" "+r.URL.Path)
	if u, p, ok := r.BasicAuth(); !ok || u != user || p != secretPassword {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search/point_in_time"):
		if r.URL.Path != "/wazuh-alerts-4.x-*/_search/point_in_time" || r.URL.Query().Get("keep_alive") == "" {
			ix.t.Errorf("point in time request %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		ix.creates++
		fmt.Fprint(w, `{"pit_id":"pit-1","_shards":{"total":3,"successful":3,"skipped":0,"failed":0},"creation_time":1764576000000}`)
	case r.Method == http.MethodDelete && r.URL.Path == "/_search/point_in_time":
		var b struct {
			PitID []string `json:"pit_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		ix.deleted = append(ix.deleted, b.PitID...)
		fmt.Fprint(w, `{"pits":[{"pit_id":"pit-1","successful":true}]}`)
	case r.Method == http.MethodPost && r.URL.Path == "/_search":
		ix.search(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (ix *indexer) search(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Size  int `json:"size"`
		Query struct {
			Bool struct {
				Filter []json.RawMessage `json:"filter"`
			} `json:"bool"`
		} `json:"query"`
		Sort        []map[string]any `json:"sort"`
		SearchAfter []json.RawMessage
		Pit         struct {
			ID        string `json:"id"`
			KeepAlive string `json:"keep_alive"`
		} `json:"pit"`
	}
	b, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(b, &req); err != nil {
		ix.t.Fatalf("search body: %v", err)
	}
	if err := json.Unmarshal(b, &struct {
		SA *[]json.RawMessage `json:"search_after"`
	}{&req.SearchAfter}); err != nil {
		ix.t.Fatal(err)
	}
	if req.Pit.ID != "pit-1" || req.Pit.KeepAlive == "" {
		ix.t.Errorf("search without the point in time: %s", b)
	}
	if len(req.Sort) != 3 {
		ix.t.Errorf("sort %v: want timestamp, id, agent.id", req.Sort)
	}
	// The window is the first filter: a range on timestamp in epoch_millis.
	var rng struct {
		Range struct {
			Timestamp struct {
				GTE, LT int64
				Format  string
			} `json:"timestamp"`
		} `json:"range"`
	}
	_ = json.Unmarshal(req.Query.Bool.Filter[0], &rng)
	if rng.Range.Timestamp.Format != "epoch_millis" {
		ix.t.Errorf("range %s", req.Query.Bool.Filter[0])
	}
	ix.pages++
	ix.pageSize = append(ix.pageSize, req.Size)
	if ix.fail != nil && ix.fail(ix.pages, w) {
		return
	}
	var sel []doc
	for _, d := range ix.docs {
		if d.ms >= rng.Range.Timestamp.GTE && d.ms < rng.Range.Timestamp.LT {
			sel = append(sel, d)
		}
	}
	sort.SliceStable(sel, func(i, j int) bool { return less(sel[i].key(), sel[j].key()) })
	if req.SearchAfter != nil {
		var after [3]any
		for i := range after {
			_ = json.Unmarshal(req.SearchAfter[i], &after[i])
		}
		k := key{int64(after[0].(float64)), after[1].(string), after[2].(string)}
		var rest []doc
		for _, d := range sel {
			if less(k, d.key()) {
				rest = append(rest, d)
			}
		}
		sel = rest
	}
	if len(sel) > req.Size {
		sel = sel[:req.Size]
	}
	hits := []map[string]any{}
	for _, d := range sel {
		hits = append(hits, map[string]any{
			"_index": "wazuh-alerts-4.x-2026.12.01", "_id": d.id + "-doc", "_score": nil,
			"_source": d.source, "sort": []any{d.ms, d.id, d.agent},
		})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pit_id": "pit-1", "took": 3, "timed_out": false,
		"_shards": map[string]any{"total": 3, "successful": 3, "skipped": 0, "failed": 0},
		"hits":    map[string]any{"max_score": nil, "hits": hits},
	})
}

type key struct {
	ms        int64
	id, agent string
}

func (d doc) key() key { return key{d.ms, d.id, d.agent} }

func less(a, b key) bool {
	if a.ms != b.ms {
		return a.ms < b.ms
	}
	if a.id != b.id {
		return a.id < b.id
	}
	return a.agent < b.agent
}

// newSource starts a server for ix and builds a source for it.
func newSource(t *testing.T, ix *indexer, extra string) (connector.Source, *connectortest.Sleeps, *connector.Env) {
	t.Helper()
	ix.t = t
	srv := httptest.NewServer(ix)
	t.Cleanup(srv.Close)
	t.Setenv("WAZUH_TEST_PASSWORD", secretPassword)
	env, sl := connectortest.Env(t, "wazuh-test")
	raw := fmt.Sprintf(`{"type":"wazuh","url":%q,"username":%q,"password":"env:WAZUH_TEST_PASSWORD"%s}`, srv.URL, user, extra)
	src, err := wazuh.NewSource(json.RawMessage(raw), env)
	if err != nil {
		t.Fatal(err)
	}
	return src, sl, env
}

// recorder is a sink that checks the Through contract while it records: when
// Through(t) is called, every document before t has been delivered.
type recorder struct {
	connectortest.Sink
	t        *testing.T
	docs     []doc
	delivers int
}

func (r *recorder) Event(e telemetry.ProcessEvent) error { r.delivers++; return r.Sink.Event(e) }

func (r *recorder) Through(at time.Time) {
	r.t.Helper()
	before := 0
	for _, d := range r.docs {
		if d.ms < at.UnixMilli() {
			before++
		}
	}
	if r.delivers < before {
		r.t.Errorf("Through(%s) after %d events, but %d documents are before it", at.Format(time.RFC3339Nano), r.delivers, before)
	}
	if n := len(r.Throughs); n > 0 && at.Before(r.Throughs[n-1]) {
		r.t.Errorf("Through(%s) moves back from %s", at, r.Throughs[n-1])
	}
	if at.Before(window.From) || !at.Before(window.To) {
		r.t.Errorf("Through(%s) outside the window %s", at, window)
	}
	r.Sink.Through(at)
}

// TestSourceSysmonScenario pulls the Sysmon fixture as alert documents over
// several pages (with documents of equal timestamps across page borders),
// checks that the events are those the sysmon adapter reads from the export
// itself, and that the scenario verdicts hold.
func TestSourceSysmonScenario(t *testing.T) {
	docs, want := sysmonDocs(t)
	for _, size := range []int{1, 7, 10, 1000} {
		t.Run(fmt.Sprintf("page_size_%d", size), func(t *testing.T) {
			ix := &indexer{docs: docs}
			src, _, _ := newSource(t, ix, fmt.Sprintf(`,"page_size":%d`, size))
			rec := &recorder{t: t, docs: docs}
			if err := src.Pull(context.Background(), window, rec); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rec.Events, want) {
				t.Fatalf("pulled %d events, the adapter reads %d from the export; first difference:\n%s", len(rec.Events), len(want), firstDiff(rec.Events, want))
			}
			wantPages := len(docs)/size + 1
			if ix.pages != wantPages {
				t.Errorf("%d search pages, want %d", ix.pages, wantPages)
			}
			if ix.creates != 1 || !reflect.DeepEqual(ix.deleted, []string{"pit-1"}) {
				t.Errorf("point in time created %d times, deleted %v", ix.creates, ix.deleted)
			}
			if size < len(docs) && len(rec.Throughs) == 0 {
				t.Error("no Through between pages")
			}
			events := rec.Events
			rep := scenario.Run(t, scenario.Input{Format: "sysmon", Path: touch(t), Read: func(_ io.Reader, emit func(telemetry.ProcessEvent) error) error {
				for _, e := range events {
					if err := emit(e); err != nil {
						return err
					}
				}
				return nil
			}})
			scenario.Check(t, rep)
		})
	}
}

func firstDiff(got, want []telemetry.ProcessEvent) string {
	for i := range got {
		if i >= len(want) || !reflect.DeepEqual(got[i], want[i]) {
			if i < len(want) {
				return fmt.Sprintf("event %d\n got: %+v\nwant: %+v", i, got[i], want[i])
			}
			return fmt.Sprintf("event %d is extra: %+v", i, got[i])
		}
	}
	return "missing events at the end"
}

func touch(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "wazuh")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// launchDocs are launch log alerts: one with the original line in full_log,
// one rebuilt from the decoded data, where Wazuh's decoder wrote the numbers
// as text and the record has no host (the Wazuh agent's name stands in).
func launchDocs(t *testing.T) ([]doc, []launchlog.Record) {
	t.Helper()
	line := `{"v":1,"event":"start","time":"2026-12-01T11:00:00.1Z","launch_id":"0123456789abcdef0123456789abcdef","tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815","owner":"Platform team","agent":"release-bot","kind":"claude-code","host":"laptop-1","user":{"id":"501","name":"alice"},"launcher_pid":4242,"launcher_start":"2026-12-01T11:00:00.05Z","child_pid":4243,"child_start":"2026-12-01T11:00:00.09Z","exe_path":"/usr/local/bin/claude","exe_sha256":"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1","launch":"run"}`
	rec1, err := launches.Decode([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	var data1 map[string]any
	_ = json.Unmarshal([]byte(line), &data1)
	d1 := doc{ms: time.Date(2026, 12, 1, 11, 0, 1, 0, time.UTC).UnixMilli(), id: "1764586801.1", agent: "002", source: map[string]any{
		"timestamp": "2026-12-01T11:00:01.000+0000", "agent": map[string]any{"id": "002", "name": "laptop-1"},
		"full_log": line, "data": data1,
	}}
	data2 := map[string]any{
		"v": "1", "event": "attach", "time": "2026-12-01T11:05:00.03Z", "launch_id": "fedcba9876543210fedcba9876543210",
		"tag_id": "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef", "owner": "Platform team", "agent": "dev-assistant",
		"kind": "claude-code", "user": map[string]any{"id": "501", "name": "alice"},
		"launcher_pid": "7001", "launcher_start": "2026-12-01T11:05:00.01Z", "exe_path": "/Users/alice/.local/bin/claude",
		"launch": "attach:claude-code", "agent_pid": "6990", "agent_start": "2026-12-01T11:04:58.4Z",
	}
	d2 := doc{ms: time.Date(2026, 12, 1, 11, 5, 1, 0, time.UTC).UnixMilli(), id: "1764587101.2", agent: "003", source: map[string]any{
		"timestamp": "2026-12-01T11:05:01.000+0000", "agent": map[string]any{"id": "003", "name": "laptop-7"},
		"full_log": "(decoded elsewhere)", "data": data2,
	}}
	b, _ := json.Marshal(data2)
	b = []byte(strings.NewReplacer(`"1"`, `1`, `"7001"`, `7001`, `"6990"`, `6990`).Replace(string(b)))
	rec2, err := launches.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	rec2.Host = "laptop-7"
	return []doc{d1, d2}, []launchlog.Record{rec1, rec2}
}

// TestSourceLaunchLog checks the launch log conversion: the events are those
// the launches adapter derives from the original records.
func TestSourceLaunchLog(t *testing.T) {
	docs, recs := launchDocs(t)
	ix := &indexer{docs: docs}
	src, _, _ := newSource(t, ix, "")
	rec := &recorder{t: t, docs: docs}
	if err := src.Pull(context.Background(), window, rec); err != nil {
		t.Fatal(err)
	}
	var want []telemetry.ProcessEvent
	for _, r := range recs {
		want = append(want, launches.Events(r)...)
	}
	if !reflect.DeepEqual(rec.Events, want) {
		t.Fatalf("events\n got: %+v\nwant: %+v", rec.Events, want)
	}
	if got := rec.Events[len(rec.Events)-1].Device; got != "laptop-7" {
		t.Errorf("device of a record without host = %q, want the agent name laptop-7", got)
	}
}

// TestSourceRateLimit: a 429 with Retry-After is waited out and the page is
// asked for again.
func TestSourceRateLimit(t *testing.T) {
	docs, want := sysmonDocs(t)
	ix := &indexer{docs: docs}
	ix.fail = func(page int, w http.ResponseWriter) bool {
		if page == 1 {
			connectortest.TooMany(w, 7)
			return true
		}
		return false
	}
	src, sl, _ := newSource(t, ix, `,"page_size":1000`)
	rec := &recorder{t: t, docs: docs}
	if err := src.Pull(context.Background(), window, rec); err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); !reflect.DeepEqual(got, []time.Duration{7 * time.Second}) {
		t.Errorf("waits = %v, want [7s]", got)
	}
	if len(rec.Events) != len(want) {
		t.Errorf("%d events after the retry, want %d", len(rec.Events), len(want))
	}
}

// TestSourcePartialFailure: the indexer fails on the third page; the events
// of the first two pages are delivered and the window is marked through to
// the last document of page 2, and the error names the page.
func TestSourcePartialFailure(t *testing.T) {
	docs, _ := sysmonDocs(t)
	ix := &indexer{docs: docs}
	ix.fail = func(page int, w http.ResponseWriter) bool {
		if page == 3 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":{"type":"search_phase_execution_exception","reason":"boom, password %s"},"status":500}`, secretPassword)
			return true
		}
		return false
	}
	src, _, _ := newSource(t, ix, `,"page_size":5`)
	rec := &recorder{t: t, docs: docs}
	err := src.Pull(context.Background(), window, rec)
	if err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(err.Error(), "page 3") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error %q does not name the page and the status", err)
	}
	if strings.Contains(err.Error(), secretPassword) {
		t.Errorf("the password is in the error: %v", err)
	}
	if rec.delivers == 0 || len(rec.Throughs) == 0 {
		t.Fatalf("%d events, %d throughs kept; want those of the first two pages", rec.delivers, len(rec.Throughs))
	}
	sorted := append([]doc(nil), docs...)
	sort.SliceStable(sorted, func(i, j int) bool { return less(sorted[i].key(), sorted[j].key()) })
	if got, want := rec.Throughs[len(rec.Throughs)-1].UnixMilli(), sorted[9].ms; got != want {
		t.Errorf("last Through = %d, want the timestamp of the 10th document %d", got, want)
	}
	if !reflect.DeepEqual(ix.deleted, []string{"pit-1"}) {
		t.Errorf("point in time not deleted after the failure: %v", ix.deleted)
	}
}

// TestSourceShardFailure: an answer from some shards only is an error, not a
// short page.
func TestSourceShardFailure(t *testing.T) {
	docs, _ := sysmonDocs(t)
	ix := &indexer{docs: docs}
	ix.fail = func(page int, w http.ResponseWriter) bool {
		fmt.Fprint(w, `{"pit_id":"pit-1","timed_out":false,"_shards":{"total":3,"successful":2,"failed":1,"failures":[{"shard":1,"reason":{"type":"circuit_breaking_exception","reason":"data too large"}}]},"hits":{"hits":[]}}`)
		return true
	}
	src, _, _ := newSource(t, ix, "")
	err := src.Pull(context.Background(), window, &recorder{t: t})
	if err == nil || !strings.Contains(err.Error(), "1 of 3 shards failed") || !strings.Contains(err.Error(), "circuit_breaking_exception") {
		t.Fatalf("error = %v", err)
	}
}

// TestSourceConfig: the options are checked at build time.
func TestSourceConfig(t *testing.T) {
	t.Setenv("WAZUH_TEST_PASSWORD", secretPassword)
	env, _ := connectortest.Env(t, "w")
	for _, c := range []struct{ raw, want string }{
		{`{"type":"wazuh","url":"https://i:9200","username":"u","password":"env:WAZUH_TEST_PASSWORD","pagesize":3}`, "unknown field"},
		{`{"type":"wazuh","url":"https://i:9200","username":"u","password":"hunter2"}`, "secrets are read only"},
		{`{"type":"wazuh","url":"https://i:9200","username":"u","password":"env:WAZUH_TEST_PASSWORD","page_size":10001}`, "page_size"},
		{`{"type":"wazuh","url":"https://i:9200","username":"u","password":"env:WAZUH_TEST_PASSWORD","index":"Wazuh Alerts"}`, "index"},
		{`{"type":"wazuh","url":"i:9200","username":"u","password":"env:WAZUH_TEST_PASSWORD"}`, "url"},
		{`{"type":"wazuh","url":"https://i:9200","password":"env:WAZUH_TEST_PASSWORD"}`, "username"},
	} {
		if _, err := wazuh.NewSource(json.RawMessage(c.raw), env); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one with %q", c.raw, err, c.want)
		}
	}
	if _, err := wazuh.NewSource(json.RawMessage(`{"type":"wazuh","url":"https://indexer.example.com","username":"u","password":"env:WAZUH_TEST_PASSWORD"}`), env); err != nil {
		t.Errorf("url without port: %v", err)
	}
}

// ---- the server API

// api replays the Wazuh server API. Tokens are "token-<n>"; expire makes the
// ones issued so far invalid.
type api struct {
	t *testing.T

	mu      sync.Mutex
	issued  int
	expired int
	uploads []upload
	calls   []string
	// putStatus overrides the answer of the list upload.
	put func(n int, w http.ResponseWriter) bool
	// reload overrides the answer of the reload call.
	reload func(w http.ResponseWriter) bool
}

type upload struct {
	Path, Query, Type, Body, Auth string
}

func (a *api) expire() {
	a.mu.Lock()
	a.expired = a.issued
	a.mu.Unlock()
}

func (a *api) valid(r *http.Request) bool {
	var n int
	if _, err := fmt.Sscanf(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "token-%d", &n); err != nil {
		return false
	}
	return n > a.expired && n <= a.issued
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, r.Method+" "+r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/security/user/authenticate" {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != secretPassword || r.Method != http.MethodPost || r.URL.Query().Get("raw") != "true" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"title":"Unauthorized","detail":"Invalid credentials"}`)
			return
		}
		a.issued++
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "token-%d", a.issued)
		return
	}
	if !a.valid(r) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"title":"Unauthorized","detail":"Invalid token"}`)
		return
	}
	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/lists/files/"):
		b, _ := io.ReadAll(r.Body)
		a.uploads = append(a.uploads, upload{r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"), string(b), r.Header.Get("Authorization")})
		if a.put != nil && a.put(len(a.uploads), w) {
			return
		}
		fmt.Fprint(w, `{"data":{"affected_items":["etc/lists/agent-tag-verdicts"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"message":"CDB list file uploaded successfully","error":0}`)
	case r.Method == http.MethodPut && r.URL.Path == "/manager/analysisd/reload":
		if a.reload != nil && a.reload(w) {
			return
		}
		fmt.Fprint(w, `{"data":{"affected_items":[{"name":"manager","msg":"Ruleset reload request sent successfully."}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"message":"Reload request sent to all specified nodes","error":0}`)
	default:
		http.NotFound(w, r)
	}
}

func newTarget(t *testing.T, a *api, extra string) (connector.Target, *connectortest.Sleeps, *connector.Env) {
	t.Helper()
	a.t = t
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	t.Setenv("WAZUH_TEST_PASSWORD", secretPassword)
	env, sl := connectortest.Env(t, "wazuh-cdb-test")
	raw := fmt.Sprintf(`{"type":"wazuh-cdb","url":%q,"username":%q,"password":"env:WAZUH_TEST_PASSWORD"%s}`, srv.URL, user, extra)
	tg, err := wazuh.NewCDBTarget(json.RawMessage(raw), env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl, env
}

func verdicts(rows ...reconcile.Row) *connector.Verdicts {
	return &connector.Verdicts{Report: &reconcile.Report{Processes: rows}, RunID: "run-1", Time: connectortest.Now}
}

// sampleRows are the verdicts of rules/wazuh/testdata/agent-tag-verdicts, with
// rows that cannot be keyed and a launch whose rows disagree.
func sampleRows() []reconcile.Row {
	return []reconcile.Row{
		{LaunchID: "cccc3333cccc3333cccc3333cccc3333", Verdict: reconcile.OtherOwner},
		{LaunchID: "aaaa1111aaaa1111aaaa1111aaaa1111", Verdict: reconcile.ClaimInvalid, Reason: "binding-mismatch:exe", Role: reconcile.RoleAgent},
		{LaunchID: "aaaa1111aaaa1111aaaa1111aaaa1111", Verdict: reconcile.Verified, Role: reconcile.RoleLauncher},
		{LaunchID: "bbbb2222bbbb2222bbbb2222bbbb2222", Verdict: reconcile.Verified},
		{Verdict: reconcile.Untagged},
		{Verdict: reconcile.Verified, Role: reconcile.RoleDescendant},
	}
}

// The Wazuh API's own check of a list line (validate_cdb_list in
// framework/wazuh/core/cdb_list.py of wazuh/wazuh v4.14.0).
var cdbLine = regexp.MustCompile(`^(?:"([\w\-: ]+?)"|[^:"\s]+):(?:"([\w\-: ]*?)"$|[^:"]*$)`)

func TestTargetListBody(t *testing.T) {
	body, st := wazuh.ListBody(sampleRows())
	want, err := os.ReadFile(filepath.Join("..", "..", "..", "rules", "wazuh", "testdata", "agent-tag-verdicts"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(want) {
		t.Errorf("list body\n%s\nwant the sample list of the Wazuh rules\n%s", body, want)
	}
	if st.Entries != 3 || st.NoLaunchID != 2 {
		t.Errorf("stats %+v, want 3 entries and 2 rows without a launch id", st)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		if !cdbLine.MatchString(line) {
			t.Errorf("the Wazuh API would refuse the line %q", line)
		}
	}
	// A reason with characters the quoted form cannot hold, and no rows.
	odd, _ := wazuh.ListBody([]reconcile.Row{{LaunchID: "aa", Verdict: reconcile.ClaimInvalid, Reason: `x:y/z."q"`}})
	if string(odd) != "aa:\"claim-invalid:x:y_z__q_\"\n" || !cdbLine.MatchString(strings.TrimSpace(string(odd))) {
		t.Errorf("odd reason: %q", odd)
	}
	empty, st := wazuh.ListBody(nil)
	if string(empty) != "agent-tag-empty:none\n" || st.Entries != 0 || !cdbLine.MatchString("agent-tag-empty:none") {
		t.Errorf("empty list: %q %+v", empty, st)
	}
}

// TestTargetUpload: authenticate with basic authentication, upload the list
// with the bearer token, content type and overwrite flag the API documents.
func TestTargetUpload(t *testing.T) {
	a := &api{}
	tg, _, env := newTarget(t, a, "")
	var logs []string
	env.Logf = func(f string, args ...any) { logs = append(logs, env.Redactor.Redact(fmt.Sprintf(f, args...))) }
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(filepath.Join("..", "..", "..", "rules", "wazuh", "testdata", "agent-tag-verdicts"))
	if len(a.uploads) != 1 {
		t.Fatalf("%d uploads", len(a.uploads))
	}
	u := a.uploads[0]
	if u.Path != "/lists/files/agent-tag-verdicts" || u.Type != "application/octet-stream" || u.Body != string(want) || u.Auth != "Bearer token-1" {
		t.Errorf("upload %+v", u)
	}
	if !strings.Contains(u.Query, "overwrite=true") {
		t.Errorf("query %q has no overwrite=true", u.Query)
	}
	if !reflect.DeepEqual(a.calls, []string{"POST /security/user/authenticate", "PUT /lists/files/agent-tag-verdicts"}) {
		t.Errorf("calls %v", a.calls)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "3 launch ids") || !strings.Contains(joined, "2 verdict rows have no launch id") {
		t.Errorf("log lines %q do not count the keyed and unkeyable rows", joined)
	}
	if strings.Contains(joined, secretPassword) || strings.Contains(joined, "token-1") {
		t.Errorf("secret in the log: %s", joined)
	}
	// A second run reuses the token.
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	if a.issued != 1 {
		t.Errorf("%d tokens issued for two pushes, want 1", a.issued)
	}
}

// TestTargetExpiredToken: the API answers 401 to an expired token once; the
// target authenticates again and the upload succeeds.
func TestTargetExpiredToken(t *testing.T) {
	a := &api{}
	tg, _, _ := newTarget(t, a, `,"list":"verdicts_2"`)
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	a.expire()
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	if a.issued != 2 {
		t.Errorf("%d tokens issued, want 2", a.issued)
	}
	if n := len(a.uploads); n != 2 || a.uploads[0].Auth != "Bearer token-1" || a.uploads[1].Auth != "Bearer token-2" || a.uploads[1].Path != "/lists/files/verdicts_2" {
		t.Errorf("uploads %+v: want one with token-1 and, after the 401, one with token-2", a.uploads)
	}
	wantCalls := []string{
		"POST /security/user/authenticate", "PUT /lists/files/verdicts_2", // run 1
		"PUT /lists/files/verdicts_2", // run 2: the cached token is rejected (401)
		"POST /security/user/authenticate", "PUT /lists/files/verdicts_2",
	}
	if !reflect.DeepEqual(a.calls, wantCalls) {
		t.Errorf("calls %v, want %v", a.calls, wantCalls)
	}
}

// TestTargetRateLimit: a 429 of the upload is waited out.
func TestTargetRateLimit(t *testing.T) {
	a := &api{}
	a.put = func(n int, w http.ResponseWriter) bool {
		if n == 1 {
			connectortest.TooMany(w, 11)
			return true
		}
		return false
	}
	tg, sl, _ := newTarget(t, a, "")
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); !reflect.DeepEqual(got, []time.Duration{11 * time.Second}) {
		t.Errorf("waits = %v, want [11s]", got)
	}
}

// TestTargetFailedUpload: an upload the API refuses is an error with the
// reason, whether as an HTTP status or as failed items of a 200 answer, and
// no password is in it.
func TestTargetFailedUpload(t *testing.T) {
	a := &api{}
	a.put = func(n int, w http.ResponseWriter) bool {
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"title":"Bad Request","detail":"Wazuh Error Code 1800: Bad format in CDB list %s","error":1800}`, secretPassword)
			return true
		}
		fmt.Fprint(w, `{"data":{"affected_items":[],"total_affected_items":0,"total_failed_items":1,"failed_items":[{"error":{"code":1800,"message":"Bad format in CDB list agent-tag-verdicts"},"id":["etc/lists/agent-tag-verdicts"]}]},"message":"CDB list file could not be uploaded","error":1}`)
		return true
	}
	tg, _, _ := newTarget(t, a, "")
	err := tg.Push(context.Background(), verdicts(sampleRows()...))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "1800") || !strings.Contains(err.Error(), "uploading the list agent-tag-verdicts (3 entries)") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), secretPassword) {
		t.Errorf("password in the error: %v", err)
	}
	err = tg.Push(context.Background(), verdicts(sampleRows()...))
	if err == nil || !strings.Contains(err.Error(), "1 failed items") || !strings.Contains(err.Error(), "Bad format in CDB list") {
		t.Fatalf("error = %v", err)
	}
}

// TestTargetBadCredentials: authentication that fails is an error naming the
// step, without the password.
func TestTargetBadCredentials(t *testing.T) {
	a := &api{}
	a.t = t
	srv := httptest.NewServer(a)
	defer srv.Close()
	t.Setenv("WAZUH_TEST_PASSWORD", "wrong-"+secretPassword)
	env, _ := connectortest.Env(t, "wazuh-cdb-test")
	tg, err := wazuh.NewCDBTarget(json.RawMessage(fmt.Sprintf(`{"type":"wazuh-cdb","url":%q,"username":%q,"password":"env:WAZUH_TEST_PASSWORD"}`, srv.URL, user)), env)
	if err != nil {
		t.Fatal(err)
	}
	err = tg.Push(context.Background(), verdicts(sampleRows()...))
	if err == nil || !strings.Contains(err.Error(), "authenticate") || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "wrong-"+secretPassword) || len(a.uploads) != 0 {
		t.Errorf("password in the error or an upload without a token: %v", err)
	}
}

// TestTargetReload: the reload option sends the analysisd reload after the
// upload, and a reload that fails is reported although the list is uploaded.
func TestTargetReload(t *testing.T) {
	a := &api{}
	tg, _, _ := newTarget(t, a, `,"reload":"analysisd"`)
	if err := tg.Push(context.Background(), verdicts(sampleRows()...)); err != nil {
		t.Fatal(err)
	}
	if got := a.calls[len(a.calls)-1]; got != "PUT /manager/analysisd/reload" {
		t.Errorf("calls %v", a.calls)
	}
	a2 := &api{}
	a2.reload = func(w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"title":"Permission Denied","detail":"Permission denied: Resource type: *:*"}`)
		return true
	}
	tg2, _, _ := newTarget(t, a2, `,"reload":"analysisd"`)
	err := tg2.Push(context.Background(), verdicts(sampleRows()...))
	if err == nil || !strings.Contains(err.Error(), "is uploaded but the analysisd request failed") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("error = %v", err)
	}
}

func TestTargetConfig(t *testing.T) {
	t.Setenv("WAZUH_TEST_PASSWORD", secretPassword)
	env, _ := connectortest.Env(t, "w")
	for _, c := range []struct{ raw, want string }{
		{`{"type":"wazuh-cdb","url":"https://m:55000","username":"u","password":"env:WAZUH_TEST_PASSWORD","list":"../etc"}`, "list"},
		{`{"type":"wazuh-cdb","url":"https://m:55000","username":"u","password":"env:WAZUH_TEST_PASSWORD","reload":"always"}`, "reload"},
		{`{"type":"wazuh-cdb","url":"https://m:55000","username":"u","password":"env:WAZUH_TEST_PASSWORD","lists":"x"}`, "unknown field"},
		{`{"type":"wazuh-cdb","url":"https://m:55000","username":"u"}`, "password"},
	} {
		if _, err := wazuh.NewCDBTarget(json.RawMessage(c.raw), env); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one with %q", c.raw, err, c.want)
		}
	}
}
