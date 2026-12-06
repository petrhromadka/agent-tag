package elastic_test

// Contract tests: the connectors against httptest servers that answer with the
// response shapes of the Elasticsearch REST API as documented:
//   - POST /_query answers {"took":..,"is_partial":false,"columns":[{"name":..,
//     "type":..}],"values":[[..]]}; a query with METADATA _source has a column of
//     type "_source" whose values are the documents; errors are
//     {"error":{"root_cause":[..],"type":..,"reason":..},"status":..}
//     (https://www.elastic.co/docs/reference/query-languages/esql/esql-rest);
//   - POST /<index>/_bulk answers {"errors":bool,"items":[{"index":{"_id":..,
//     "status":..,"error":{"type":..,"reason":..}}}]}
//     (https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk);
//   - POST /<index>/_delete_by_query answers {"deleted":n,"version_conflicts":n,
//     "failures":[..]}.
// They are not recordings of a live cluster; e2e/elastic_test.go runs the same
// connectors against a real one.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/elastic"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	ecs "github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
	"github.com/petrhromadka/agent-tag/rules"
)

const (
	apiKey  = "VnVhQ2ZHY0JDZGJrUW0tZTVhT3g6dWkybHAyYXhUTm1zeWFrdzl0dk5udw=="
	passwd  = "correct-horse-battery-staple"
	fixture = "../../telemetry/elastic/testdata/defend-linux.ndjson"
)

func day() connector.Window {
	d := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return connector.Window{From: d, To: d.Add(24 * time.Hour)}
}

// docs reads the fixture documents with their @timestamp.
func docs(t *testing.T) (list []map[string]any, times []time.Time) {
	t.Helper()
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var d map[string]any
		if err := json.Unmarshal(line, &d); err != nil {
			t.Fatal(err)
		}
		ts, _ := d["@timestamp"].(string)
		when, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			t.Fatalf("fixture document without a usable @timestamp: %s", line[:80])
		}
		list, times = append(list, d), append(times, when)
	}
	return
}

// queryServer serves the fixture as ES|QL rows of a METADATA _source query:
// it applies the request's range filter and LIMIT, as Elasticsearch does.
type queryServer struct {
	t      *testing.T
	list   []map[string]any
	times  []time.Time
	mu     sync.Mutex
	bodies []map[string]any
	auths  []string
	// fail, when set, answers a request instead (n counts from 1).
	fail func(n int, w http.ResponseWriter) bool
}

func (q *queryServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/_query" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	q.mu.Lock()
	q.bodies = append(q.bodies, body)
	q.auths = append(q.auths, r.Header.Get("Authorization"))
	n := len(q.bodies)
	q.mu.Unlock()
	if q.fail != nil && q.fail(n, w) {
		return
	}
	rng := body["filter"].(map[string]any)["range"].(map[string]any)["@timestamp"].(map[string]any)
	from, _ := time.Parse(time.RFC3339Nano, rng["gte"].(string))
	to, _ := time.Parse(time.RFC3339Nano, rng["lt"].(string))
	var limit int
	query := body["query"].(string)
	if _, err := fmt.Sscanf(query[strings.LastIndex(query, "LIMIT ")+len("LIMIT "):], "%d", &limit); err != nil {
		q.t.Errorf("no LIMIT in the query: %s", query)
	}
	idx := []int{}
	for i, ts := range q.times {
		if !ts.Before(from) && ts.Before(to) {
			idx = append(idx, i)
		}
	}
	sort.SliceStable(idx, func(a, b int) bool { return q.times[idx[a]].Before(q.times[idx[b]]) })
	values := [][]any{}
	for _, i := range idx {
		if len(values) == limit {
			break
		}
		values = append(values, []any{q.list[i]})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"took": 5, "is_partial": false, "documents_found": len(values),
		"all_columns": []any{map[string]string{"name": "_source", "type": "_source"}},
		"columns":     []any{map[string]string{"name": "_source", "type": "_source"}},
		"values":      values,
	})
}

func (q *queryServer) requests() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.bodies)
}

func sourceFor(t *testing.T, srv *httptest.Server, opts map[string]any) (connector.Source, *connector.Env, *connectortest.Sleeps) {
	t.Helper()
	env, sl := connectortest.Env(t, "es")
	t.Setenv("ES_TEST_KEY", apiKey)
	cfg := map[string]any{"type": "elastic", "url": srv.URL, "api_key": "env:ES_TEST_KEY"}
	for k, v := range opts {
		cfg[k] = v
	}
	raw, _ := json.Marshal(cfg)
	s, err := elastic.NewSource(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return s, env, sl
}

// TestPullSlicesOnFullPage serves the scenario fixture. A page of 10 rows
// is full for the whole day, so the window splits until every slice fits; the
// events of all slices give the scenario's verdicts.
func TestPullSlicesOnFullPage(t *testing.T) {
	list, times := docs(t)
	qs := &queryServer{t: t, list: list, times: times}
	srv := httptest.NewServer(qs)
	defer srv.Close()
	s, _, _ := sourceFor(t, srv, map[string]any{"page_limit": 10, "slice": "24h"})
	sink := &connectortest.Sink{}
	if err := connector.PullInto(context.Background(), s, day(), sink); err != nil {
		t.Fatal(err)
	}
	if qs.requests() < 4 {
		t.Errorf("%d requests: a full page must split the day", qs.requests())
	}
	if len(sink.Throughs) == 0 || !sink.Throughs[len(sink.Throughs)-1].Equal(day().To) {
		t.Errorf("throughs %v, want the last at the window's end", sink.Throughs)
	}
	for i := 1; i < len(sink.Throughs); i++ {
		if sink.Throughs[i].Before(sink.Throughs[i-1]) {
			t.Errorf("throughs not in order: %v", sink.Throughs)
		}
	}
	rep := reconcileEvents(t, sink)
	scenario.Check(t, rep)
	if len(rep.Problems) != 0 {
		t.Errorf("problems: %v", rep.Problems)
	}
	// What was sent: the API key, the default query, the window as a range filter.
	if got := qs.auths[0]; got != "ApiKey "+apiKey {
		t.Errorf("Authorization %q, want an ApiKey header", got)
	}
	first := qs.bodies[0]["query"].(string)
	for _, want := range []string{"FROM logs-endpoint.events.process-* METADATA _source", `event.type : "start"`, `"agent-tag"`, `"claude"`, "RLIKE", "| KEEP _source", "| SORT @timestamp ASC"} {
		if !strings.Contains(first, want) {
			t.Errorf("the default query lacks %q:\n%s", want, first)
		}
	}
	rng := qs.bodies[0]["filter"].(map[string]any)["range"].(map[string]any)["@timestamp"].(map[string]any)
	if rng["gte"] != "2026-12-01T00:00:00.000Z" || rng["lt"] != "2026-12-02T00:00:00.000Z" {
		t.Errorf("window filter %v", rng)
	}
}

func reconcileEvents(t *testing.T, sink *connectortest.Sink) *reconcile.Report {
	t.Helper()
	r := reconcile.New(scenario.Config())
	emit := r.AddInput("elastic", "connector es", "")
	for _, e := range sink.Events {
		if err := emit(e); err != nil {
			t.Fatal(err)
		}
	}
	return r.Finish()
}

// TestPullRateLimit: a 429 with Retry-After is waited out, as long as the
// header says, and the request is repeated.
func TestPullRateLimit(t *testing.T) {
	list, times := docs(t)
	qs := &queryServer{t: t, list: list, times: times, fail: func(n int, w http.ResponseWriter) bool {
		if n == 1 {
			connectortest.TooMany(w, 7)
			return true
		}
		return false
	}}
	srv := httptest.NewServer(qs)
	defer srv.Close()
	s, _, sl := sourceFor(t, srv, map[string]any{"slice": "24h"})
	sink := &connectortest.Sink{}
	if err := connector.PullInto(context.Background(), s, day(), sink); err != nil {
		t.Fatal(err)
	}
	if w := sl.All(); len(w) != 1 || w[0] != 7*time.Second {
		t.Errorf("waits %v, want [7s]", w)
	}
	if len(sink.Events) == 0 {
		t.Error("no events after the retry")
	}
}

// TestPullExpiredAPIKey: Elasticsearch answers 401 for an expired, revoked
// or invalid key. A key cannot be refreshed, so the run stops with advice and
// without the key in the text.
func TestPullExpiredAPIKey(t *testing.T) {
	qs := &queryServer{t: t, fail: func(n int, w http.ResponseWriter) bool {
		w.Header().Set("WWW-Authenticate", `ApiKey realm="security", Basic realm="security", charset="UTF-8"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"root_cause":[{"type":"security_exception","reason":"unable to authenticate with provided credentials and anonymous access is not allowed for this request","header":{"WWW-Authenticate":["ApiKey realm=\"security\""]}}],"type":"security_exception","reason":"unable to authenticate"},"status":401}`)
		return true
	}}
	srv := httptest.NewServer(qs)
	defer srv.Close()
	s, env, _ := sourceFor(t, srv, nil)
	sink := &connectortest.Sink{}
	err := s.Pull(context.Background(), day(), sink)
	if err == nil {
		t.Fatal("no error for a 401")
	}
	for _, want := range []string{"API key", "expired", "cannot be refreshed", "create a new key", "401"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), apiKey) || strings.Contains(env.Redactor.Redact(err.Error()), apiKey) {
		t.Errorf("the key is in the error: %v", err)
	}
	if len(sink.Events) != 0 || len(sink.Throughs) != 0 {
		t.Error("something was delivered")
	}
	if qs.requests() > 2 {
		t.Errorf("%d requests for a rejected key", qs.requests())
	}
}

// TestPullErrorKeepsEarlierSlices: the second hour fails with a 500, the
// first hour stays delivered and marked through.
func TestPullErrorKeepsEarlierSlices(t *testing.T) {
	list, times := docs(t)
	qs := &queryServer{t: t, list: list, times: times, fail: func(n int, w http.ResponseWriter) bool {
		if n == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"type":"exception","reason":"boom"},"status":500}`)
			return true
		}
		return false
	}}
	srv := httptest.NewServer(qs)
	defer srv.Close()
	s, _, _ := sourceFor(t, srv, map[string]any{"slice": "1h"})
	w := connector.Window{From: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)}
	sink := &connectortest.Sink{}
	err := s.Pull(context.Background(), w, sink)
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err %v, want the 500", err)
	}
	if len(sink.Throughs) != 1 || !sink.Throughs[0].Equal(w.From.Add(time.Hour)) || len(sink.Events) == 0 {
		t.Errorf("throughs %v, %d events: want the first hour kept", sink.Throughs, len(sink.Events))
	}
}

// TestPullPartialResult: is_partial means rows are missing; the slice is an
// error and nothing of it is delivered.
func TestPullPartialResult(t *testing.T) {
	qs := &queryServer{t: t, fail: func(n int, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"took":9,"is_partial":true,"columns":[{"name":"_source","type":"_source"}],"values":[]}`)
		return true
	}}
	srv := httptest.NewServer(qs)
	defer srv.Close()
	s, _, _ := sourceFor(t, srv, nil)
	sink := &connectortest.Sink{}
	err := s.Pull(context.Background(), day(), sink)
	if err == nil || !strings.Contains(err.Error(), "partial") || len(sink.Throughs) != 0 {
		t.Fatalf("err %v throughs %v, want a partial-result error", err, sink.Throughs)
	}
}

// TestPullNamedColumns: a custom query returns plain columns with dotted
// names (no _source), multi-valued fields as arrays, and null as null.
func TestPullNamedColumns(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		query = b["query"].(string)
		_, _ = io.WriteString(w, `{"is_partial":false,"columns":[{"name":"@timestamp","type":"date"},{"name":"event.category","type":"keyword"},{"name":"event.type","type":"keyword"},{"name":"host.name","type":"keyword"},{"name":"process.pid","type":"long"},{"name":"process.name","type":"keyword"},{"name":"process.command_line","type":"keyword"},{"name":"process.parent.pid","type":"long"}],`+
			`"values":[["2026-12-01T10:01:00.250Z",["process"],"start","build-1.example.com",1002,"claude","claude",1001],["2026-12-01T10:01:01.000Z","process","start","build-1.example.com",1003,"node",null,null]]}`)
	}))
	defer srv.Close()
	s, _, _ := sourceFor(t, srv, map[string]any{"query": "FROM my-index\n| WHERE process.name IS NOT NULL | KEEP @timestamp, event.*, host.name, process.*"})
	sink := &connectortest.Sink{}
	if err := s.Pull(context.Background(), connector.Window{From: day().From, To: day().From.Add(time.Hour)}, sink); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(query, "| SORT @timestamp ASC\n| LIMIT 5001") || strings.Contains(query, "KEEP _source") {
		t.Errorf("custom query sent as %q", query)
	}
	if len(sink.Events) < 2 || sink.Events[0].PID != 1002 || sink.Events[0].PPID != 1001 || sink.Events[0].Name != "claude" || sink.Events[0].Device != "build-1.example.com" {
		t.Errorf("events %+v", sink.Events)
	}
}

// TestSourceConfig refuses what would send credentials where they should not
// go and options that conflict.
func TestSourceConfig(t *testing.T) {
	env, _ := connectortest.Env(t, "es")
	t.Setenv("ES_TEST_KEY", apiKey)
	for name, cfg := range map[string]string{
		"plain http to a remote host": `{"type":"elastic","url":"http://es.example.com:9200","api_key":"env:ES_TEST_KEY"}`,
		"literal secret":              `{"type":"elastic","url":"https://es.example.com","api_key":"` + apiKey + `"}`,
		"unknown option":              `{"type":"elastic","url":"https://es.example.com","api_key":"env:ES_TEST_KEY","pagelimit":3}`,
		"both credentials":            `{"type":"elastic","url":"https://es.example.com","api_key":"env:ES_TEST_KEY","username":"u","password":"env:ES_TEST_KEY"}`,
		"query and index":             `{"type":"elastic","url":"https://es.example.com","api_key":"env:ES_TEST_KEY","query":"FROM x","index":"y"}`,
		"no credentials":              `{"type":"elastic","url":"https://es.example.com"}`,
		"page limit":                  `{"type":"elastic","url":"https://es.example.com","api_key":"env:ES_TEST_KEY","page_limit":-1}`,
	} {
		_, err := elastic.NewSource(json.RawMessage(cfg), env)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), apiKey) {
			t.Errorf("%s: the secret is in the error: %v", name, err)
		}
	}
	// Basic authentication.
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"is_partial":false,"columns":[],"values":[]}`)
	}))
	defer srv.Close()
	t.Setenv("ES_TEST_PW", passwd)
	s, err := elastic.NewSource(json.RawMessage(`{"type":"elastic","url":"`+srv.URL+`","username":"agent-tag","password":"env:ES_TEST_PW"}`), env)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Pull(context.Background(), connector.Window{From: day().From, To: day().From.Add(time.Minute)}, &connectortest.Sink{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(auth, "Basic ") {
		t.Errorf("Authorization %q", auth)
	}
}

// lookupServer is a lookup index: it records every request and answers like
// Elasticsearch.
type lookupServer struct {
	t        *testing.T
	mu       sync.Mutex
	exists   bool
	settings string // index.mode of an existing index
	calls    []string
	created  []byte
	bulks    [][]string // lines of each _bulk body
	deleteQ  map[string]any
	// failItems makes the first n items of the first _bulk fail.
	failItems int
	status    func(method, path string) int // overrides the answer
}

func (l *lookupServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	defer l.mu.Unlock()
	path := r.URL.Path
	l.calls = append(l.calls, r.Method+" "+path)
	if l.status != nil {
		if s := l.status(r.Method, path); s != 0 {
			w.WriteHeader(s)
			_, _ = io.WriteString(w, `{"error":{"type":"security_exception","reason":"bad credentials"},"status":401}`)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && path == "/agent-tag-verdicts":
		if !l.exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"type":"index_not_found_exception","reason":"no such index [agent-tag-verdicts]"},"status":404}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"agent-tag-verdicts":{"settings":{"index":{"mode":%q}}}}`, l.settings)
	case r.Method == http.MethodPut && path == "/agent-tag-verdicts":
		l.created, l.exists = body, true
		_, _ = io.WriteString(w, `{"acknowledged":true,"shards_acknowledged":true,"index":"agent-tag-verdicts"}`)
	case r.Method == http.MethodPost && path == "/agent-tag-verdicts/_bulk":
		lines := strings.Split(strings.TrimRight(string(body), "\n"), "\n")
		l.bulks = append(l.bulks, lines)
		items := []any{}
		errs := false
		for i := range len(lines) / 2 {
			item := map[string]any{"_id": "x", "status": 201}
			if l.failItems > 0 && len(l.bulks) == 1 && i < l.failItems {
				item["status"] = 400
				item["error"] = map[string]any{"type": "document_parsing_exception", "reason": "[1:40] failed to parse field [process.pid] of type [long]"}
				errs = true
			}
			items = append(items, map[string]any{"index": item})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"took": 3, "errors": errs, "items": items})
	case r.Method == http.MethodPost && path == "/agent-tag-verdicts/_refresh":
		_, _ = io.WriteString(w, `{"_shards":{"total":2,"successful":1,"failed":0}}`)
	case r.Method == http.MethodPost && path == "/agent-tag-verdicts/_delete_by_query":
		_ = json.Unmarshal(body, &l.deleteQ)
		_, _ = io.WriteString(w, `{"took":4,"timed_out":false,"deleted":3,"version_conflicts":0,"failures":[]}`)
	default:
		http.NotFound(w, r)
	}
}

func verdicts(t *testing.T) *connector.Verdicts {
	t.Helper()
	rep := scenario.Run(t, scenario.Input{Format: "elastic", Path: fixture, Read: ecs.Read})
	v, err := connector.NewVerdicts(rep, connectortest.Now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func targetFor(t *testing.T, srv *httptest.Server, opts map[string]any) (connector.Target, *connector.Env) {
	t.Helper()
	env, _ := connectortest.Env(t, "es-lookup")
	t.Setenv("ES_TEST_PW", passwd)
	cfg := map[string]any{"type": "elastic-lookup", "url": srv.URL, "username": "agent-tag", "password": "env:ES_TEST_PW"}
	for k, v := range opts {
		cfg[k] = v
	}
	raw, _ := json.Marshal(cfg)
	tg, err := elastic.NewLookupTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, env
}

func csvRows(t *testing.T, v *connector.Verdicts) int {
	rows, err := csv.NewReader(bytes.NewReader(v.CSV)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return len(rows) - 1
}

// TestPushCreatesIndexAndReplaces: the index is missing, so it is created from
// the shipped mapping; the rows go in chunks with fixed ids and the run id;
// the rows of other runs are deleted after the last chunk.
func TestPushCreatesIndexAndReplaces(t *testing.T) {
	ls := &lookupServer{t: t}
	srv := httptest.NewServer(ls)
	defer srv.Close()
	tg, _ := targetFor(t, srv, map[string]any{"bulk_size": 5})
	v := verdicts(t)
	n := csvRows(t, v)
	if err := tg.Push(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ls.created, rules.File("elastic/verdicts-index.json")) {
		t.Error("the index was not created from rules/elastic/verdicts-index.json")
	}
	want := []string{"GET /agent-tag-verdicts", "PUT /agent-tag-verdicts"}
	for range (n + 4) / 5 {
		want = append(want, "POST /agent-tag-verdicts/_bulk")
	}
	want = append(want, "POST /agent-tag-verdicts/_refresh", "POST /agent-tag-verdicts/_delete_by_query")
	if fmt.Sprint(ls.calls) != fmt.Sprint(want) {
		t.Errorf("calls\n%v\nwant\n%v", ls.calls, want)
	}
	ids := map[string]bool{}
	rows := 0
	var sample map[string]any
	for _, lines := range ls.bulks {
		for i := 0; i < len(lines); i += 2 {
			var act struct {
				Index struct {
					ID string `json:"_id"`
				} `json:"index"`
			}
			if err := json.Unmarshal([]byte(lines[i]), &act); err != nil || act.Index.ID == "" {
				t.Fatalf("action line %q", lines[i])
			}
			ids[act.Index.ID] = true
			var doc map[string]any
			if err := json.Unmarshal([]byte(lines[i+1]), &doc); err != nil {
				t.Fatal(err)
			}
			if doc["run_id"] != v.RunID || doc["host.name"] == nil || doc["verdict"] == nil {
				t.Errorf("document %v", doc)
			}
			if doc["process.pid"].(float64) == 7002 {
				sample = doc
			}
			rows++
		}
	}
	if rows != n || len(ids) != n {
		t.Errorf("%d documents with %d ids for %d rows", rows, len(ids), n)
	}
	wantDoc := map[string]any{"host.name": "build-1.example.com", "process.pid": 7002.0, "run_id": v.RunID, "mine": false,
		"verdict_start": "2026-12-01T10:07:00.25Z", "verdict": "claim-invalid", "verdict_reason": "unknown-tag",
		"tag_id": scenario.Unknown}
	if fmt.Sprint(sample) != fmt.Sprint(wantDoc) {
		t.Errorf("document of pid 7002\n%v\nwant\n%v", sample, wantDoc)
	}
	b, _ := json.Marshal(ls.deleteQ)
	if string(b) != fmt.Sprintf(`{"query":{"bool":{"must_not":{"term":{"run_id":%q}}}}}`, v.RunID) {
		t.Errorf("delete by query %s", b)
	}
}

// TestPushPartialBulkFailure: items rejected by _bulk make the push fail with
// the count and the first reason, and the rows of other runs stay.
func TestPushPartialBulkFailure(t *testing.T) {
	ls := &lookupServer{t: t, exists: true, settings: "lookup", failItems: 2}
	srv := httptest.NewServer(ls)
	defer srv.Close()
	tg, env := targetFor(t, srv, map[string]any{"bulk_size": 5})
	v := verdicts(t)
	err := tg.Push(context.Background(), v)
	if err == nil {
		t.Fatal("a partial _bulk failure is not an error")
	}
	for _, want := range []string{"2 of ", "were not indexed", "document_parsing_exception", "failed to parse field [process.pid]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	for _, c := range ls.calls {
		if strings.Contains(c, "_delete_by_query") || strings.Contains(c, "_refresh") || c == "PUT /agent-tag-verdicts" {
			t.Errorf("call %q after a partial failure or on an existing index", c)
		}
	}
	if strings.Contains(env.Redactor.Redact(err.Error()), passwd) {
		t.Error("the password is in the error")
	}
}

// TestPushRejectsNonLookupIndex: an existing index of another mode cannot be
// joined, so the push says so before it writes.
func TestPushRejectsNonLookupIndex(t *testing.T) {
	ls := &lookupServer{t: t, exists: true, settings: "standard"}
	srv := httptest.NewServer(ls)
	defer srv.Close()
	tg, _ := targetFor(t, srv, nil)
	err := tg.Push(context.Background(), verdicts(t))
	if err == nil || !strings.Contains(err.Error(), "not a lookup index") || len(ls.bulks) != 0 {
		t.Fatalf("err %v, bulks %d", err, len(ls.bulks))
	}
}

// TestPushUnauthorized: a rejected password is reported with advice and
// without the password.
func TestPushUnauthorized(t *testing.T) {
	ls := &lookupServer{t: t, status: func(string, string) int { return 401 }}
	srv := httptest.NewServer(ls)
	defer srv.Close()
	tg, env := targetFor(t, srv, nil)
	err := tg.Push(context.Background(), verdicts(t))
	if err == nil || !strings.Contains(err.Error(), "username or password") || strings.Contains(env.Redactor.Redact(err.Error()), passwd) {
		t.Fatalf("err %v", err)
	}
}
