package falcon_test

// Contract tests: the connectors against httptest servers that replay the
// documented shapes of the Falcon APIs. They are not live tests.
//
// Query jobs (LogScale API reference, "Creating a Query Job" and "Polling a
// Query Job", read 2026-12-04, https://library.humio.com/logscale-api/):
// POST .../repositories/<repo>/queryjobs with {"queryString","start","end",
// "isLive"} answers {"id":..}; GET .../queryjobs/<id> answers
// {"cancelled":false,"done":bool,"events":[..],"metaData":{"pollAfter":ms,..}};
// DELETE .../queryjobs/<id> ends the job. Under the CrowdStrike API the same
// paths carry a /humio prefix (falconpy _ngsiem.py: StartSearchV1,
// GetSearchStatusV1, StopSearchV1) and an OAuth 2.0 client credentials token.
// Rate limits: CrowdStrike answers 429 with X-RateLimit-RetryAfter (the epoch
// second at which a request will pass), LogScale with Retry-After in seconds.
// Lookup files: LogScale files API (api-lookup.html: multipart part "file",
// same name replaces) and the NG-SIEM content API (falconpy CreateLookupFile,
// UpdateLookupFile: multipart search_domain, filename, file; errors in the
// CrowdStrike envelope {"meta","resources","errors":[{"code","message"}]}).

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
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/falcon"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

const (
	fixture      = "../../telemetry/falcon/testdata/falcon-events.ndjson"
	clientSecret = "s3cret-client-value"
	logscaleTok  = "ls-api-token-0123456789"
	ngRepo       = "search-all"
	lsRepo       = "main"
)

// window covers every event of the fixture (@timestamp 1796115580038 ..
// 1796119800288, about 70 minutes).
var window = connector.Window{From: time.UnixMilli(1796115000000), To: time.UnixMilli(1796120000000)}

type fixtureEvent struct {
	ts  int64
	raw json.RawMessage
}

func loadFixture(t testing.TB) []fixtureEvent {
	t.Helper()
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []fixtureEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var h struct {
			TS int64 `json:"@timestamp"`
		}
		if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
			t.Fatal(err)
		}
		out = append(out, fixtureEvent{h.TS, append(json.RawMessage(nil), sc.Bytes()...)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ts < out[j].ts })
	return out
}

// intercept can answer a request itself: kind is "create", "poll" or
// "delete", n counts the requests of that kind (1 is the first).
type intercept func(kind string, n int, w http.ResponseWriter, r *http.Request) bool

// fakeFalcon serves the query job API of the CrowdStrike API (ngsiem) or of
// a LogScale cluster.
type fakeFalcon struct {
	t      *testing.T
	ngsiem bool
	tokens *connectortest.Tokens
	events []fixtureEvent
	// pending is the number of polls answered "not done" before the result.
	pending   int
	intercept intercept

	srv *httptest.Server
	mu  sync.Mutex
	log []string
	// bodies are the create requests.
	bodies []map[string]any
	counts map[string]int
	jobs   map[string][]json.RawMessage
	polls  map[string]int
	nextID int
}

func newFake(t *testing.T, ngsiem bool, events []fixtureEvent) *fakeFalcon {
	f := &fakeFalcon{t: t, ngsiem: ngsiem, events: events, counts: map[string]int{}, jobs: map[string][]json.RawMessage{}, polls: map[string]int{}}
	f.tokens = &connectortest.Tokens{ClientID: "client-1", Secret: clientSecret}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeFalcon) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeFalcon) creates() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.bodies...)
}

var headLimit = regexp.MustCompile(`head\(limit=(\d+)\)`)

func (f *fakeFalcon) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" {
		f.tokens.ServeHTTP(w, r)
		return
	}
	prefix := "/api/v1/repositories/" + lsRepo + "/queryjobs"
	if f.ngsiem {
		prefix = "/humio/api/v1/repositories/" + ngRepo + "/queryjobs"
	}
	rest, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		http.Error(w, "unknown path "+r.URL.Path, http.StatusNotFound)
		return
	}
	kind := map[string]string{http.MethodPost: "create", http.MethodGet: "poll", http.MethodDelete: "delete"}[r.Method]
	f.mu.Lock()
	f.counts[kind]++
	n := f.counts[kind]
	f.log = append(f.log, kind)
	f.mu.Unlock()
	if f.intercept != nil && f.intercept(kind, n, w, r) {
		return
	}
	if f.ngsiem && !f.tokens.Valid(r) || !f.ngsiem && r.Header.Get("Authorization") != "Bearer "+logscaleTok {
		connectortest.Unauthorized(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch kind {
	case "create":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		start, _ := body["start"].(float64)
		end, _ := body["end"].(float64)
		limit := 200
		if m := headLimit.FindStringSubmatch(fmt.Sprint(body["queryString"])); m != nil {
			limit, _ = strconv.Atoi(m[1])
		}
		var evs []json.RawMessage
		for _, e := range f.events {
			if e.ts >= int64(start) && e.ts < int64(end) && len(evs) < limit {
				evs = append(evs, e.raw)
			}
		}
		f.mu.Lock()
		f.nextID++
		id := fmt.Sprintf("job-%d", f.nextID)
		f.jobs[id] = evs
		f.bodies = append(f.bodies, body)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "hashedQueryOnView": "x"})
	case "poll":
		id := strings.TrimPrefix(rest, "/")
		f.mu.Lock()
		evs, known := f.jobs[id]
		f.polls[id]++
		p := f.polls[id]
		f.mu.Unlock()
		if !known {
			http.NotFound(w, r)
			return
		}
		if p <= f.pending {
			_, _ = io.WriteString(w, `{"cancelled":false,"done":false,"events":[],"metaData":{"pollAfter":250,"eventCount":0}}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cancelled": false, "done": true, "events": evs, "metaData": map[string]any{"pollAfter": 1000, "eventCount": len(evs)}})
	case "delete":
		f.mu.Lock()
		delete(f.jobs, strings.TrimPrefix(rest, "/"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
}

// ngsiemConfig and logscaleConfig return the configuration of a source.
func (f *fakeFalcon) config(extra string) json.RawMessage {
	if f.ngsiem {
		return json.RawMessage(fmt.Sprintf(`{"type":"falcon","api_url":%q,"client_id":"client-1","client_secret":"env:FALCON_TEST_SECRET","member_cid":"child-cid-1"%s}`, f.srv.URL, extra))
	}
	return json.RawMessage(fmt.Sprintf(`{"type":"falcon","logscale_url":%q,"token":"env:FALCON_TEST_TOKEN","repository":%q%s}`, f.srv.URL, lsRepo, extra))
}

func setEnv(t *testing.T) {
	t.Setenv("FALCON_TEST_SECRET", clientSecret)
	t.Setenv("FALCON_TEST_TOKEN", logscaleTok)
}

// pull builds a source from the config and pulls the window.
func pull(t *testing.T, f *fakeFalcon, extra string) (*connectortest.Sink, *connectortest.Sleeps, *connector.Env, error) {
	t.Helper()
	setEnv(t)
	env, sleeps := connectortest.Env(t, "falcon-prod")
	src, err := falcon.NewSource(f.config(extra), env)
	if err != nil {
		t.Fatal(err)
	}
	sink := &connectortest.Sink{}
	err = src.Pull(context.Background(), window, sink)
	return sink, sleeps, env, err
}

func TestQueryJobLifecycle(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	f.pending = 1
	sink, sleeps, _, err := pull(t, f, `,"host_filter":"ComputerName=/^BUILD-/i","slice":"24h"`)
	if err != nil {
		t.Fatal(err)
	}
	// create, poll (not done), poll (done), delete
	if got, want := strings.Join(f.requests(), ","), "create,poll,poll,delete"; got != want {
		t.Fatalf("requests %s, want %s", got, want)
	}
	if got := sleeps.All(); len(got) != 1 || got[0] != 250*time.Millisecond {
		t.Errorf("waits %v, want one wait of the server's pollAfter, 250ms", got)
	}
	body := f.creates()[0]
	if body["start"] != float64(window.From.UnixMilli()) || body["end"] != float64(window.To.UnixMilli()) || body["isLive"] != false {
		t.Errorf("job window %v %v isLive %v, want %d %d false", body["start"], body["end"], body["isLive"], window.From.UnixMilli(), window.To.UnixMilli())
	}
	q := fmt.Sprint(body["queryString"])
	for _, want := range []string{"#event_simpleName=ProcessRollup2", "| ComputerName=/^BUILD-/i\n| select([@timestamp, aid, ComputerName", "TargetProcessId", "\n| head(limit=10000)"} {
		if !strings.Contains(q, want) {
			t.Errorf("query lacks %q:\n%s", want, q)
		}
	}
	if strings.Contains(q, "//") {
		t.Errorf("the query still has a comment:\n%s", q)
	}
	if len(sink.Events) == 0 || len(sink.Throughs) != 1 || !sink.Throughs[0].Equal(window.To) {
		t.Errorf("%d events, throughs %v, want events and one through at %v", len(sink.Events), sink.Throughs, window.To)
	}
	if form := f.tokens.Forms[0]; form["member_cid"] != "child-cid-1" || form["client_id"] != "client-1" {
		t.Errorf("token request %v lacks the member cid", form)
	}
}

func TestDefaultQuery(t *testing.T) {
	q, err := falcon.DefaultQuery("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(q, "BUILD-") || strings.Contains(q, "//") || strings.Contains(q, "match(") || !strings.HasPrefix(q, "(#event_simpleName=ProcessRollup2 OR #event_simpleName=SyntheticProcessRollup2)\n| select(") {
		t.Errorf("default query:\n%s", q)
	}
}

func TestLogScaleTokenAndPaths(t *testing.T) {
	f := newFake(t, false, loadFixture(t))
	sink, _, _, err := pull(t, f, `,"slice":"24h","query":"#event_simpleName=ProcessRollup2 | ComputerName=BUILD-1"`)
	if err != nil {
		t.Fatal(err)
	}
	if len(sink.Events) == 0 {
		t.Fatal("no events")
	}
	if got := f.creates()[0]["queryString"]; got != "#event_simpleName=ProcessRollup2 | ComputerName=BUILD-1\n| head(limit=10000)" {
		t.Errorf("query %q", got)
	}
	if f.tokens.Issued() != 0 {
		t.Errorf("a LogScale token is not fetched from an OAuth endpoint, %d issued", f.tokens.Issued())
	}
}

func eventKey(e telemetry.ProcessEvent) string {
	return fmt.Sprintf("%s|%s|%s|%s", e.Device, e.EntityID, e.Name, e.Time.Format(time.RFC3339Nano))
}

func TestSlicingOnFullPage(t *testing.T) {
	events := loadFixture(t)
	whole := newFake(t, true, events)
	want, _, _, err := pull(t, whole, `,"slice":"24h"`)
	if err != nil {
		t.Fatal(err)
	}
	paged := newFake(t, true, events)
	got, _, _, err := pull(t, paged, `,"slice":"24h","page_limit":5`)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(paged.creates()); n < 8 {
		t.Errorf("%d jobs for %d events at 5 per page, expected the slices to be split", n, len(events))
	}
	count := func(s *connectortest.Sink) map[string]int {
		m := map[string]int{}
		for _, e := range s.Events {
			m[eventKey(e)]++
		}
		return m
	}
	if w, g := count(want), count(got); fmt.Sprint(w) != fmt.Sprint(g) {
		t.Errorf("paged pull delivered %d distinct events, the unpaged pull %d", len(g), len(w))
	}
	for i := 1; i < len(got.Throughs); i++ {
		if !got.Throughs[i].After(got.Throughs[i-1]) {
			t.Fatalf("throughs not increasing: %v", got.Throughs)
		}
	}
	if last := got.Throughs[len(got.Throughs)-1]; !last.Equal(window.To) {
		t.Errorf("last through %v, want %v", last, window.To)
	}
}

func TestRateLimitCrowdStrike(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	f.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		if kind == "create" && n == 1 {
			w.Header().Set("X-RateLimit-Limit", "6000")
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-RetryAfter", strconv.FormatInt(time.Now().Add(3*time.Second).Unix(), 10))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"meta":{},"errors":[{"code":429,"message":"API rate limit exceeded"}]}`)
			return true
		}
		return false
	}
	sink, sleeps, _, err := pull(t, f, `,"slice":"24h"`)
	if err != nil {
		t.Fatal(err)
	}
	waits := sleeps.All()
	// The header is an epoch second: the wait is the time left until it.
	if len(waits) != 1 || waits[0] < 1500*time.Millisecond || waits[0] > 3*time.Second {
		t.Errorf("waits %v, want one of about 3s from X-RateLimit-RetryAfter", waits)
	}
	if len(sink.Events) == 0 {
		t.Error("no events after the retry")
	}
}

func TestRateLimitLogScale(t *testing.T) {
	f := newFake(t, false, loadFixture(t))
	f.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		if kind == "poll" && n == 1 {
			connectortest.TooMany(w, 7)
			return true
		}
		return false
	}
	sink, sleeps, _, err := pull(t, f, `,"slice":"24h"`)
	if err != nil {
		t.Fatal(err)
	}
	if got := sleeps.All(); len(got) != 1 || got[0] != 7*time.Second {
		t.Errorf("waits %v, want exactly the Retry-After of 7s", got)
	}
	if len(sink.Events) == 0 {
		t.Error("no events after the retry")
	}
}

func TestExpiredToken(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	f.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		if kind == "poll" && n == 1 {
			f.tokens.Expire() // the token expires while the job runs; the server answers 401
		}
		return false
	}
	sink, _, _, err := pull(t, f, `,"slice":"24h"`)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.tokens.Issued(); got != 2 {
		t.Errorf("%d tokens issued, want 2 (the first expired)", got)
	}
	if len(sink.Events) == 0 {
		t.Error("no events after the token refresh")
	}
	if got, want := strings.Join(f.requests(), ","), "create,poll,poll,delete"; got != want {
		t.Errorf("requests %s, want %s", got, want)
	}
}

func TestPartialFailureKeepsEarlierSlices(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	f.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		if kind == "create" && n >= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"errors":[{"code":500,"message":"search failed"}]}`)
			return true
		}
		return false
	}
	sink, _, _, err := pull(t, f, `,"slice":"1h"`)
	if err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(err.Error(), "falcon-prod") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error %q should name the connector and the status", err)
	}
	first := window.From.Add(time.Hour)
	if len(sink.Throughs) != 1 || !sink.Throughs[0].Equal(first) {
		t.Errorf("throughs %v, want only the end of the first slice %v", sink.Throughs, first)
	}
	if len(sink.Events) == 0 {
		t.Error("the events of the first slice were not delivered")
	}
	for _, e := range sink.Events {
		if !e.Time.Before(first) {
			t.Errorf("event at %v delivered from the failed slice", e.Time)
		}
	}
}

func TestJobTimeout(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	f.pending = 1000
	_, sleeps, _, err := pull(t, f, `,"slice":"24h","job_timeout":"3s","poll_interval":"1s"`)
	if err == nil || !strings.Contains(err.Error(), "not done after 3s") {
		t.Fatalf("error %v, want a job timeout", err)
	}
	// pollAfter of 250ms from the server; the job is deleted all the same.
	if len(sleeps.All()) < 3 {
		t.Errorf("waits %v", sleeps.All())
	}
	if got := f.requests(); got[len(got)-1] != "delete" {
		t.Errorf("the job was not deleted: %v", got)
	}
}

func TestScenarioThroughConnector(t *testing.T) {
	f := newFake(t, true, loadFixture(t))
	sink, _, _, err := pull(t, f, `,"slice":"15m","page_limit":10`)
	if err != nil {
		t.Fatal(err)
	}
	rep := scenario.Run(t, scenario.Input{Format: "falcon", Path: fixture, Read: func(_ io.Reader, emit func(telemetry.ProcessEvent) error) error {
		for _, e := range sink.Events {
			if err := emit(e); err != nil {
				return err
			}
		}
		return nil
	}})
	scenario.Check(t, rep)
}

func TestNoSecretInErrorsOrLogs(t *testing.T) {
	// A server that echoes everything it was sent: the credentials, the token
	// and the Authorization header.
	f := newFake(t, true, loadFixture(t))
	f.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		if kind == "create" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"errors":[{"code":400,"message":"bad query; auth=%s secret=%s"}]}`, r.Header.Get("Authorization"), clientSecret)
			return true
		}
		return false
	}
	_, _, _, err := pull(t, f, `,"slice":"24h"`)
	if err == nil {
		t.Fatal("no error")
	}
	for _, s := range []string{clientSecret, "token-1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error leaks %q: %v", s, err)
		}
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("error %q shows no redaction", err)
	}

	// Bad credentials: the token endpoint rejects them.
	bad := newFake(t, true, nil)
	bad.tokens.Secret = "another-value"
	_, _, _, err = pull(t, bad, "")
	if err == nil || strings.Contains(err.Error(), clientSecret) {
		t.Errorf("bad credentials: %v", err)
	}

	// The logscale token on a 401.
	ls := newFake(t, false, nil)
	ls.intercept = func(kind string, n int, w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, "denied for %s", r.Header.Get("Authorization"))
		return true
	}
	_, _, _, err = pull(t, ls, "")
	if err == nil || strings.Contains(err.Error(), logscaleTok) {
		t.Errorf("logscale token: %v", err)
	}
}

func TestSourceConfigErrors(t *testing.T) {
	setEnv(t)
	cases := map[string]string{
		"both endpoints":         `{"type":"falcon","api_url":"https://api.crowdstrike.com","logscale_url":"https://ls.example.com","client_id":"a","client_secret":"env:FALCON_TEST_SECRET"}`,
		"no endpoint":            `{"type":"falcon"}`,
		"literal secret":         `{"type":"falcon","api_url":"https://api.crowdstrike.com","client_id":"a","client_secret":"hunter2hunter2"}`,
		"unknown member":         `{"type":"falcon","api_url":"https://api.crowdstrike.com","client_id":"a","client_secret":"env:FALCON_TEST_SECRET","reposatory":"x"}`,
		"plain http":             `{"type":"falcon","api_url":"http://api.crowdstrike.com","client_id":"a","client_secret":"env:FALCON_TEST_SECRET"}`,
		"logscale needs repo":    `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN"}`,
		"logscale with client":   `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","client_id":"a"}`,
		"query and file":         `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","query":"a","query_file":"q.txt"}`,
		"host filter and query":  `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","query":"a","host_filter":"b"}`,
		"bad slice":              `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","slice":"soon"}`,
		"page limit too big":     `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","page_limit":9999999}`,
		"missing query file":     `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","query_file":"nope.txt"}`,
		"token with api_url":     `{"type":"falcon","api_url":"https://api.crowdstrike.com","client_id":"a","client_secret":"env:FALCON_TEST_SECRET","token":"env:FALCON_TEST_TOKEN"}`,
		"credentials in the url": `{"type":"falcon","logscale_url":"https://u:p@ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			env, _ := connectortest.Env(t, "falcon-prod")
			_, err := falcon.NewSource(json.RawMessage(raw), env)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.HasPrefix(err.Error(), "falcon-prod") && !strings.Contains(err.Error(), "falcon-prod") {
				t.Errorf("error %q does not name the connector", err)
			}
			for _, s := range []string{"hunter2hunter2", "u:p@", clientSecret} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error leaks %q: %v", s, err)
				}
			}
		})
	}
	// A query file is read relative to the configuration.
	env, _ := connectortest.Env(t, "falcon-prod")
	if err := os.WriteFile(filepath.Join(env.Dir, "q.txt"), []byte("#event_simpleName=ProcessRollup2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `{"type":"falcon","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","query_file":"q.txt"}`
	if _, err := falcon.NewSource(json.RawMessage(raw), env); err != nil {
		t.Errorf("query_file: %v", err)
	}
}

// ---- the lookup target ----

const lookupCSV = "device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine\r\n" +
	"BUILD-1,4120,2026-12-01T10:00:00Z,verified,\"signed, bound\",t-1,me,claude,\"say \"\"hi\"\"\",true\r\n" +
	"BUILD-2,77,2026-12-01T10:03:00Z,unverified,no tag,,,,,false\r\n"

func verdicts() *connector.Verdicts {
	return &connector.Verdicts{CSV: []byte(lookupCSV), RunID: "run-1", Time: connectortest.Now}
}

type upload struct {
	method, path string
	fields       map[string]string
	partName     string
	fileName     string
	contentType  string
	data         string
}

// lookupServer records multipart uploads.
type lookupServer struct {
	t       *testing.T
	ngsiem  bool
	tokens  *connectortest.Tokens
	srv     *httptest.Server
	mu      sync.Mutex
	uploads []upload
	// answer decides the response to upload n (1 based); nil is 200 with an empty envelope.
	answer func(n int, w http.ResponseWriter, r *http.Request) bool
}

func newLookupServer(t *testing.T, ngsiem bool) *lookupServer {
	l := &lookupServer{t: t, ngsiem: ngsiem, tokens: &connectortest.Tokens{ClientID: "client-1", Secret: clientSecret}}
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			l.tokens.ServeHTTP(w, r)
			return
		}
		if ngsiem && !l.tokens.Valid(r) || !ngsiem && r.Header.Get("Authorization") != "Bearer "+logscaleTok {
			connectortest.Unauthorized(w)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		u := upload{method: r.Method, path: r.URL.Path, fields: map[string]string{}}
		for k, v := range r.MultipartForm.Value {
			u.fields[k] = v[0]
		}
		for name, fhs := range r.MultipartForm.File {
			fh := fhs[0]
			u.partName, u.fileName, u.contentType = name, fh.Filename, fh.Header.Get("Content-Type")
			f, _ := fh.Open()
			b, _ := io.ReadAll(f)
			f.Close()
			u.data = string(b)
		}
		l.mu.Lock()
		l.uploads = append(l.uploads, u)
		n := len(l.uploads)
		l.mu.Unlock()
		if l.answer != nil && l.answer(n, w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"meta":{"powered_by":"x"},"resources":[],"errors":[]}`)
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func (l *lookupServer) target(extra string) (connector.Target, *connectortest.Sleeps, error) {
	setEnv(l.t)
	env, sleeps := connectortest.Env(l.t, "falcon-lookup")
	raw := fmt.Sprintf(`{"type":"falcon-lookup","logscale_url":%q,"token":"env:FALCON_TEST_TOKEN","repository":%q%s}`, l.srv.URL, lsRepo, extra)
	if l.ngsiem {
		raw = fmt.Sprintf(`{"type":"falcon-lookup","api_url":%q,"client_id":"client-1","client_secret":"env:FALCON_TEST_SECRET"%s}`, l.srv.URL, extra)
	}
	tg, err := falcon.NewLookupTarget(json.RawMessage(raw), env)
	return tg, sleeps, err
}

func mustTarget(t *testing.T, l *lookupServer, extra string) (connector.Target, *connectortest.Sleeps) {
	t.Helper()
	tg, sl, err := l.target(extra)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl
}

func TestLookupUploadContentAPI(t *testing.T) {
	l := newLookupServer(t, true)
	tg, _ := mustTarget(t, l, "")
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	want := upload{method: "POST", path: "/ngsiem-content/entities/lookupfiles/v1", partName: "file", fileName: "agent-tag-lookup.csv", contentType: "text/csv", data: lookupCSV,
		fields: map[string]string{"search_domain": "all", "filename": "agent-tag-lookup.csv"}}
	if len(l.uploads) != 1 || fmt.Sprint(l.uploads[0]) != fmt.Sprint(want) {
		t.Errorf("uploads %+v\nwant %+v", l.uploads, want)
	}
}

func TestLookupUploadRepositoryAPI(t *testing.T) {
	// LogScale cluster: the files API at the root of the cluster.
	l := newLookupServer(t, false)
	tg, _ := mustTarget(t, l, `,"file_name":"verdicts-prod.csv"`)
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	u := l.uploads[0]
	if u.method != "POST" || u.path != "/api/v1/repositories/main/files" || u.partName != "file" || u.fileName != "verdicts-prod.csv" || u.data != lookupCSV || len(u.fields) != 0 {
		t.Errorf("upload %+v", u)
	}
	// The same API under the CrowdStrike API.
	n := newLookupServer(t, true)
	tg, _ = mustTarget(t, n, `,"api":"repository","repository":"third-party"`)
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	if u := n.uploads[0]; u.path != "/humio/api/v1/repositories/third-party/files" || u.fileName != "agent-tag-lookup.csv" || u.data != lookupCSV {
		t.Errorf("upload %+v", u)
	}
}

func TestLookupExistingFileIsReplaced(t *testing.T) {
	l := newLookupServer(t, true)
	l.answer = func(n int, w http.ResponseWriter, r *http.Request) bool {
		if n == 1 {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"errors":[{"code":409,"message":"file exists"}]}`)
			return true
		}
		return false
	}
	tg, _ := mustTarget(t, l, `,"search_domain":"falcon"`)
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	if len(l.uploads) != 2 || l.uploads[0].method != "POST" || l.uploads[1].method != "PATCH" || l.uploads[1].data != lookupCSV || l.uploads[1].fields["search_domain"] != "falcon" {
		t.Errorf("uploads %+v", l.uploads)
	}
}

func TestLookupRejectedUpload(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter){
		"status": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errors":[{"code":400,"message":"invalid csv header"}]}`)
		},
		"errors in a 200": func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, `{"meta":{},"resources":[],"errors":[{"code":400,"message":"invalid csv header"}]}`)
		},
		"forbidden": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":[{"code":403,"message":"access denied, authorization failed"}]}`)
		},
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLookupServer(t, true)
			l.answer = func(n int, w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("Content-Type", "application/json")
				respond(w)
				return true
			}
			tg, _ := mustTarget(t, l, "")
			err := tg.Push(context.Background(), verdicts())
			if err == nil {
				t.Fatal("no error")
			}
			for _, want := range []string{"falcon-lookup", "agent-tag-lookup.csv", "(2 rows)", "previous one"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if len(l.uploads) != 1 {
				t.Errorf("%d uploads, a rejection is not retried", len(l.uploads))
			}
		})
	}
}

func TestLookupExpiredTokenAndRateLimit(t *testing.T) {
	l := newLookupServer(t, true)
	l.answer = func(n int, w http.ResponseWriter, r *http.Request) bool {
		switch n {
		case 1:
			l.tokens.Expire() // the next request carries a token that is no longer valid
			connectortest.TooMany(w, 5)
			return true
		}
		return false
	}
	tg, sleeps := mustTarget(t, l, "")
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	// The refresh after the 401 retries at once (a zero wait).
	var waits []time.Duration
	for _, d := range sleeps.All() {
		if d > 0 {
			waits = append(waits, d)
		}
	}
	if len(waits) != 1 || waits[0] != 5*time.Second {
		t.Errorf("waits %v, want the Retry-After of 5s", sleeps.All())
	}
	if l.tokens.Issued() != 2 {
		t.Errorf("%d tokens issued, want 2", l.tokens.Issued())
	}
	// 429 (1st upload, parsed), then the retry fails 401, a new token, the upload.
	if len(l.uploads) != 2 || l.uploads[1].data != lookupCSV {
		t.Errorf("uploads %d, want the first (429) and the successful one", len(l.uploads))
	}
}

func TestLookupFileMode(t *testing.T) {
	setEnv(t)
	env, _ := connectortest.Env(t, "falcon-lookup")
	tg, err := falcon.NewLookupTarget(json.RawMessage(`{"type":"falcon-lookup","file":"out/agent-tag-lookup.csv"}`), env)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(env.Dir, "out", "agent-tag-lookup.csv")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := tg.Push(context.Background(), verdicts()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != lookupCSV {
		t.Errorf("file %q, %v; want the exact CSV", got, err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Errorf("%d files in the directory, want only the lookup (no temporary file)", len(ents))
	}
	// Windows has no permission bits: Go reports any writable file as 0666.
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	// A write that cannot happen is an error.
	if err := os.WriteFile(filepath.Join(env.Dir, "blocker"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	bad, err := falcon.NewLookupTarget(json.RawMessage(`{"type":"falcon-lookup","file":"blocker/x.csv"}`), env)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Push(context.Background(), verdicts()); err == nil || !strings.Contains(err.Error(), "falcon-lookup") {
		t.Errorf("error %v", err)
	}
}

func TestLookupConfigErrors(t *testing.T) {
	setEnv(t)
	cases := map[string]string{
		"file with endpoint":      `{"type":"falcon-lookup","file":"x.csv","api_url":"https://api.crowdstrike.com"}`,
		"no endpoint":             `{"type":"falcon-lookup"}`,
		"unknown api":             `{"type":"falcon-lookup","api_url":"https://api.crowdstrike.com","client_id":"a","client_secret":"env:FALCON_TEST_SECRET","api":"ftp"}`,
		"content api on logscale": `{"type":"falcon-lookup","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","api":"lookup-files"}`,
		"path in file name":       `{"type":"falcon-lookup","file":"x.csv","file_name":"../x.csv"}`,
		"literal secret":          `{"type":"falcon-lookup","logscale_url":"https://ls.example.com","token":"abcdefghijkl","repository":"r"}`,
		"domain on repository":    `{"type":"falcon-lookup","logscale_url":"https://ls.example.com","token":"env:FALCON_TEST_TOKEN","repository":"r","search_domain":"falcon"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			env, _ := connectortest.Env(t, "falcon-lookup")
			_, err := falcon.NewLookupTarget(json.RawMessage(raw), env)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), "falcon-lookup") || strings.Contains(err.Error(), "abcdefghijkl") {
				t.Errorf("error %q", err)
			}
		})
	}
}
