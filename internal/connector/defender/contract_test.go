package defender_test

// Contract tests of the Defender source and the custom detections target
// against httptest servers that replay the documented shapes:
//
//   - runHuntingQuery: https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery
//     (request {"Query": "..."}, response {"schema": [...], "results": [...]},
//     429 when the CPU allocation or the call rate is used up, 401 with
//     InvalidAuthenticationToken for an expired token);
//   - detectionRules: https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules
//     (list {"value": [...]}, create answers 201 with the rule, PATCH
//     /security/rules/detectionRules/{id}).
//
// The tenant, the app registration and every secret are made up.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
)

const (
	appSecret = "s3cret-value-xyz-9f2"
	lookupURL = "https://store.blob.example.net/agent-tag/lookup.csv?sv=2024-11-04&sig=SASSIGNATURE0123456789"
)

type fake struct {
	t      *testing.T
	mux    *http.ServeMux
	srv    *httptest.Server
	tokens *connectortest.Tokens
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, mux: http.NewServeMux(), tokens: &connectortest.Tokens{ClientID: "app-id", Secret: appSecret}}
	f.mux.Handle("/tenant-1/oauth2/v2.0/token", f.tokens)
	f.srv = httptest.NewServer(f.mux)
	t.Cleanup(f.srv.Close)
	t.Setenv("DEFENDER_SECRET", appSecret)
	t.Setenv("LOOKUP_URL", lookupURL)
	return f
}

func (f *fake) config(extra map[string]any) json.RawMessage {
	m := map[string]any{
		"tenant_id": "tenant-1", "client_id": "app-id", "client_secret": "env:DEFENDER_SECRET",
		"graph_url": f.srv.URL, "login_url": f.srv.URL,
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "telemetry", "defender", "testdata", "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	reStart = regexp.MustCompile(`let windowStart = datetime\(([^)]*)\);`)
	reEnd   = regexp.MustCompile(`let windowEnd = datetime\(([^)]*)\);`)
)

func bounds(t *testing.T, q string) (time.Time, time.Time) {
	t.Helper()
	m1, m2 := reStart.FindStringSubmatch(q), reEnd.FindStringSubmatch(q)
	if m1 == nil || m2 == nil {
		t.Fatalf("query without window literals:\n%s", q)
	}
	a, err1 := time.Parse(time.RFC3339Nano, m1[1])
	b, err2 := time.Parse(time.RFC3339Nano, m2[1])
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return a, b
}

// hunting serves runHuntingQuery with handle; it records the queries.
type hunting struct {
	mu      sync.Mutex
	queries []string
}

func (h *hunting) serve(f *fake, handle func(n int, q string, w http.ResponseWriter)) {
	f.mux.HandleFunc("/v1.0/security/runHuntingQuery", func(w http.ResponseWriter, r *http.Request) {
		if !f.tokens.Valid(r) {
			connectortest.Unauthorized(w)
			return
		}
		var body struct{ Query string }
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || json.Unmarshal(b, &body) != nil || body.Query == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.queries = append(h.queries, body.Query)
		n := len(h.queries)
		h.mu.Unlock()
		handle(n, body.Query, w)
	})
}

func (h *hunting) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.queries)
}

func pull(t *testing.T, f *fake, extra map[string]any, w connector.Window) (*connectortest.Sink, *connectortest.Sleeps, error) {
	t.Helper()
	env, sl := connectortest.Env(t, "defender")
	src, err := defender.NewSource(f.config(extra), env)
	if err != nil {
		t.Fatal(err)
	}
	sink := &connectortest.Sink{}
	return sink, sl, src.Pull(t.Context(), w, sink)
}

var day = connector.Window{
	From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	To:   time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
}

func emptyResults(w http.ResponseWriter, n int) {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = `{"ActionType":"Other"}`
	}
	fmt.Fprintf(w, `{"schema":[{"name":"ActionType","type":"String"}],"results":[%s]}`, strings.Join(rows, ","))
}

// The query covers exactly the slice, and the response of the fixture
// reconciles to the verdicts of the scenario.
func TestSourceScenario(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	fx := fixture(t)
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fx)
	})
	sink, _, err := pull(t, f, map[string]any{"slice": "24h"}, day)
	if err != nil {
		t.Fatal(err)
	}
	if h.count() != 1 {
		t.Fatalf("%d queries, want 1", h.count())
	}
	q := h.queries[0]
	for _, want := range []string{
		"let lookback = 86400s;",
		"let windowEnd = datetime(2026-12-02T00:00:00.000Z);",
		"let windowStart = datetime(2026-12-01T00:00:00.000Z);",
		"DeviceProcessEvents", "DeviceFileCertificateInfo",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("query lacks %q", want)
		}
	}
	if strings.Contains(q, "now()") {
		t.Error("the query still reads now()")
	}
	if !strings.HasSuffix(strings.TrimSpace(q), "| take 10001") {
		t.Errorf("query does not end with the page limit:\n%s", q[max(0, len(q)-120):])
	}
	if len(sink.Throughs) != 1 || !sink.Throughs[0].Equal(day.To) {
		t.Errorf("throughs %v, want [%s]", sink.Throughs, day.To)
	}
	r := reconcile.New(scenario.Config())
	emit := r.AddInput("defender", "graph.json", "")
	for _, e := range sink.Events {
		if err := emit(e); err != nil {
			t.Fatal(err)
		}
	}
	scenario.Check(t, r.Finish())
}

// A full page splits the slice in halves until every part fits; the slices
// are delivered and marked in order.
func TestSourceFullPageSplits(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		a, b := bounds(t, q)
		if b.Sub(a) > 6*time.Hour {
			emptyResults(w, 3) // page_limit 2: three rows is a full page (limit+1)
			return
		}
		emptyResults(w, 1)
	})
	sink, _, err := pull(t, f, map[string]any{"slice": "24h", "page_limit": 2}, day)
	if err != nil {
		t.Fatal(err)
	}
	if h.count() != 7 {
		t.Errorf("%d queries, want 7 (24h, 12h, 6h, 6h, 12h, 6h, 6h)", h.count())
	}
	if !strings.HasSuffix(strings.TrimSpace(h.queries[0]), "| take 3") {
		t.Error("page_limit 2 should ask for 3 rows")
	}
	var want []time.Time
	for i := 1; i <= 4; i++ {
		want = append(want, day.From.Add(time.Duration(i)*6*time.Hour))
	}
	if fmt.Sprint(sink.Throughs) != fmt.Sprint(want) {
		t.Errorf("throughs %v, want %v", sink.Throughs, want)
	}
}

// 429 with Retry-After: the client waits that long and asks again.
func TestSourceRateLimit(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		if n == 1 {
			connectortest.TooMany(w, 17)
			return
		}
		emptyResults(w, 0)
	})
	_, sl, err := pull(t, f, map[string]any{"slice": "24h"}, day)
	if err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); len(got) != 1 || got[0] != 17*time.Second {
		t.Errorf("waits %v, want [17s]", got)
	}
	if h.count() != 2 {
		t.Errorf("%d queries, want 2", h.count())
	}
}

// An expired token: the API answers 401 once, the connector gets a second token.
func TestSourceExpiredToken(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		emptyResults(w, 0)
		if n == 1 {
			f.tokens.Expire() // the next call carries a rejected token
		}
	})
	sink, _, err := pull(t, f, map[string]any{"slice": "12h"}, day)
	if err != nil {
		t.Fatal(err)
	}
	if f.tokens.Issued() != 2 {
		t.Errorf("%d tokens issued, want 2", f.tokens.Issued())
	}
	if len(sink.Throughs) != 2 {
		t.Errorf("throughs %v, want both halves", sink.Throughs)
	}
}

// A failure in the second slice keeps the first.
func TestSourcePartialFailure(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	fx := fixture(t)
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		if n == 2 {
			http.Error(w, `{"error":{"code":"InternalServerError","message":"boom `+appSecret+`"}}`, http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(fx)
	})
	sink, _, err := pull(t, f, map[string]any{"slice": "12h"}, day)
	if err == nil {
		t.Fatal("no error")
	}
	if len(sink.Throughs) != 1 || !sink.Throughs[0].Equal(day.From.Add(12*time.Hour)) {
		t.Errorf("throughs %v, want only the first half", sink.Throughs)
	}
	if len(sink.Events) == 0 {
		t.Error("the first slice was not delivered")
	}
	for _, s := range []string{appSecret, "token-1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error holds a secret: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "defender") || !strings.Contains(err.Error(), "500") {
		t.Errorf("error does not name the connector and the status: %v", err)
	}
}

func TestSourceQueryFile(t *testing.T) {
	f := newFake(t)
	env, _ := connectortest.Env(t, "defender")
	if err := os.WriteFile(filepath.Join(env.Dir, "q.kql"), []byte("let lookback = 1d;\nDeviceProcessEvents | take 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := defender.NewSource(f.config(map[string]any{"query_file": "q.kql"}), env)
	if err == nil || !strings.Contains(err.Error(), "let windowEnd") || !strings.Contains(err.Error(), "q.kql") {
		t.Fatalf("want a message about the missing let lines, got %v", err)
	}
	good := "let lookback = 1d;\nlet windowEnd = now();\nlet windowStart = windowEnd - lookback;\nDeviceProcessEvents\n"
	if err := os.WriteFile(filepath.Join(env.Dir, "q.kql"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := defender.NewSource(f.config(map[string]any{"query_file": "q.kql"}), env); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]map[string]any{
		"page_limit":    {"page_limit": 100000},
		"slice":         {"slice": "later"},
		"tenant_id":     {"tenant_id": "a/b"},
		"client_secret": {"client_secret": "literal-secret"},
	} {
		if _, err := defender.NewSource(f.config(extra), env); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: want an error naming it, got %v", name, err)
		}
	}
}

// ---- custom detections ----

type rules struct {
	mu    sync.Mutex
	byID  map[string]map[string]any
	calls []string
	// failCreate makes the create of a rule with this id fail.
	failCreate string
	page       int // list page size, 0: one page
}

func (rs *rules) serve(f *fake) {
	f.mux.HandleFunc("/v1.0/security/rules/detectionRules", func(w http.ResponseWriter, r *http.Request) {
		if !f.tokens.Valid(r) {
			connectortest.Unauthorized(w)
			return
		}
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.calls = append(rs.calls, r.Method)
		switch r.Method {
		case http.MethodGet:
			ids := make([]string, 0, len(rs.byID))
			for id := range rs.byID {
				ids = append(ids, id)
			}
			sortStrings(ids)
			from := 0
			_, _ = fmt.Sscan(r.URL.Query().Get("skip"), &from)
			to := len(ids)
			next := ""
			if rs.page > 0 && from+rs.page < len(ids) {
				to = from + rs.page
				next = fmt.Sprintf("%s/v1.0/security/rules/detectionRules?skip=%d", f.srv.URL, to)
			}
			var vals []map[string]any
			for _, id := range ids[from:to] {
				vals = append(vals, rs.byID[id])
			}
			resp := map[string]any{"value": vals}
			if next != "" {
				resp["@odata.nextLink"] = next
			}
			_ = json.NewEncoder(w).Encode(resp)
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id, _ := body["id"].(string)
			if id == rs.failCreate {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"error":{"code":"BadRequest","message":"query invalid: %s"}}`, lookupURL)
				return
			}
			rs.byID[id] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	f.mux.HandleFunc("/v1.0/security/rules/detectionRules/", func(w http.ResponseWriter, r *http.Request) {
		if !f.tokens.Valid(r) {
			connectortest.Unauthorized(w)
			return
		}
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.calls = append(rs.calls, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/v1.0/security/rules/detectionRules/"))
		id := strings.TrimPrefix(r.URL.Path, "/v1.0/security/rules/detectionRules/")
		cur, ok := rs.byID[id]
		if r.Method != http.MethodPatch || !ok {
			http.Error(w, "no", http.StatusMethodNotAllowed)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		for k, v := range body {
			cur[k] = v
		}
		_ = json.NewEncoder(w).Encode(cur)
	})
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

func (rs *rules) writes() []string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	var out []string
	for _, c := range rs.calls {
		if c != "GET" {
			out = append(out, c)
		}
	}
	return out
}

func pushDetections(t *testing.T, f *fake, extra map[string]any) (*connectortest.Sleeps, error) {
	t.Helper()
	env, sl := connectortest.Env(t, "detections")
	cfg := map[string]any{"lookup_url": "env:LOOKUP_URL"}
	for k, v := range extra {
		cfg[k] = v
	}
	tg, err := defender.NewDetectionsTarget(f.config(cfg), env)
	if err != nil {
		t.Fatal(err)
	}
	return sl, tg.Push(t.Context(), &connector.Verdicts{CSV: []byte("device\n"), RunID: "r1"})
}

func TestDetectionsCreateThenIdempotent(t *testing.T) {
	f := newFake(t)
	rs := &rules{byID: map[string]map[string]any{
		"foreign": {"id": "foreign", "displayName": "someone else's rule", "status": "enabled"},
	}}
	rs.serve(f)
	if _, err := pushDetections(t, f, nil); err != nil {
		t.Fatal(err)
	}
	if w := rs.writes(); fmt.Sprint(w) != "[POST POST]" {
		t.Fatalf("writes %v, want two creates", w)
	}
	cl := rs.byID["agent-tag-claim-invalid"]
	if cl == nil || cl["displayName"] != "agent-tag: claim-invalid" || cl["status"] != "enabled" {
		t.Fatalf("claim-invalid rule: %v", cl)
	}
	q := cl["queryCondition"].(map[string]any)["queryText"].(string)
	if strings.Contains(q, "REPLACE-ME") || !strings.Contains(q, lookupURL) {
		t.Errorf("the lookup URL was not put into the query")
	}
	at := cl["detectionAction"].(map[string]any)["alertTemplate"].(map[string]any)
	if at["severity"] != "high" || at["title"] == "" {
		t.Errorf("alertTemplate %v", at)
	}
	if cl["schedule"].(map[string]any)["frequency"] != "PT1H" {
		t.Errorf("schedule %v", cl["schedule"])
	}

	// Nothing changed: one list, no writes.
	rs.calls = nil
	if _, err := pushDetections(t, f, nil); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(rs.calls) != "[GET]" {
		t.Errorf("calls %v, want one list", rs.calls)
	}

	// A different schedule and a rule the service turned off: updates only.
	rs.calls = nil
	rs.byID["agent-tag-claim-invalid"]["status"] = "autoDisabled"
	if _, err := pushDetections(t, f, map[string]any{"schedule": "PT3H"}); err != nil {
		t.Fatal(err)
	}
	if w := rs.writes(); fmt.Sprint(w) != "[PATCH agent-tag-agent-not-verified PATCH agent-tag-claim-invalid]" &&
		fmt.Sprint(w) != "[PATCH agent-tag-claim-invalid PATCH agent-tag-agent-not-verified]" {
		t.Errorf("writes %v, want two patches", w)
	}
	if rs.byID["agent-tag-claim-invalid"]["status"] != "enabled" {
		t.Error("the rule was not enabled again")
	}
	if _, ok := rs.byID["foreign"]; !ok {
		t.Error("a rule that agent-tag did not create was touched")
	}
	// A changed query (here: a changed lookup URL) is an update too.
	rs.calls = nil
	t.Setenv("LOOKUP_URL", "https://store.blob.example.net/agent-tag/lookup.csv?sv=2024-11-04&sig=ANOTHERSIGNATURE00")
	if _, err := pushDetections(t, f, map[string]any{"schedule": "PT3H"}); err != nil {
		t.Fatal(err)
	}
	if len(rs.writes()) != 2 {
		t.Errorf("writes %v, want two patches for the new URL", rs.writes())
	}
}

func TestDetectionsListPagesRateLimitAndExpiredToken(t *testing.T) {
	f := newFake(t)
	rs := &rules{byID: map[string]map[string]any{}, page: 1}
	for i := range 3 {
		id := fmt.Sprintf("other-%d", i)
		rs.byID[id] = map[string]any{"id": id, "displayName": id}
	}
	rs.serve(f)
	// Wrap: first list call is rate limited, then the token expires.
	var mu sync.Mutex
	seen := 0
	inner := f.mux
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.0/security/rules/detectionRules" && r.Method == http.MethodGet && r.URL.Query().Get("skip") == "" {
			mu.Lock()
			seen++
			n := seen
			mu.Unlock()
			if n == 1 {
				connectortest.TooMany(w, 9)
				return
			}
			if n == 2 {
				f.tokens.Expire()
			}
		}
		inner.ServeHTTP(w, r)
	})
	sl, err := pushDetections(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); len(got) != 2 || got[0] != 9*time.Second || got[1] != 0 { // the 429 wait, then the token refresh (no wait)
		t.Errorf("waits %v, want [9s 0s]", got)
	}
	if f.tokens.Issued() != 2 {
		t.Errorf("%d tokens, want 2", f.tokens.Issued())
	}
	if len(rs.byID) != 5 {
		t.Errorf("%d rules, want 3 foreign and 2 created", len(rs.byID))
	}
}

func TestDetectionsPartialFailure(t *testing.T) {
	f := newFake(t)
	rs := &rules{byID: map[string]map[string]any{}, failCreate: "agent-tag-agent-not-verified"}
	rs.serve(f)
	_, err := pushDetections(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "1 of 2") || !strings.Contains(err.Error(), "agent-tag: agent-not-verified") {
		t.Fatalf("want an error that counts the failed rules, got %v", err)
	}
	if _, ok := rs.byID["agent-tag-claim-invalid"]; !ok {
		t.Error("the rule before the failure was not created")
	}
	for _, s := range []string{lookupURL, "SASSIGNATURE", "sig=", appSecret} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error holds %q: %v", s, err)
		}
	}
}

func TestDetectionsConfig(t *testing.T) {
	f := newFake(t)
	env, _ := connectortest.Env(t, "detections")
	for name, extra := range map[string]map[string]any{
		"lookup_url": {},
		"rules":      {"lookup_url": "env:LOOKUP_URL", "rules": []string{"inventory-owners"}},
		"schedule":   {"lookup_url": "env:LOOKUP_URL", "schedule": "hourly"},
	} {
		if _, err := defender.NewDetectionsTarget(f.config(extra), env); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: want an error naming it, got %v", name, err)
		}
	}
}
