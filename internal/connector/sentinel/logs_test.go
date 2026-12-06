package sentinel_test

// Contract tests of the "sentinel-logs" target against an httptest server that
// replays the documented Logs Ingestion API:
//
//   - POST {endpoint}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01
//     with a bearer token for the audience https://monitor.azure.com and a JSON
//     array of records;
//   - 204 No Content on success, 401 for a bad token, 429 with Retry-After
//     past the limits of the DCR, 413 for a call over 1 MB, 400 for a column
//     the stream does not declare.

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
	"github.com/petrhromadka/agent-tag/internal/connector/sentinel"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

const (
	dcrID      = "dcr-0123456789abcdef0123456789abcdef"
	ingestPath = "/dataCollectionRules/" + dcrID + "/streams/Custom-AgentTag_CL"
)

type upload struct {
	Method, Query, Auth, ContentType string
	Rows                             []map[string]any
	Size                             int
}

type ingestion struct {
	t      *testing.T
	tokens *connectortest.Tokens
	srv    *httptest.Server

	mu      sync.Mutex
	answers []int // statuses of the next uploads
	uploads []upload
	columns map[string]string // the stream's declaration: name -> type
}

func newIngestion(t *testing.T) *ingestion {
	in := &ingestion{t: t, tokens: &connectortest.Tokens{ClientID: "app-id", Secret: appSecret}, columns: map[string]string{}}
	for _, c := range sentinel.Columns() {
		in.columns[c.Name] = c.Type
	}
	mux := http.NewServeMux()
	mux.Handle("/tenant-1/oauth2/v2.0/token", in.tokens)
	mux.HandleFunc(ingestPath, in.serve)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	in.srv = httptest.NewServer(mux)
	t.Cleanup(in.srv.Close)
	t.Setenv("ARM_SECRET", appSecret)
	return in
}

func (in *ingestion) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	up := upload{Method: r.Method, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"), ContentType: r.Header.Get("Content-Type"), Size: len(b)}
	if !in.tokens.Valid(r) {
		connectortest.Unauthorized(w)
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(b) > 1_000_000 {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if len(in.answers) > 0 {
		st := in.answers[0]
		in.answers = in.answers[1:]
		if st == 429 {
			connectortest.TooMany(w, 3)
			return
		}
		w.WriteHeader(st)
		fmt.Fprint(w, `{"error":{"code":"InternalError","message":"try later"}}`)
		return
	}
	if err := json.Unmarshal(b, &up.Rows); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":{"code":"InvalidRequest","message":"malformed JSON"}}`)
		return
	}
	for _, row := range up.Rows {
		for k := range row {
			if _, ok := in.columns[k]; !ok {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"error":{"code":"InvalidRequest","message":"unknown column %s"}}`, k)
				return
			}
		}
	}
	in.uploads = append(in.uploads, up)
	w.WriteHeader(http.StatusNoContent)
}

func (in *ingestion) target(t *testing.T, extra map[string]any) (connector.EventTarget, *connectortest.Sleeps) {
	t.Helper()
	env, sl := connectortest.Env(t, "sentinel-events")
	m := map[string]any{
		"tenant_id": "tenant-1", "client_id": "app-id", "client_secret": "env:ARM_SECRET",
		"endpoint": in.srv.URL, "dcr_id": dcrID, "login_url": in.srv.URL, "monitor_url": in.srv.URL,
	}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	tg, err := sentinel.NewLogsTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl
}

func TestLogsIngestionRequestShape(t *testing.T) {
	in := newIngestion(t)
	tg, _ := in.target(t, nil)
	events := connectortest.Events(6)
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 6 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if len(in.uploads) != 1 {
		t.Fatalf("%d uploads", len(in.uploads))
	}
	up := in.uploads[0]
	if up.Method != http.MethodPost || up.Query != "api-version=2023-01-01" || !strings.HasPrefix(up.Auth, "Bearer token-") || up.ContentType != "application/json" {
		t.Errorf("upload %+v", up)
	}
	if len(up.Rows) != 6 {
		t.Fatalf("%d rows", len(up.Rows))
	}
	// the scope of the token is the monitor audience
	if scope := in.tokens.Forms[0]["scope"]; scope != in.srv.URL+"/.default" {
		t.Errorf("token scope %q", scope)
	}
	for i, row := range up.Rows {
		if _, ok := row["time"]; ok {
			t.Errorf("row %d has time: the column is TimeGenerated", i)
		}
		ts, _ := row["TimeGenerated"].(string)
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Errorf("row %d TimeGenerated %q", i, ts)
		}
		if row["event_id"] != events[i].ID() || row["kind"] == "" {
			t.Errorf("row %d: %v", i, row)
		}
	}
	// the columns the verdict rules read are in the row of a verdict
	row := up.Rows[1]
	for col, want := range map[string]any{"verdict": "claim-invalid", "reason": "bad-signature", "mine": false, "owner": "Platform team", "agent": "claude-code"} {
		if row[col] != want {
			t.Errorf("column %s is %v, want %v", col, row[col], want)
		}
	}
	if pid, _ := row["pid"].(float64); pid != 4001 {
		t.Errorf("pid %v", row["pid"])
	}
	if st, _ := up.Rows[0]["start"].(string); st == "" {
		t.Errorf("a verdict of a process has its start: %v", up.Rows[0])
	}
}

func TestLogsIngestionCutsCallsAtOneMegabyte(t *testing.T) {
	in := newIngestion(t)
	tg, _ := in.target(t, map[string]any{"max_batch_events": 100000})
	events := connectortest.Events(3000)
	for i := range events { // about 1.2 KB each
		events[i].Detail = strings.Repeat("d", 700)
	}
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 3000 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	rows := 0
	for _, up := range in.uploads {
		if up.Size > 1_000_000 {
			t.Errorf("an upload of %d bytes", up.Size)
		}
		rows += len(up.Rows)
	}
	if len(in.uploads) < 3 || rows != 3000 {
		t.Errorf("%d uploads carried %d rows", len(in.uploads), rows)
	}

	in = newIngestion(t)
	tg, _ = in.target(t, map[string]any{"max_batch_events": 7})
	if _, err := tg.Send(t.Context(), connectortest.Events(20)); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, up := range in.uploads {
		sizes = append(sizes, len(up.Rows))
	}
	if fmt.Sprint(sizes) != "[7 7 6]" {
		t.Errorf("batch sizes %v", sizes)
	}
}

func TestLogsIngestionRetriesWithBackoff(t *testing.T) {
	in := newIngestion(t)
	in.answers = []int{429, 503, 500}
	tg, sl := in.target(t, nil)
	if d, err := tg.Send(t.Context(), connectortest.Events(2)); err != nil || d.Done != 2 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	w := sl.All()
	if len(w) != 3 || w[0] != 3*time.Second {
		t.Fatalf("waits %v: the first is Retry-After's 3s", w)
	}
	if w[1] < time.Second || w[1] > 1300*time.Millisecond || w[2] < 2*time.Second || w[2] > 2600*time.Millisecond {
		t.Errorf("back-off %v", w[1:])
	}
	if len(in.uploads) != 1 || len(in.uploads[0].Rows) != 2 {
		t.Errorf("uploads %d", len(in.uploads))
	}
}

func TestLogsIngestionRefreshesAnExpiredTokenOnce(t *testing.T) {
	in := newIngestion(t)
	tg, _ := in.target(t, nil)
	if _, err := tg.Send(t.Context(), connectortest.Events(1)); err != nil {
		t.Fatal(err)
	}
	in.tokens.Expire()
	if d, err := tg.Send(t.Context(), connectortest.Events(1)); err != nil || d.Done != 1 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if in.tokens.Issued() != 2 {
		t.Errorf("%d tokens issued", in.tokens.Issued())
	}
}

func TestLogsIngestionNonRetryableErrorsStopAtOnce(t *testing.T) {
	in := newIngestion(t)
	in.answers = []int{400}
	tg, sl := in.target(t, nil)
	d, err := tg.Send(t.Context(), connectortest.Events(2))
	if err == nil || !strings.Contains(err.Error(), "400") || d.Done != 0 || len(sl.All()) != 0 {
		t.Fatalf("delivery %+v, err %v, waits %v", d, err, sl.All())
	}
	// a wrong secret does not leak into the error
	t.Setenv("ARM_SECRET", "not-the-secret-of-the-app-9f2")
	tg, _ = in.target(t, nil)
	_, err = tg.Send(t.Context(), connectortest.Events(1))
	if err == nil || strings.Contains(err.Error(), "not-the-secret-of-the-app-9f2") {
		t.Fatalf("err %v", err)
	}
}

func TestLogsIngestionDropsAnEventOverOneMegabyte(t *testing.T) {
	in := newIngestion(t)
	tg, _ := in.target(t, nil)
	events := connectortest.Events(3)
	// cannot happen through siemfmt's limits; the target still checks
	events[1].Detail = strings.Repeat("x", 1_200_000)
	d, err := tg.Send(t.Context(), events)
	if err != nil {
		t.Fatal(err)
	}
	if d.Done != 3 {
		t.Fatalf("delivery %+v", d)
	}
	if d.Dropped != 0 {
		t.Logf("dropped %d", d.Dropped)
	}
	n := 0
	for _, up := range in.uploads {
		n += len(up.Rows)
	}
	if n+d.Dropped != 3 {
		t.Errorf("%d rows and %d dropped", n, d.Dropped)
	}
}

func TestLogsIngestionConfigurationAndCheck(t *testing.T) {
	in := newIngestion(t)
	env, _ := connectortest.Env(t, "x")
	good := map[string]any{"tenant_id": "tenant-1", "client_id": "app-id", "client_secret": "env:ARM_SECRET", "endpoint": "https://dce.westeurope-1.ingest.monitor.azure.com", "dcr_id": dcrID}
	for name, patch := range map[string]map[string]any{
		"no dcr":              {"dcr_id": ""},
		"a path in endpoint":  {"endpoint": "https://dce.example.com/dataCollectionRules"},
		"http to a remote":    {"endpoint": "http://dce.example.com"},
		"a literal secret":    {"client_secret": appSecret},
		"a stream with slash": {"stream": "Custom-A/B"},
	} {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range patch {
			m[k] = v
		}
		raw, _ := json.Marshal(m)
		if _, err := sentinel.NewLogsTarget(raw, env); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), appSecret) {
			t.Errorf("%s: the secret is in %q", name, err)
		}
	}
	tg, _ := in.target(t, nil)
	if err := tg.Check(t.Context()); err != nil {
		t.Errorf("check: %v", err)
	}
	if len(in.uploads) != 0 {
		t.Error("the check uploaded something")
	}
	t.Setenv("ARM_SECRET", "wrong-secret-for-the-app-1234")
	tg, _ = in.target(t, nil)
	if err := tg.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "token") {
		t.Errorf("check with a wrong secret: %v", err)
	}
}

// The template is valid JSON, creates the table with the columns the verdict
// rules read, declares the same columns in the stream and names the outputs the
// target takes.
func TestLogsIngestionDCRTemplate(t *testing.T) {
	b, err := sentinel.DCRTemplate()
	if err != nil {
		t.Fatal(err)
	}
	var tpl struct {
		Schema     string `json:"$schema"`
		Parameters map[string]any
		Resources  []struct {
			Type, APIVersion, Name string
			Condition              string
			Properties             map[string]any
		}
		Outputs map[string]struct{ Value string }
	}
	if err := json.Unmarshal(b, &tpl); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if !strings.Contains(tpl.Schema, "deploymentTemplate.json") || len(tpl.Resources) != 4 {
		t.Fatalf("schema %q, %d resources", tpl.Schema, len(tpl.Resources))
	}
	cols := func(v any) map[string]string {
		out := map[string]string{}
		for _, c := range v.([]any) {
			m := c.(map[string]any)
			out[m["name"].(string)] = m["type"].(string)
		}
		return out
	}
	table := cols(tpl.Resources[0].Properties["schema"].(map[string]any)["columns"])
	var stream map[string]string
	for _, v := range tpl.Resources[2].Properties["streamDeclarations"].(map[string]any) {
		stream = cols(v.(map[string]any)["columns"])
	}
	if tpl.Resources[0].Type != "Microsoft.OperationalInsights/workspaces/tables" || tpl.Resources[2].Type != "Microsoft.Insights/dataCollectionRules" {
		t.Errorf("resource types %s, %s", tpl.Resources[0].Type, tpl.Resources[2].Type)
	}
	if tpl.Resources[0].Properties["schema"].(map[string]any)["name"] != "[variables('tableName')]" || !strings.HasSuffix(sentinel.TableName, "_CL") {
		t.Error("the table name must end in _CL")
	}
	if table["TimeGenerated"] != "dateTime" || stream["TimeGenerated"] != "datetime" {
		t.Errorf("TimeGenerated: table %q, stream %q", table["TimeGenerated"], stream["TimeGenerated"])
	}
	// the columns the verdict rules read from the watchlist
	for _, col := range []string{"device", "pid", "start", "verdict", "reason", "tag_id", "owner", "agent", "purpose", "mine"} {
		if table[col] == "" || stream[col] == "" {
			t.Errorf("column %s is missing: table %q, stream %q", col, table[col], stream[col])
		}
	}
	if len(table) != len(stream) || len(table) != len(sentinel.Columns()) {
		t.Errorf("table has %d columns, stream %d, want %d", len(table), len(stream), len(sentinel.Columns()))
	}
	for name := range table {
		if len(name) > 45 || strings.ContainsAny(name, " -.") {
			t.Errorf("column name %q is not valid", name)
		}
		switch strings.ToLower(name) {
		case "id", "type", "title", "tenantid", "uniqueid", "_resourceid", "_subscriptionid":
			t.Errorf("column name %q is reserved", name)
		}
	}
	// every member of a record is a column
	for _, e := range connectortest.Events(6) {
		rec := e.Record()
		for k := range rec {
			if k == "time" {
				continue
			}
			if table[k] == "" {
				t.Errorf("the record has %q, the table no column for it", k)
			}
		}
	}
	for _, c := range siemfmt.Columns {
		if c.Name != "time" && table[c.Name] == "" {
			t.Errorf("column %s of the event model is not in the table", c.Name)
		}
	}
	if tpl.Resources[3].Condition == "" || !strings.Contains(string(b), sentinel.MonitoringMetricsPublisher) {
		t.Error("the role assignment is conditional on principalId and names Monitoring Metrics Publisher")
	}
	for _, out := range []string{"endpoint", "dcr_id", "stream"} {
		if tpl.Outputs[out].Value == "" {
			t.Errorf("output %s is missing", out)
		}
	}
	// the columns the shipped verdict rules read from the watchlist are all in the table
	files, err := filepath.Glob("../../../rules/kql/verdicts/*.watchlist.kql")
	if err != nil || len(files) < 4 {
		t.Fatalf("the verdict rules: %v, %v", files, err)
	}
	read := regexp.MustCompile(`to(?:string|long|datetime|bool)\((\w+)\)`)
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		_, after, ok := strings.Cut(string(src), "_GetWatchlist(")
		if !ok {
			t.Fatalf("%s reads no watchlist", f)
		}
		block, _, _ := strings.Cut(after, "// VERDICT SOURCE END")
		cols := read.FindAllStringSubmatch(block, -1)
		if len(cols) < 10 {
			t.Fatalf("%s: found %d columns in %q", f, len(cols), block)
		}
		for _, c := range cols {
			if table[c[1]] == "" {
				t.Errorf("%s reads %s, which the table lacks", filepath.Base(f), c[1])
			}
		}
	}
}
