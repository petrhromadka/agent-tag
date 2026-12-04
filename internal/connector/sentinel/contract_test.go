package sentinel_test

// Contract tests of the Sentinel watchlist target against an httptest server
// that replays the documented Azure Resource Manager shapes:
//
//   - Watchlists - Create Or Update (api-version 2025-09-01): PUT answers 200
//     or 201 with the watchlist (properties.uploadStatus New, InProgress or
//     Complete), body properties.displayName, itemsSearchKey, provider,
//     rawContent, contentType, numberOfLinesToSkip;
//   - Watchlists - Delete: 202 Accepted (the watchlist goes away later), 204
//     when it does not exist; a watchlist whose upload is InProgress cannot
//     be deleted;
//   - Watchlists - Get: 200, 404 when missing;
//   - the 3.8 MB limit of a local upload
//     (https://learn.microsoft.com/en-us/azure/sentinel/watchlists-create).

import (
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
	"github.com/petrhromadka/agent-tag/internal/connector/sentinel"
)

const (
	appSecret = "s3cret-value-xyz-9f2"
	path      = "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.OperationalInsights/workspaces/ws-1/providers/Microsoft.SecurityInsights/watchlists/agent-tag-verdicts"
	csv       = "device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine\r\nhost-a.corp,4242,2026-12-01T10:00:00Z,claim-invalid,bad-signature,,,claude,\"a, b\",false\r\n"
)

// arm is a watchlist as ARM keeps it.
type arm struct {
	t      *testing.T
	tokens *connectortest.Tokens
	srv    *httptest.Server

	mu          sync.Mutex
	exists      bool
	status      string // uploadStatus the next GETs report
	deleteGets  int    // GETs after a DELETE that still find the watchlist
	statusGets  int    // GETs after a PUT that report InProgress
	calls       []string
	put         map[string]any
	putStatus   int
	putFailBody string
	finalStatus string
}

func newARM(t *testing.T) *arm {
	t.Helper()
	a := &arm{t: t, tokens: &connectortest.Tokens{ClientID: "app-id", Secret: appSecret}, status: "Complete", finalStatus: "Complete"}
	mux := http.NewServeMux()
	mux.Handle("/tenant-1/oauth2/v2.0/token", a.tokens)
	mux.HandleFunc(path, a.serve)
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	t.Setenv("ARM_SECRET", appSecret)
	return a
}

func (a *arm) record(c string) {
	a.calls = append(a.calls, c)
}

func (a *arm) serve(w http.ResponseWriter, r *http.Request) {
	if !a.tokens.Valid(r) {
		connectortest.Unauthorized(w)
		return
	}
	if r.URL.Query().Get("api-version") != sentinel.APIVersion {
		http.Error(w, "api-version", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record(r.Method)
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		if !a.exists {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":{"code":"NotFound","message":"watchlist not found"}}`)
			return
		}
		if a.deleteGets > 0 { // being deleted
			a.deleteGets--
		}
		st := a.status
		if a.statusGets > 0 {
			a.statusGets--
			st = "InProgress"
			if a.statusGets == 0 {
				a.status = a.finalStatus
			}
		}
		fmt.Fprintf(w, `{"name":"agent-tag-verdicts","properties":{"watchlistAlias":"agent-tag-verdicts","uploadStatus":%q}}`, st)
	case http.MethodDelete:
		if !a.exists {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		a.exists = false
		a.deleteGets = 0
		w.Header().Set("Azure-AsyncOperation", "https://management.azure.com/operations/x")
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		if a.putStatus != 0 {
			w.WriteHeader(a.putStatus)
			fmt.Fprint(w, a.putFailBody)
			return
		}
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		a.put = body
		a.exists = true
		a.status = "New"
		a.statusGets = 2
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"name":"agent-tag-verdicts","properties":{"uploadStatus":"New"}}`)
	}
}

func (a *arm) seq() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.calls, " ")
}

func (a *arm) push(t *testing.T, extra map[string]any, csvData string) (error, *connectortest.Sleeps) {
	t.Helper()
	env, sl := connectortest.Env(t, "watchlist")
	m := map[string]any{
		"tenant_id": "tenant-1", "client_id": "app-id", "client_secret": "env:ARM_SECRET",
		"subscription_id": "sub-1", "resource_group": "rg-1", "workspace": "ws-1",
		"arm_url": a.srv.URL, "login_url": a.srv.URL,
	}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	tg, err := sentinel.NewWatchlistTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg.Push(t.Context(), &connector.Verdicts{CSV: []byte(csvData), RunID: "run-1", Time: connectortest.Now}), sl
}

func checkPut(t *testing.T, a *arm) {
	t.Helper()
	p, _ := a.put["properties"].(map[string]any)
	if p == nil {
		t.Fatal("no PUT body")
	}
	if p["rawContent"] != csv || p["contentType"] != "text/csv" || p["itemsSearchKey"] != "device" ||
		p["sourceType"] != "Local" || p["numberOfLinesToSkip"] != float64(0) || p["displayName"] == "" || p["provider"] == "" {
		t.Errorf("PUT properties %v", p)
	}
}

// Replace: delete, wait for the delete, create with rawContent, wait for the upload.
func TestReplaceExisting(t *testing.T) {
	a := newARM(t)
	a.exists = true
	err, sl := a.push(t, nil, csv)
	if err != nil {
		t.Fatal(err)
	}
	seq := a.seq()
	// get, get (upload not in progress), DELETE, get (gone), PUT, get x3 (InProgress twice, Complete)
	if want := "GET GET DELETE GET PUT GET GET GET"; seq != want {
		t.Errorf("calls %q, want %q", seq, want)
	}
	checkPut(t, a)
	if got := sl.All(); len(got) != 2 {
		t.Errorf("waits %v, want two polls of the upload", got)
	}
}

func TestCreateNew(t *testing.T) {
	a := newARM(t)
	if err, _ := a.push(t, map[string]any{"alias": "agent-tag-verdicts", "display_name": "Verdicts"}, csv); err != nil {
		t.Fatal(err)
	}
	if want := "GET PUT GET GET GET"; a.seq() != want {
		t.Errorf("calls %q, want %q", a.seq(), want)
	}
	checkPut(t, a)
	if a.put["properties"].(map[string]any)["displayName"] != "Verdicts" {
		t.Error("display_name not used")
	}
}

// A watchlist whose upload is still running cannot be deleted: wait first.
func TestWaitsForRunningUpload(t *testing.T) {
	a := newARM(t)
	a.exists, a.status, a.statusGets = true, "InProgress", 2
	a.finalStatus = "Complete"
	err, sl := a.push(t, nil, csv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.seq(), "GET GET GET DELETE") {
		t.Errorf("calls %q: the delete came before the upload finished", a.seq())
	}
	if len(sl.All()) < 2 {
		t.Errorf("waits %v", sl.All())
	}
}

func TestTooLargeChangesNothing(t *testing.T) {
	a := newARM(t)
	a.exists = true
	err, _ := a.push(t, nil, strings.Repeat("x", sentinel.MaxRawContent+1))
	if err == nil || !strings.Contains(err.Error(), "3.8 MB") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("got %v", err)
	}
	if a.seq() != "" {
		t.Errorf("calls %q, want none", a.seq())
	}
}

func TestRateLimitAndExpiredToken(t *testing.T) {
	a := newARM(t)
	inner := a.srv.Config.Handler
	var mu sync.Mutex
	gets := 0
	a.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path && r.Method == http.MethodGet {
			mu.Lock()
			gets++
			n := gets
			mu.Unlock()
			switch n {
			case 1:
				connectortest.TooMany(w, 11)
				return
			case 2:
				a.tokens.Expire()
			}
		}
		inner.ServeHTTP(w, r)
	})
	err, sl := a.push(t, nil, csv)
	if err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); len(got) < 1 || got[0] != 11*time.Second {
		t.Errorf("waits %v, want the 11s of Retry-After first", got)
	}
	if a.tokens.Issued() != 2 {
		t.Errorf("%d tokens, want 2", a.tokens.Issued())
	}
	checkPut(t, a)
}

// The create fails after the delete: the error says the watchlist is gone.
func TestPartialFailureAfterDelete(t *testing.T) {
	a := newARM(t)
	a.exists = true
	a.putStatus = http.StatusBadRequest
	a.putFailBody = `{"error":{"code":"BadRequest","message":"bad watchlist for ` + appSecret + `"}}`
	err, _ := a.push(t, nil, csv)
	if err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(err.Error(), "deleted") || !strings.Contains(err.Error(), "400") {
		t.Errorf("error %v", err)
	}
	for _, s := range []string{appSecret, "token-1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error holds a secret: %v", err)
		}
	}
}

// An upload that ends in a failed status is an error.
func TestUploadFailed(t *testing.T) {
	a := newARM(t)
	a.finalStatus = "Failed"
	err, _ := a.push(t, nil, csv)
	if err == nil || !strings.Contains(err.Error(), "Failed") {
		t.Fatalf("got %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	a := newARM(t)
	env, _ := connectortest.Env(t, "watchlist")
	for name, m := range map[string]map[string]any{
		"workspace":      {"workspace": ""},
		"resource_group": {"resource_group": "a/b"},
		"alias":          {"alias": "x y"},
		"client_secret":  {"client_secret": "literal"},
	} {
		cfg := map[string]any{
			"tenant_id": "tenant-1", "client_id": "app-id", "client_secret": "env:ARM_SECRET",
			"subscription_id": "sub-1", "resource_group": "rg-1", "workspace": "ws-1", "arm_url": a.srv.URL,
		}
		for k, v := range m {
			cfg[k] = v
		}
		raw, _ := json.Marshal(cfg)
		if _, err := sentinel.NewWatchlistTarget(raw, env); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
