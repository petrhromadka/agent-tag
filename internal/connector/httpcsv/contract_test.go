package httpcsv_test

// Contract tests of the https-csv target against a TLS httptest server that
// behaves like Azure Blob Storage "Put Blob" with a SAS URL
// (https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob):
// PUT with x-ms-blob-type: BlockBlob answers 201 Created; a missing header
// is a 400 MissingRequiredHeader; an expired or wrong signature is a 403
// AuthenticationFailed whose body may echo request details; a throttled
// account answers 503 ServerBusy with Retry-After.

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
	"github.com/petrhromadka/agent-tag/internal/connector/httpcsv"
)

const sas = "sv=2024-11-04&se=2026-12-31T00%3A00%3A00Z&sp=cw&sig=Zm9vYmFyU0FTU0lHTkFUVVJF"

// A CSV with CRLF, quotes, a comma, a non-ASCII byte and no final newline:
// it must arrive byte for byte.
var body = []byte("device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine\r\nh\xc3\xa9.corp,1,2026-12-01T10:00:00Z,untagged,,,,claude,\"a, \"\"b\"\"\",false")

type blob struct {
	mu      sync.Mutex
	srv     *httptest.Server
	got     []byte
	headers http.Header
	n       int
	handle  func(n int, w http.ResponseWriter, r *http.Request) bool
}

func newBlob(t *testing.T) *blob {
	b := &blob{}
	b.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.n++
		n := b.n
		b.mu.Unlock()
		if b.handle != nil && b.handle(n, w, r) {
			return
		}
		if r.Method != http.MethodPut || r.URL.RawQuery != sas {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		if r.Header.Get("x-ms-blob-type") != "BlockBlob" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `<Error><Code>MissingRequiredHeader</Code></Error>`)
			return
		}
		data, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.got, b.headers = data, r.Header.Clone()
		b.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *blob) push(t *testing.T, headers map[string]string) (*connectortest.Sleeps, error) {
	t.Helper()
	env, sl := connectortest.Env(t, "blob")
	env.Transport = b.srv.Client().Transport
	t.Setenv("UPLOAD_URL", b.srv.URL+"/agent-tag/lookup.csv?"+sas)
	cfg := map[string]any{"url": "env:UPLOAD_URL"}
	if headers != nil {
		cfg["headers"] = headers
	}
	raw, _ := json.Marshal(cfg)
	tg, err := httpcsv.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return sl, tg.Push(t.Context(), &connector.Verdicts{CSV: body, RunID: "r"})
}

func TestUploadExactBytesAndHeaders(t *testing.T) {
	b := newBlob(t)
	_, err := b.push(t, map[string]string{"x-ms-blob-type": "BlockBlob", "x-ms-version": "2023-11-03"})
	if err != nil {
		t.Fatal(err)
	}
	if string(b.got) != string(body) {
		t.Errorf("body differs:\n got %q\nwant %q", b.got, body)
	}
	if ct := b.headers.Get("Content-Type"); ct != "text/csv" {
		t.Errorf("Content-Type %q", ct)
	}
	if b.headers.Get("x-ms-blob-type") != "BlockBlob" || b.headers.Get("x-ms-version") != "2023-11-03" {
		t.Errorf("headers %v", b.headers)
	}
}

func TestContentTypeOverride(t *testing.T) {
	b := newBlob(t)
	if _, err := b.push(t, map[string]string{"x-ms-blob-type": "BlockBlob", "Content-Type": "text/csv; charset=utf-8"}); err != nil {
		t.Fatal(err)
	}
	if ct := b.headers.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
}

// The error of a rejected upload names the target and the status, and holds
// nothing of the URL's query.
func TestForbiddenHoldsNoSAS(t *testing.T) {
	b := newBlob(t)
	b.handle = func(n int, w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<Error><Code>AuthenticationFailed</Code><Message>Server failed to authenticate the request. Request URL: %s?%s</Message></Error>`, r.URL.Path, r.URL.RawQuery)
		return true
	}
	_, err := b.push(t, map[string]string{"x-ms-blob-type": "BlockBlob"})
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "blob") || !strings.Contains(msg, "403") || !strings.Contains(msg, "/agent-tag/lookup.csv") {
		t.Errorf("error %q lacks the target, the status or the URL path", msg)
	}
	for _, part := range []string{"sig=", "Zm9vYmFy", "sp=cw", "2026-12-31", "se=", "sv=", "%3A"} {
		if strings.Contains(msg, part) {
			t.Errorf("error holds %q of the SAS query: %s", part, msg)
		}
	}
}

// 503 ServerBusy with Retry-After is waited out.
func TestRetryAfter(t *testing.T) {
	b := newBlob(t)
	b.handle = func(n int, w http.ResponseWriter, r *http.Request) bool {
		if n == 1 {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	sl, err := b.push(t, map[string]string{"x-ms-blob-type": "BlockBlob"})
	if err != nil {
		t.Fatal(err)
	}
	if got := sl.All(); len(got) != 1 || got[0] != 5*time.Second {
		t.Errorf("waits %v, want [5s]", got)
	}
	if string(b.got) != string(body) {
		t.Error("the retried upload lost its body")
	}
}

// An upload that keeps failing returns an error after the attempts.
func TestGivesUp(t *testing.T) {
	b := newBlob(t)
	b.handle = func(n int, w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	_, err := b.push(t, map[string]string{"x-ms-blob-type": "BlockBlob"})
	if err == nil || !strings.Contains(err.Error(), "gave up") || strings.Contains(err.Error(), "sig=") {
		t.Fatalf("got %v", err)
	}
}

func TestConfig(t *testing.T) {
	env, _ := connectortest.Env(t, "blob")
	t.Setenv("UPLOAD_URL2", "https://ok.example.net/x?sig=abcdefgh")
	t.Setenv("UPLOAD_URL", "http://insecure.example.net/x?sig=abcdefgh")
	for name, cfg := range map[string]map[string]any{
		"url":     {"url": "env:UPLOAD_URL"},
		"headers": {"url": "env:UPLOAD_URL2", "headers": map[string]string{"Authorization": "Bearer abc"}},
	} {
		raw, _ := json.Marshal(cfg)
		_, err := httpcsv.NewTarget(raw, env)
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "abcdefgh") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	raw, _ := json.Marshal(map[string]any{"url": "https://literal.example.net/x?sig=1"})
	if _, err := httpcsv.NewTarget(raw, env); err == nil || strings.Contains(err.Error(), "literal.example.net") {
		t.Errorf("a literal URL must be refused without echoing it: %v", err)
	}
}
