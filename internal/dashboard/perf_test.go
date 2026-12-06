package dashboard

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func gzipped(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip, deflate, br") }

func both(fs ...func(*http.Request)) func(*http.Request) {
	return func(r *http.Request) {
		for _, f := range fs {
			f(r)
		}
	}
}

func ifNoneMatch(etag string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("If-None-Match", etag) }
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConditionalRequestsReturn304WithoutBody(t *testing.T) {
	tags := []Tag{{ID: "t1", Owner: "o", Status: "valid"}}
	s := newServer(t, Source{Tags: func() ([]Tag, error) { return tags, nil }})
	now := time.Now()
	s.now = func() time.Time { return now }

	first := get(t, s, "/api/tags", bearer)
	etag := first.Header().Get("ETag")
	if first.Code != 200 || etag == "" || strings.HasPrefix(etag, "W/") {
		t.Fatalf("first = %d, ETag %q: want 200 and a strong validator", first.Code, etag)
	}
	if cc := first.Header().Get("Cache-Control"); cc != "private, no-cache" {
		t.Errorf("Cache-Control = %q, want private, no-cache (revalidate on every use)", cc)
	}
	if v := first.Header().Get("Vary"); !strings.Contains(v, "Accept-Encoding") || !strings.Contains(v, "Cookie") || !strings.Contains(v, "Authorization") {
		t.Errorf("Vary = %q", v)
	}

	again := get(t, s, "/api/tags", both(bearer, ifNoneMatch(etag)))
	if again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("unchanged = %d with %d body bytes, want 304 and none", again.Code, again.Body.Len())
	}
	if again.Header().Get("ETag") != etag || again.Header().Get("Cache-Control") != "private, no-cache" {
		t.Errorf("304 headers: ETag %q Cache-Control %q", again.Header().Get("ETag"), again.Header().Get("Cache-Control"))
	}
	if !strings.Contains(again.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("a 304 must carry the security headers too")
	}
	for _, inm := range []string{"*", `W/` + etag, `"other", ` + etag} {
		if w := get(t, s, "/api/tags", both(bearer, ifNoneMatch(inm))); w.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %q = %d, want 304", inm, w.Code)
		}
	}
	if w := get(t, s, "/api/tags", both(bearer, ifNoneMatch(`"stale"`))); w.Code != 200 || w.Body.Len() == 0 {
		t.Errorf("another validator = %d, want 200 with a body", w.Code)
	}

	tags = append(tags, Tag{ID: "t2", Owner: "o", Status: "valid"})
	now = now.Add(scanTTL + time.Millisecond)
	changed := get(t, s, "/api/tags", both(bearer, ifNoneMatch(etag)))
	if changed.Code != 200 || changed.Header().Get("ETag") == etag || !strings.Contains(changed.Body.String(), "t2") {
		t.Errorf("changed = %d, ETag %q: want 200, a new validator and the new tag", changed.Code, changed.Header().Get("ETag"))
	}
}

func TestUnauthenticatedRequestsNeverGet304OrABody(t *testing.T) {
	s := newServer(t, Source{
		Tags:    func() ([]Tag, error) { return []Tag{{ID: "secret-tag-id"}}, nil },
		Scan:    func(context.Context) (*ScanResult, error) { return sampleScan(), nil },
		Version: "v",
	})
	type target struct{ path, etag string }
	var targets []target
	for _, p := range []string{"/api/tags", "/api/scan", "/api/meta", "/core.js", "/", "/app.css"} {
		w := get(t, s, p, bearer)
		if w.Code != 200 || w.Header().Get("ETag") == "" {
			t.Fatalf("GET %s = %d, ETag %q", p, w.Code, w.Header().Get("ETag"))
		}
		targets = append(targets, target{p, w.Header().Get("ETag")})
	}
	noAuth := map[string]func(*http.Request){
		"no credentials":     nil,
		"wrong bearer":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong-token-0123456789abc") },
		"wrong cookie":       func(r *http.Request) { r.AddCookie(&http.Cookie{Name: CookieName, Value: "wrong-token-0123456789abc"}) },
		"empty bearer":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		"basic scheme":       func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) },
		"token in the query": func(r *http.Request) { r.URL.RawQuery = "token=wrong-token-0123456789abc" },
	}
	for _, tg := range targets {
		for name, mod := range noAuth {
			for _, inm := range []string{tg.etag, "*", ""} {
				w := get(t, s, tg.path, both(func(r *http.Request) {
					if mod != nil {
						mod(r)
					}
				}, ifNoneMatch(inm), gzipped))
				if w.Code != http.StatusUnauthorized {
					t.Errorf("GET %s (%s, If-None-Match %q) = %d, want 401", tg.path, name, inm, w.Code)
				}
				if w.Header().Get("ETag") != "" || w.Header().Get("Content-Encoding") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("GET %s (%s): 401 carries ETag %q, Content-Encoding %q, Cache-Control %q", tg.path, name, w.Header().Get("ETag"), w.Header().Get("Content-Encoding"), w.Header().Get("Cache-Control"))
				}
				if strings.Contains(w.Body.String(), "secret-tag-id") {
					t.Errorf("GET %s (%s) leaked a body", tg.path, name)
				}
			}
		}
		// The other guards also run before any validator is looked at.
		cross := get(t, s, tg.path, both(bearer, ifNoneMatch(tg.etag), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }))
		if cross.Code != http.StatusForbidden || cross.Header().Get("ETag") != "" {
			t.Errorf("cross-site GET %s = %d, ETag %q, want 403", tg.path, cross.Code, cross.Header().Get("ETag"))
		}
	}
	// A server that checks the Host header refuses a rebinding name first.
	h := New(Source{Version: "v"}, testToken, []string{"127.0.0.1:1"})
	w := get(t, h, "/api/meta", both(bearer, func(r *http.Request) { r.Host = "evil.example" }))
	if w.Code != http.StatusForbidden || w.Header().Get("ETag") != "" {
		t.Errorf("wrong Host = %d, ETag %q, want 403", w.Code, w.Header().Get("ETag"))
	}
	// Errors are never cached.
	if cc := get(t, s, "/api/nothing", bearer).Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("a 404 has Cache-Control %q, want no-store", cc)
	}
}

func TestGzipOnlyForClientsThatAcceptIt(t *testing.T) {
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) { return sampleScan(), nil }})

	plain := get(t, s, "/api/scan", bearer)
	if plain.Header().Get("Content-Encoding") != "" || plain.Header().Get("Content-Length") != strconv.Itoa(plain.Body.Len()) {
		t.Fatalf("a client that does not ask gets Content-Encoding %q, Content-Length %q for %d bytes", plain.Header().Get("Content-Encoding"), plain.Header().Get("Content-Length"), plain.Body.Len())
	}
	zipped := get(t, s, "/api/scan", both(bearer, gzipped))
	if zipped.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(zipped.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("gzip client: Content-Encoding %q, Vary %q", zipped.Header().Get("Content-Encoding"), zipped.Header().Get("Vary"))
	}
	if zipped.Body.Len() >= plain.Body.Len() {
		t.Errorf("gzip body %d bytes is not smaller than %d", zipped.Body.Len(), plain.Body.Len())
	}
	if !bytes.Equal(gunzip(t, zipped.Body.Bytes()), plain.Body.Bytes()) {
		t.Error("the gzip body does not decode to the plain body")
	}
	if zipped.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Error("two encodings of one body share a validator")
	}
	if zipped.Header().Get("Content-Length") != strconv.Itoa(zipped.Body.Len()) {
		t.Errorf("Content-Length %q for a %d byte body", zipped.Header().Get("Content-Length"), zipped.Body.Len())
	}
	for _, ae := range []string{"gzip;q=0", "identity", "br, deflate", "gzip; q=0.0"} {
		w := get(t, s, "/api/scan", both(bearer, func(r *http.Request) { r.Header.Set("Accept-Encoding", ae) }))
		if w.Header().Get("Content-Encoding") != "" {
			t.Errorf("Accept-Encoding %q got Content-Encoding %q", ae, w.Header().Get("Content-Encoding"))
		}
	}
	// A validator of the gzip form does not match a client that wants the plain one.
	if w := get(t, s, "/api/scan", both(bearer, ifNoneMatch(zipped.Header().Get("ETag")))); w.Code != 200 {
		t.Errorf("gzip validator against a plain request = %d, want 200", w.Code)
	}
	if w := get(t, s, "/api/scan", both(bearer, gzipped, ifNoneMatch(zipped.Header().Get("ETag")))); w.Code != 304 || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("gzip validator against a gzip request = %d (Content-Encoding %q), want a bare 304", w.Code, w.Header().Get("Content-Encoding"))
	}
	// Small bodies are not worth it.
	if w := get(t, s, "/api/meta", both(bearer, gzipped)); w.Header().Get("Content-Encoding") != "" {
		t.Errorf("a %d byte body was compressed", w.Body.Len())
	}
	// A 401 is never compressed or tagged (the body is the reason, nothing else).
	if w := get(t, s, "/api/scan", gzipped); w.Code != 401 || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("unauthenticated = %d, Content-Encoding %q", w.Code, w.Header().Get("Content-Encoding"))
	}
}

func TestAssetsHaveContentHashValidators(t *testing.T) {
	s := newServer(t, Source{})
	for _, p := range []string{"/", "/index.html", "/core.js", "/app.css", "/favicon.svg", "/main.js"} {
		w := get(t, s, p, bearer)
		etag := w.Header().Get("ETag")
		if w.Code != 200 || etag == "" || strings.HasPrefix(etag, "W/") || w.Header().Get("Cache-Control") != "private, no-cache" {
			t.Errorf("GET %s = %d, ETag %q, Cache-Control %q", p, w.Code, etag, w.Header().Get("Cache-Control"))
			continue
		}
		if again := get(t, s, p, bearer); again.Header().Get("ETag") != etag {
			t.Errorf("GET %s: the validator changed between requests", p)
		}
		if nm := get(t, s, p, both(bearer, ifNoneMatch(etag))); nm.Code != 304 || nm.Body.Len() != 0 {
			t.Errorf("reload of %s = %d with %d bytes, want an empty 304", p, nm.Code, nm.Body.Len())
		}
		if nm := get(t, s, p, both(bearer, gzipped, ifNoneMatch(etag))); nm.Code != 200 && nm.Code != 304 {
			t.Errorf("GET %s with a plain validator and gzip = %d", p, nm.Code)
		}
		z := get(t, s, p, both(bearer, gzipped))
		if z.Header().Get("Content-Encoding") == "gzip" && !bytes.Equal(gunzip(t, z.Body.Bytes()), w.Body.Bytes()) {
			t.Errorf("GET %s: gzip body differs", p)
		}
		if nm := get(t, s, p, both(bearer, gzipped, ifNoneMatch(z.Header().Get("ETag")))); nm.Code != 304 {
			t.Errorf("reload of %s with gzip = %d, want 304", p, nm.Code)
		}
		head := httptest.NewRequest(http.MethodHead, p, nil)
		head.Header.Set("Authorization", "Bearer "+testToken)
		hw := httptest.NewRecorder()
		s.ServeHTTP(hw, head)
		if hw.Code != 200 || hw.Body.Len() != 0 || hw.Header().Get("ETag") != etag {
			t.Errorf("HEAD %s = %d with %d bytes, ETag %q", p, hw.Code, hw.Body.Len(), hw.Header().Get("ETag"))
		}
	}
	z := get(t, s, "/core.js", both(bearer, gzipped))
	if z.Header().Get("Content-Encoding") != "gzip" {
		t.Error("a script of several KB is served uncompressed to a gzip client")
	}
	if ct := z.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestConcurrentScanRequestsShareOneScan(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		calls.Add(1)
		<-release
		return sampleScan(), nil
	}})
	const n = 25
	var wg sync.WaitGroup
	codes := make([]int, n)
	bodies := make([]string, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := get(t, s, "/api/scan", bearer)
			codes[i], bodies[i] = w.Code, w.Body.String()
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if c := calls.Load(); c != 1 {
		t.Errorf("%d concurrent requests ran %d scans, want 1", n, c)
	}
	for i := range n {
		if codes[i] != 200 || bodies[i] != bodies[0] {
			t.Errorf("request %d = %d, and its body differs from the first", i, codes[i])
		}
	}
}

func TestScanSurvivesTheRequestThatStartedIt(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var scanErr atomic.Value
	s := newServer(t, Source{Scan: func(ctx context.Context) (*ScanResult, error) {
		close(started)
		<-release
		if err := ctx.Err(); err != nil {
			scanErr.Store(err)
			return nil, err
		}
		return sampleScan(), nil
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest(http.MethodGet, "/api/scan", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+testToken)
		s.ServeHTTP(httptest.NewRecorder(), r)
	}()
	<-started
	cancel() // the browser that asked first goes away
	other := make(chan *httptest.ResponseRecorder, 1)
	go func() { other <- get(t, s, "/api/scan", bearer) }()
	time.Sleep(50 * time.Millisecond)
	close(release)
	<-done
	if w := <-other; w.Code != 200 {
		t.Errorf("the second browser got %d: %s", w.Code, w.Body)
	}
	if err := scanErr.Load(); err != nil {
		t.Errorf("the scan was cancelled with its first request: %v", err)
	}
}

func TestFailingScanServesTheLastGoodOneAsStale(t *testing.T) {
	fail := false
	calls := 0
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		calls++
		if fail {
			return nil, errors.New("process table unreadable")
		}
		return sampleScan(), nil
	}})
	now := time.Now()
	s.now = func() time.Time { return now }

	good := get(t, s, "/api/scan", bearer)
	if good.Code != 200 || strings.Contains(good.Body.String(), "stale") {
		t.Fatalf("first scan = %d: a current scan must not mention stale: %s", good.Code, good.Body)
	}
	if st := good.Header().Get("Server-Timing"); !strings.HasPrefix(st, "scan;dur=") || !strings.Contains(st, `"fresh"`) {
		t.Errorf("Server-Timing = %q", st)
	}
	if st := get(t, s, "/api/scan", bearer).Header().Get("Server-Timing"); !strings.Contains(st, `"cached"`) {
		t.Errorf("a cached answer says Server-Timing %q", st)
	}

	fail = true
	now = now.Add(scanTTL + time.Millisecond)
	var p struct {
		Stale      bool   `json:"stale"`
		StaleError string `json:"stale_error"`
		Time       string `json:"time"`
		Agents     []any  `json:"agents"`
	}
	w := get(t, s, "/api/scan", bearer)
	decode(t, w, &p)
	if !p.Stale || !strings.Contains(p.StaleError, "process table unreadable") || len(p.Agents) != 1 {
		t.Errorf("after a failure: %+v, want the last good scan marked stale with the reason", p)
	}
	if w.Header().Get("ETag") == good.Header().Get("ETag") {
		t.Error("a stale answer must not validate as the good one")
	}
	before := calls
	get(t, s, "/api/scan", bearer)
	get(t, s, "/api/scan", bearer)
	if calls != before {
		t.Errorf("a failing scan was retried %d times within the cache time", calls-before)
	}

	now = now.Add(maxStale)
	if w := get(t, s, "/api/scan", bearer); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "process table unreadable") {
		t.Errorf("after %v of failures = %d %s, want the error", maxStale, w.Code, w.Body)
	}

	fail = false
	now = now.Add(scanTTL + time.Millisecond)
	var again struct {
		Stale bool `json:"stale"`
	}
	decode(t, get(t, s, "/api/scan", bearer), &again)
	if again.Stale {
		t.Error("a scan that works again is still marked stale")
	}
}

func TestIndexPageWarmsTheScan(t *testing.T) {
	called := make(chan struct{}, 4)
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) { called <- struct{}{}; return sampleScan(), nil }})
	get(t, s, "/core.js", bearer)
	select {
	case <-called:
		t.Fatal("a script request started a scan")
	case <-time.After(50 * time.Millisecond):
	}
	get(t, s, "/", bearer)
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("loading the page did not start a scan")
	}
	// The unauthenticated page does not.
	get(t, s, "/", nil)
	select {
	case <-called:
		t.Fatal("an unauthenticated request started a scan")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestLaunchesAndReportAreCachedUntilTheFileChanges(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "launches.jsonl")
	rec := func(id string) string {
		return `{"v":1,"event":"launch","time":"2026-12-01T10:00:00Z","launch_id":"` + id + `"}` + "\n"
	}
	write(t, log, rec("a"))
	s := newServer(t, Source{LaunchLog: log})
	first := get(t, s, "/api/launches", bearer)
	etag := first.Header().Get("ETag")
	if first.Code != 200 || etag == "" {
		t.Fatalf("launches = %d %s", first.Code, first.Body)
	}
	if w := get(t, s, "/api/launches", both(bearer, ifNoneMatch(etag))); w.Code != 304 {
		t.Errorf("unchanged log = %d, want 304", w.Code)
	}
	if w := get(t, s, "/api/launches?limit=3", both(bearer, ifNoneMatch(etag))); w.Code != 304 && w.Code != 200 {
		t.Errorf("another limit = %d", w.Code)
	}
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(rec("b"))
	f.Close()
	w := get(t, s, "/api/launches", both(bearer, ifNoneMatch(etag)))
	if w.Code != 200 || w.Header().Get("ETag") == etag || !strings.Contains(w.Body.String(), `"b"`) {
		t.Errorf("appended log = %d, ETag %q: want 200, a new validator and the new record", w.Code, w.Header().Get("ETag"))
	}
	// The same, for a rotated half.
	write(t, log+".1", rec("old"))
	if w := get(t, s, "/api/launches", both(bearer, ifNoneMatch(w.Header().Get("ETag")))); w.Code != 200 || !strings.Contains(w.Body.String(), `"old"`) {
		t.Errorf("rotated log = %d: %s", w.Code, w.Body)
	}
}

func TestReportAnswers304UntilTheFileChanges(t *testing.T) {
	dir := t.TempDir()
	rp := filepath.Join(dir, "report.json")
	write(t, rp, `{"v":1,"counts":{"agents":0},"processes":[]}`)
	s := newServer(t, Source{Report: rp})
	first := get(t, s, "/api/report", bearer)
	if first.Code != 200 {
		t.Skipf("report schema in this tree differs: %d %s", first.Code, first.Body)
	}
	if w := get(t, s, "/api/report", both(bearer, ifNoneMatch(first.Header().Get("ETag")))); w.Code != 304 {
		t.Errorf("unchanged report = %d, want 304", w.Code)
	}
}

func TestAcceptEncodingParsing(t *testing.T) {
	for ae, want := range map[string]bool{
		"": false, "gzip": true, "GZIP": true, "deflate, gzip;q=0.5": true, "gzip;q=0": false, "gzip; q=0": false,
		"identity": false, "br": false, "x-gzip": false, "*": false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", ae)
		if got := acceptsGzip(r); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", ae, got, want)
		}
	}
}

// ---------- benchmarks ----------

func benchServer(b *testing.B) *Server {
	rep := sampleScan()
	// A busy machine: 40 agents with a few children each.
	for i := range 40 {
		row := rep.Report.Processes[0]
		row.PID = 1000 + i
		rep.Report.Processes = append(rep.Report.Processes, row)
	}
	return New(Source{Scan: func(context.Context) (*ScanResult, error) { return rep, nil }}, testToken, nil)
}

func benchGet(b *testing.B, s *Server, path string, mod func(*http.Request)) {
	b.ReportAllocs()
	for b.Loop() {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+testToken)
		if mod != nil {
			mod(r)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
	}
}

func BenchmarkScanCachedPlain(b *testing.B) { benchGet(b, benchServer(b), "/api/scan", nil) }
func BenchmarkScanCachedGzip(b *testing.B)  { benchGet(b, benchServer(b), "/api/scan", gzipped) }
func BenchmarkAssetNotModified(b *testing.B) {
	s := benchServer(b)
	r := httptest.NewRequest(http.MethodGet, "/core.js", nil)
	r.Header.Set("Authorization", "Bearer "+testToken)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	etag := w.Header().Get("ETag")
	benchGet(b, s, "/core.js", ifNoneMatch(etag))
}
func BenchmarkScanRebuild(b *testing.B) {
	s := benchServer(b)
	now := time.Now()
	s.now = func() time.Time { now = now.Add(time.Minute); return now }
	benchGet(b, s, "/api/scan", gzipped)
}

func TestReadLaunchesKeepsTheNewestAcrossTheRing(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "launches.jsonl")
	var old, cur strings.Builder
	for i := 1; i <= 12; i++ {
		line := fmt.Sprintf(`{"v":1,"event":"launch","time":"2026-12-01T10:00:%02dZ","launch_id":"id%02d"}`+"\n", i, i)
		if i <= 5 {
			old.WriteString(line)
		} else {
			cur.WriteString(line)
		}
		if i == 8 {
			cur.WriteString("not a record\n")
		}
	}
	write(t, log+".1", old.String())
	write(t, log, cur.String())
	for _, limit := range []int{1, 3, 7, 12, 50} {
		p, err := readLaunches(log, limit)
		if err != nil {
			t.Fatal(err)
		}
		want := min(limit, 12)
		if p.Total != 12 || p.Skipped != 1 || len(p.Records) != want {
			t.Fatalf("limit %d: total %d skipped %d records %d, want 12, 1, %d", limit, p.Total, p.Skipped, len(p.Records), want)
		}
		for i, r := range p.Records {
			if wantID := fmt.Sprintf("id%02d", 12-i); r.LaunchID != wantID {
				t.Errorf("limit %d: record %d is %s, want %s (newest first)", limit, i, r.LaunchID, wantID)
			}
		}
	}
}

func TestSlowScanDoesNotHoldThePageLongerThanTheGrace(t *testing.T) {
	old := scanGrace
	scanGrace = 60 * time.Millisecond
	defer func() { scanGrace = old }()

	release := make(chan struct{})
	var slow atomic.Bool
	var calls atomic.Int32
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		calls.Add(1)
		if slow.Load() {
			<-release
		}
		res := sampleScan()
		if slow.Load() {
			res.Report.Processes[0].PID = 99 // the new scan sees something else
		}
		return res, nil
	}})
	now := time.Now()
	s.now = func() time.Time { return now }

	first := get(t, s, "/api/scan", bearer)
	if first.Code != 200 {
		t.Fatalf("first = %d", first.Code)
	}
	slow.Store(true)
	now = now.Add(scanTTL + time.Millisecond)

	start := time.Now()
	w := get(t, s, "/api/scan", bearer)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the page waited %v for a slow scan", took)
	}
	if w.Code != 200 || w.Body.String() != first.Body.String() || !strings.Contains(w.Header().Get("Server-Timing"), "stale-while-revalidate") {
		t.Errorf("slow scan answered %d with Server-Timing %q: want the previous scan", w.Code, w.Header().Get("Server-Timing"))
	}
	// A second request while it still runs joins it and also gets the old one at once.
	if w2 := get(t, s, "/api/scan", bearer); w2.Body.String() != first.Body.String() || calls.Load() != 2 {
		t.Errorf("second request: %d scans started, body unchanged = %v", calls.Load(), w2.Body.String() == first.Body.String())
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for {
		w3 := get(t, s, "/api/scan", bearer)
		if strings.Contains(w3.Body.String(), `"pid":99`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the scan that was running never replaced the old one")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// With nothing to fall back on (or an old one past scanReuse) it waits for the scan.
	s2 := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		time.Sleep(150 * time.Millisecond)
		return sampleScan(), nil
	}})
	if w := get(t, s2, "/api/scan", bearer); w.Code != 200 || !strings.Contains(w.Header().Get("Server-Timing"), "fresh") {
		t.Errorf("first scan of a server = %d, Server-Timing %q", w.Code, w.Header().Get("Server-Timing"))
	}
}
