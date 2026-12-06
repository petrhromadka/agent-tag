package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

const testToken = "test-token-0123456789abcdef"

func sampleScan() *ScanResult {
	rep := &reconcile.Report{
		V:      reconcile.SchemaVersion,
		Counts: reconcile.Counts{Agents: 1, Untagged: 1},
		Processes: []reconcile.Row{
			{Device: "d", PID: 10, Start: "2026-12-01T10:00:00Z", Role: reconcile.RoleAgent, Verdict: reconcile.Untagged, Name: "claude"},
			{Device: "d", PID: 12, Start: "2026-12-01T10:00:02Z", Role: reconcile.RoleDescendant, Name: "node", AgentProcess: &reconcile.ProcRef{PID: 10, Start: "2026-12-01T10:00:00Z"}},
			{Device: "d", PID: 13, Start: "2026-12-01T10:00:03Z", Role: reconcile.RoleDescendant, Name: "npx", AgentProcess: &reconcile.ProcRef{PID: 10, Start: "2026-12-01T10:00:00Z"}},
		},
	}
	return &ScanResult{Time: time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC), Device: "d", Report: rep, PPID: map[int]int{12: 10, 13: 12}}
}

func newServer(t *testing.T, src Source) *Server {
	t.Helper()
	return New(src, testToken, nil)
}

func get(t *testing.T, h http.Handler, path string, mod func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func bearer(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken) }

func TestEveryRequestNeedsTheToken(t *testing.T) {
	h := newServer(t, Source{})
	for _, p := range []string{"/", "/core.js", "/app.css", "/favicon.svg", "/api/meta", "/api/scan", "/api/tags", "/api/launches", "/nothing"} {
		if w := get(t, h, p, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a token = %d, want 401", p, w.Code)
		}
		if w := get(t, h, p, func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong-token-0123456789abc") }); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with a wrong token = %d, want 401", p, w.Code)
		}
	}
	if w := get(t, h, "/api/meta", bearer); w.Code != http.StatusOK {
		t.Errorf("GET /api/meta with the token = %d, want 200", w.Code)
	}
}

func TestFirstVisitSetsCookieAndRemovesTokenFromURL(t *testing.T) {
	h := newServer(t, Source{})
	w := get(t, h, "/?token="+testToken, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("got %d %q, want a redirect to /", w.Code, w.Header().Get("Location"))
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == CookieName {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != testToken || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v, want an HttpOnly SameSite=Strict cookie with the token", cookie)
	}
	if w := get(t, h, "/", func(r *http.Request) { r.AddCookie(cookie) }); w.Code != http.StatusOK {
		t.Errorf("GET / with the cookie = %d, want 200", w.Code)
	}
	// A wrong token in the URL, or a token on another path, gets no cookie.
	for _, p := range []string{"/?token=nope-nope-nope-nope-nope", "/api/meta?token=" + testToken} {
		w := get(t, h, p, nil)
		if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Errorf("GET %s = %d with %d cookies, want 401 and none", p, w.Code, len(w.Result().Cookies()))
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := newServer(t, Source{})
	for _, w := range []*httptest.ResponseRecorder{get(t, h, "/", bearer), get(t, h, "/", nil), get(t, h, "/api/meta", bearer), get(t, h, "/core.js", bearer)} {
		// Answers to good requests revalidate (ETag); refusals are never kept.
		wantCache := "no-store"
		if w.Code == http.StatusOK {
			wantCache = "private, no-cache"
		}
		if got := w.Header().Get("Cache-Control"); got != wantCache {
			t.Errorf("%d: Cache-Control = %q, want %q", w.Code, got, wantCache)
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%d: CSP %q lacks %q", w.Code, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "http") || strings.Contains(csp, "*") {
			t.Errorf("CSP %q allows more than this origin", csp)
		}
		for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"} {
			if got := w.Header().Get(k); got != v {
				t.Errorf("%d: %s = %q, want %q", w.Code, k, got, v)
			}
		}
	}
}

func TestOnlyReadMethods(t *testing.T) {
	h := newServer(t, Source{})
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		r := httptest.NewRequest(m, "/api/meta", strings.NewReader("x"))
		bearer(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 405", m, w.Code)
		}
	}
}

func TestHostAndSiteChecks(t *testing.T) {
	h := New(Source{}, testToken, LoopbackHosts("4000"))
	ok := func(r *http.Request) { bearer(r); r.Host = "127.0.0.1:4000" }
	if w := get(t, h, "/api/meta", ok); w.Code != http.StatusOK {
		t.Fatalf("loopback host = %d, want 200", w.Code)
	}
	for _, host := range []string{"evil.example:4000", "127.0.0.1:4001", "127.0.0.1", "attacker.test"} {
		w := get(t, h, "/api/meta", func(r *http.Request) { bearer(r); r.Host = host })
		if w.Code != http.StatusForbidden {
			t.Errorf("Host %q = %d, want 403 (DNS rebinding)", host, w.Code)
		}
	}
	for _, site := range []string{"cross-site", "same-site"} {
		w := get(t, h, "/api/meta", func(r *http.Request) { ok(r); r.Header.Set("Sec-Fetch-Site", site) })
		if w.Code != http.StatusForbidden {
			t.Errorf("Sec-Fetch-Site %q = %d, want 403", site, w.Code)
		}
	}
	for _, site := range []string{"same-origin", "none"} {
		w := get(t, h, "/api/meta", func(r *http.Request) { ok(r); r.Header.Set("Sec-Fetch-Site", site) })
		if w.Code != http.StatusOK {
			t.Errorf("Sec-Fetch-Site %q = %d, want 200", site, w.Code)
		}
	}
}

func TestAssetsAreEmbeddedAndSelfContained(t *testing.T) {
	h := newServer(t, Source{})
	index := get(t, h, "/", bearer).Body.String()
	for _, want := range []string{`<script src="/core.js" defer>`, `href="/app.css"`, "prefers-color-scheme"} {
		if want == "prefers-color-scheme" {
			if css := get(t, h, "/app.css", bearer).Body.String(); !strings.Contains(css, want) {
				t.Errorf("app.css lacks %q", want)
			}
			continue
		}
		if !strings.Contains(index, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	scripts := regexp.MustCompile(`src="(/[a-z]+\.js)"`).FindAllStringSubmatch(index, -1)
	if len(scripts) < 5 {
		t.Fatalf("index.html loads %d scripts", len(scripts))
	}
	paths := []string{"/", "/app.css", "/favicon.svg"}
	for _, m := range scripts {
		if w := get(t, h, m[1], bearer); w.Code != http.StatusOK {
			t.Errorf("GET %s = %d: index.html names a script that is not embedded", m[1], w.Code)
		}
		paths = append(paths, m[1])
	}
	for _, p := range paths {
		body := get(t, h, p, bearer).Body.String()
		for _, bad := range []string{`src="http`, `href="http`, "@import", "url(http", "url(//", "fonts.googleapis", "cdn.", " style=", "<script>", "innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write", "import("} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q: it would load from the network, run inline, or build markup from text", p, bad)
			}
		}
	}
	if got := get(t, h, "/core.js", bearer).Header().Get("Content-Type"); !strings.HasPrefix(got, "text/javascript") {
		t.Errorf("core.js Content-Type = %q", got)
	}
}

func TestScanEndpointGroupsProcessesAndCachesBriefly(t *testing.T) {
	calls := 0
	src := Source{Scan: func(context.Context) (*ScanResult, error) { calls++; return sampleScan(), nil }}
	s := newServer(t, src)
	now := time.Now()
	s.now = func() time.Time { return now }

	var p struct {
		Counts reconcile.Counts `json:"counts"`
		Agents []struct {
			PID      int     `json:"pid"`
			Verdict  string  `json:"verdict"`
			Children []Child `json:"children"`
		} `json:"agents"`
		Problems []string `json:"problems"`
	}
	w := get(t, s, "/api/scan", bearer)
	if w.Code != http.StatusOK {
		t.Fatalf("scan = %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Agents) != 1 || p.Agents[0].PID != 10 || p.Agents[0].Verdict != "untagged" {
		t.Fatalf("agents = %+v", p.Agents)
	}
	kids := p.Agents[0].Children
	if len(kids) != 2 || kids[0].PID != 12 || kids[0].Depth != 0 || kids[1].PID != 13 || kids[1].Depth != 1 {
		t.Errorf("children = %+v, want node (depth 0) then npx (depth 1)", kids)
	}
	if p.Problems == nil {
		t.Error("problems must be an empty array, not null")
	}
	get(t, s, "/api/scan", bearer)
	if calls != 1 {
		t.Errorf("two requests within the cache time scanned %d times, want 1", calls)
	}
	now = now.Add(scanTTL + time.Millisecond)
	get(t, s, "/api/scan", bearer)
	if calls != 2 {
		t.Errorf("a request after the cache time scanned %d times in total, want 2", calls)
	}
}

func TestScanErrorIsJSON(t *testing.T) {
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) { return nil, errors.New("no process table") }})
	w := get(t, s, "/api/scan", bearer)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "no process table") || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Errorf("got %d %q", w.Code, w.Body)
	}
}

func TestTagsRevokedAndEmpty(t *testing.T) {
	s := newServer(t, Source{
		Tags:    func() ([]Tag, error) { return []Tag{{ID: "agt2_x", Owner: "o", Status: "valid"}}, nil },
		Revoked: func() ([]Revoked, error) { return nil, nil },
	})
	if body := get(t, s, "/api/tags", bearer).Body.String(); !strings.Contains(body, `"status":"valid"`) {
		t.Errorf("tags = %s", body)
	}
	if body := strings.TrimSpace(get(t, s, "/api/revoked", bearer).Body.String()); body != "[]" {
		t.Errorf("no revocations = %s, want []", body)
	}
	bare := newServer(t, Source{})
	if body := strings.TrimSpace(get(t, bare, "/api/tags", bearer).Body.String()); body != "[]" {
		t.Errorf("no tags source = %s, want []", body)
	}
}

func TestLaunchesNewestFirstWithLimitAndSkips(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "launches.jsonl")
	write(t, log+".1", `{"v":1,"event":"start","time":"2026-12-01T10:00:00Z","agent":"old"}`+"\n")
	write(t, log, `{"v":1,"event":"start","time":"2026-12-01T10:01:00Z","agent":"a"}`+"\n"+
		"not json\n"+
		`{"v":9,"event":"start","time":"2026-12-01T10:02:00Z"}`+"\n"+
		`{"v":1,"event":"stop","time":"2026-12-01T10:03:00Z","exit_code":0}`+"\n")
	s := newServer(t, Source{LaunchLog: log})
	var p LaunchesPayload
	decode(t, get(t, s, "/api/launches", bearer), &p)
	if p.Total != 3 || p.Skipped != 2 || len(p.Records) != 3 || p.Records[0].Event != "stop" || p.Records[2].Agent != "old" {
		t.Errorf("launches = %+v", p)
	}
	decode(t, get(t, s, "/api/launches?limit=1", bearer), &p)
	if len(p.Records) != 1 || p.Records[0].Event != "stop" {
		t.Errorf("limit 1 = %+v", p.Records)
	}
	for _, q := range []string{"limit=0", "limit=x", "limit=99999"} {
		if w := get(t, s, "/api/launches?"+q, bearer); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", q, w.Code)
		}
	}
	missing := newServer(t, Source{LaunchLog: filepath.Join(dir, "none.jsonl")})
	decode(t, get(t, missing, "/api/launches", bearer), &p)
	if len(p.Records) != 0 {
		t.Errorf("a missing log has records: %+v", p)
	}
}

func TestReportFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reconcile.json")
	var b strings.Builder
	if err := (&reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 1, ClaimInvalid: 1}, Processes: []reconcile.Row{
		{Device: "d", PID: 1, Start: "2026-12-01T10:00:00Z", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: "revoked"},
		{Device: "d", PID: 5, Start: "2026-12-01T10:00:00Z", Role: reconcile.RoleLauncher, Verdict: reconcile.ClaimInvalid},
	}}).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	write(t, path, b.String())
	s := newServer(t, Source{Report: path})
	var p ReportPayload
	decode(t, get(t, s, "/api/report", bearer), &p)
	if len(p.Agents) != 1 || p.Agents[0].Reason != "revoked" || len(p.Launchers) != 1 || p.Counts.ClaimInvalid != 1 {
		t.Errorf("report = %+v", p)
	}
	// The file is read again when it changes.
	write(t, path, strings.Replace(b.String(), `"reason": "revoked"`, `"reason": "expired"`, 1))
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(path, future, future)
	decode(t, get(t, s, "/api/report", bearer), &p)
	if p.Agents[0].Reason != "expired" {
		t.Errorf("a changed report was not read again: %+v", p.Agents[0])
	}

	write(t, path, `{"v":7}`)
	_ = os.Chtimes(path, future.Add(time.Hour), future.Add(time.Hour))
	if w := get(t, s, "/api/report", bearer); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "schema version 7") {
		t.Errorf("a report of another schema = %d %s", w.Code, w.Body)
	}
	if w := get(t, newServer(t, Source{}), "/api/report", bearer); w.Code != http.StatusNotFound {
		t.Errorf("no report given = %d, want 404", w.Code)
	}
	if w := get(t, newServer(t, Source{Report: filepath.Join(dir, "gone.json")}), "/api/report", bearer); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("a missing report file = %d, want 422", w.Code)
	}
}

func TestGatewayLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	lid := strings.Repeat("a", 32)
	write(t, path,
		`{"v":1,"time":"2026-12-01T10:00:00Z","decision":"forwarded","status":200,"verdict":"verified","tag_id":"agt2_t","owner":"O","agent":"bot","launch_id":"`+lid+`","request_bytes":100,"response_bytes":400}`+"\n"+
			`{"v":1,"time":"2026-12-01T10:00:05Z","decision":"rejected","status":403,"verdict":"claim-invalid","reason":"malformed","request_bytes":10}`+"\n"+
			`{"v":1,"time":"2026-12-01T10:00:09Z","decision":"forwarded","status":200,"verdict":"verified","launch_id":"`+lid+`","request_bytes":50,"response_bytes":50}`+"\n"+
			"garbage\n")
	s := newServer(t, Source{GatewayLog: path})
	var p GatewayPayload
	decode(t, get(t, s, "/api/gateway", bearer), &p)
	if p.Requests != 3 || p.Skipped != 1 || p.Decisions["forwarded"] != 2 || p.Decisions["rejected"] != 1 || p.RequestBytes != 160 || p.ResponseBytes != 450 {
		t.Errorf("gateway = %+v", p)
	}
	if len(p.Records) != 3 || p.Records[0].Time.Second() != 9 {
		t.Errorf("records are not newest first: %+v", p.Records)
	}
	var got *GatewayLaunch
	for i := range p.Launches {
		if p.Launches[i].LaunchID == lid {
			got = &p.Launches[i]
		}
	}
	if got == nil || got.Requests != 2 || got.Forwarded != 2 || got.Owner != "O" || got.First != "2026-12-01T10:00:00Z" || got.Last != "2026-12-01T10:00:09Z" {
		t.Errorf("launch = %+v", got)
	}
	if w := get(t, newServer(t, Source{}), "/api/gateway", bearer); w.Code != http.StatusNotFound {
		t.Errorf("no gateway log given = %d, want 404", w.Code)
	}
}

func TestGatewayLogKeepsOnlyTheNewestRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	var b strings.Builder
	for i := range gatewayRecords + 50 {
		b.WriteString(`{"v":1,"time":"` + time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i)*time.Second).Format(time.RFC3339) + `","decision":"forwarded"}` + "\n")
	}
	write(t, path, b.String())
	p, err := loadGateway(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Requests != gatewayRecords+50 || len(p.Records) != gatewayRecords {
		t.Fatalf("requests %d, records %d", p.Requests, len(p.Records))
	}
	if !p.Records[0].Time.After(p.Records[len(p.Records)-1].Time) || p.Records[0].Time.Sub(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) != time.Duration(gatewayRecords+49)*time.Second {
		t.Errorf("the ring did not keep the newest records: first %v last %v", p.Records[0].Time, p.Records[len(p.Records)-1].Time)
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "example.com:80", "nonsense", "10.1.2.3:8080"} {
		ln, err := Listen(addr, false)
		if err == nil {
			ln.Close()
			t.Errorf("Listen(%q) succeeded, want a refusal", addr)
			continue
		}
		if addr != "nonsense" && !errors.Is(err, ErrNotLoopback) {
			t.Errorf("Listen(%q) = %v, want ErrNotLoopback", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := Listen(addr, false)
		if err != nil {
			t.Errorf("Listen(%q) = %v, want success", addr, err)
			continue
		}
		if !IsLoopback(ln.Addr()) {
			t.Errorf("Listen(%q) bound %s", addr, ln.Addr())
		}
		ln.Close()
	}
	if ln, err := Listen("[::1]:0", false); err == nil {
		ln.Close()
	}
}

func TestListenAllowRemote(t *testing.T) {
	ln, err := Listen("0.0.0.0:0", true)
	if err != nil {
		t.Skipf("cannot listen on all interfaces here: %v", err)
	}
	ln.Close()
}

func TestTokens(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if a == b || len(a) < MinTokenLen || CheckToken(a) != nil {
		t.Errorf("tokens %q and %q: want two different, valid ones of at least %d characters", a, b, MinTokenLen)
	}
	for _, bad := range []string{"", "short", strings.Repeat("a", 21), strings.Repeat("a", 30) + " ", strings.Repeat("é", 30), strings.Repeat("a", 30) + ";"} {
		if CheckToken(bad) == nil {
			t.Errorf("CheckToken(%q) accepted it", bad)
		}
	}
	if err := CheckToken(strings.Repeat("aB3-_.~", 4)); err != nil {
		t.Errorf("CheckToken rejected a good token: %v", err)
	}
}

func TestServesOverRealListener(t *testing.T) {
	ln, err := Listen("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	srv := &http.Server{Handler: New(Source{Device: "d"}, testToken, LoopbackHosts(port))}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(URL(ln.Addr().String(), testToken))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("GET %s = %d, want 303", URL(ln.Addr().String(), testToken), res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"device":"d"`) {
		t.Errorf("meta = %d %s", res.StatusCode, body)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
}
