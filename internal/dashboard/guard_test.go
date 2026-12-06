package dashboard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
)

// The tests in this file pin the promises of docs/dashboard.md ("What
// protects it"): which requests are answered, which are refused and how, and
// that nothing, not even a refusal, leaves without the security headers.

const secret = "SECRET-MARKER"

// guardSource is a dashboard that has something behind every route, with a
// marker in the data that no refusal may ever repeat.
func guardSource(t *testing.T) Source {
	t.Helper()
	dir := t.TempDir()
	report := filepath.Join(dir, "report.json")
	gw := filepath.Join(dir, "gateway.jsonl")
	log := filepath.Join(dir, "launches.jsonl")
	write(t, report, `{"v":1,"counts":{"agents":0},"processes":[]}`)
	write(t, gw, `{"v":1,"time":"2026-12-01T10:00:00Z","decision":"forwarded","owner":"`+secret+`"}`+"\n")
	write(t, log, `{"v":1,"event":"launch","time":"2026-12-01T10:00:00Z","owner":"`+secret+`"}`+"\n")
	fleetDir := filepath.Join(dir, "fleet")
	if _, err := synth.WriteSnapshot(fleetDir, synth.Snap{Host: "guard-" + secret, DeviceID: "ht1:guard", At: time.Now().Add(-time.Hour),
		Agents: []synth.Spec{{Name: "cursor", Class: fleet.Untagged, PID: 7, Owner: secret}}}); err != nil {
		t.Fatal(err)
	}
	return Source{Fleet: fleetDir,
		Version: "test", Device: "dev-" + secret, Home: filepath.Join(dir, secret),
		Scan:      func(context.Context) (*ScanResult, error) { return sampleScan(), nil },
		Tags:      func() ([]Tag, error) { return []Tag{{ID: "agt2_x", Owner: secret, Status: "valid"}}, nil },
		Revoked:   func() ([]Revoked, error) { return []Revoked{{ID: "agt2_y", Reason: secret}}, nil },
		LaunchLog: log, Report: report, GatewayLog: gw,
	}
}

// serve sends one request to h and checks that the answer, whatever it is,
// carries the security headers.
func serve(t *testing.T, h http.Handler, method, target string, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for _, m := range mods {
		if m != nil {
			m(r)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertHardened(t, method+" "+target, w)
	return w
}

// assertHardened fails unless w has the Content-Security-Policy and the
// other security headers, and nothing that would let another site read it.
func assertHardened(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	hdr := w.Header()
	policy := hdr.Get("Content-Security-Policy")
	if policy == "" {
		t.Errorf("%s -> %d: no Content-Security-Policy", what, w.Code)
		return
	}
	directives := map[string][]string{}
	for _, d := range strings.Split(policy, ";") {
		f := strings.Fields(d)
		if len(f) > 0 {
			directives[f[0]] = f[1:]
		}
	}
	for name, srcs := range directives {
		if len(srcs) == 0 {
			t.Errorf("%s: CSP directive %s has no source", what, name)
		}
		for _, s := range srcs {
			// Only this origin or nothing: no unsafe-inline, unsafe-eval,
			// wildcard, scheme (https:, data:, blob:) or host source.
			if s != "'self'" && s != "'none'" {
				t.Errorf("%s: CSP directive %s allows %q", what, name, s)
			}
		}
	}
	for name, want := range map[string]string{
		"default-src": "'none'", "script-src": "'self'", "style-src": "'self'", "img-src": "'self'", "connect-src": "'self'",
		"font-src": "'none'", "object-src": "'none'", "frame-src": "'none'", "frame-ancestors": "'none'",
		"base-uri": "'none'", "form-action": "'none'", "worker-src": "'none'",
	} {
		if got := strings.Join(directives[name], " "); got != want {
			t.Errorf("%s: CSP %s = %q, want %q", what, name, got, want)
		}
	}
	for k, v := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
	} {
		if got := hdr.Get(k); got != v {
			t.Errorf("%s -> %d: %s = %q, want %q", what, w.Code, k, got, v)
		}
	}
	if hdr.Get("Permissions-Policy") == "" {
		t.Errorf("%s -> %d: no Permissions-Policy", what, w.Code)
	}
	cache := hdr.Get("Cache-Control")
	if w.Code == http.StatusOK || w.Code == http.StatusNotModified {
		if !strings.Contains(cache, "no-cache") || strings.Contains(cache, "public") {
			t.Errorf("%s -> %d: Cache-Control %q lets a shared cache keep an answer without asking", what, w.Code, cache)
		}
	} else if cache != "no-store" {
		t.Errorf("%s -> %d: Cache-Control %q, want no-store for a refusal or redirect", what, w.Code, cache)
	}
	for k := range hdr {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Errorf("%s -> %d: %s makes the answer readable by another site", what, w.Code, k)
		}
	}
	if w.Code >= 400 {
		if got := hdr.Get("Content-Type"); got == "" {
			t.Errorf("%s -> %d: a refusal without a Content-Type", what, w.Code)
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("%s -> %d: the refusal leaks data: %s", what, w.Code, w.Body)
		}
	}
	if len(w.Result().Cookies()) > 0 && w.Code != http.StatusSeeOther {
		t.Errorf("%s -> %d: sets a cookie", what, w.Code)
	}
}

func setBearer(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func setCookie(tok string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: CookieName, Value: tok}) }
}

func withQuery(target, tok string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "token=" + tok
}

func TestGuardMatrix(t *testing.T) {
	h := New(guardSource(t), testToken, LoopbackHosts("4000"))
	host := func(r *http.Request) { r.Host = "127.0.0.1:4000" }

	routes := []struct {
		path string
		want int // with the token
	}{
		{"/", 200}, {"/index.html", 200}, {"/core.js", 200}, {"/app.css", 200}, {"/favicon.svg", 200}, {"/main.js", 200},
		{"/api/meta", 200}, {"/api/scan", 200}, {"/api/tags", 200}, {"/api/revoked", 200},
		{"/api/launches", 200}, {"/api/launches?limit=5", 200}, {"/api/report", 200}, {"/api/gateway", 200},
		{"/fleet.js", 200}, {"/hosts.js", 200}, {"/fleet.css", 200}, {"/approvals.js", 200}, {"/approvals.css", 200}, {"/api/approvals", 200},
		{"/api/fleet", 200}, {"/api/fleet?days=7", 200}, {"/api/fleet?days=0", 400}, {"/api/fleet/hosts", 200},
		{"/api/fleet/changes", 200}, {"/api/fleet/changes?from=2020-01-01&to=latest", 200}, {"/api/fleet/changes?from=latest", 400},
		{"/api/fleet/host?key=id%3Aht1%3Aguard", 200}, {"/api/fleet/host?key=id%3Anobody", 404}, {"/api/fleet/host", 400},
		{"/api/fleet/", 404}, {"/api/fleet/hosts/", 404}, {"/api/fleet/other", 404},
		{"/nothing", 404}, {"/api/nothing", 404}, {"/api/", 404}, {"/core.js/", 404}, {"/CORE.JS", 404},
	}
	wrong := []struct {
		name string
		mod  func(*http.Request)
	}{
		{"no credential", nil},
		{"wrong bearer", setBearer("wrong-token-0123456789abc")},
		{"bearer one character short", setBearer(testToken[:len(testToken)-1])},
		{"bearer one character long", setBearer(testToken + "x")},
		{"bearer that is only a prefix", setBearer(testToken[:5])},
		{"empty bearer", setBearer("")},
		{"huge bearer", setBearer(strings.Repeat("a", 8000))},
		{"bearer in another case", setBearer(strings.ToUpper(testToken))},
		{"token without the scheme", func(r *http.Request) { r.Header.Set("Authorization", testToken) }},
		{"basic scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) }},
		{"wrong cookie", setCookie("wrong-token-0123456789abc")},
		{"cookie one character short", setCookie(testToken[:len(testToken)-1])},
		{"empty cookie", setCookie("")},
		{"cookie under another name", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session", Value: testToken}) }},
		{"token in a custom header", func(r *http.Request) { r.Header.Set("X-Token", testToken) }},
	}
	// Anything but GET and HEAD, with or without the token: 405.
	methods := []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get"}

	var unauthorized string
	for _, rt := range routes {
		for _, c := range wrong {
			for _, m := range []string{"GET", "HEAD"} {
				w := serve(t, h, m, rt.path, host, c.mod)
				if w.Code != 401 {
					t.Errorf("%s %s with %s = %d, want 401: a missing token must not tell which routes exist", m, rt.path, c.name, w.Code)
				}
				if w.Header().Get("WWW-Authenticate") == "" {
					t.Errorf("%s %s with %s: a 401 without WWW-Authenticate", m, rt.path, c.name)
				}
				if m == "GET" {
					if unauthorized == "" {
						unauthorized = w.Body.String()
					} else if w.Body.String() != unauthorized {
						t.Errorf("GET %s with %s: the 401 body differs from another route's: %q", rt.path, c.name, w.Body)
					}
				}
			}
			if w := serve(t, h, "GET", withQuery(rt.path, "wrong-token-0123456789abc"), host, c.mod); w.Code != 401 {
				t.Errorf("GET %s with a wrong token in the query and %s = %d, want 401", rt.path, c.name, w.Code)
			}
		}

		for name, mod := range map[string]func(*http.Request){"bearer": setBearer(testToken), "cookie": setCookie(testToken)} {
			for _, m := range []string{"GET", "HEAD"} {
				w := serve(t, h, m, rt.path, host, mod)
				if w.Code != rt.want {
					t.Errorf("%s %s with the %s = %d, want %d", m, rt.path, name, w.Code, rt.want)
				}
				if m == "HEAD" && w.Body.Len() != 0 && w.Code == 200 {
					t.Errorf("HEAD %s answered with a body", rt.path)
				}
			}
		}

		// The token in the URL only means something on "/".
		wantQuery := 401
		if rt.path == "/" {
			wantQuery = http.StatusSeeOther
		}
		for _, m := range []string{"GET", "HEAD"} {
			w := serve(t, h, m, withQuery(rt.path, testToken), host)
			if w.Code != wantQuery {
				t.Errorf("%s %s with the token in the query = %d, want %d", m, rt.path, w.Code, wantQuery)
			}
			if wantQuery == 401 && len(w.Result().Cookies()) != 0 {
				t.Errorf("%s %s: a token on another path than / earned a cookie", m, rt.path)
			}
			// The redirect never carries the token.
			if loc := w.Header().Get("Location"); strings.Contains(loc, testToken) {
				t.Errorf("%s %s redirects to %q, which carries the token", m, rt.path, loc)
			}
		}
		// Even with a valid cookie, a token in the query of another path is refused.
		if rt.path != "/" {
			if w := serve(t, h, "GET", withQuery(rt.path, testToken), host, setCookie(testToken)); w.Code != 401 {
				t.Errorf("GET %s with the cookie and the token in the query = %d, want 401", rt.path, w.Code)
			}
		}

		for _, m := range methods {
			for name, mod := range map[string]func(*http.Request){"no credential": nil, "bearer": setBearer(testToken)} {
				w := serve(t, h, m, rt.path, host, mod)
				if w.Code != http.StatusMethodNotAllowed {
					t.Errorf("%s %s with %s = %d, want 405", m, rt.path, name, w.Code)
				}
				if allow := w.Header().Get("Allow"); allow != "GET, HEAD" {
					t.Errorf("%s %s: Allow = %q", m, rt.path, allow)
				}
			}
		}
	}

	// A token in the query on "/" combined with other query parameters, and
	// with the same parameter twice: the first one counts.
	for target, want := range map[string]int{
		"/?x=1&token=" + testToken:                http.StatusSeeOther,
		"/?token=" + testToken + "&token=nope":    http.StatusSeeOther,
		"/?token=nope&token=" + testToken:         401,
		"/?token=" + testToken[:len(testToken)-1]: 401,
		"/?token=" + testToken + "x":              401,
		"/?token=":                                401, // empty: no credential
		"/?Token=" + testToken:                    401,
		"/?%74oken=" + testToken:                  http.StatusSeeOther, // the same name, percent-encoded
	} {
		if w := serve(t, h, "GET", target, host); w.Code != want {
			t.Errorf("GET %s = %d, want %d", target, w.Code, want)
		}
	}
}

func TestFirstVisitCookieAttributes(t *testing.T) {
	h := New(guardSource(t), testToken, LoopbackHosts("4000"))
	w := serve(t, h, "GET", "/?token="+testToken, func(r *http.Request) { r.Host = "localhost:4000" })
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("first visit = %d to %q, want 303 to /", w.Code, w.Header().Get("Location"))
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != CookieName || c.Value != testToken || c.Path != "/" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" {
		t.Errorf("cookie = %+v, want %s=<token>; Path=/; HttpOnly; SameSite=Strict; no Domain", c, CookieName)
	}
	raw := w.Header().Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(raw, attr) {
			t.Errorf("Set-Cookie %q lacks %s", raw, attr)
		}
	}
	// The cookie it set is the credential for the whole dashboard.
	if w := serve(t, h, "GET", "/api/meta", setCookie(c.Value), func(r *http.Request) { r.Host = "localhost:4000" }); w.Code != 200 {
		t.Errorf("GET /api/meta with the cookie = %d", w.Code)
	}
}

func TestHostHeaderIsPinnedToTheListeningAddress(t *testing.T) {
	h := New(guardSource(t), testToken, LoopbackHosts("4000"))
	allowed := []string{"127.0.0.1:4000", "localhost:4000", "[::1]:4000", "LOCALHOST:4000", "Localhost:4000"}
	refused := []string{
		"", "attacker.example", "attacker.example:4000", "127.0.0.1", "localhost", "[::1]", "127.0.0.1:4001", "127.0.0.1:40000",
		"127.0.0.1.:4000", "localhost.:4000", "127.0.0.1:4000.attacker.example", "127.0.0.1.attacker.example:4000",
		"localhost.attacker.example:4000", "attacker.example:4000@127.0.0.1:4000", "127.0.0.1:4000, attacker.example",
		"0.0.0.0:4000", "127.0.0.2:4000", "[::]:4000", "[::ffff:127.0.0.1]:4000", " 127.0.0.1:4000", "127.0.0.1:4000 ",
		"127.0.0.1:04000", "2130706433:4000", "0x7f.0.0.1:4000",
	}
	for _, host := range allowed {
		if w := serve(t, h, "GET", "/api/meta", setBearer(testToken), func(r *http.Request) { r.Host = host }); w.Code != 200 {
			t.Errorf("Host %q = %d, want 200", host, w.Code)
		}
	}
	for _, host := range refused {
		set := func(r *http.Request) { r.Host = host }
		for _, c := range []struct {
			name   string
			target string
			mod    func(*http.Request)
		}{
			{"the bearer", "/api/meta", setBearer(testToken)},
			{"the cookie", "/", setCookie(testToken)},
			{"no credential", "/api/meta", nil},
			{"the token in the URL", "/?token=" + testToken, nil},
		} {
			w := serve(t, h, "GET", c.target, set, c.mod)
			if w.Code != http.StatusForbidden {
				t.Errorf("Host %q with %s = %d, want 403 (DNS rebinding)", host, c.name, w.Code)
			}
		}
	}
	// A dashboard told to listen beyond loopback does not know its names and
	// accepts any Host, but still wants the token.
	open := New(guardSource(t), testToken, nil)
	for _, host := range []string{"build-1.example:8080", "10.0.0.5:8080"} {
		if w := serve(t, open, "GET", "/api/meta", setBearer(testToken), func(r *http.Request) { r.Host = host }); w.Code != 200 {
			t.Errorf("remote dashboard, Host %q = %d, want 200", host, w.Code)
		}
		if w := serve(t, open, "GET", "/api/meta", func(r *http.Request) { r.Host = host }); w.Code != 401 {
			t.Errorf("remote dashboard, Host %q without a token = %d, want 401", host, w.Code)
		}
	}
}

func TestFetchMetadataAndOrigin(t *testing.T) {
	h := New(guardSource(t), testToken, LoopbackHosts("4000"))
	host := func(r *http.Request) { r.Host = "127.0.0.1:4000" }
	site := func(v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", v) } }
	for v, want := range map[string]int{
		"same-origin": 200, "none": 200,
		"cross-site": 403, "same-site": 403, "CROSS-SITE": 403, "bogus": 403, "same-origin, cross-site": 403,
	} {
		for name, mod := range map[string]func(*http.Request){"bearer": setBearer(testToken), "cookie": setCookie(testToken)} {
			if w := serve(t, h, "GET", "/api/meta", host, mod, site(v)); w.Code != want {
				t.Errorf("Sec-Fetch-Site %q with the %s = %d, want %d", v, name, w.Code, want)
			}
		}
	}
	// A cross-site navigation with the token in the URL must not set the cookie.
	w := serve(t, h, "GET", "/?token="+testToken, host, site("cross-site"))
	if w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Errorf("cross-site first visit = %d with %d cookies, want 403 and none", w.Code, len(w.Result().Cookies()))
	}

	// Another site's Origin: whatever the answer, no CORS header may let that
	// site read it (assertHardened), and a preflight is refused.
	for _, origin := range []string{"https://evil.example", "http://127.0.0.1:4001", "http://localhost.evil.example:4000", "null"} {
		o := func(r *http.Request) { r.Header.Set("Origin", origin) }
		serve(t, h, "GET", "/api/scan", host, setCookie(testToken), o)
		serve(t, h, "GET", "/api/scan", host, o)
		w := serve(t, h, "OPTIONS", "/api/scan", host, o, func(r *http.Request) {
			r.Header.Set("Access-Control-Request-Method", "GET")
			r.Header.Set("Access-Control-Request-Headers", "authorization")
		})
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("preflight from %s = %d, want 405", origin, w.Code)
		}
		if w := serve(t, h, "GET", "/api/scan", host, o); w.Code != 401 {
			t.Errorf("GET /api/scan from %s without a token = %d, want 401", origin, w.Code)
		}
	}
}

func TestOddPathsNeverReachAFile(t *testing.T) {
	h := New(guardSource(t), testToken, nil)
	for target, want := range map[string]int{
		"/index.html": 200, "/%63ore.js": 200, "/core.js?": 200, "/core.js?token=": 200, "/core.js?v=1": 200,
		"/../": 404, "/../core.js": 404, "/%2e%2e/": 404, "/%2e%2e/%2e%2e/etc/passwd": 404, "/..%2fcore.js": 404, "/core.js/../app.css": 404,
		"//api/meta": 404, "///": 404, "//": 404, "/api//meta": 404, "/api/meta/": 404, "/api/meta%2f": 404, "/api/meta%00": 404, "/api/meta;x=1": 404,
		"/api/META": 404, "/API/meta": 404, "/api/meta.json": 404,
		"/web/core.js": 404, "/web/": 404, "/server.go": 404, "/guard.go": 404, "/go.mod": 404, "/.git/config": 404, "/core.js%00.css": 404,
		"/core.JS": 404, "/Core.js": 404, "/%2fcore.js": 404, "/\\core.js": 404, "/core.js::$DATA": 404,
		"/core.js?token=" + testToken: 401, "/app.css?token=" + testToken: 401, "/api/meta?token=" + testToken: 401, "//?token=" + testToken: 401,
	} {
		w := serve(t, h, "GET", target, setBearer(testToken))
		if w.Code != want {
			t.Errorf("GET %s with the token = %d, want %d", target, w.Code, want)
		}
		if want == 404 && strings.Contains(w.Body.String(), "package ") {
			t.Errorf("GET %s answered with source code", target)
		}
		if w := serve(t, h, "GET", target); w.Code != 401 {
			t.Errorf("GET %s without a token = %d, want 401", target, w.Code)
		}
	}
}

func TestConditionalAnswersAndRefusalsKeepTheHeaders(t *testing.T) {
	h := New(guardSource(t), testToken, nil)
	first := serve(t, h, "GET", "/app.css", setBearer(testToken))
	etag := first.Header().Get("ETag")
	if first.Code != 200 || etag == "" {
		t.Fatalf("GET /app.css = %d, ETag %q", first.Code, etag)
	}
	w := serve(t, h, "GET", "/app.css", setBearer(testToken), func(r *http.Request) { r.Header.Set("If-None-Match", etag) })
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("conditional GET = %d with %d bytes, want an empty 304", w.Code, w.Body.Len())
	}
	// The validator of a page is no credential.
	w = serve(t, h, "GET", "/app.css", func(r *http.Request) { r.Header.Set("If-None-Match", etag) })
	if w.Code != 401 || w.Header().Get("ETag") != "" {
		t.Errorf("conditional GET without the token = %d, ETag %q, want 401 without a validator", w.Code, w.Header().Get("ETag"))
	}
	// Failures of the data behind a route also carry the headers.
	bad := Source{
		Scan:    func(context.Context) (*ScanResult, error) { return nil, errors.New("boom") },
		Tags:    func() ([]Tag, error) { return nil, errors.New("boom") },
		Revoked: func() ([]Revoked, error) { return nil, errors.New("boom") },
		Report:  filepath.Join(t.TempDir(), "gone.json"), GatewayLog: filepath.Join(t.TempDir(), "gone.jsonl"),
	}
	s := New(bad, testToken, nil)
	for _, p := range []string{"/api/scan", "/api/tags", "/api/revoked", "/api/report", "/api/gateway", "/api/launches?limit=0", "/api/launches?limit=abc"} {
		w := serve(t, s, "GET", p, setBearer(testToken))
		if w.Code < 400 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("GET %s = %d %q, want a JSON error", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
}

func TestListenGuard(t *testing.T) {
	ipv6 := func() bool {
		ln, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			return false
		}
		ln.Close()
		return true
	}()
	type want int
	const (
		ok      want = iota
		refused      // ErrNotLoopback, before any socket
		invalid      // not an address at all
	)
	for _, c := range []struct {
		addr string
		want want
		v6   bool // needs IPv6 loopback
	}{
		{"127.0.0.1:0", ok, false},
		{"127.0.0.2:0", ok, false}, // all of 127/8 is loopback; not available everywhere
		{"[::1]:0", ok, true},
		{"localhost:0", ok, false},
		{"[::ffff:127.0.0.1]:0", ok, false},
		{"0.0.0.0:0", refused, false},
		{"[::]:0", refused, false},
		{":0", refused, false},
		{":8080", refused, false},
		{"192.0.2.1:0", refused, false},
		{"10.1.2.3:8080", refused, false},
		{"[2001:db8::1]:0", refused, false},
		{"[::ffff:192.0.2.1]:0", refused, false},
		{"localhost.example.com:0", refused, false},
		{"LOCALHOST:0", refused, false}, // only the lower-case name is taken for the loopback
		{"localhost.:0", refused, false},
		{"127.1:0", refused, false},
		{"2130706433:0", refused, false},
		{"0x7f.0.0.1:0", refused, false},
		{"[fe80::1%lo]:0", refused, false},
		{"example.com:80", refused, false},
		{"127.0.0.1.example.com:0", refused, false},
		{"::", invalid, false},
		{"::1", invalid, false},
		{"0.0.0.0", invalid, false},
		{"127.0.0.1", invalid, false},
		{"localhost", invalid, false},
		{"[::]", invalid, false},
		{"", invalid, false},
		{" ", invalid, false},
		{"nonsense", invalid, false},
		{"127.0.0.1:99999", invalid, false},
		{"127.0.0.1:-1", invalid, false},
		{"127.0.0.1:notaport", invalid, false},
	} {
		if c.v6 && !ipv6 {
			continue
		}
		ln, err := Listen(c.addr, false)
		switch c.want {
		case ok:
			if err != nil {
				if c.addr == "127.0.0.2:0" {
					continue // some systems have only 127.0.0.1
				}
				t.Errorf("Listen(%q) = %v, want success", c.addr, err)
				continue
			}
			if !IsLoopback(ln.Addr()) {
				t.Errorf("Listen(%q) bound %s, which is not loopback", c.addr, ln.Addr())
			}
			ln.Close()
		case refused, invalid:
			if err == nil {
				t.Errorf("Listen(%q) bound %s, want a refusal", c.addr, ln.Addr())
				ln.Close()
				continue
			}
			if got := errors.Is(err, ErrNotLoopback); got != (c.want == refused) {
				t.Errorf("Listen(%q) = %v; ErrNotLoopback is %v, want %v", c.addr, err, got, c.want == refused)
			}
		}
	}
}

func TestListenRefusalOpensNoSocket(t *testing.T) {
	// Pick a free port, then ask for non-loopback addresses on it: it must
	// still be free afterwards, so that nothing listened even for a moment.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	for _, host := range []string{"0.0.0.0", "[::]", "", "192.0.2.1", "example.com"} {
		if ln, err := Listen(host+":"+port, false); err == nil {
			ln.Close()
			t.Fatalf("Listen(%q) succeeded", host+":"+port)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Skipf("the port was taken meanwhile: %v", err)
	}
	ln.Close()
}

func TestTokenComparisonIgnoresLength(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{testToken, testToken, true},
		{testToken, testToken + "x", false},
		{testToken, testToken[:len(testToken)-1], false},
		{testToken, "", false},
		{"", testToken, false},
		{"", "", true},
		{testToken, strings.ToUpper(testToken), false},
		{testToken, strings.Repeat("a", 1<<16), false},
	} {
		if got := tokenEqual(c.a, c.b); got != c.want {
			t.Errorf("tokenEqual(%.12q, %.12q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
