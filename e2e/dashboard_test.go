package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is an output a test reads while the process still writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// reply is what the dashboard test keeps of a response whose body it has already read and closed.
type reply struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

func (r reply) Cookies() []*http.Cookie { return r.cookies }

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDashboard follows a developer who starts 'agent-tag dashboard' on a
// machine where a tagged agent and an untagged one run: the first visit with
// the token in the URL gets a cookie, nothing is served without it, the pages'
// data shows both agents, the tags, a revocation and the launch log, and the
// reconcile report and gateway log named on the command line, and Ctrl+C
// stops it and frees the port.
func TestDashboard(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run")
	revoked, _ := e.issue("--kind", "custom", "--purpose", "to be revoked", "--ttl", "1h")
	e.mustDo("revoke", revoked, "--reason", "key leaked <b>in a test</b>")

	fake := buildStub(t, "fake", "agent-tag")
	s := newStubs(t)
	mine := s.start("mine", e.cmd("run", "--tag", id, "--", claude))
	untagged := s.start("untagged", detached(fake, claude))

	// The fixtures of the reconcile tests: a report of 19 agents and a gateway log.
	data := t.TempDir()
	report, gwlog := filepath.Join(data, "report.json"), filepath.Join(data, "gateway.jsonl")
	copyFile(t, filepath.Join("..", "internal", "reconcile", "testdata", "events.golden.json"), report)
	copyFile(t, filepath.Join("..", "internal", "reconcile", "testdata", "gateway.jsonl"), gwlog)

	c := e.cmd("dashboard", "--listen", "127.0.0.1:0", "--report", report, "--gateway-log", gwlog)
	out, errb := &lockedBuffer{}, &lockedBuffer{}
	c.Stdout, c.Stderr = out, errb
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() { exitErr = c.Wait(); close(exited) }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = c.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("dashboard stdout:\n%s\nstderr:\n%s", out.String(), errb.String())
		}
	})

	var link string
	waitFor(t, "the dashboard to print its URL", func() bool {
		// The banner is written line by line: it is whole when its last line, the read-only note, is in.
		if m := regexp.MustCompile(`Open\s+(http://\S+)`).FindStringSubmatch(out.String()); m != nil && strings.Contains(out.String(), "Read-only") {
			link = m[1]
			return true
		}
		select {
		case <-exited:
			t.Fatalf("the dashboard exited before printing a URL: %v\nstdout: %s\nstderr: %s", exitErr, out.String(), errb.String())
		default:
		}
		return false
	})
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	token := u.Query().Get("token")
	if !regexp.MustCompile(`^127\.0\.0\.1:\d+$`).MatchString(u.Host) || len(token) < 22 {
		t.Fatalf("URL %q: want http://127.0.0.1:<port>/?token=<token>", link)
	}
	base := "http://" + u.Host
	for _, want := range []string{"Report       " + report, "Gateway log  " + gwlog, "Read-only"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("startup output lacks %q:\n%s", want, out.String())
		}
	}

	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cookie *http.Cookie
	do := func(method, path string, mod func(*http.Request)) (reply, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if mod != nil {
			mod(req)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s %s -> %d: Content-Security-Policy %q", method, path, res.StatusCode, csp)
		}
		return reply{StatusCode: res.StatusCode, Header: res.Header, cookies: res.Cookies()}, body
	}
	withCookie := func(r *http.Request) { r.AddCookie(cookie) }
	getJSON := func(path string, v any) {
		t.Helper()
		res, body := do("GET", path, withCookie)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, res.StatusCode, body)
		}
		if err := json.Unmarshal(body, v); err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
	}

	// Without the token, nothing; with it in the URL, a cookie and a
	// redirect to a URL without it.
	for _, p := range []string{"/", "/api/scan", "/api/meta", "/core.js"} {
		if res, _ := do("GET", p, nil); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without the token = %d, want 401", p, res.StatusCode)
		}
	}
	if res, _ := do("GET", "/api/meta?token="+url.QueryEscape(token), nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token in the query of an API path = %d, want 401", res.StatusCode)
	}
	if res, _ := do("GET", "/", func(r *http.Request) { r.Host = "attacker.example" }); res.StatusCode != http.StatusForbidden {
		t.Errorf("a foreign Host header = %d, want 403", res.StatusCode)
	}
	if res, _ := do("POST", "/api/scan", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", res.StatusCode)
	}
	res, _ := do("GET", "/?token="+url.QueryEscape(token), nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("the URL the dashboard printed = %d to %q, want 303 to /", res.StatusCode, res.Header.Get("Location"))
	}
	for _, ck := range res.Cookies() {
		cookie = ck
	}
	if cookie == nil || cookie.Value != token || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("cookie = %+v, want an HttpOnly, SameSite=Strict, Path=/ cookie with the token", cookie)
	}
	res, page := do("GET", "/", withCookie)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(page), "<title>agent-tag dashboard</title>") {
		t.Fatalf("GET / with the cookie = %d: %.200s", res.StatusCode, page)
	}
	if res, _ := do("GET", "/api/meta", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }); res.StatusCode != http.StatusOK {
		t.Errorf("GET /api/meta with the bearer token = %d", res.StatusCode)
	}

	var meta struct {
		Version, Device, Home string
		Report                string `json:"report"`
		GatewayLog            string `json:"gateway_log"`
		LaunchLog             string `json:"launch_log"`
	}
	getJSON("/api/meta", &meta)
	if meta.Report != report || meta.GatewayLog != gwlog || meta.Home != e.home || meta.Device == "" {
		t.Errorf("meta = %+v", meta)
	}

	// The scan: the agent run under the tag is mine, the one nothing
	// launched is untagged.
	var scan struct {
		Counts struct {
			Agents   int `json:"agents"`
			Mine     int `json:"mine"`
			Untagged int `json:"untagged"`
		} `json:"counts"`
		Agents []struct {
			PID     int    `json:"pid"`
			Verdict string `json:"verdict"`
			Mine    bool   `json:"mine"`
			TagID   string `json:"tag_id"`
			Launch  string `json:"launch"`
			Name    string `json:"name"`
		} `json:"agents"`
		Stale bool `json:"stale"`
	}
	getJSON("/api/scan", &scan)
	if scan.Stale {
		t.Errorf("the scan is stale")
	}
	seen := map[int]bool{}
	for _, a := range scan.Agents {
		seen[a.PID] = true
		switch a.PID {
		case mine:
			if a.Verdict != "verified" || !a.Mine || a.TagID != id || a.Launch != "run" {
				t.Errorf("the tagged agent: %+v, want a verified, mine claim of %s by run", a, id)
			}
		case untagged:
			if a.Verdict != "untagged" || a.Mine || a.TagID != "" {
				t.Errorf("the untagged agent: %+v, want untagged", a)
			}
		}
	}
	if !seen[mine] || !seen[untagged] {
		t.Errorf("the scan lists %+v, want agents %d (mine) and %d (untagged)", scan.Agents, mine, untagged)
	}
	if scan.Counts.Mine < 1 || scan.Counts.Untagged < 1 {
		t.Errorf("counts = %+v", scan.Counts)
	}

	// Tags, revocations, the launch log.
	var tags []struct {
		ID      string   `json:"id"`
		Status  string   `json:"status"`
		Source  string   `json:"source"`
		Kind    string   `json:"kind"`
		Users   []string `json:"users"`
		Exe     []string `json:"exe"`
		Launch  []string `json:"launch"`
		Hosts   []string `json:"hosts"`
		Purpose string   `json:"purpose"`
	}
	getJSON("/api/tags", &tags)
	byID := map[string]int{}
	for i, tg := range tags {
		byID[tg.ID] = i
	}
	i, ok := byID[id]
	if !ok {
		t.Fatalf("/api/tags lacks %s: %+v", id, tags)
	}
	if tg := tags[i]; tg.Status != "valid" || tg.Kind != "claude-code" || len(tg.Users) != 1 || len(tg.Exe) != 1 || len(tg.Launch) != 1 || tg.Launch[0] != "run" || len(tg.Hosts) != 1 || tg.Hosts[0] != host {
		t.Errorf("the tag as the dashboard shows it: %+v", tg)
	}
	if j, ok := byID[revoked]; !ok || tags[j].Status == "valid" {
		t.Errorf("the revoked tag in /api/tags: %+v", tags)
	}
	var rev []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	getJSON("/api/revoked", &rev)
	if len(rev) != 1 || rev[0].ID != revoked || rev[0].Reason != "key leaked <b>in a test</b>" {
		t.Errorf("/api/revoked = %+v, want %s", rev, revoked)
	}
	// The revocation is raw text in JSON, and JSON that escapes markup.
	if _, body := do("GET", "/api/revoked", withCookie); strings.Contains(string(body), "<b>") {
		t.Errorf("/api/revoked has raw markup: %s", body)
	}
	var launches struct {
		Total   int `json:"total"`
		Records []struct {
			Event    string `json:"event"`
			TagID    string `json:"tag_id"`
			LaunchID string `json:"launch_id"`
		} `json:"records"`
	}
	getJSON("/api/launches?limit=50", &launches)
	started := false
	for _, r := range launches.Records {
		if r.Event == "start" && r.TagID == id && launchIDRe.MatchString(r.LaunchID) {
			started = true
		}
	}
	if !started || launches.Total < 1 {
		t.Errorf("/api/launches = %+v, want the start record of %s", launches, id)
	}

	// The report and the gateway log named on the command line.
	var rep struct {
		File   string `json:"file"`
		Counts struct {
			Agents       int `json:"agents"`
			Verified     int `json:"verified"`
			Mine         int `json:"mine"`
			OtherOwner   int `json:"other_owner"`
			ClaimInvalid int `json:"claim_invalid"`
			Untagged     int `json:"untagged"`
		} `json:"counts"`
		Agents []struct {
			Verdict  string `json:"verdict"`
			Children []any  `json:"children"`
		} `json:"agents"`
	}
	getJSON("/api/report", &rep)
	if rep.File != report || rep.Counts.Agents != 19 || rep.Counts.Verified != 5 || rep.Counts.Mine != 5 || rep.Counts.OtherOwner != 1 || rep.Counts.ClaimInvalid != 11 || rep.Counts.Untagged != 2 || len(rep.Agents) != 19 {
		t.Errorf("/api/report: %d agents, counts %+v (want 19 agents: 5 verified, 5 mine, 1 other-owner, 11 claim-invalid, 2 untagged)", len(rep.Agents), rep.Counts)
	}

	wantDecisions := map[string]int{}
	wantRequests, wantSkipped := 0, 0
	raw, err := os.ReadFile(gwlog)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		// What the gateway wrote: a record has the version, a time and a decision.
		var rec struct {
			V        int       `json:"v"`
			Time     time.Time `json:"time"`
			Decision string    `json:"decision"`
		}
		if json.Unmarshal(line, &rec) == nil && rec.V == 1 && !rec.Time.IsZero() && rec.Decision != "" {
			wantDecisions[rec.Decision]++
			wantRequests++
		} else {
			wantSkipped++
		}
	}
	var gw struct {
		File      string         `json:"file"`
		Requests  int            `json:"requests"`
		Skipped   int            `json:"skipped"`
		Decisions map[string]int `json:"decisions"`
		Launches  []struct {
			LaunchID string `json:"launch_id"`
			Requests int    `json:"requests"`
		} `json:"launches"`
		Records []any `json:"records"`
	}
	getJSON("/api/gateway", &gw)
	if gw.File != gwlog || wantRequests < 10 || gw.Requests != wantRequests || gw.Skipped != wantSkipped || len(gw.Records) != wantRequests || len(gw.Launches) == 0 {
		t.Errorf("/api/gateway: %+v, want %d requests", gw, wantRequests)
	}
	for k, n := range wantDecisions {
		if gw.Decisions[k] != n {
			t.Errorf("gateway decisions = %v, want %v", gw.Decisions, wantDecisions)
			break
		}
	}
	sum := 0
	for _, l := range gw.Launches {
		sum += l.Requests
	}
	if sum != wantRequests {
		t.Errorf("the launches add up to %d requests, want %d", sum, wantRequests)
	}

	// Stop it: Ctrl+C (SIGINT) ends it cleanly; Windows has no such signal
	// for another process, so it is killed.
	if runtime.GOOS == "windows" {
		_ = c.Process.Kill()
	} else if err := c.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
		if runtime.GOOS != "windows" && exitErr != nil {
			t.Errorf("the dashboard exited with %v after Ctrl+C\nstdout: %s\nstderr: %s", exitErr, out.String(), errb.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the dashboard did not stop")
	}
	if runtime.GOOS != "windows" && !strings.Contains(out.String(), "dashboard stopped") {
		t.Errorf("no goodbye in the output:\n%s", out.String())
	}
	waitFor(t, "the port to close", func() bool {
		conn, err := net.DialTimeout("tcp", u.Host, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return false
		}
		return true
	})
}

// TestDashboardRefusesToListenBeyondLoopback runs the real binary with
// addresses and token files it must refuse: the exit status is 2, nothing is
// printed to open, and the port stays free.
func TestDashboardRefusesToListenBeyondLoopback(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	short := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(short, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"all interfaces":        {"--listen", "0.0.0.0:" + port},
		"all interfaces, IPv6":  {"--listen", "[::]:" + port},
		"no host":               {"--listen", ":" + port},
		"a name":                {"--listen", "example.com:" + port},
		"remote without a file": {"--listen", "0.0.0.0:" + port, "--allow-remote"},
		"remote, short token":   {"--listen", "0.0.0.0:" + port, "--allow-remote", "--token-file", short},
	} {
		stdout, stderr, code := e.do(append([]string{"dashboard"}, args...)...)
		if code != 2 || strings.Contains(stdout, "token=") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want exit 2 and no URL", name, code, stdout, stderr)
		}
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 200*time.Millisecond); err == nil {
			conn.Close()
			t.Errorf("%s: something listens on %s", name, port)
		}
	}
}
