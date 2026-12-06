package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/dashboard"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func dashboardEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AGENT_TAG_HOME", filepath.Join(dir, "home"))
	t.Setenv("AGENT_TAG_MARKER_DIR", filepath.Join(dir, "state", "agent-tag", "markers"))
	t.Setenv("AGENT_TAG_LAUNCH_LOG", filepath.Join(dir, "state", "agent-tag", "launches.jsonl"))
}

func TestDashboardRefusesNonLoopbackWithoutFlagAndToken(t *testing.T) {
	dashboardEnv(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("a-good-long-token-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"all interfaces", []string{"--listen", "0.0.0.0:0"}, "loopback"},
		{"a lan address", []string{"--listen", "192.0.2.7:8080"}, "loopback"},
		{"empty host", []string{"--listen", ":0"}, "loopback"},
		{"not an address", []string{"--listen", "somewhere.example:80"}, "loopback"},
		{"a token file does not lift the refusal", []string{"--listen", "0.0.0.0:0", "--token-file", tokenFile}, "loopback"},
		{"remote needs a token file", []string{"--listen", "0.0.0.0:0", "--allow-remote"}, "--token-file"},
		{"short token", []string{"--token-file", writeToken(t, "short"), "--allow-remote"}, "at least"},
		{"missing report", []string{"--report", filepath.Join(t.TempDir(), "none.json")}, "--report"},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errb, Version: "test"}
		if code := app.Run(append([]string{"dashboard"}, c.args...)); code != exitUsage {
			t.Errorf("%s: exit %d, want %d (stderr: %s)", c.name, code, exitUsage, errb.String())
		}
		if !strings.Contains(errb.String(), c.want) {
			t.Errorf("%s: stderr %q lacks %q", c.name, errb.String(), c.want)
		}
		if strings.Contains(out.String(), "token=") {
			t.Errorf("%s: printed a URL although it refused to start:\n%s", c.name, out.String())
		}
	}
}

func writeToken(t *testing.T, tok string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDashboardTokenFileMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not checked on Windows")
	}
	p := writeToken(t, "a-good-long-token-0123456789")
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(p); err == nil || !strings.Contains(err.Error(), "readable by other accounts") {
		t.Errorf("a world-readable token file: %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := readTokenFile(p); err != nil || tok != "a-good-long-token-0123456789" {
		t.Errorf("readTokenFile = %q, %v", tok, err)
	}
}

// TestDashboardServesAndStops starts the real command logic on a loopback
// port, reads the page with the printed URL, and stops it.
func TestDashboardServesAndStops(t *testing.T) {
	dashboardEnv(t)
	out := &syncBuf{}
	app := &App{Stdout: out, Stderr: io.Discard, Version: "test"}
	fs, home := app.flags("dashboard")
	tf := addTrackerFlags(fs, home)
	if _, code, ok := app.parse(fs, nil); !ok {
		t.Fatal(code)
	}
	tr, code, ok := app.newTracker(tf)
	if !ok {
		t.Fatalf("newTracker: %d", code)
	}
	ln, err := dashboard.Listen("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- app.serveDashboard(ctx, ln, tr, dashboardOptions{}) }()

	var link string
	re := regexp.MustCompile(`Open\s+(http://\S+)`)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m := re.FindStringSubmatch(out.String()); m != nil {
			link = m[1]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if link == "" {
		t.Fatalf("no URL printed:\n%s", out.String())
	}
	if !strings.HasPrefix(link, "http://127.0.0.1:") || !regexp.MustCompile(`\?token=[A-Za-z0-9_-]{22}$`).MatchString(link) {
		t.Errorf("URL %q: want http://127.0.0.1:<port>/?token=<128 bit token>", link)
	}

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if res, err := client.Get(strings.Split(link, "?")[0]); err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Errorf("without the token: %v %v, want 401", res, err)
	} else {
		res.Body.Close()
	}
	res, err := client.Get(link)
	if err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("with the token: %v %v, want 303", res, err)
	}
	defer res.Body.Close()
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		cookie = c
	}
	for _, p := range []string{"/", "/api/meta", "/api/tags", "/api/revoked", "/api/launches"} {
		req, _ := http.NewRequest(http.MethodGet, strings.Split(link, "?")[0][:strings.LastIndex(strings.Split(link, "?")[0], "/")]+p, nil)
		req.AddCookie(cookie)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, r.StatusCode)
		}
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("exit %d after stop", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dashboard did not stop")
	}
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), 200*time.Millisecond); err == nil {
		t.Error("the port still accepts connections after stop")
	}
}

// freePort returns a loopback port nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// assertPortFree fails if something listens on the loopback port.
func assertPortFree(t *testing.T, what, port string) {
	t.Helper()
	if c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 200*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("%s: a socket is listening on %s after the refusal", what, port)
	}
}

func runDashboard(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errb, Version: "test"}
	code = app.Run(append([]string{"dashboard"}, args...))
	return code, out.String(), errb.String()
}

func TestDashboardListenAddressForms(t *testing.T) {
	dashboardEnv(t)
	port := freePort(t)
	tokenFile := writeToken(t, "a-good-long-token-0123456789")
	for _, c := range []struct {
		addr      string
		usage     bool // refused as not loopback: exit 2; otherwise any failure
		allowFlag bool
	}{
		{"0.0.0.0:" + port, true, false},
		{"[::]:" + port, true, false},
		{":" + port, true, false},
		{"192.0.2.1:" + port, true, false},
		{"[2001:db8::1]:" + port, true, false},
		{"localhost.example.com:" + port, true, false},
		{"LOCALHOST:" + port, true, false},
		{"127.0.0.1.example.com:" + port, true, false},
		{"0.0.0.0", false, false},
		{"::", false, false},
		{"127.0.0.1", false, false},
		{"", false, false},
		{"127.0.0.1:notaport", false, false},
		// The token file does not make a non-loopback address acceptable
		// without the flag that says so.
		{"0.0.0.0:" + port, true, false},
	} {
		args := []string{"--listen", c.addr, "--token-file", tokenFile}
		code, out, errs := runDashboard(args...)
		if code == 0 || (c.usage && code != exitUsage) {
			t.Errorf("--listen %q: exit %d, want a refusal (usage: %v); stderr: %s", c.addr, code, c.usage, errs)
		}
		if strings.Contains(out, "token=") || strings.Contains(out, "Open") {
			t.Errorf("--listen %q: printed a URL although it refused:\n%s", c.addr, out)
		}
		assertPortFree(t, c.addr, port)
	}
}

func TestDashboardTokenFileRules(t *testing.T) {
	dashboardEnv(t)
	port := freePort(t)
	dir := t.TempDir()
	mk := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := "a-good-long-token-0123456789"
	type tc struct {
		name, file, want string
	}
	cases := []tc{
		{"missing", filepath.Join(dir, "nothing"), "--token-file"},
		{"a directory", dir, "--token-file"},
		{"empty", mk("empty", "", 0o600), "at least"},
		{"only whitespace", mk("blank", " \n\t\n", 0o600), "at least"},
		{"21 characters", mk("short", strings.Repeat("a", 21)+"\n", 0o600), "at least"},
		{"a space inside", mk("space", good+" "+good, 0o600), "may only contain"},
		{"two lines", mk("lines", good+"\n"+good, 0o600), "may only contain"},
		{"a semicolon", mk("semi", good+";", 0o600), "may only contain"},
		{"a quote", mk("quote", good+`"`, 0o600), "may only contain"},
		{"non-ASCII letters", mk("utf8", strings.Repeat("é", 30), 0o600), "may only contain"},
		{"a NUL byte", mk("nulbyte", good+"\x00", 0o600), "may only contain"},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases,
			tc{"group readable", mk("group", good, 0o640), "readable by other accounts"},
			tc{"world readable", mk("world", good, 0o644), "readable by other accounts"},
			tc{"world readable but empty", mk("worldempty", "", 0o604), "readable by other accounts"},
		)
	}
	for _, c := range cases {
		// With --allow-remote on an address that would otherwise start, so
		// that only the token file can be what stops it.
		for _, extra := range [][]string{{"--listen", "127.0.0.1:" + port}, {"--listen", "0.0.0.0:" + port, "--allow-remote"}} {
			code, out, errs := runDashboard(append(extra, "--token-file", c.file)...)
			if code != exitUsage || !strings.Contains(errs, c.want) {
				t.Errorf("%s (%v): exit %d, stderr %q, want exit 2 mentioning %q", c.name, extra, code, errs, c.want)
			}
			if strings.Contains(out, "token=") {
				t.Errorf("%s: printed a URL:\n%s", c.name, out)
			}
			if strings.Contains(errs, good) {
				t.Errorf("%s: the error repeats the token: %s", c.name, errs)
			}
			assertPortFree(t, c.name, port)
		}
	}
	// --allow-remote without a token file, whatever the address.
	for _, addr := range []string{"0.0.0.0:" + port, "127.0.0.1:" + port} {
		if code, _, errs := runDashboard("--listen", addr, "--allow-remote"); code != exitUsage || !strings.Contains(errs, "--token-file") {
			t.Errorf("--allow-remote on %s without --token-file: exit %d, %s", addr, code, errs)
		}
		assertPortFree(t, addr, port)
	}
}

func TestReadTokenFileAcceptsWhatIsDocumented(t *testing.T) {
	dir := t.TempDir()
	good := "aB3-_.~aB3-_.~aB3-_.~aB3"
	file := filepath.Join(dir, "token")
	for name, content := range map[string]string{"plain": good, "newline": good + "\n", "crlf": good + "\r\n", "padded": "\n " + good + " \n\n"} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if tok, err := readTokenFile(file); err != nil || tok != good {
			t.Errorf("%s: readTokenFile = %q, %v", name, tok, err)
		}
	}
	// A link to a private file is as good as the file; a link to a file
	// that others can read is as bad as that file.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if tok, err := readTokenFile(link); err != nil || tok != good {
		t.Errorf("a symlink to a private token file: %q, %v", tok, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(file, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readTokenFile(link); err == nil {
			t.Error("a symlink to a world-readable token file was accepted")
		}
	}
}

// TestDashboardWithATokenFileAndRemoteListener runs the serving logic on a
// listener that is not loopback: the token of the file works, it is never
// printed, and the warning is.
func TestDashboardWithATokenFileAndRemoteListener(t *testing.T) {
	dashboardEnv(t)
	ln, err := dashboard.Listen("0.0.0.0:0", true)
	if err != nil {
		t.Skipf("cannot listen on all interfaces here: %v", err)
	}
	const token = "a-good-long-token-0123456789"
	out, errb := &syncBuf{}, &syncBuf{}
	app := &App{Stdout: out, Stderr: errb, Version: "test"}
	fs, home := app.flags("dashboard")
	tf := addTrackerFlags(fs, home)
	if _, code, ok := app.parse(fs, nil); !ok {
		t.Fatal(code)
	}
	tr, code, ok := app.newTracker(tf)
	if !ok {
		t.Fatalf("newTracker: %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- app.serveDashboard(ctx, ln, tr, dashboardOptions{token: token, allowRemote: true}) }()
	defer func() {
		cancel()
		<-done
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	base := "http://127.0.0.1:" + port
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "Press Ctrl+C") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(out.String(), token) || strings.Contains(errb.String(), token) {
		t.Errorf("the token was printed:\n%s\n%s", out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "beyond the loopback interface") || !strings.Contains(out.String(), "<the contents of your --token-file>") {
		t.Errorf("no warning or placeholder:\n%s\n%s", out.String(), errb.String())
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path, bearer string) int {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Host = "dashboard.example:8080" // the name a remote user would type
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if csp := res.Header.Get("Content-Security-Policy"); csp == "" {
			t.Errorf("GET %s: no Content-Security-Policy", path)
		}
		return res.StatusCode
	}
	if c := get("/api/meta", ""); c != http.StatusUnauthorized {
		t.Errorf("without the token = %d, want 401", c)
	}
	if c := get("/api/meta", token[:len(token)-1]); c != http.StatusUnauthorized {
		t.Errorf("with a wrong token = %d, want 401", c)
	}
	if c := get("/api/meta", token); c != http.StatusOK {
		t.Errorf("with the file's token = %d, want 200", c)
	}
}
