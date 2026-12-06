package e2e

// A minimal Chrome DevTools Protocol client for the browser checks of the dashboard: it starts a
// headless Chrome with --remote-debugging-pipe (the protocol over two pipes, JSON messages that end
// in a NUL byte), so it needs no WebSocket and no module outside the standard library. The tests that
// use it skip when there is no Chrome (AGENT_TAG_CHROME names one; otherwise the usual names are looked
// up), and fail instead when AGENT_TAG_REQUIRE_CHROME is set, as CI does on Linux and macOS.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// chromePath returns a Chrome or Chromium binary, or "".
func chromePath() string {
	if p := os.Getenv("AGENT_TAG_CHROME"); p != "" {
		return p
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	for _, p := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	} {
		if exists(p) {
			return p
		}
	}
	return ""
}

type cdpMessage struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// browser is one headless Chrome with one page attached.
type browser struct {
	t       *testing.T
	cmd     *exec.Cmd
	w       *os.File
	in      chan cdpMessage
	session string
	next    int
}

// startBrowser starts Chrome with an empty profile and attaches to a new blank page. It skips the
// test when there is no Chrome, or the platform cannot hand a child the two extra pipes (Windows).
func startBrowser(t *testing.T) *browser {
	t.Helper()
	path := chromePath()
	switch {
	case runtime.GOOS == "windows":
		t.Skip("the browser checks drive Chrome over pipes, which Windows does not pass to a child")
	case path == "" && os.Getenv("AGENT_TAG_REQUIRE_CHROME") != "":
		t.Fatal("AGENT_TAG_REQUIRE_CHROME is set and there is no Chrome (set AGENT_TAG_CHROME)")
	case path == "":
		t.Skip("no Chrome or Chromium (set AGENT_TAG_CHROME)")
	}
	toChrome, fromChrome := make([]*os.File, 2), make([]*os.File, 2)
	var err error
	if toChrome[0], toChrome[1], err = os.Pipe(); err != nil {
		t.Fatal(err)
	}
	if fromChrome[0], fromChrome[1], err = os.Pipe(); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--headless=new", "--remote-debugging-pipe", "--user-data-dir=" + t.TempDir(),
		"--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions",
		"--disable-background-networking", "--hide-scrollbars=false", "about:blank",
	}
	if os.Geteuid() == 0 {
		args = append([]string{"--no-sandbox"}, args...)
	}
	c := exec.Command(path, args...)
	// File descriptors 3 and 4 of the child: what it reads, and what it writes.
	c.ExtraFiles = []*os.File{toChrome[0], fromChrome[1]}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		t.Skipf("cannot start %s: %v", path, err)
	}
	_ = toChrome[0].Close()
	_ = fromChrome[1].Close()
	b := &browser{t: t, cmd: c, w: toChrome[1], in: make(chan cdpMessage, 256)}
	go func() {
		r := bufio.NewReaderSize(fromChrome[0], 1<<20)
		for {
			raw, err := r.ReadBytes(0)
			if err != nil {
				close(b.in)
				return
			}
			var m cdpMessage
			if json.Unmarshal(bytes.TrimRight(raw, "\x00"), &m) == nil && m.ID != 0 {
				b.in <- m
			}
		}
	}()
	t.Cleanup(func() {
		_ = b.w.Close()
		_ = fromChrome[0].Close()
		_ = c.Process.Kill()
		_ = c.Wait()
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("chrome stderr:\n%s", stderr.String())
		}
	})
	var created struct {
		TargetID string `json:"targetId"`
	}
	b.call("", "Target.createTarget", map[string]any{"url": "about:blank"}, &created)
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	b.call("", "Target.attachToTarget", map[string]any{"targetId": created.TargetID, "flatten": true}, &attached)
	b.session = attached.SessionID
	b.call(b.session, "Page.enable", nil, nil)
	return b
}

// call sends one command and waits for its answer (events are dropped).
func (b *browser) call(session, method string, params map[string]any, result any) {
	b.t.Helper()
	b.next++
	msg := map[string]any{"id": b.next, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if session != "" {
		msg["sessionId"] = session
	}
	data, err := json.Marshal(msg)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := b.w.Write(append(data, 0)); err != nil {
		b.t.Fatalf("%s: %v", method, err)
	}
	timeout := time.After(60 * time.Second)
	for {
		select {
		case m, ok := <-b.in:
			if !ok {
				b.t.Fatalf("%s: Chrome exited", method)
			}
			if m.ID != b.next {
				continue
			}
			if m.Error != nil {
				b.t.Fatalf("%s: %s", method, m.Error.Message)
			}
			if result != nil {
				if err := json.Unmarshal(m.Result, result); err != nil {
					b.t.Fatalf("%s: %v", method, err)
				}
			}
			return
		case <-timeout:
			b.t.Fatalf("%s: no answer from Chrome", method)
		}
	}
}

// eval evaluates a JavaScript expression in the page (a promise is awaited) and returns its value
// as a string.
func (b *browser) eval(expr string) string {
	b.t.Helper()
	var res struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text      string `json:"text"`
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	b.call(b.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true}, &res)
	if res.Exception != nil {
		b.t.Fatalf("script failed: %s %s\n%s", res.Exception.Text, res.Exception.Exception.Description, expr)
	}
	if s, ok := res.Result.Value.(string); ok {
		return s
	}
	return fmt.Sprint(res.Result.Value)
}

// viewport sets the size of the window the page lays out in (the page sees innerWidth = width).
func (b *browser) viewport(w, h int) {
	b.t.Helper()
	b.call(b.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": h, "deviceScaleFactor": 1, "mobile": false}, nil)
}

func (b *browser) navigate(url string) {
	b.t.Helper()
	b.call(b.session, "Page.navigate", map[string]any{"url": url}, nil)
}

// until polls a JavaScript condition until it holds.
func (b *browser) until(what, cond string) {
	b.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if b.eval("Boolean("+cond+")") == "true" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.t.Fatalf("timed out waiting for %s", what)
}

// screenshot writes a full-page PNG when AGENT_TAG_E2E_SHOTS names a directory (to look at what a
// check saw); it does nothing otherwise.
func (b *browser) screenshot(name string) {
	dir := os.Getenv("AGENT_TAG_E2E_SHOTS")
	if dir == "" {
		return
	}
	var res struct {
		Data []byte `json:"data"`
	}
	b.call(b.session, "Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true}, &res)
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "_")+".png"), res.Data, 0o644)
	}
}
