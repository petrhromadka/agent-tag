package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeHEC is a Splunk HTTP Event Collector that keeps what it is sent.
type fakeHEC struct {
	srv *httptest.Server

	mu     sync.Mutex
	events []map[string]any
}

func newFakeHEC(t *testing.T, token string) *fakeHEC {
	h := &fakeHEC{}
	mux := http.NewServeMux()
	mux.HandleFunc("/services/collector/event", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Splunk "+token {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"text":"Invalid token","code":4}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		dec := json.NewDecoder(bytes.NewReader(b))
		var batch []map[string]any
		for dec.More() {
			var e map[string]any
			if err := dec.Decode(&e); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"text":"Invalid data format","code":6}`)
				return
			}
			batch = append(batch, e)
		}
		h.mu.Lock()
		h.events = append(h.events, batch...)
		h.mu.Unlock()
		fmt.Fprint(w, `{"text":"Success","code":0}`)
	})
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *fakeHEC) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.events)
}

// seqs returns the seq of every event received, in order.
func (h *fakeHEC) seqs() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []int
	for _, e := range h.events {
		body, _ := e["event"].(map[string]any)
		n, _ := body["seq"].(float64)
		out = append(out, int(n))
	}
	return out
}

func (h *fakeHEC) waitFor(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if h.count() >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the collector got %d events, want %d", h.count(), n)
}

// follower is a running 'agent-tag forward'.
type follower struct {
	cmd    *exec.Cmd
	stderr *bytes.Buffer
	done   chan struct{}
}

func startForward(t *testing.T, e *env, args ...string) *follower {
	t.Helper()
	f := &follower{stderr: &bytes.Buffer{}, done: make(chan struct{})}
	f.cmd = e.cmd(append([]string{"forward"}, args...)...)
	f.cmd.Stderr = f.stderr
	if err := f.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.cmd.Wait(); close(f.done) }()
	t.Cleanup(func() { _ = f.cmd.Process.Kill() })
	return f
}

// kill ends the process the way a crash does, with no chance to clean up.
func (f *follower) kill(t *testing.T) {
	t.Helper()
	_ = f.cmd.Process.Signal(syscall.SIGKILL)
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the forwarder did not die")
	}
}

func readState(t *testing.T, e *env, target string) map[string]any {
	t.Helper()
	// The forwarder replaces the file atomically; on Windows a read that meets the replacement is
	// refused (a sharing violation), so a failed read is tried again for a moment.
	var b []byte
	var err error
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, err = os.ReadFile(filepath.Join(e.home, "forward", target+".json")); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestForwardKillAndRestart drives the real binary the way an operator runs it
// against a Splunk HTTP Event Collector: an agent's hook writes the action log,
// 'forward' follows it, is killed after the first 100 records, 50 more records
// are written while it is dead, and the restarted forwarder sends exactly those
// 50: the collector ends with 150 events with 150 distinct seq. Then the log is
// tampered with, and the forwarder reports the break and sends nothing past it.
func TestForwardKillAndRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a few hundred processes")
	}
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	owner.extra = []string{helperEnv + "=default"}
	owner.keygen()
	owner.mustDo("device", "init")
	id, _ := owner.issue("--kind", "custom", "--ttl", "1h")
	owner.mustDo("run", "--tag", id, "--", selfExe(t))
	launchID := owner.launchLog()[0].LaunchID
	owner.extra = append(owner.extra, "AGENT_TAG_ID="+id, "AGENT_TAG_LAUNCH_ID="+launchID, "E2E_HEC_TOKEN=5f2a9c41-d07b-4e3a-815c-0b1d2e3f4a5b")

	hec := newFakeHEC(t, "5f2a9c41-d07b-4e3a-815c-0b1d2e3f4a5b")
	conf := fmt.Sprintf(`{"v":1,"sources":{},"targets":{"hec":{"type":"splunk-hec","url":%q,"token":"env:E2E_HEC_TOKEN","index":"agent_tag"}}}`, hec.srv.URL)
	if err := os.MkdirAll(owner.home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner.home, "connectors.json"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	call := 0
	writeRecords := func(n int) { // n records: n/2 calls, a pre and a post record each
		for range n / 2 {
			call++
			owner.hook("PreToolUse", strings.ReplaceAll(toolPre, "toolu_1", fmt.Sprintf("toolu_%d", call)))
			owner.hook("PostToolUse", strings.ReplaceAll(toolPost, "toolu_1", fmt.Sprintf("toolu_%d", call)))
		}
	}

	writeRecords(100)
	f := startForward(t, owner, "--to", "hec", "--interval", "200ms")
	hec.waitFor(t, 100)
	// the cursor is on disk before the process is killed
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := readState(t, owner, "hec")
		if logs, _ := st["logs"].(map[string]any); logs != nil {
			if a, _ := logs["action"].(map[string]any); a != nil && a["sent"] == float64(100) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the cursor never reached 100: %v\nstderr: %s", st, f.stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.kill(t)
	if got := hec.count(); got != 100 {
		t.Fatalf("%d events before the kill", got)
	}

	writeRecords(50)
	time.Sleep(300 * time.Millisecond)
	if got := hec.count(); got != 100 {
		t.Fatalf("a dead forwarder sent: %d events", got)
	}
	f = startForward(t, owner, "--to", "hec", "--interval", "200ms")
	hec.waitFor(t, 150)
	time.Sleep(600 * time.Millisecond) // a few polls with nothing new
	if got := hec.count(); got != 150 {
		t.Fatalf("%d events after the restart, want exactly 150", got)
	}
	seen := map[int]bool{}
	for _, s := range hec.seqs() {
		if seen[s] {
			t.Errorf("seq %d was sent twice", s)
		}
		seen[s] = true
	}
	if len(seen) != 150 {
		t.Errorf("%d distinct seq, want 150", len(seen))
	}
	hec.mu.Lock()
	for _, e := range hec.events[:3] {
		if e["sourcetype"] != "agent-tag:action" || e["index"] != "agent_tag" || e["source"] != "agent-tag" {
			t.Errorf("event envelope: %v", e)
		}
	}
	hec.mu.Unlock()
	f.kill(t)

	// --once from cron: nothing new, nothing sent, exit 0
	out := owner.mustDo("forward", "--to", "hec", "--once")
	if !strings.Contains(out, "sent 0 events to hec") || hec.count() != 150 {
		t.Errorf("--once with nothing new: %q, %d events", out, hec.count())
	}
	// and the secret is nowhere in what the process printed
	if strings.Contains(f.stderr.String(), "5f2a9c41-d07b") || strings.Contains(out, "5f2a9c41-d07b") {
		t.Error("the token was printed")
	}

	// doctor reports the sink
	dout, _, _ := owner.do("doctor", "--offline")
	if !strings.Contains(dout, "sink hec (splunk-hec)") || !strings.Contains(dout, "caught up") {
		t.Errorf("doctor does not report the sink:\n%s", dout)
	}

	// tamper with a record the forwarder has not seen: it sends what comes before, refuses what follows, says where
	writeRecords(10)
	logPath := owner.stateFile("actions.jsonl")
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	cut := len(lines) - 7 // delete one of the ten new records
	tampered := append(append([]string{}, lines[:cut]...), lines[cut+1:]...)
	if err := os.WriteFile(logPath, []byte(strings.Join(tampered, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := hec.count()
	stdout, stderr, code := owner.do("forward", "--to", "hec", "--once")
	if code == 0 || !strings.Contains(stderr, "chain break") || !strings.Contains(stderr, "records are missing") && !strings.Contains(stderr, "record is missing") {
		t.Fatalf("a broken chain: exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if sent := hec.count() - before; sent != 3 {
		t.Errorf("%d events of the 3 before the break were sent", sent)
	}
	_, stderr, code = owner.do("forward", "--to", "hec", "--once")
	if code == 0 || hec.count()-before != 3 {
		t.Errorf("the forwarder went on past the break: exit %d, %d events, stderr %s", code, hec.count()-before, stderr)
	}
	dout, _, code = owner.do("doctor", "--offline")
	if code == 0 || !strings.Contains(dout, "chain break") {
		t.Errorf("doctor does not report the break (exit %d):\n%s", code, dout)
	}
	// a person has looked: accept, and the rest follows
	owner.mustDo("forward", "--to", "hec", "--once", "--accept-break")
	if got := hec.count() - before; got != 9 {
		t.Errorf("%d events after accepting, want the 9 that are left of the 10", got)
	}
}
