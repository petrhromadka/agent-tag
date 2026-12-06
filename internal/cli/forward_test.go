package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/marker"
)

const forwardToken = "7c1e9a52-3d4b-4f60-8a1c-9e2d3b4c5a6f"

// hecServer is a Splunk HTTP Event Collector that keeps what it is sent. It
// refuses the requests from number failFrom on (0: none) with a 400 that echoes
// the Authorization header, as a hostile or careless server may.
type hecServer struct {
	srv *httptest.Server

	mu       sync.Mutex
	failFrom int
	requests int
	events   []map[string]any
}

func newHECServer(t *testing.T) *hecServer {
	h := &hecServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/services/collector/event", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.requests++
		if h.failFrom > 0 && h.requests >= h.failFrom {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"text":"Incorrect index for %s","code":7}`, r.Header.Get("Authorization"))
			return
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		for dec.More() {
			var e map[string]any
			if dec.Decode(&e) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			h.events = append(h.events, e)
		}
		fmt.Fprint(w, `{"text":"Success","code":0}`)
	})
	mux.HandleFunc("/services/collector/health", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"text":"HEC is healthy","code":17}`) })
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hecServer) seqs() map[int]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[int]int{}
	for _, e := range h.events {
		body, _ := e["event"].(map[string]any)
		out[int(body["seq"].(float64))]++
	}
	return out
}

func (h *hecServer) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.events)
}

// forwardSandbox is a sandbox with a connector configuration for the fake HEC
// and a way to write action records.
type forwardSandbox struct {
	*sandbox
	hec    *hecServer
	action string
	calls  int
}

func newForwardSandbox(t *testing.T) *forwardSandbox {
	sb := newSandbox(t)
	t.Setenv("AGENT_TAG_ACTION_LOG", "")
	t.Setenv("FORWARD_TEST_TOKEN", forwardToken)
	h := newHECServer(t)
	fs := &forwardSandbox{sandbox: sb, hec: h}
	if err := os.MkdirAll(sb.home, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf(`{"v":1,"sources":{},"targets":{
		"hec":{"type":"splunk-hec","url":%q,"token":"env:FORWARD_TEST_TOKEN","index":"agent_tag"},
		"watchlist":{"type":"sentinel-watchlist","tenant_id":"t","client_id":"c","client_secret":"env:FORWARD_TEST_TOKEN","subscription_id":"s","resource_group":"r","workspace":"w"}
	}}`, h.srv.URL)
	if err := os.WriteFile(filepath.Join(sb.home, "connectors.json"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := marker.Dir()
	if err != nil {
		t.Fatal(err)
	}
	fs.action = audit.Path(dir)
	return fs
}

// record appends n records to the action log, as the hook of an agent does.
func (fs *forwardSandbox) record(n int) {
	fs.t.Helper()
	for range n {
		fs.calls++
		r := audit.Record{
			Time: time.Now().UTC().Format(time.RFC3339Nano), Phase: "pre", Kind: "claude-code", Host: "host-a.corp",
			TagID: "agt2_0123456789abcdef0123456789abcdef_0011223344556677", LaunchID: strings.Repeat("ab", 16),
			SessionID: "sess-1", CallID: fmt.Sprintf("toolu_%d", fs.calls), Tool: "Bash", Class: "shell", Summary: "git", Decision: "allow",
		}
		if err := audit.Append(fs.action, r); err != nil {
			fs.t.Fatal(err)
		}
	}
}

// TestForwardOnceSendsEachRecordOnceAcrossAFailureAndRestart: 100 records, a
// run the collector breaks off after 40, 50 more records, and a restart: the
// collector ends with 150 events with 150 distinct seq.
func TestForwardOnceSendsEachRecordOnceAcrossAFailureAndRestart(t *testing.T) {
	fs := newForwardSandbox(t)
	fs.record(100)
	fs.hec.failFrom = 3 // two batches of 20 get through
	r := fs.run("forward", "--to", "hec", "--once", "--batch", "20")
	if r.code != exitInvalid || !strings.Contains(r.stderr, "Incorrect index") {
		t.Fatalf("a run the collector breaks off: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	if got := fs.hec.count(); got != 40 {
		t.Fatalf("%d events were accepted, want 40", got)
	}
	if strings.Contains(r.stdout+r.stderr, forwardToken) {
		t.Errorf("the token was printed:\n%s\n%s", r.stdout, r.stderr)
	}
	fs.record(50)
	fs.hec.mu.Lock()
	fs.hec.failFrom = 0
	fs.hec.mu.Unlock()
	r = fs.mustRun("forward", "--to", "hec", "--once", "--batch", "20")
	if !strings.Contains(r.stdout, "sent 110 events to hec (action 110)") {
		t.Errorf("stdout %q", r.stdout)
	}
	seqs := fs.hec.seqs()
	if fs.hec.count() != 150 || len(seqs) != 150 {
		t.Fatalf("%d events with %d distinct seq, want 150 and 150", fs.hec.count(), len(seqs))
	}
	for s := 1; s <= 150; s++ {
		if seqs[s] != 1 {
			t.Errorf("seq %d was sent %d times", s, seqs[s])
		}
	}
	r = fs.mustRun("forward", "--to", "hec", "--once")
	if !strings.Contains(r.stdout, "sent 0 events to hec") || fs.hec.count() != 150 {
		t.Errorf("an idle run: %q, %d events", r.stdout, fs.hec.count())
	}
	// the event is the flat record the add-on reads
	fs.hec.mu.Lock()
	e := fs.hec.events[0]
	fs.hec.mu.Unlock()
	body := e["event"].(map[string]any)
	if e["sourcetype"] != "agent-tag:action" || e["host"] != "host-a.corp" || body["tool"] != "Bash" || body["decision"] != "allow" || body["tag_id"] == "" {
		t.Errorf("event %v", e)
	}
}

func TestForwardJSONAndFromNowAndReset(t *testing.T) {
	fs := newForwardSandbox(t)
	fs.record(5)
	r := fs.mustRun("forward", "--to", "hec", "--once", "--from-now", "--json")
	var out map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	if out["sent"] != float64(0) || out["ok"] != true || out["target"] != "hec" || out["type"] != "splunk-hec" {
		t.Errorf("json %v", out)
	}
	fs.record(3)
	r = fs.mustRun("forward", "--to", "hec", "--once", "--json")
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out["sent"] != float64(3) || fs.hec.count() != 3 {
		t.Errorf("from now sent %v, %d events", out["sent"], fs.hec.count())
	}
	fs.mustRun("forward", "--to", "hec", "--once", "--reset")
	if fs.hec.count() != 3+8 {
		t.Errorf("after --reset the collector has %d events, want 11", fs.hec.count())
	}
}

func TestForwardReportsAChainBreakAndRefusesPastIt(t *testing.T) {
	fs := newForwardSandbox(t)
	fs.record(12)
	b, err := os.ReadFile(fs.action)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	edited := append(append([]string{}, lines[:5]...), lines[6:]...) // record 6 deleted
	if err := os.WriteFile(fs.action, []byte(strings.Join(edited, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := fs.run("forward", "--to", "hec", "--once")
	if r.code != exitInvalid || !strings.Contains(r.stderr, "chain break in") || !strings.Contains(r.stderr, "seq 7") || !strings.Contains(r.stderr, "--accept-break") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	if fs.hec.count() != 5 {
		t.Errorf("%d events: want the 5 before the break", fs.hec.count())
	}
	r = fs.run("forward", "--to", "hec", "--once", "--json")
	var out map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatal(err)
	}
	if r.code != exitInvalid || fs.hec.count() != 5 || out["break"] == nil || out["ok"] != false {
		t.Errorf("a second run: exit %d, %d events, %v", r.code, fs.hec.count(), out)
	}
	// doctor says so, without contacting anyone
	d := fs.run("doctor", "--offline")
	if !strings.Contains(d.stdout, "sink hec (splunk-hec)") || !strings.Contains(d.stdout, "chain break in the action log") {
		t.Errorf("doctor:\n%s", d.stdout)
	}
	fs.mustRun("forward", "--to", "hec", "--once", "--accept-break")
	if fs.hec.count() != 11 {
		t.Errorf("after --accept-break %d events, want 11", fs.hec.count())
	}
	d = fs.run("doctor", "--offline")
	if !strings.Contains(d.stdout, "accepted") || strings.Contains(d.stdout, "stopped at a chain break") {
		t.Errorf("doctor after accepting:\n%s", d.stdout)
	}
}

func TestForwardUsageAndTargetErrors(t *testing.T) {
	fs := newForwardSandbox(t)
	for name, args := range map[string][]string{
		"no target":          {"forward"},
		"a bad batch":        {"forward", "--to", "hec", "--batch", "0"},
		"json without once":  {"forward", "--to", "hec", "--json"},
		"a stray argument":   {"forward", "--to", "hec", "now"},
		"a path as a target": {"forward", "--to", "../hec", "--once"},
	} {
		if r := fs.run(args...); r.code != exitUsage {
			t.Errorf("%s: exit %d\n%s", name, r.code, r.stderr)
		}
	}
	r := fs.run("forward", "--to", "nope", "--once")
	if r.code != exitInvalid || !strings.Contains(r.stderr, `no target "nope"`) {
		t.Errorf("an unknown target: %d %s", r.code, r.stderr)
	}
	r = fs.run("forward", "--to", "watchlist", "--once")
	if r.code != exitInvalid || !strings.Contains(r.stderr, "pushes verdicts, not events") {
		t.Errorf("a verdict target: %d %s", r.code, r.stderr)
	}
	// and the other way round
	r = fs.run("reconcile", "--connectors", filepath.Join(fs.home, "connectors.json"), "--push", "hec", "--input", "events:"+filepath.Join(fs.root, "none.jsonl"))
	if r.code == exitOK || !strings.Contains(r.stderr, "sends events, not verdicts") {
		t.Errorf("reconcile --push an event target: %d %s", r.code, r.stderr)
	}
	// a token that is not there is said without the value
	t.Setenv("FORWARD_TEST_TOKEN", "")
	os.Unsetenv("FORWARD_TEST_TOKEN")
	if r := fs.run("forward", "--to", "hec", "--once"); r.code != exitInvalid || !strings.Contains(r.stderr, "FORWARD_TEST_TOKEN is not set") {
		t.Errorf("a missing token: %d %s", r.code, r.stderr)
	}
}

func TestSentinelDCRAndSplunkRulesWriteFiles(t *testing.T) {
	sb := newSandbox(t)
	out := filepath.Join(sb.root, "dcr.json")
	r := sb.mustRun("sentinel", "dcr", "--out", out)
	if !strings.Contains(r.stdout, "AgentTag_CL") {
		t.Errorf("stdout %q", r.stdout)
	}
	b, err := os.ReadFile(out)
	if err != nil || !json.Valid(b) || !bytes.Contains(b, []byte(`"name": "verdict"`)) {
		t.Errorf("the template: %v, valid %v", err, json.Valid(b))
	}
	r = sb.mustRun("sentinel", "dcr")
	if !json.Valid([]byte(r.stdout)) {
		t.Error("the template on stdout is not JSON")
	}
	if r := sb.run("sentinel", "frobnicate"); r.code != exitUsage {
		t.Errorf("an unknown subcommand: %d", r.code)
	}

	dir := filepath.Join(sb.root, "apps")
	r = sb.mustRun("rules", "--format", "splunk", "--out", dir)
	if !strings.Contains(r.stdout, "TA-agent-tag") {
		t.Errorf("stdout %q", r.stdout)
	}
	for _, f := range []string{"default/props.conf", "default/eventtypes.conf", "default/tags.conf", "default/app.conf", "metadata/default.meta", "README.txt"} {
		if b, err := os.ReadFile(filepath.Join(dir, "TA-agent-tag", filepath.FromSlash(f))); err != nil || len(b) == 0 {
			t.Errorf("%s: %v", f, err)
		}
	}
	if r := sb.run("rules", "--format", "splunk", "--out", dir); r.code != exitInvalid || !strings.Contains(r.stderr, "already exists") {
		t.Errorf("writing over an add-on: %d %s", r.code, r.stderr)
	}
	for _, args := range [][]string{{"rules"}, {"rules", "--format", "qradar"}} {
		if r := sb.run(args...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
}

func TestDoctorChecksTheSinksOfTheForwarder(t *testing.T) {
	fs := newForwardSandbox(t)
	// configured, never run
	d := fs.run("doctor", "--offline")
	if !strings.Contains(d.stdout, "sink hec (splunk-hec)") || !strings.Contains(d.stdout, "no forward has run") {
		t.Errorf("a sink that never ran:\n%s", d.stdout)
	}
	fs.record(30)
	fs.mustRun("forward", "--to", "hec", "--once", "--batch", "10")
	d = fs.run("doctor")
	if !strings.Contains(d.stdout, "sink hec (splunk-hec)") || !strings.Contains(d.stdout, "caught up") || !strings.Contains(d.stdout, "reachable") {
		t.Errorf("a sink that is caught up:\n%s", d.stdout)
	}
	// records waiting and nothing sending them: a warning that names how many
	fs.record(7)
	fs.now = func() time.Time { return time.Now().Add(time.Hour) }
	d = fs.run("doctor", "--offline")
	if !strings.Contains(d.stdout, "7 records behind") || !strings.Contains(d.stdout, "nothing is sending them") {
		t.Errorf("a sink that lags:\n%s", d.stdout)
	}
	var rep doctorReport
	d = fs.run("doctor", "--offline", "--json")
	if err := json.Unmarshal([]byte(d.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Section == "Event forwarding" && strings.HasPrefix(c.Name, "sink hec") {
			found = c.Status == checkWarn && c.Fix != ""
		}
	}
	if !found {
		t.Errorf("no warning with a fix for the sink in %+v", rep.Checks)
	}
	// the collector is not there: doctor says so and does not hang
	fs.hec.srv.Close()
	fs.now = time.Now
	d = fs.run("doctor")
	if !strings.Contains(d.stdout, "not reachable") {
		t.Errorf("a sink that does not answer:\n%s", d.stdout)
	}
}

// top says, in its notes, which sink lags and which stopped at a break.
func TestTopNotesALaggingSink(t *testing.T) {
	fs := newForwardSandbox(t)
	src := &topSource{fwdRoot: fs.home}
	if notes := src.forwardNotes(time.Now()); len(notes) != 0 {
		t.Fatalf("notes before anything ran: %q", notes)
	}
	fs.record(10)
	fs.mustRun("forward", "--to", "hec", "--once")
	fs.record(7)
	src = &topSource{fwdRoot: fs.home}
	// a forwarder that has just worked is not lagging: records wait for its next poll
	if notes := src.forwardNotes(time.Now()); len(notes) != 0 {
		t.Errorf("a sink that was just served: %q", notes)
	}
	src = &topSource{fwdRoot: fs.home}
	notes := src.forwardNotes(time.Now().Add(time.Hour))
	if len(notes) != 1 || notes[0] != "forwarding: 7 behind (hec)" {
		t.Errorf("notes %q", notes)
	}
	// cached for a moment
	fs.record(1)
	if again := src.forwardNotes(time.Now().Add(time.Hour + time.Second)); len(again) != 1 || again[0] != notes[0] {
		t.Errorf("a second look within the refresh: %q", again)
	}
	src = &topSource{fwdRoot: fs.home}
	if notes = src.forwardNotes(time.Now().Add(time.Hour)); len(notes) != 1 || notes[0] != "forwarding: 8 behind (hec)" {
		t.Errorf("notes %q", notes)
	}
}
