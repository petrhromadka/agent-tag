package otel

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// golden compares got with testdata/<name>, or rewrites it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/telemetry/otel -update)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the golden file (go test ./internal/telemetry/otel -update rewrites it)\n--- got ---\n%s--- want ---\n%s", name, got, want)
	}
}

// read maps a fixture and returns its action records as JSON lines, and the
// stats and the streams.
func read(t *testing.T, name string) (lines string, st Stats, events []Event) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b strings.Builder
	st, err = Read(f, func(n int, err error) { t.Errorf("line %d: %v", n, err) }, func(ev Event) {
		events = append(events, ev)
		if ev.Rec == nil {
			return
		}
		// What 'audit import' and the reconciler's validator would take.
		line, err := json.Marshal(ev.Rec)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := audit.Decode(line); err != nil {
			t.Errorf("the mapped record is not a valid action record: %v\n%s", err, line)
		}
		b.Write(line)
		b.WriteByte('\n')
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String(), st, events
}

// A recorded session of Claude Code (events as the vendor documents them,
// https://code.claude.com/docs/en/monitoring-usage) maps to the action
// records the hook would have written.
func TestClaudeCodeSessionMapsToActionRecords(t *testing.T) {
	lines, st, events := read(t, "claude-code-session.otlp.jsonl")
	golden(t, "claude-code-session.actions.golden", lines)
	if st.Lines != 3 || st.Records != 14 || st.Mapped != 13 || st.Known != 1 || st.Other != 0 {
		t.Errorf("stats %+v: want 3 lines, 14 records, 13 mapped (2 prompts, 5 decisions, 6 results), 1 event that is no tool event", st)
	}
	// Every event names the launch and the tag of the resource, the session and the host.
	for _, ev := range events {
		o := ev.Origin
		if o.LaunchID != "3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b" || o.TagID != "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815" || o.SessionID != "abc123" || o.Host != "build-07" || o.Product != ProductClaudeCode {
			t.Fatalf("origin %+v", o)
		}
	}
}

func TestCodexSessionMapsToActionRecords(t *testing.T) {
	lines, st, events := read(t, "codex-session.otlp.jsonl")
	golden(t, "codex-session.actions.golden", lines)
	if st.Lines != 1 || st.Records != 9 || st.Mapped != 8 || st.Known != 1 {
		t.Errorf("stats %+v", st)
	}
	// Codex has no launch id in this resource: the tag id and the conversation id are the join keys.
	for _, ev := range events {
		if o := ev.Origin; o.LaunchID != "" || o.TagID == "" || o.SessionID != "0198-conv-7" || o.Product != ProductCodex {
			t.Fatalf("origin %+v", o)
		}
	}
}

// Nothing an agent redacted, and nothing it did not redact but the hook does
// not record either, reaches a record: prompt text, arguments, output, error
// messages, the user's e-mail address.
func TestRedactedFieldsStayRedacted(t *testing.T) {
	for _, file := range []string{"claude-code-session.otlp.jsonl", "codex-session.otlp.jsonl"} {
		lines, _, _ := read(t, file)
		for _, secret := range []string{"SECRET", "hunter2", "dev@example.com", "REDACTED", "Bearer", "api.example.com/v1", "old_string", "git status", "rm -rf"} {
			if strings.Contains(lines, secret) {
				t.Errorf("%s: %q reached the action records:\n%s", file, secret, lines)
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
			var r audit.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			if r.Args != "" || r.ArgsSHA256 != "" {
				t.Errorf("%s: a record holds the arguments or their digest: %s", file, line)
			}
			if r.Source != audit.SourceOTel {
				t.Errorf("%s: record is not marked source otel: %s", file, line)
			}
		}
	}
	// With the details off, the record has no summary at all: nothing is invented.
	lines, _, _ := read(t, "claude-code-session.otlp.jsonl")
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var r audit.Record
		_ = json.Unmarshal([]byte(line), &r)
		if (r.CallID == "toolu_01ABC123" || r.CallID == "toolu_02DEF456") && r.Summary != "" {
			t.Errorf("tool details were off, but the record has a summary %q: %s", r.Summary, line)
		}
	}
}

// With the tool details on (OTEL_LOG_TOOL_DETAILS=1) the summary is what the
// hook would record: the program, the path, the MCP server and tool.
func TestToolDetailsGiveTheHooksSummary(t *testing.T) {
	lines, _, _ := read(t, "claude-code-session.otlp.jsonl")
	want := map[string][2]string{
		"toolu_05MNO345": {"shell", "curl"},
		"toolu_06PQR678": {"file", "/work/src/main.go"},
		"toolu_07STU901": {"mcp", "memory/create_entities"},
	}
	got := 0
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var r audit.Record
		_ = json.Unmarshal([]byte(line), &r)
		if w, ok := want[r.CallID]; ok && r.Phase == audit.Post {
			got++
			if r.Class != w[0] || r.Summary != w[1] {
				t.Errorf("%s: class %q summary %q, want %v", r.CallID, r.Class, r.Summary, w)
			}
		}
	}
	if got != 3 {
		t.Errorf("%d of the 3 detailed results found", got)
	}
}

func TestDecisionsAndStatuses(t *testing.T) {
	lines, _, _ := read(t, "claude-code-session.otlp.jsonl")
	type k struct{ call, phase string }
	recs := map[k]audit.Record{}
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var r audit.Record
		_ = json.Unmarshal([]byte(line), &r)
		recs[k{r.CallID, r.Phase}] = r
	}
	if r := recs[k{"toolu_03GHI789", "pre"}]; r.Decision != audit.Deny {
		t.Errorf("a rejected tool call is a deny: %+v", r)
	}
	if r := recs[k{"toolu_04JKL012", "post"}]; r.Status != audit.StatusError || r.Class != audit.ClassMCP {
		t.Errorf("a failed MCP call (tool_source mcp): %+v", r)
	}
	if r := recs[k{"toolu_01ABC123", "post"}]; r.Status != audit.StatusOK || r.ArgsBytes != 22 {
		t.Errorf("a result: %+v", r)
	}

	lines, _, _ = read(t, "codex-session.otlp.jsonl")
	byCall := map[k]audit.Record{}
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var r audit.Record
		_ = json.Unmarshal([]byte(line), &r)
		byCall[k{r.CallID, r.Phase}] = r
	}
	for call, want := range map[string]string{"call_aaa1": audit.Allow, "call_bbb2": audit.Deny, "call_ccc3": audit.Allow} {
		if got := byCall[k{call, "pre"}].Decision; got != want {
			t.Errorf("%s: decision %q, want %q", call, got, want)
		}
	}
	if r := byCall[k{"call_aaa1", "post"}]; r.Summary != "git" || r.Class != audit.ClassShell || r.Status != audit.StatusOK {
		t.Errorf("a Codex command (an argument vector under bash -lc) is its program: %+v", r)
	}
	if r := byCall[k{"call_ccc3", "post"}]; r.Status != audit.StatusError {
		t.Errorf("a failed Codex command: %+v", r)
	}
	if r := byCall[k{"call_ddd4", "post"}]; r.Class != audit.ClassMCP || r.MCPServer != "memory" {
		t.Errorf("a Codex MCP call: %+v", r)
	}
}

// A decision word the importer does not know is not recorded as allowed.
func TestUnknownDecisionIsNotAllow(t *testing.T) {
	res := Resource{Attrs: map[string]string{"agent_tag.launch_id": "3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b"}}
	for product, name := range map[string]string{ProductClaudeCode: "claude_code.tool_decision", ProductCodex: "codex.tool_decision"} {
		ev, ok := Map(res, LogRecord{Time: time.Unix(1, 0), EventName: name, Attrs: map[string]string{"tool_name": "x", "decision": "maybe"}})
		if !ok || ev.Rec == nil || ev.Rec.Decision != audit.Ask {
			t.Errorf("%s: %+v", product, ev.Rec)
		}
	}
}

func TestOtherSourcesAreLeftOut(t *testing.T) {
	lines, st, events := read(t, "mixed.otlp.jsonl")
	if st.Other != 1 || st.Lines != 3 {
		t.Errorf("stats %+v: the checkout-api record is of another source", st)
	}
	for _, ev := range events {
		if ev.Origin.Product == "" {
			t.Errorf("an event of no known product: %+v", ev)
		}
	}
	if strings.Contains(lines, "order") {
		t.Errorf("a record of another source was mapped:\n%s", lines)
	}
}

func TestBadInputIsReportedNotFatal(t *testing.T) {
	in := "not json\n" + `{"resourceLogs":[]}` + "\n" + `{"nothing":1}` + "\n\n"
	var bad []int
	st, err := Read(strings.NewReader(in), func(n int, _ error) { bad = append(bad, n) }, func(Event) {})
	if err != nil || len(bad) != 2 || bad[0] != 1 || bad[1] != 3 || st.Lines != 3 {
		t.Errorf("err %v, bad lines %v, stats %+v", err, bad, st)
	}
}

// Numbers, times and values in the other encodings of the OTLP JSON mapping.
func TestDecodesTheEncodingsOfOTLPJSON(t *testing.T) {
	line := `{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"h"}}]},"scopeLogs":[{"logRecords":[` +
		`{"timeUnixNano":1796551200000000000,"severityNumber":"SEVERITY_NUMBER_INFO","eventName":"codex.tool_result","attributes":[` +
		`{"key":"i","value":{"intValue":"42"}},{"key":"b","value":{"boolValue":true}},{"key":"d","value":{"doubleValue":1.5}},` +
		`{"key":"a","value":{"arrayValue":{"values":[{"stringValue":"x"},{"intValue":"2"}]}}},` +
		`{"key":"m","value":{"kvlistValue":{"values":[{"key":"k","value":{"stringValue":"v"}}]}}},{"key":"empty","value":{}}]},` +
		`{"observedTimeUnixNano":"1796551201000000000","body":{"stringValue":"claude_code.tool_result"}},{"timeUnixNano":"junk"}]}]}]}`
	var got []LogRecord
	if err := Decode([]byte(line), func(_ Resource, r LogRecord) { got = append(got, r) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d records", len(got))
	}
	r := got[0]
	if r.Time.UTC().Format(time.RFC3339) != "2026-12-06T10:00:00Z" || r.EventName != "codex.tool_result" ||
		r.Attrs["i"] != "42" || r.Attrs["b"] != "true" || r.Attrs["d"] != "1.5" || r.Attrs["a"] != `["x",2]` || r.Attrs["m"] != `{"k":"v"}` {
		t.Errorf("record %+v", r)
	}
	if _, ok := r.Attrs["empty"]; ok {
		t.Error("an empty value is not an attribute")
	}
	if got[1].Time.UTC().Format(time.RFC3339) != "2026-12-06T10:00:01Z" || got[1].Body != "claude_code.tool_result" {
		t.Errorf("the observed time stands in for the time: %+v", got[1])
	}
	if !got[2].Time.IsZero() {
		t.Errorf("a time that is not a number is no time: %+v", got[2])
	}
}

// Hostile input: huge values and deep nesting are cut, never allocated.
func TestHostileValuesAreBounded(t *testing.T) {
	deep := strings.Repeat(`{"arrayValue":{"values":[`, 50) + `{"stringValue":"x"}` + strings.Repeat(`]}}`, 50)
	long := strings.Repeat("a", 1<<20)
	line := `{"resourceLogs":[{"resource":{"attributes":[]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1","attributes":[` +
		`{"key":"deep","value":` + deep + `},{"key":"long","value":{"stringValue":"` + long + `"}}]}]}]}]}`
	n := 0
	if err := Decode([]byte(line), func(_ Resource, r LogRecord) {
		n++
		if len(r.Attrs["long"]) != maxValue {
			t.Errorf("a 1 MiB value is kept at %d bytes", len(r.Attrs["long"]))
		}
		if len(r.Attrs["deep"]) > 1000 {
			t.Errorf("deep nesting is not cut: %d bytes", len(r.Attrs["deep"]))
		}
	}); err != nil || n != 1 {
		t.Fatalf("err %v, %d records", err, n)
	}
}

func TestVerdictsAsOTLPLogRecords(t *testing.T) {
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	started := time.Date(2026, 12, 6, 9, 30, 0, 0, time.UTC)
	tag := "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
	verdicts := []Verdict{
		{Time: at, Started: started, Device: "build-07", PID: 4243, Image: "/usr/local/bin/claude", Verdict: "verified", Mine: true, TagID: tag,
			KID: "56475aa75463474c0285df5dbf2bcab7", Owner: "Platform team", Agent: "release-bot", LaunchID: "3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b", Launch: "run", CatalogAgent: "Claude Code"},
		{Time: at, Started: started, Device: "build-07", PID: 5002, Verdict: "claim-invalid", Reason: "launcher-not-genuine", ClaimsMyKey: true, TagID: tag, Owner: "Platform team", Agent: "release-bot"},
		{Time: at, Device: "build-07", PID: 7420, Verdict: "untagged", CatalogAgent: "Aider"},
		{Time: at, Started: started, Device: "laptop", PID: 99, Verdict: "verified", TagID: tag, Agent: "review-bot", Lapse: "revoked"},
	}
	findings := []Finding{
		{Time: at, Device: "build-07", Finding: "unaudited-session", LaunchID: "0f3a9c5e17d24b68a1b2c3d4e5f60718", TagID: tag, Detail: "the verified agent review-bot has no action record and no OpenTelemetry stream"},
		{Time: at, Finding: "unknown-launch", LaunchID: "deadbeefdeadbeefdeadbeefdeadbeef", Detail: "4 tool calls under a launch nobody knows", Calls: 4},
	}
	var b bytes.Buffer
	if err := WriteLogs(&b, "0.53.0", verdicts, findings); err != nil {
		t.Fatal(err)
	}
	golden(t, "verdicts.otlp.golden", b.String())

	// The output is one line that the reader reads back, record for record.
	if strings.Count(b.String(), "\n") != 1 {
		t.Error("one export request per line")
	}
	var back []LogRecord
	if err := Decode(b.Bytes(), func(_ Resource, r LogRecord) { back = append(back, r) }); err != nil {
		t.Fatal(err)
	}
	if len(back) != 6 {
		t.Fatalf("%d records read back, want 4 verdicts and 2 findings", len(back))
	}
	for _, r := range back {
		if r.EventName != EventVerdict && r.EventName != EventFinding {
			t.Errorf("event name %q", r.EventName)
		}
	}
	// A claim that does not hold is not the agent's identity.
	for _, r := range back {
		if r.Attrs[KeyVerdict] == "claim-invalid" {
			if _, ok := r.Attrs[KeyAgentID]; ok || r.Attrs[KeyClaimedTag] != tag {
				t.Errorf("a claim that fails must not be gen_ai.agent.id: %v", r.Attrs)
			}
			if _, ok := r.Attrs[KeyAgentName]; ok {
				t.Errorf("a claim that fails has no gen_ai.agent.name: %v", r.Attrs)
			}
		}
		if r.Attrs[KeyVerdict] == "verified" && (r.Attrs[KeyAgentID] != tag || r.Attrs[KeyAgentName] == "") {
			t.Errorf("a verified agent carries gen_ai.agent.id and gen_ai.agent.name: %v", r.Attrs)
		}
	}
}
