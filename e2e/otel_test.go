package e2e

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// otelAgent is a stub of Claude Code with OpenTelemetry on: it reads the
// resource attributes 'agent-tag run' put into OTEL_RESOURCE_ATTRIBUTES and
// writes one OTLP JSON logs export request to $E2E_OTLP, the way the
// OpenTelemetry Collector's file exporter does, with the events Claude Code
// documents: a prompt (its text redacted), a tool decision and result, a
// refused tool call and a call whose details were exported.
func otelAgent() int {
	out := os.Getenv("E2E_OTLP")
	if out == "" {
		return 0
	}
	str := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	host, _ := os.Hostname()
	res := []any{str("service.name", "claude-code"), str("host.name", host)}
	for _, pair := range strings.Split(os.Getenv("OTEL_RESOURCE_ATTRIBUTES"), ",") {
		if k, v, ok := strings.Cut(pair, "="); ok {
			if dv, err := url.PathUnescape(v); err == nil {
				v = dv
			}
			res = append(res, str(k, v))
		}
	}
	at := time.Now().UTC()
	rec := func(offset time.Duration, event string, attrs ...map[string]any) map[string]any {
		t := at.Add(offset)
		all := append([]any{str("event.name", event), str("session.id", "otel-sess-1"), str("user.email", "dev@example.com")}, anys(attrs)...)
		return map[string]any{"timeUnixNano": strconv.FormatInt(t.UnixNano(), 10), "severityNumber": 9,
			"body": map[string]any{"stringValue": "claude_code." + event}, "attributes": all}
	}
	req := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": res},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "com.anthropic.claude_code.events"}, "logRecords": []any{
			rec(0, "user_prompt", str("prompt", "<REDACTED>"), map[string]any{"key": "prompt_length", "value": map[string]any{"intValue": "30"}}),
			rec(time.Second, "tool_decision", str("tool_name", "Bash"), str("tool_use_id", "toolu_o1"), str("decision", "accept"), str("source", "config")),
			rec(2*time.Second, "tool_result", str("tool_name", "Bash"), str("tool_use_id", "toolu_o1"), str("success", "true"),
				str("tool_input", `{"command":"FOO=hunter2 git push origin main"}`)),
			rec(3*time.Second, "tool_decision", str("tool_name", "Write"), str("tool_use_id", "toolu_o2"), str("decision", "reject"), str("source", "user_reject")),
		}}},
	}}}
	line, err := json.Marshal(req)
	if err != nil {
		return 1
	}
	if err := os.WriteFile(out, append(line, '\n'), 0o644); err != nil {
		return 1
	}
	return 0
}

func anys(m []map[string]any) []any {
	out := make([]any, len(m))
	for i, v := range m {
		out[i] = v
	}
	return out
}

type otelReconciled struct {
	Processes []struct {
		Role    string `json:"role"`
		Verdict string `json:"verdict"`
	} `json:"processes"`
	Actions *struct {
		Launches []struct {
			LaunchID string   `json:"launch_id"`
			Verdict  string   `json:"verdict"`
			TagID    string   `json:"tag_id"`
			Sources  []string `json:"sources"`
			Calls    int      `json:"calls"`
			Pre      int      `json:"pre"`
			Post     int      `json:"post"`
			Denied   int      `json:"denied"`
			Prompts  int      `json:"prompts"`
			Tools    []struct {
				Tool  string `json:"tool"`
				Count int    `json:"count"`
			} `json:"tools"`
		} `json:"launches"`
		Unattributed int `json:"unattributed"`
		Findings     []struct {
			Finding  string `json:"finding"`
			LaunchID string `json:"launch_id"`
		} `json:"findings"`
	} `json:"actions"`
}

// TestAuditOTel runs a stub agent under 'agent-tag run' that exports the
// OpenTelemetry events of Claude Code to an OTLP JSON file, and a second
// launch of the same tag that exports nothing:
//
//   - 'reconcile --input otel:' joins the first launch's tool calls through the
//     agent_tag.launch_id in its resource attributes and counts them as source
//     otel, without the prompt or the arguments;
//   - the second launch is a verified session with no action record and no
//     OpenTelemetry stream: the finding unaudited-session;
//   - 'audit import' writes the same records to an action log, once, and
//     'reconcile --action-log' on that log gives the same calls;
//   - 'reconcile --format otlp' writes the verdicts as OTLP JSON log records
//     with gen_ai.agent.id, gen_ai.agent.name and agent_tag.* attributes.
func TestAuditOTel(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	agent := selfExe(t)
	id, _ := owner.issue("--kind", "custom", "--agent", "otel-bot", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")
	root := t.TempDir()
	reg := filepath.Join(root, "reg")
	owner.mustDo("publish", "--to", reg, "--launcher", bin)
	srv := serveDir(t, root)
	defer srv.Close()

	dir := t.TempDir()
	otlp := filepath.Join(dir, "claude.otlp.jsonl")
	owner.extra = []string{helperEnv + "=otel", "E2E_OTLP=" + otlp}
	owner.mustDo("run", "--tag", id, "--", agent)
	owner.extra = []string{helperEnv + "=otel"} // the second launch exports nothing
	owner.mustDo("run", "--tag", id, "--", agent)

	var starts []launchRecord
	for _, r := range owner.launchLog() {
		if r.Event == "start" {
			starts = append(starts, r)
		}
	}
	if len(starts) != 2 || starts[0].LaunchID == starts[1].LaunchID {
		t.Fatalf("the launch log has %d start records, want two with different launch ids: %+v", len(starts), starts)
	}
	data := string(readFile(t, otlp))
	if !strings.Contains(data, `"agent_tag.launch_id"`) || !strings.Contains(data, starts[0].LaunchID) || !strings.Contains(data, id) {
		t.Fatalf("the stub's OTLP file lacks the resource attributes 'run' set:\n%s", data)
	}

	user := proc.CurrentUser()
	acct := map[string]string{"id": user.ID, "name": user.Name}
	var lines []byte
	for _, s := range starts {
		for _, e := range []edrEvent{
			{Source: "edr", Device: host, PID: s.LauncherPID, Start: s.LauncherStart, Image: bin, SHA256: sha256File(t, bin),
				CommandLine: bin + " run --tag " + id + " -- " + agent, Account: acct},
			{Source: "edr", Device: host, PID: s.ChildPID, Start: s.ChildStart, PPID: s.LauncherPID, ParentStart: s.LauncherStart,
				Image: agent, SHA256: sha256File(t, agent), CommandLine: agent, Account: acct},
		} {
			line, _ := json.Marshal(e)
			lines = append(append(lines, line...), '\n')
		}
	}
	edr := filepath.Join(dir, "edr.ndjson")
	if err := os.WriteFile(edr, lines, 0o644); err != nil {
		t.Fatal(err)
	}
	launchLog := filepath.Join(filepath.Dir(owner.active), "launches.jsonl")

	analyst := newEnv(t, bin)
	analyst.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	base := []string{"reconcile", "--registry", srv.URL + "/reg", "--me", kid, "--input", "launchlog:" + launchLog, "--input", "events:" + edr}
	args := append(append([]string(nil), base...), "--input", "otel:"+otlp)

	var rep otelReconciled
	if err := json.Unmarshal([]byte(analyst.mustDo(append(args, "--format", "json")...)), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Actions == nil || len(rep.Actions.Launches) != 1 {
		t.Fatalf("reconcile has no action section for the launch the OTLP file names: %+v", rep.Actions)
	}
	l := rep.Actions.Launches[0]
	if l.LaunchID != starts[0].LaunchID || l.Verdict != "verified" || l.TagID != id || len(l.Sources) != 1 || l.Sources[0] != "otel" {
		t.Errorf("the OTLP file's calls are of launch %s, verdict %s, tag %s, sources %v; want launch %s verified under %s from otel", l.LaunchID, l.Verdict, l.TagID, l.Sources, starts[0].LaunchID, id)
	}
	// A decision and a result for one call and a decision that refused another: two before-records
	// (one denied), one after-record, one prompt that is no tool call.
	if l.Calls != 2 || l.Pre != 2 || l.Post != 1 || l.Denied != 1 || l.Prompts != 1 {
		t.Errorf("the launch's calls: %+v", l)
	}
	if rep.Actions.Unattributed != 0 {
		t.Errorf("%d records without a launch", rep.Actions.Unattributed)
	}
	var unaudited []string
	for _, f := range rep.Actions.Findings {
		if f.Finding == "unaudited-session" {
			unaudited = append(unaudited, f.LaunchID)
		}
	}
	if len(unaudited) != 1 || unaudited[0] != starts[1].LaunchID {
		t.Errorf("unaudited-session findings %v, want only the second launch %s", unaudited, starts[1].LaunchID)
	}
	md := analyst.mustDo(args...)
	for _, want := range []string{"## Agent actions (tool calls)", "Bash 1, Write 1", "otel", "unaudited-session", starts[1].LaunchID} {
		if !strings.Contains(md, want) {
			t.Errorf("the Markdown report lacks %q:\n%s", want, md)
		}
	}
	for _, secret := range []string{"hunter2", "dev@example.com", "REDACTED", "origin main"} {
		if strings.Contains(md, secret) {
			t.Errorf("%q reached the report", secret)
		}
	}

	// 'audit import' writes the records to an action log, and importing twice adds nothing.
	logPath := filepath.Join(dir, "imported.jsonl")
	out := analyst.mustDo("audit", "import", "otel:"+otlp, "--log", logPath)
	if !strings.Contains(out, "imported 4 action records") {
		t.Errorf("audit import said %q", out)
	}
	if out := analyst.mustDo("audit", "import", "otel:"+otlp, "--log", logPath); !strings.Contains(out, "imported 0 action records") || !strings.Contains(out, "4 were already there") {
		t.Errorf("a second import said %q", out)
	}
	imported := readFile(t, logPath)
	for i, line := range bytes.Split(bytes.TrimSpace(imported), []byte("\n")) {
		r, _, err := audit.Decode(line)
		if err != nil {
			t.Fatalf("imported line %d: %v", i, err)
		}
		if r.Source != audit.SourceOTel || r.LaunchID != starts[0].LaunchID || r.TagID != id || r.SessionID != "otel-sess-1" || r.Args != "" || r.ArgsSHA256 != "" {
			t.Errorf("imported record %d: %+v", i, r)
		}
	}
	for _, secret := range []string{"hunter2", "dev@example.com", "REDACTED", "origin main"} {
		if bytes.Contains(imported, []byte(secret)) {
			t.Errorf("%q reached the action log:\n%s", secret, imported)
		}
	}
	var viaLog otelReconciled
	if err := json.Unmarshal([]byte(analyst.mustDo(append(append([]string(nil), base...), "--action-log", logPath, "--format", "json")...)), &viaLog); err != nil {
		t.Fatal(err)
	}
	if viaLog.Actions == nil || len(viaLog.Actions.Launches) != 1 || viaLog.Actions.Launches[0].Calls != l.Calls || viaLog.Actions.Launches[0].Prompts != l.Prompts {
		t.Errorf("the imported log gives other calls than the OTLP file: %+v", viaLog.Actions)
	}

	// The same OTLP file, compressed: the same report and the same action records.
	gzOTLP := otlp + ".gz"
	var zbuf bytes.Buffer
	zw := gzip.NewWriter(&zbuf)
	if _, err := zw.Write(readFile(t, otlp)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gzOTLP, zbuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	plainJSON := analyst.mustDo(append(append([]string(nil), args...), "--format", "json")...)
	gzArgs := append(append([]string(nil), base...), "--input", "otel:"+gzOTLP)
	gzJSON := analyst.mustDo(append(gzArgs, "--format", "json")...)
	if got := strings.ReplaceAll(gzJSON, "claude.otlp.jsonl.gz", "claude.otlp.jsonl"); got != plainJSON {
		t.Errorf("reconcile of the compressed OTLP file differs from the plain one:\n--- compressed\n%s\n--- plain\n%s", got, plainJSON)
	}
	gzLog := filepath.Join(dir, "imported-gz.jsonl")
	if out := analyst.mustDo("audit", "import", "otel:"+gzOTLP, "--log", gzLog); !strings.Contains(out, "imported 4 action records") {
		t.Errorf("audit import of the compressed file said %q", out)
	}
	if !bytes.Equal(readFile(t, gzLog), imported) {
		t.Errorf("audit import of the compressed OTLP file wrote other records than the plain file:\n%s\n%s", readFile(t, gzLog), imported)
	}

	// The verdicts as OTLP JSON log records.
	var req struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []otlpKV `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				LogRecords []struct {
					EventName  string   `json:"eventName"`
					Attributes []otlpKV `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	otlpOut := analyst.mustDo(append(append([]string(nil), args...), "--format", "otlp")...)
	if strings.Count(strings.TrimSpace(otlpOut), "\n") != 0 {
		t.Errorf("--format otlp is one export request on one line:\n%s", otlpOut)
	}
	if err := json.Unmarshal([]byte(otlpOut), &req); err != nil || len(req.ResourceLogs) != 1 {
		t.Fatalf("not an OTLP JSON logs request: %v\n%s", err, otlpOut)
	}
	verdicts, findings := 0, 0
	for _, rl := range req.ResourceLogs[0].ScopeLogs[0].LogRecords {
		attrs := map[string]string{}
		for _, kv := range rl.Attributes {
			attrs[kv.Key] = kv.Value.String
		}
		switch rl.EventName {
		case otel.EventVerdict:
			verdicts++
			if attrs[otel.KeyVerdict] != "verified" || attrs[otel.KeyAgentID] != id || attrs[otel.KeyAgentName] != "otel-bot" || attrs[otel.KeyLaunchID] == "" {
				t.Errorf("a verdict record: %v", attrs)
			}
		case otel.EventFinding:
			findings++
			if attrs[otel.KeyFinding] != "unaudited-session" || attrs[otel.KeyLaunchID] != starts[1].LaunchID {
				t.Errorf("a finding record: %v", attrs)
			}
		}
	}
	if verdicts != 2 || findings != 1 {
		t.Errorf("%d verdict records and %d finding records, want 2 and 1", verdicts, findings)
	}
}

type otlpKV struct {
	Key   string `json:"key"`
	Value struct {
		String string `json:"stringValue"`
	} `json:"value"`
}
