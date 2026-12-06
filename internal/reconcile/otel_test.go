package reconcile_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// otlpLine is an OTLP JSON logs export request with one resource and the
// Claude Code tool results of calls (tool names), at seconds after
// 2026-12-01T10:02:00Z.
func otlpLine(t *testing.T, resource map[string]string, session string, calls ...string) string {
	t.Helper()
	kv := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	var res, recs []any
	for k, v := range resource {
		res = append(res, kv(k, v))
	}
	for i, tool := range calls {
		ts := strconv.FormatInt(1796119320000000000+int64(i)*1_000_000_000, 10)
		recs = append(recs, map[string]any{"timeUnixNano": ts, "body": map[string]any{"stringValue": "claude_code.tool_result"},
			"attributes": []any{kv("event.name", "tool_result"), kv("session.id", session), kv("tool_name", tool), kv("tool_use_id", fmt.Sprintf("toolu_%s_%d", session, i)), kv("success", "true")}})
	}
	b, err := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{"resource": map[string]any{"attributes": res},
		"scopeLogs": []any{map[string]any{"logRecords": recs}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// otelScenario is the world of TestGoldenGateway: launches 1a1a (tag ...01,
// build-1), 5a5a (same tag, build-2) and 7c7c (tag ...05, build-1).
func otelScenario(t *testing.T) *reconcile.Reconciler {
	t.Helper()
	r := reconcile.New(scenario.Config())
	for _, in := range []struct {
		name string
		read telemetry.Reader
		fmt  string
	}{{"events.ndjson", telemetry.ReadEvents, "events"}, {"gateway.launches.jsonl", launches.Read, "launchlog"}} {
		f, err := os.Open("testdata/" + in.name)
		if err != nil {
			t.Fatal(err)
		}
		err = in.read(f, r.AddInput(in.fmt, in.name, ""))
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
	}
	return r
}

const (
	launchA = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
	launchC = "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c"
	tag1    = "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001"
	tag5    = "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000005"
)

// An OpenTelemetry record joins a launch by the launch id of its resource;
// one without a launch id by its session id, when a record of that session
// has one; failing that by its tag id, when the tag has one launch; what
// is left counts as unattributed.
func TestOTelRecordsJoinLaunches(t *testing.T) {
	r := otelScenario(t)
	for name, in := range map[string]string{
		"with a launch id": otlpLine(t, map[string]string{"agent_tag.launch_id": launchA, "gen_ai.agent.id": tag1, "host.name": "build-1"}, "s1", "Bash", "Read") +
			// The same session without the launch id, as an attached agent's export has it.
			otlpLine(t, map[string]string{"gen_ai.agent.id": tag1, "host.name": "build-1"}, "s1", "Edit"),
		"tag id": otlpLine(t, map[string]string{"gen_ai.agent.id": tag5, "host.name": "build-1"}, "s9", "Bash"),
		"ambiguous tag": otlpLine(t, map[string]string{"gen_ai.agent.id": tag1, "host.name": "build-1"}, "s77", "Bash") +
			otlpLine(t, map[string]string{"host.name": "build-1"}, "s88", "Bash"),
	} {
		if err := r.ReadOTel(strings.NewReader(in), name+".jsonl"); err != nil {
			t.Fatal(err)
		}
	}
	rep := r.Finish()
	if rep.Actions == nil {
		t.Fatal("no action section")
	}
	byLaunch := map[string]reconcile.ActionLaunch{}
	for _, l := range rep.Actions.Launches {
		byLaunch[l.LaunchID] = l
	}
	if l := byLaunch[launchA]; l.Post != 3 || l.Calls != 3 || len(l.Sources) != 1 || l.Sources[0] != "otel" {
		t.Errorf("launch %s: the two records with its launch id and the one that shares their session: %+v", launchA, l)
	}
	if l := byLaunch[launchC]; l.Post != 1 || l.Verdict == "" {
		t.Errorf("launch %s: the record that names only its tag: %+v", launchC, l)
	}
	// The tag of launch 1a1a is also launch 5a5a's: the record that names only it is not joined,
	// and neither is the one that names nothing.
	if rep.Actions.Unattributed != 2 {
		t.Errorf("%d records without a launch, want 2", rep.Actions.Unattributed)
	}
	for _, in := range rep.Inputs {
		if in.Format == reconcile.OTelFormat && in.Events == 0 {
			t.Errorf("input %s read no events", in.File)
		}
	}
}

// A verified launch that no action record and no OpenTelemetry stream names
// is an unaudited session, and only when an audit input was given at all.
func TestUnauditedSession(t *testing.T) {
	plain := otelScenario(t).Finish()
	if plain.Actions != nil {
		t.Fatal("no audit input was given, so there is no action section and no finding")
	}

	r := otelScenario(t)
	// A stream that exports no tool events still counts as a stream.
	stream := `{"resourceLogs":[{"resource":{"attributes":[{"key":"agent_tag.launch_id","value":{"stringValue":"` + launchC + `"}}]},` +
		`"scopeLogs":[{"logRecords":[{"timeUnixNano":"1796119320000000000","body":{"stringValue":"claude_code.api_request"},"attributes":[{"key":"event.name","value":{"stringValue":"api_request"}}]}]}]}]}` + "\n"
	if err := r.ReadOTel(strings.NewReader(stream+otlpLine(t, map[string]string{"agent_tag.launch_id": launchA}, "s1", "Bash")), "claude.jsonl"); err != nil {
		t.Fatal(err)
	}
	rep := r.Finish()
	var got []string
	for _, f := range rep.Actions.Findings {
		if f.Finding == reconcile.FindingUnauditedSession {
			got = append(got, f.LaunchID)
			if f.Device == "" || f.TagID == "" || !strings.Contains(f.Detail, "not audited") {
				t.Errorf("finding %+v", f)
			}
		}
	}
	for _, id := range got {
		if id == launchA || id == launchC {
			t.Errorf("launch %s has records or a stream and is not unaudited: %v", id, got)
		}
	}
	// The scenario's other verified launch has neither.
	if len(got) != 1 || got[0] != "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f" {
		t.Errorf("unaudited sessions %v, want the launch 0f0f...", got)
	}
}
