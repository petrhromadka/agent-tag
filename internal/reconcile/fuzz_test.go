package reconcile_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/github"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// fuzzCatalog is the built-in catalog, shared by every iteration.
var fuzzCatalog = catalog.Default()

// reconcileInputs are the files one FuzzReconcile run reads: process telemetry
// in the normalized event format, a launch log, a gateway log, an action log,
// an OpenTelemetry export and a GitHub audit log.
type reconcileInputs struct{ events, launches, gateway, actions, otel, audit []byte }

// reconcileRun reads the inputs the way 'agent-tag reconcile' does (a reader's
// error ends that input only) and returns the report.
func reconcileRun(cfg reconcile.Config, in reconcileInputs) *reconcile.Report {
	cfg.Catalog = fuzzCatalog // parsed once: the catalog is read-only and parsing it dominates a run
	r := reconcile.New(cfg)
	_ = telemetry.ReadEvents(bytes.NewReader(in.events), r.AddInput("events", "events.ndjson", ""))
	_ = launches.Read(bytes.NewReader(in.launches), r.AddInput("launchlog", "launches.jsonl", ""))
	_ = r.ReadGatewayLog(bytes.NewReader(in.gateway), "gateway.jsonl")
	_ = r.ReadActionLog(bytes.NewReader(in.actions), "actions.jsonl")
	_ = r.ReadOTel(bytes.NewReader(in.otel), "otel.jsonl")
	ci := r.AddCloud(reconcile.AuditFormat, "audit.json")
	st, _ := github.Read(bytes.NewReader(in.audit), ci.Add)
	ci.Done(st, "")
	return r.Finish()
}

// writeAll renders the report in every output format, into memory.
func writeAll(t *testing.T, rep *reconcile.Report) []byte {
	t.Helper()
	var js bytes.Buffer
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !json.Valid(js.Bytes()) {
		t.Fatalf("the report is not JSON: %q", js.Bytes())
	}
	now := scenario.Now
	for name, write := range map[string]func(io.Writer) error{
		"csv":      rep.WriteCSV,
		"csv+":     func(w io.Writer) error { return rep.WriteCSVWith(w, true) },
		"markdown": rep.WriteMarkdown,
		"otlp":     func(w io.Writer) error { return rep.WriteOTLP(w, "fuzz", now) },
		"ocsf":     func(w io.Writer) error { return rep.WriteSIEM(w, siemfmt.FormatOCSF, now, "fuzz") },
		"cef":      func(w io.Writer) error { return rep.WriteSIEM(w, siemfmt.FormatCEF, now, "fuzz") },
		"leef":     func(w io.Writer) error { return rep.WriteSIEM(w, siemfmt.FormatLEEF, now, "fuzz") },
	} {
		if err := write(io.Discard); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return js.Bytes()
}

// claimed walks decoded report JSON and returns every object that says it is
// verified or of another trusted owner, with the tag id it names ("" for none).
// A finding names the session it is about and no tag, so it is listed only when
// withFindings is set (it must not exist at all when no key is trusted).
func claimed(v any, out *[]string, withFindings bool) {
	switch x := v.(type) {
	case map[string]any:
		if s, _ := x["verdict"].(string); s == reconcile.Verified || s == reconcile.OtherOwner {
			_, isFinding := x["finding"]
			if !isFinding || withFindings {
				id, _ := x["tag_id"].(string)
				*out = append(*out, id)
			}
		}
		for _, e := range x {
			claimed(e, out, withFindings)
		}
	case []any:
		for _, e := range x {
			claimed(e, out, withFindings)
		}
	}
}

func fuzzFile(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// FuzzReconcile: reconciling any telemetry export, launch log, gateway log,
// action log, OpenTelemetry export and cloud audit log, together, never
// panics, writes nothing to disk (the run happens in an empty directory that
// must be empty again), renders every output format, and never calls an agent
// verified, or of another trusted owner, unless its tag verified: with the
// scenario's keys, the row names one of the signed tags that exist (the fuzzer
// holds no private key, so it cannot make another), and with an empty trust
// set no row anywhere in the report claims either verdict. The seeds are the
// inputs of the golden scenarios.
func FuzzReconcile(f *testing.F) {
	events := fuzzFile(f, "testdata/events.ndjson")
	launchlog := fuzzFile(f, "testdata/gateway.launches.jsonl")
	gateway := fuzzFile(f, "testdata/gateway.jsonl")
	audit := fuzzFile(f, "testdata/cloud.audit.json")
	otel := fuzzFile(f, "../telemetry/otel/testdata/claude-code-session.otlp.jsonl")
	action := []byte(`{"v":1,"time":"2026-12-01T10:01:30.5Z","phase":"pre","tool":"Bash","decision":"allow","launch_id":"1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a","tag_id":"` + scenario.T1 + `","args":{"command":"ls"}}` + "\n")
	f.Add(events, launchlog, gateway, action, otel, audit)
	f.Add(events, launchlog, []byte(nil), []byte(nil), []byte(nil), []byte(nil))
	f.Add(fuzzFile(f, "testdata/configgate.events.ndjson"), fuzzFile(f, "testdata/configgate.launches.jsonl"), []byte(nil), action, []byte(nil), []byte(nil))
	f.Add(fuzzFile(f, "testdata/s1ngularity.ndjson"), []byte(nil), []byte(nil), []byte(nil), []byte(nil), []byte(nil))
	f.Add([]byte("not json\n{}\n[]\n\x00"), []byte("{\n"), []byte(`{"launch_id":1}`), []byte(`{"v":1}`), []byte(`{"resourceLogs":[]}`), []byte(`[{"action":"x"}]`))
	known := map[string]bool{}
	for id := range scenario.Tags() {
		known[id] = true
	}
	f.Fuzz(func(t *testing.T, events, launchlog, gateway, actions, otel, audit []byte) {
		if len(events)+len(launchlog)+len(gateway)+len(actions)+len(otel)+len(audit) > 1<<18 {
			return
		}
		in := reconcileInputs{events, launchlog, gateway, actions, otel, audit}
		work := t.TempDir()
		t.Chdir(work)
		t.Setenv("TMPDIR", work)
		t.Setenv("HOME", work)

		rep := reconcileRun(scenario.Config(), in)
		var found []string
		var doc any
		if err := json.Unmarshal(writeAll(t, rep), &doc); err != nil {
			t.Fatal(err)
		}
		claimed(doc, &found, false)
		for _, id := range found {
			if !known[id] {
				t.Fatalf("a row is verified or of another owner with tag id %q, which no signed tag has", id)
			}
		}

		// With no key trusted and no tag known, no signature can verify.
		bare := reconcile.Config{Trust: tag.TrustSet{}, Now: scenario.Now}
		var none []string
		var bareDoc any
		if err := json.Unmarshal(writeAll(t, reconcileRun(bare, in)), &bareDoc); err != nil {
			t.Fatal(err)
		}
		claimed(bareDoc, &none, true)
		if len(none) > 0 {
			t.Fatalf("%d rows are verified or of another owner although no key is trusted (tag ids %q)", len(none), none)
		}

		entries, err := os.ReadDir(work)
		if err != nil || len(entries) > 0 {
			t.Fatalf("the run left files in its directory (%v): %v", err, entries)
		}
	})
}

// FuzzReconcileOutputStable: the report of the same inputs is the same bytes
// every time, whatever the inputs hold, so that no map order or clock leaks into
// the evidence an analyst compares.
func FuzzReconcileOutputStable(f *testing.F) {
	f.Add(fuzzFile(f, "testdata/events.ndjson"), fuzzFile(f, "testdata/gateway.launches.jsonl"), fuzzFile(f, "testdata/gateway.jsonl"))
	f.Add([]byte("{}\n"), []byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, events, launchlog, gateway []byte) {
		if len(events)+len(launchlog)+len(gateway) > 1<<17 {
			return
		}
		in := reconcileInputs{events: events, launches: launchlog, gateway: gateway}
		a := writeAll(t, reconcileRun(scenario.Config(), in))
		b := writeAll(t, reconcileRun(scenario.Config(), in))
		if !bytes.Equal(a, b) {
			t.Fatalf("two runs over the same inputs differ:\n%s\n%s", a, b)
		}
	})
}
