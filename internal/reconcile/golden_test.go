package reconcile_test

import (
	"os"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// TestGoldenEvents reconciles the scenario written in the normalized event
// format, including the cases only that format can express, and compares
// the outputs byte for byte.
func TestGoldenEvents(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents})
	scenario.Check(t, rep)
	scenario.CheckCases(t, rep, scenario.ExtraCases)
	scenario.Golden(t, rep, "events")
	scenario.GoldenOTLP(t, rep, "events")
}

// TestGoldenGateway reconciles the scenario with a launch log whose start
// records name a gateway and with a gateway log: a verified launch with
// several requests and a rejected replay, a launch the telemetry knows
// elsewhere than the gateway does, an unknown launch id, requests without a
// launch id, a launch that sent nothing through its gateway, and lines that
// are no records. The outputs are compared byte for byte.
func TestGoldenGateway(t *testing.T) {
	rep := gatewayReport(t)
	scenario.Check(t, rep)
	scenario.CheckCases(t, rep, scenario.ExtraCases)
	if rep.LLM == nil || len(rep.LLM.Findings) != 3 {
		t.Errorf("want three gateway findings, got %+v", rep.LLM)
	}
	scenario.Golden(t, rep, "gateway")
	scenario.GoldenOTLP(t, rep, "gateway")
}

// gatewayReport reconciles the events scenario with the gateway fixtures.
func gatewayReport(t *testing.T) *reconcile.Report {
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
	f, err := os.Open("testdata/gateway.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := r.ReadGatewayLog(f, "gateway.jsonl"); err != nil {
		t.Fatal(err)
	}
	return r.Finish()
}
