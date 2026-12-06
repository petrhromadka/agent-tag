package reconcile_test

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// The list of problems is capped, so the count of skipped lines of a gateway
// log is kept apart: it is exact, and it names the commonest reason without
// the value in it.
func TestSkippedGatewayLinesAreCountedExactlyWithTheirReason(t *testing.T) {
	var log strings.Builder
	const bad = 1500 // more than the problems the report lists
	for i := range bad {
		log.WriteString(`{"v":1,"time":"2026-12-01T10:00:00Z","decision":"forwarded","verdict":"none` + strings.Repeat("x", i%7) + `"}` + "\n")
	}
	log.WriteString("not json\n")
	log.WriteString(`{"v":1,"time":"2026-12-01T10:00:00Z","decision":"forwarded","verdict":"untagged"}` + "\n")

	r := reconcile.New(reconcile.Config{})
	if err := r.ReadGatewayLog(strings.NewReader(log.String()), "gateway.jsonl"); err != nil {
		t.Fatal(err)
	}
	rep := r.Finish()
	var in *reconcile.Input
	for i := range rep.Inputs {
		if rep.Inputs[i].Format == reconcile.GatewayFormat {
			in = &rep.Inputs[i]
		}
	}
	if in == nil {
		t.Fatalf("no gateway input in %+v", rep.Inputs)
	}
	if in.Events != 1 || in.Skipped != bad+1 || in.SkippedWhy != "unknown verdict" {
		t.Errorf("input = %+v, want 1 event, %d skipped, why %q", *in, bad+1, "unknown verdict")
	}
	if len(rep.Problems) > 1001 {
		t.Errorf("%d problems listed: the list is meant to be capped", len(rep.Problems))
	}
}

func TestAGatewayLogWithoutSkippedLinesSaysNothingOfThem(t *testing.T) {
	r := reconcile.New(reconcile.Config{})
	if err := r.ReadGatewayLog(strings.NewReader(`{"v":1,"time":"2026-12-01T10:00:00Z","decision":"forwarded","verdict":"untagged"}`+"\n"), "gateway.jsonl"); err != nil {
		t.Fatal(err)
	}
	for _, in := range r.Finish().Inputs {
		if in.Skipped != 0 || in.SkippedWhy != "" {
			t.Errorf("input %+v has skipped lines", in)
		}
	}
}
