package reconcile_test

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// TestFrameworksOnRows: every row whose verdict is not verified carries
// framework ids, every claim-invalid reason of the scenario has its own, and a
// verified agent with no lapse and no finding has none.
func TestFrameworksOnRows(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents})
	seen := map[string]bool{}
	for _, r := range rep.Processes {
		switch r.Verdict {
		case reconcile.Verified:
			if r.Lapse == "" && len(r.Findings) == 0 && r.Frameworks != nil {
				t.Errorf("verified %s/%d has ids %v", r.Device, r.PID, r.Frameworks)
			}
		default:
			if r.Frameworks == nil || r.Frameworks.IsZero() {
				t.Errorf("%s %s %s/%d has no framework ids", r.Verdict, r.Reason, r.Device, r.PID)
			}
		}
		if r.Verdict == reconcile.ClaimInvalid && r.Role == reconcile.RoleAgent {
			seen[r.Reason] = true
		}
	}
	for _, reason := range []string{"launcher-not-genuine", "unknown-tag", "bad-signature", "expired", "revoked", "binding-mismatch:host", "binding-mismatch:user", "binding-mismatch:exe", "binding-mismatch:mode"} {
		if !seen[reason] {
			t.Errorf("the scenario has no agent with reason %q: update this test", reason)
		}
	}
	for _, r := range rep.Processes {
		if r.Reason == "revoked" && r.Role == reconcile.RoleAgent {
			if got := r.Frameworks.String(); got != "AML.T0012 AML.M0026 ASI03 NHI1:2025" {
				t.Errorf("revoked: %q", got)
			}
			return
		}
	}
	t.Error("no revoked agent in the scenario")
}

// TestCSVFrameworks: the lookup table keeps its ten columns, and
// WriteCSVWith adds the frameworks column.
func TestCSVFrameworks(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "events", Path: "testdata/events.ndjson", Read: telemetry.ReadEvents})
	var plain, with bytes.Buffer
	if err := rep.WriteCSV(&plain); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteCSVWith(&with, true); err != nil {
		t.Fatal(err)
	}
	pr, err := csv.NewReader(&plain).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	wr, err := csv.NewReader(&with).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(pr[0]) != 10 || strings.Join(pr[0], ",") != strings.Join(reconcile.CSVHeader, ",") {
		t.Errorf("the plain header is %v", pr[0])
	}
	if len(wr) != len(pr) || len(wr[0]) != 11 || wr[0][10] != "frameworks" {
		t.Fatalf("the header with frameworks is %v (%d rows, want %d)", wr[0], len(wr), len(pr))
	}
	withIDs := 0
	for i := 1; i < len(wr); i++ {
		if strings.Join(wr[i][:10], ",") != strings.Join(pr[i], ",") {
			t.Errorf("row %d differs in its first ten columns", i)
		}
		if wr[i][10] != "" {
			withIDs++
		}
		if (wr[i][3] == reconcile.Untagged || wr[i][3] == reconcile.ClaimInvalid) && wr[i][10] == "" {
			t.Errorf("row %d (%s) has no ids", i, wr[i][3])
		}
	}
	if withIDs == 0 {
		t.Error("no row has ids")
	}
}
