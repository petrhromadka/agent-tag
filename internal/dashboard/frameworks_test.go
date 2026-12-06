package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// TestFrameworksReachTheDetailView: an agent row carries its framework ids in
// /api/scan, and /api/frameworks names every id the mapping uses, so the
// detail view can show "AML.T0074 Masquerading". The endpoint is read-only
// like the rest and needs the token.
func TestFrameworksReachTheDetailView(t *testing.T) {
	row := reconcile.Row{Device: "d", PID: 10, Start: "2026-12-01T10:00:00Z", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid,
		Reason: reconcile.ReasonRevoked, Name: "claude"}
	row.Frameworks = reconcile.FrameworksOf(&row)
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 1, ClaimInvalid: 1}, Processes: []reconcile.Row{row}}
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		return &ScanResult{Time: time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC), Device: "d", Report: rep}, nil
	}})

	var scan struct {
		Agents []struct {
			Frameworks *framework.Refs `json:"frameworks"`
		} `json:"agents"`
	}
	w := get(t, s, "/api/scan", bearer)
	if err := json.Unmarshal(w.Body.Bytes(), &scan); err != nil || len(scan.Agents) != 1 || scan.Agents[0].Frameworks == nil {
		t.Fatalf("scan: %v %s", err, w.Body.String())
	}
	ids := scan.Agents[0].Frameworks.IDs()

	w = get(t, s, "/api/frameworks", bearer)
	if w.Code != http.StatusOK {
		t.Fatalf("/api/frameworks = %d", w.Code)
	}
	var names map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &names); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if names[id] == "" {
			t.Errorf("/api/frameworks has no name for %s, which the agent row carries", id)
		}
	}
	if names["AML.T0012"] != "Valid Accounts" || names["ASI03"] != "Identity and Privilege Abuse" || names["NHI1:2025"] != "Improper Offboarding" {
		t.Errorf("names: %v", names)
	}
	if w := get(t, s, "/api/frameworks", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a token = %d, want 401", w.Code)
	}
}
