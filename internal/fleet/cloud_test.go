package fleet_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
)

// Cloud agents belong to no host: a directory that holds only a report with a
// cloud section is a fleet with no hosts and the sessions of that section, and
// two reports that name one session list it once.
func TestFleetCloudAgents(t *testing.T) {
	data, err := os.ReadFile("../reconcile/testdata/cloud.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, name := range []string{"audit.20261206T100000Z.json", "again.20261206T110000Z.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := fleet.NewIndex(dir).Refresh(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Hosts) != 0 || m.Cloud == nil {
		t.Fatalf("%d hosts, cloud %v", len(m.Hosts), m.Cloud)
	}
	over, err := m.Overview(now, fleet.DefaultWindow, 7, dir)
	if err != nil {
		t.Fatal(err)
	}
	c := over.Cloud
	if c == nil || c.Sessions != 6 || c.Repos != 3 || c.Verified != 2 || c.Mine != 2 || c.ClaimInvalid != 2 || c.Untagged != 1 || c.OtherOwner != 1 || c.Attention() != 4 {
		t.Fatalf("overview cloud %+v", c)
	}
	if len(c.Rows) != 6 || c.Rows[0].Verdict != "claim-invalid" || c.More != 0 || len(c.RepoRows) != 3 || c.RepoRows[0].Repo != "acme/web" || c.RepoRows[0].Attention != 3 {
		t.Errorf("rows %+v, repos %+v", c.Rows, c.RepoRows)
	}
}
