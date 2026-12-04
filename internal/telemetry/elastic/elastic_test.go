package elastic_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
)

// TestGoldenDefendLinux reads documents of Elastic Defend on Linux as
// NDJSON: mostly flattened dotted keys, one document with nested objects and
// one mixed. Launches have fork and exec records that merge by entity id, and
// the parent of every process is described inline. Defend records no code
// signatures on Linux, so launchers are known by their hashes.
func TestGoldenDefendLinux(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "elastic", Path: "testdata/defend-linux.ndjson", Read: elastic.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "elastic-defend-linux")
}

// TestGoldenDefendWindowsHits reads search hits ({"_index":...,"_source":...},
// one per line, with a byte order mark) of Elastic Defend on Windows: nested
// objects, SIDs, code signatures, no process.start and no parent start (the
// start event's timestamp and the parent's entity id stand in).
func TestGoldenDefendWindowsHits(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "elastic", Path: "testdata/defend-windows-hits.ndjson", Read: elastic.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "elastic-defend-windows")
}

// TestGoldenSysmonSearch reads a whole _search response of Winlogbeat with
// the Sysmon module: ProcessGuid entity ids, DOMAIN and name but no SID, no
// code signature.
func TestGoldenSysmonSearch(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "elastic", Path: "testdata/winlogbeat-sysmon-search.json", Read: elastic.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "elastic-sysmon-search")
}
