package defender_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
)

// cases returns the scenario cases with the given numbers.
func cases(nums ...int) []scenario.Case {
	var out []scenario.Case
	for _, c := range scenario.Cases {
		for _, n := range nums {
			if c.N == n {
				out = append(out, c)
			}
		}
	}
	return out
}

// TestGoldenCSV reads an export of the advanced hunting page saved as CSV
// (UTF-8 BOM, CRLF line ends, every documented column, native columns only:
// no signature of the created process), with the shell, an unrelated process
// and a record that is not a process creation. All cases.
func TestGoldenCSV(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "defender", Path: "testdata/export.csv", Read: defender.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "defender-csv")
}

// TestGoldenGraph reads the Microsoft Graph runHuntingQuery response of
// rules/kql/reconcile-export.kql, with the joined signer columns. All cases.
func TestGoldenGraph(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "defender", Path: "testdata/graph.json", Read: defender.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "defender-graph")
}

// TestGoldenAPI reads the Defender for Endpoint API response ("Schema" and
// "Results"). Cases 5 to 7: the other host, the revoked and the unknown tag.
func TestGoldenAPI(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "defender", Path: "testdata/mde-api.json", Read: defender.Read})
	scenario.CheckCases(t, rep, cases(5, 6, 7))
	scenario.Golden(t, rep, "defender-api")
}

// TestGoldenArray reads a plain JSON array of rows: the npm shim chain of
// case 8 (cmd.exe running claude.cmd, then node.exe), case 10, an unrelated
// process and a record that is not a process creation.
func TestGoldenArray(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "defender", Path: "testdata/array.json", Read: defender.Read})
	scenario.CheckCases(t, rep, cases(8, 10))
	scenario.Golden(t, rep, "defender-array")
}
