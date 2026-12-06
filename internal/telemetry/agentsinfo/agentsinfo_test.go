package agentsinfo_test

import (
	"os"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/agentsinfo"
	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
)

// events is the process telemetry of the acceptance world: the verified
// launch of Claude Code on build-1 (case 1 of the scenario, as Windows
// processes) and an untagged Gemini CLI on build-2.
var events = scenario.Input{Format: "events", Path: "testdata/accept.events.ndjson", Read: telemetry.ReadEvents}

// accept reconciles the acceptance world with an inventory export.
func accept(t *testing.T, file string) *reconcile.Report {
	t.Helper()
	return scenario.Run(t, events, scenario.Input{Format: reconcile.InventoryFormat, Path: file, Inventory: agentsinfo.Read})
}

// checkAccept asserts the acceptance of v46: one tagged and one untagged
// agent in the inventory give one verified and one inventoried-untagged.
func checkAccept(t *testing.T, rep *reconcile.Report) {
	t.Helper()
	inv := rep.Inventory
	if inv == nil {
		t.Fatal("no inventory in the report")
	}
	c := inv.Counts
	if c.Profiles != 2 || c.Verified != 1 || c.Untagged != 1 || c.Findings != 1 {
		t.Errorf("counts %+v: want 2 profiles, 1 verified, 1 untagged, 1 finding", c)
	}
	if len(inv.Findings) != 1 {
		t.Fatalf("findings %+v: want one", inv.Findings)
	}
	f := inv.Findings[0]
	if f.Finding != reconcile.FindingInventoriedUntagged || f.Agent != "Gemini CLI" || f.Device != "build-2.example.com" || f.Reason != reconcile.Untagged {
		t.Errorf("finding %+v: want inventoried-untagged for Gemini CLI on build-2", f)
	}
	for _, a := range inv.Agents {
		want := map[string]string{"Claude Code": reconcile.Verified, "Gemini CLI": reconcile.Untagged}[a.Name]
		if a.Verdict != want {
			t.Errorf("%s on %s: verdict %s, want %s", a.Name, a.Device, a.Verdict, want)
		}
	}
}

// TestAcceptCSV reads the table as Microsoft Learn documents it, saved as
// CSV: every column of the reference, the agent in RawAgentInfo.
func TestAcceptCSV(t *testing.T) {
	rep := accept(t, "testdata/accept.csv")
	checkAccept(t, rep)
	scenario.Golden(t, rep, "accept-csv")
}

// TestAcceptGraph reads the Microsoft Graph runHuntingQuery response of
// rules/kql/agentsinfo-export.kql, whose flat columns hold the same profiles.
func TestAcceptGraph(t *testing.T) {
	rep := accept(t, "testdata/accept.graph.json")
	checkAccept(t, rep)
	csv := accept(t, "testdata/accept.csv")
	// The two forms describe the same profiles, so the join is the same.
	a, b := rep.Inventory, csv.Inventory
	if len(a.Agents) != len(b.Agents) {
		t.Fatalf("%d profiles from the export query, %d from the table", len(a.Agents), len(b.Agents))
	}
	for i := range a.Agents {
		x, y := a.Agents[i], b.Agents[i]
		if x.Name != y.Name || x.Device != y.Device || x.Account != y.Account || strings.Join(x.MCPServers, ",") != strings.Join(y.MCPServers, ",") || x.Verdict != y.Verdict {
			t.Errorf("profile %d differs: %+v and %+v", i, x, y)
		}
	}
}

// TestNameColumns reads a profile whose display name is in the column the
// pages about local agents call Name, and one in AgentName.
func TestNameColumns(t *testing.T) {
	for _, col := range []string{"Name", "AgentName"} {
		in := `[{"Timestamp":"2026-12-01T09:00:00Z","AgentId":"a1","` + col + `":"Codex CLI","Platform":"LocalAgents","LifecycleStatus":"Active",` +
			`"RawAgentInfo":{"localAgentMetadata":{"deviceName":"h1","accountName":"u1","autoApprove":"true","trustedProcess":"false"}}}]`
		var got []telemetry.InventoryAgent
		err := agentsinfo.Read(strings.NewReader(in), func(a telemetry.InventoryAgent) error { got = append(got, a); return nil })
		if err != nil {
			t.Fatalf("%s: %v", col, err)
		}
		if len(got) != 1 || got[0].Name != "Codex CLI" || got[0].Device != "h1" || got[0].AutoApprove == nil || !*got[0].AutoApprove || got[0].TrustedProcess == nil || *got[0].TrustedProcess {
			t.Errorf("%s: read %+v", col, got)
		}
	}
}

// TestSkips: rows of other platforms are not local agents, and an export of
// another table is refused with a message that says so.
func TestSkips(t *testing.T) {
	n := 0
	emit := func(telemetry.InventoryAgent) error { n++; return nil }
	if err := agentsinfo.Read(strings.NewReader(`[{"AgentId":"c1","AgentName":"Copilot Cloud Agent","Platform":"Copilot"}]`), emit); err != nil || n != 0 {
		t.Errorf("a cloud agent: %d profiles, %v", n, err)
	}
	err := agentsinfo.Read(strings.NewReader("DeviceName,ProcessId\nh,1\n"), emit)
	if err == nil || !strings.Contains(err.Error(), "not an AgentsInfo export") {
		t.Errorf("an export of another table: %v", err)
	}
	err = agentsinfo.Read(strings.NewReader(`[{"AgentId":"a1","AgentName":"Codex CLI","Platform":"LocalAgents","RawAgentInfo":"{}"}]`), emit)
	if err == nil || !strings.Contains(err.Error(), "no device") {
		t.Errorf("a profile without a device: %v", err)
	}
}

// TestWorld reconciles the shared scenario's Defender export with the
// inventory the KQL tests use (rules/kql/testdata/fixtures/AgentsInfo.csv): a
// profile with a short host name and a domain in the account name, two records
// of one agent, a deleted profile, a cloud agent, an agent the catalog does not
// map. Every finding of the join occurs.
func TestWorld(t *testing.T) {
	rep := scenario.Run(t,
		scenario.Input{Format: "defender", Path: "../defender/testdata/export.csv", Read: defender.Read},
		scenario.Input{Format: reconcile.InventoryFormat, Path: "../../../rules/kql/testdata/fixtures/AgentsInfo.csv", Inventory: agentsinfo.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "world")
}

// profiles writes an inventory of local agents for the acceptance world, as
// the flat columns of rules/kql/agentsinfo-export.kql: one profile per
// "agent|device|account|autoApprove" of specs.
func profiles(specs ...string) string {
	var rows []string
	for i, spec := range specs {
		f := strings.Split(spec, "|")
		rows = append(rows, `{"Timestamp":"2026-12-01T09:0`+string(rune('0'+i))+`:00Z","AgentId":"p`+string(rune('0'+i))+`","AgentName":"`+f[0]+`","Platform":"LocalAgents",`+
			`"LifecycleStatus":"Active","DeviceName":"`+f[1]+`","AccountName":"`+f[2]+`","AccountDomain":"EXAMPLE","TrustedProcess":"true","AutoApprove":"`+f[3]+`"}`)
	}
	return "[" + strings.Join(rows, ",") + "]"
}

// TestFindings exercises each finding of the join on the acceptance world
// (a verified Claude Code of builder on build-1, an untagged Gemini CLI of
// builder on build-2).
func TestFindings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inv      string
		findings []string // finding/reason/agent/device
	}{
		{"auto-approve on a verified agent whose tag does not allow it",
			profiles("Claude Code|build-1.example.com|builder|true", "Gemini CLI|build-2|builder|false"),
			[]string{"inventoried-untagged/untagged/Gemini CLI/build-2", "auto-approve/tag-does-not-allow/Claude Code/build-1.example.com"}},
		{"auto-approve false or not recorded is not a finding",
			profiles("Claude Code|build-1.example.com|builder|false", "Gemini CLI|build-2|builder|"),
			[]string{"inventoried-untagged/untagged/Gemini CLI/build-2"}},
		{"auto-approve on an untagged agent is the untagged finding only",
			profiles("Claude Code|build-1.example.com|builder|false", "Gemini CLI|build-2|builder|true"),
			[]string{"inventoried-untagged/untagged/Gemini CLI/build-2"}},
		{"a verified agent of another account on a device with other profiles",
			profiles("Claude Code|build-1.example.com|someone-else|false", "Gemini CLI|build-2|builder|false"),
			[]string{"inventoried-untagged/no-process/Claude Code/build-1.example.com", "inventoried-untagged/untagged/Gemini CLI/build-2", "tagged-not-inventoried/agent-not-listed/Claude Code/build-1.example.com"}},
		{"a verified agent on a device the inventory does not have",
			profiles("Gemini CLI|build-2.example.com|builder|false"),
			[]string{"inventoried-untagged/untagged/Gemini CLI/build-2.example.com", "tagged-not-inventoried/device-not-in-inventory/Claude Code/build-1.example.com"}},
		{"a profile whose newest record says Uninstalled is gone, and its device has no other profile",
			`[{"AgentId":"p0","AgentName":"Claude Code","Platform":"LocalAgents","LifecycleStatus":"Active","Timestamp":"2026-12-01T09:00:00Z","DeviceName":"build-1","AccountName":"builder"},` +
				`{"AgentId":"p0","AgentName":"Claude Code","Platform":"LocalAgents","LifecycleStatus":"Uninstalled","Timestamp":"2026-12-01T09:30:00Z","DeviceName":"build-1","AccountName":"builder"},` +
				`{"AgentId":"p1","AgentName":"Gemini CLI","Platform":"LocalAgents","LifecycleStatus":"Active","Timestamp":"2026-12-01T09:01:00Z","DeviceName":"build-2","AccountName":"builder"}]`,
			[]string{"inventoried-untagged/untagged/Gemini CLI/build-2", "tagged-not-inventoried/device-not-in-inventory/Claude Code/build-1.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reconcile.New(scenario.Config())
			if err := telemetry.ReadEvents(mustOpen(t, "testdata/accept.events.ndjson"), r.AddInput("events", "accept.events.ndjson", "")); err != nil {
				t.Fatal(err)
			}
			if err := agentsinfo.Read(strings.NewReader(tc.inv), r.AddInventory("agentsinfo", "inline", "")); err != nil {
				t.Fatal(err)
			}
			rep := r.Finish()
			var got []string
			for _, f := range rep.Inventory.Findings {
				got = append(got, f.Finding+"/"+f.Reason+"/"+f.Agent+"/"+f.Device)
			}
			if strings.Join(got, "\n") != strings.Join(tc.findings, "\n") {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.findings, "\n"))
			}
		})
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// TestExportQueryResult reads what the Kusto emulator returns for
// rules/kql/agentsinfo-export.kql (the expected file of the KQL tests, with
// its "name:type" header turned into column names): the columns the query
// projects are the columns the reader consumes.
func TestExportQueryResult(t *testing.T) {
	raw, err := os.ReadFile("../../../rules/kql/testdata/expected/agentsinfo-export.csv")
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(raw), "\n")
	cols := strings.Split(head, ",")
	for i, c := range cols {
		cols[i], _, _ = strings.Cut(c, ":")
	}
	var got []telemetry.InventoryAgent
	err = agentsinfo.Read(strings.NewReader(strings.Join(cols, ",")+"\n"+rest), func(a telemetry.InventoryAgent) error { got = append(got, a); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("%d profiles, want the 6 current local agents of the fixture", len(got))
	}
	codex := got[0]
	if codex.Name != "Codex CLI" || codex.Device != "build-1" || codex.Account.Name != `EXAMPLE\builder` || codex.Account.ID != "S-1-5-21-1000-1000-1000-1001" ||
		codex.AutoApprove == nil || !*codex.AutoApprove || codex.TrustedProcess == nil || !*codex.TrustedProcess || codex.Process != "codex.exe" || codex.Vendor != "OpenAI" {
		t.Errorf("the first profile reads as %+v", codex)
	}
}
