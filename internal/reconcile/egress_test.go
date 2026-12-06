package reconcile_test

import (
	"os"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
)

func egressInputs() ([]scenario.Input, []scenario.NetInput) {
	return []scenario.Input{{Format: "events", Path: "testdata/egress.events.ndjson", Read: telemetry.ReadEvents}},
		[]scenario.NetInput{{Format: "network", Path: "../telemetry/network/testdata/network-events.ndjson", Read: network.ReadEvents}}
}

// TestGoldenEgress reconciles the egress scenario: a verified agent calling the
// host its tag allows, one calling a host outside its scope, an untagged script,
// and a shared host. It reports exactly one egress-unattributed and one
// egress-outside-scope and none for the shared host.
func TestGoldenEgress(t *testing.T) {
	procs, nets := egressInputs()
	rep := scenario.RunEgress(t, procs, nets)
	scenario.CheckEgress(t, rep, true)
	for _, c := range scenario.EgressCases {
		row := scenario.Verdict(rep, c.Device, 1000*c.N+2)
		if c.N <= 22 && (row == nil || row.Verdict != reconcile.Verified) {
			t.Errorf("case %d (%s): %+v, want a verified agent", c.N, c.What, row)
		}
	}
	scenario.Golden(t, rep, "egress")
	scenario.GoldenSIEM(t, rep, "egress", siemfmt.FormatOCSF)
	scenario.GoldenSIEM(t, rep, "egress", siemfmt.FormatCEF)
	scenario.GoldenSIEM(t, rep, "egress", siemfmt.FormatLEEF)
}

// TestEgressFindingsEveryCase checks the finding of each case by itself.
func TestEgressFindingsEveryCase(t *testing.T) {
	procs, nets := egressInputs()
	rep := scenario.RunEgress(t, procs, nets)
	for _, c := range scenario.EgressCases {
		var got string
		for _, f := range rep.Egress.Findings {
			if f.PID == 1000*c.N+2 && f.Device == c.Device {
				got = f.Finding
			}
		}
		if got != c.Finding {
			t.Errorf("case %d (%s): finding %q, want %q", c.N, c.What, got, c.Finding)
		}
	}
}

func TestEgressOutsideScopeNamesTheEntry(t *testing.T) {
	procs, nets := egressInputs()
	rep := scenario.RunEgress(t, procs, nets)
	for _, f := range rep.Egress.Findings {
		if f.Finding == reconcile.FindingEgressOutsideScope {
			if f.Violation != "hosts allow" || f.TagID != scenario.E1 || f.Verdict != reconcile.Verified {
				t.Errorf("outside-scope finding: %+v", f)
			}
			if f.Frameworks == nil {
				t.Errorf("no framework ids: the finding is in rules/frameworks.json")
			}
		}
	}
}

func egressReport(t *testing.T, mod func(*reconcile.Reconciler), events ...network.Event) *reconcile.Report {
	t.Helper()
	procs, _ := egressInputs()
	r := reconcile.New(scenario.Config())
	for _, in := range procs {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = in.Read(f, r.AddInput(in.Format, "egress.events.ndjson", ""))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	r.MapClient(scenario.Client1, scenario.Device)
	r.MapClient(scenario.Client3, scenario.Device3)
	if mod != nil {
		mod(r)
	}
	add := r.AddNetwork("network", "test", "")
	for _, e := range events {
		if err := add(e); err != nil {
			t.Fatal(err)
		}
	}
	return r.Finish()
}

func at(s string) time.Time {
	t, err := telemetry.ParseTime(s)
	if err != nil {
		panic(err)
	}
	return t
}

// A DNS answer names an address for a limited time.
func TestEgressDNSWindow(t *testing.T) {
	dns := network.Event{Source: "t", Kind: network.KindDNS, Device: scenario.Device3, Client: scenario.Client3, PID: 23002, Start: at("2026-12-01T10:23:00.25Z"),
		Host: "api.openai.com", Answers: []string{"203.0.113.77"}, Time: at("2026-12-01T10:23:10Z")}
	conn := func(when string) network.Event {
		return network.Event{Source: "t", Kind: network.KindConnect, Device: scenario.Device3, Client: scenario.Client3, PID: 23002, Start: at("2026-12-01T10:23:00.25Z"),
			RemoteIP: "203.0.113.77", RemotePort: 443, Time: at(when)}
	}
	within := egressReport(t, nil, dns, conn("2026-12-01T10:27:00Z"))
	if within.Egress.Counts.Matched != 2 {
		t.Errorf("a connection 3m50s after the answer: %d events matched, want both", within.Egress.Counts.Matched)
	}
	late := egressReport(t, nil, dns, conn("2026-12-01T10:30:00Z"))
	if late.Egress.Counts.Matched != 1 {
		t.Errorf("a connection 19m50s after the answer: %d events matched, want the DNS query only", late.Egress.Counts.Matched)
	}
}

// A process id is reused: the traffic belongs to the process that was running.
func TestEgressPIDReuse(t *testing.T) {
	r := reconcile.New(scenario.Config())
	add := r.AddInput("events", "t", "")
	for _, e := range []telemetry.ProcessEvent{
		{Source: "t", Device: "pc-1", PID: 500, Start: at("2026-12-01T09:00:00Z"), Image: "/usr/bin/python3", CommandLine: "python3 old.py"},
		{Source: "t", Device: "pc-1", PID: 500, Start: at("2026-12-01T11:00:00Z"), Image: "/usr/bin/python3", CommandLine: "python3 new.py"},
	} {
		if err := add(e); err != nil {
			t.Fatal(err)
		}
	}
	n := r.AddNetwork("network", "t", "")
	_ = n(network.Event{Source: "t", Kind: network.KindDNS, Device: "pc-1", PID: 500, Host: "api.openai.com", Time: at("2026-12-01T11:05:00Z")})
	rep := r.Finish()
	if len(rep.Egress.Findings) != 1 || rep.Egress.Findings[0].Start != "2026-12-01T11:00:00Z" {
		t.Errorf("findings = %+v, want one for the process that started at 11:00", rep.Egress.Findings)
	}
}

// A process the telemetry does not know is unattributed, with what the event says.
func TestEgressProcessNotInTelemetry(t *testing.T) {
	rep := egressReport(t, nil, network.Event{Source: "t", Kind: network.KindDNS, Device: "other.example.com", PID: 4242, Image: `C:\tools\bot.exe`, Host: "api.mistral.ai", Time: at("2026-12-01T10:00:00Z")})
	if len(rep.Egress.Findings) != 1 {
		t.Fatalf("findings = %+v", rep.Egress.Findings)
	}
	f := rep.Egress.Findings[0]
	if f.Reason != reconcile.ReasonProcessUnknown || f.PID != 4242 || f.Process != "bot.exe" || f.Via != reconcile.ViaProcess {
		t.Errorf("finding = %+v", f)
	}
}

// Browsers and editors are left alone, as the LLM-egress rules leave them.
func TestEgressBrowserLeftAlone(t *testing.T) {
	r := reconcile.New(scenario.Config())
	if err := r.AddInput("events", "t", "")(telemetry.ProcessEvent{Source: "t", Device: "pc-1", PID: 9, Start: at("2026-12-01T09:00:00Z"), Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`}); err != nil {
		t.Fatal(err)
	}
	_ = r.AddNetwork("network", "t", "")(network.Event{Source: "t", Kind: network.KindDNS, Device: "pc-1", PID: 9, Start: at("2026-12-01T09:00:00Z"), Host: "api.openai.com", Time: at("2026-12-01T09:05:00Z")})
	rep := r.Finish()
	if len(rep.Egress.Findings) != 0 || rep.Egress.Counts.Excluded != 1 {
		t.Errorf("findings = %+v, excluded = %d, want none and 1", rep.Egress.Findings, rep.Egress.Counts.Excluded)
	}
}

// A relay: a base-URL variable on the command line of an agent or of the shell
// above it, or a request on a model API path, to a host no catalog lists.
func TestEgressRelayCandidates(t *testing.T) {
	r := reconcile.New(scenario.Config())
	add := r.AddInput("events", "t", "")
	for _, e := range []telemetry.ProcessEvent{
		{Source: "t", Device: "pc-1", PID: 10, Start: at("2026-12-01T09:00:00Z"), Image: "/bin/bash", CommandLine: "bash -c ANTHROPIC_BASE_URL=https://llm.relay.example.net/v1 claude"},
		{Source: "t", Device: "pc-1", PID: 11, Start: at("2026-12-01T09:00:01Z"), PPID: 10, ParentStart: at("2026-12-01T09:00:00Z"), Image: "/opt/claude/bin/claude", CommandLine: "claude"},
		{Source: "t", Device: "pc-1", PID: 20, Start: at("2026-12-01T09:10:00Z"), Image: "/bin/bash", CommandLine: "bash -c OPENAI_BASE_URL=http://localhost:4000 codex"},
		{Source: "t", Device: "pc-1", PID: 21, Start: at("2026-12-01T09:10:01Z"), PPID: 20, ParentStart: at("2026-12-01T09:10:00Z"), Image: "/opt/codex/bin/codex", CommandLine: "codex"},
		{Source: "t", Device: "pc-1", PID: 30, Start: at("2026-12-01T09:20:00Z"), Image: "/bin/bash", CommandLine: "bash -c OPENAI_BASE_URL=https://api.openai.com/v1 codex"},
		{Source: "t", Device: "pc-1", PID: 31, Start: at("2026-12-01T09:20:01Z"), PPID: 30, ParentStart: at("2026-12-01T09:20:00Z"), Image: "/opt/codex/bin/codex", CommandLine: "codex"},
		{Source: "t", Device: "pc-1", PID: 40, Start: at("2026-12-01T09:30:00Z"), Image: "/opt/claude/bin/claude", CommandLine: "claude"},
	} {
		if err := add(e); err != nil {
			t.Fatal(err)
		}
	}
	net := r.AddNetwork("network", "t", "")
	_ = net(network.Event{Source: "t", Kind: network.KindConnect, Device: "pc-1", PID: 40, Start: at("2026-12-01T09:30:00Z"), Host: "gw.corp.example.org", URL: "https://gw.corp.example.org/v1/messages",
		RemoteIP: "198.51.100.8", Time: at("2026-12-01T09:31:00Z")})
	_ = net(network.Event{Source: "t", Kind: network.KindConnect, Device: "pc-1", PID: 40, Start: at("2026-12-01T09:30:00Z"), Host: "github.com", URL: "https://github.com/anthropics",
		RemoteIP: "198.51.100.9", Time: at("2026-12-01T09:32:00Z")})
	rep := r.Finish()
	got := map[string]string{}
	for _, f := range rep.Egress.Findings {
		if f.Finding == reconcile.FindingRelayCandidate {
			got[f.Host] = f.Reason + " " + f.Variable
		}
	}
	want := map[string]string{"llm.relay.example.net": reconcile.ReasonBaseURLVariable + " ANTHROPIC_BASE_URL", "gw.corp.example.org": reconcile.ReasonModelAPIPath + " "}
	if len(got) != len(want) {
		t.Fatalf("relay candidates = %v, want %v (a loopback gateway, a catalog host and a non-AI URL are no relays)", got, want)
	}
	for h, w := range want {
		if got[h] != w {
			t.Errorf("relay %s: %q, want %q", h, got[h], w)
		}
	}
}
